//! Random secret generation (PLAN-v0.2 section 7.2, T46).
//!
//! Draws use unbiased rejection sampling from a CSPRNG (`getrandom::fill`)
//! into a `Zeroizing` buffer. The sampler is generic over a byte source so
//! tests can feed deterministic bytes (T46).

use zeroize::Zeroizing;

use crate::secret::{MAX_VALUE_BYTES, SecretValue};

/// Minimum entropy in bits unless `--allow-weak` is given (PLAN-v0.2 7.2).
pub const MIN_ENTROPY_BITS: f64 = 128.0;

/// Default character count for `secrit generate NAME`.
pub const DEFAULT_LENGTH: usize = 32;

/// Maximum redraws when `--strict` is active before giving up on a broken
/// or adversarial RNG source. For a real CSPRNG with valid parameters the
/// expected redraw count is close to 1.
const MAX_STRICT_ATTEMPTS: usize = 10_000;

/// Maximum refill rounds per `draw_chars` call when rejection sampling skips
/// every byte in a chunk, so a broken or adversarial RNG cannot spin forever.
const MAX_DRAW_ROUNDS: usize = 10_000;

/// Lowercase ASCII letters (`a-z`, 26 symbols).
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
/// Uppercase ASCII letters (`A-Z`, 26 symbols).
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// ASCII digits (`0-9`, 10 symbols).
const DIGITS: &[u8] = b"0123456789";
/// Printable ASCII punctuation symbols (32 symbols).
const SYMBOLS: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

const ALNUM_CLASSES: &[&[u8]] = &[UPPER, LOWER, DIGITS];
const ALNUM_SYMBOL_CLASSES: &[&[u8]] = &[UPPER, LOWER, DIGITS, SYMBOLS];
const HEX_CLASSES: &[&[u8]] = &[DIGITS, b"abcdef"];
const BASE64URL_CLASSES: &[&[u8]] = &[UPPER, LOWER, DIGITS, b"-_"];

/// Alphanumeric alphabet: `A-Z`, `a-z`, `0-9` (62 symbols).
pub const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Alphanumeric plus printable ASCII symbols (94 symbols, `0x21..=0x7e`).
pub const ALNUM_SYMBOLS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// Lowercase hexadecimal alphabet (`0-9`, `a-f`, 16 symbols).
pub const HEX: &[u8] = b"0123456789abcdef";

/// RFC 4648 URL-safe base64 alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`, 64 symbols).
pub const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Character set for `secrit generate --charset` (PLAN-v0.2 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// `A-Z`, `a-z`, `0-9` (62 symbols, ~5.954 bits/char).
    Alnum,
    /// `A-Z`, `a-z`, `0-9`, and printable ASCII symbols (94 symbols, ~6.555 bits/char).
    AlnumSymbols,
    /// Lowercase hexadecimal `0-9`, `a-f` (16 symbols, 4.0 bits/char).
    Hex,
    /// URL-safe base64 `A-Z`, `a-z`, `0-9`, `-`, `_` (64 symbols, 6.0 bits/char).
    Base64url,
}

impl Charset {
    /// The alphabet bytes for this character set. Every byte is printable ASCII.
    #[must_use]
    pub const fn alphabet(self) -> &'static [u8] {
        match self {
            Charset::Alnum => ALNUM,
            Charset::AlnumSymbols => ALNUM_SYMBOLS,
            Charset::Hex => HEX,
            Charset::Base64url => BASE64URL,
        }
    }

    /// Character classes required when `--strict` is set.
    #[must_use]
    pub const fn classes(self) -> &'static [&'static [u8]] {
        match self {
            Charset::Alnum => ALNUM_CLASSES,
            Charset::AlnumSymbols => ALNUM_SYMBOL_CLASSES,
            Charset::Hex => HEX_CLASSES,
            Charset::Base64url => BASE64URL_CLASSES,
        }
    }

    /// Bits of entropy per uniformly sampled character: `log2(|alphabet|)`.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        reason = "alphabet length is at most 94, exact in f64"
    )]
    pub fn bits_per_char(self) -> f64 {
        (self.alphabet().len() as f64).log2()
    }

    /// CLI name of this character set.
    #[must_use]
    pub const fn cli_name(self) -> &'static str {
        match self {
            Charset::Alnum => "alnum",
            Charset::AlnumSymbols => "alnum-symbols",
            Charset::Hex => "hex",
            Charset::Base64url => "base64url",
        }
    }
}

/// What to generate: either `length` characters from a [`Charset`] or
/// `bytes` raw random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spec {
    Chars {
        length: usize,
        charset: Charset,
        strict: bool,
    },
    Bytes {
        count: usize,
    },
}

impl Spec {
    /// Total Shannon entropy in bits for a uniform draw of this spec.
    ///
    /// Note: `--strict` rejects draws missing a required class, which removes
    /// a tiny fraction of the output space for normal lengths; the nominal
    /// per-character entropy `length * log2(|alphabet|)` is used for reporting
    /// and the 128-bit floor (PLAN-v0.2 7.2).
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        reason = "length/count is bounded by MAX_VALUE_BYTES (65536), exact in f64"
    )]
    pub fn entropy_bits(self) -> f64 {
        match self {
            Spec::Chars {
                length, charset, ..
            } => (length as f64) * charset.bits_per_char(),
            Spec::Bytes { count } => (count as f64) * 8.0,
        }
    }

    /// Whole bits of entropy for display (truncated down to avoid overstating
    /// entropy: e.g. 32 `alnum` chars is 190.53 -> `~190 bits`).
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "entropy_bits is non-negative and bounded by 65536 * 8 = 524288"
    )]
    pub fn approx_bits(self) -> u64 {
        (self.entropy_bits() + 1e-9).floor() as u64
    }

    /// The unit label for status output (`chars` or `bytes`) and count.
    #[must_use]
    pub const fn count_and_unit(self) -> (usize, &'static str) {
        match self {
            Spec::Chars { length, .. } => (length, "chars"),
            Spec::Bytes { count } => (count, "bytes"),
        }
    }

    /// Whether this spec produces raw binary bytes rather than text.
    #[must_use]
    pub const fn is_binary(self) -> bool {
        matches!(self, Spec::Bytes { .. })
    }
}

/// Errors from validating generation parameters or drawing random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GenError {
    #[error("length must be at least 1")]
    ZeroLength,
    #[error("length must be at most {MAX_VALUE_BYTES} bytes")]
    TooLarge,
    #[error(
        "length {length} is too short for --strict with charset '{charset}' (needs at least {min_classes} characters, one per class)"
    )]
    StrictTooShort {
        length: usize,
        charset: &'static str,
        min_classes: usize,
    },
    #[error("refusing weak secret (~{bits} bits < 128 bits); increase length or pass --allow-weak")]
    Weak { bits: u64 },
    #[error("could not read random bytes from the OS CSPRNG")]
    RngFailed,
    #[error("could not satisfy --strict after {MAX_STRICT_ATTEMPTS} draws")]
    StrictExhausted,
}

/// Validate `spec` against size limits, `--strict` class count, and the
/// 128-bit entropy floor (unless `allow_weak` is true).
pub fn validate_spec(spec: Spec, allow_weak: bool) -> Result<(), GenError> {
    let (count, _) = spec.count_and_unit();
    if count == 0 {
        return Err(GenError::ZeroLength);
    }
    if count > MAX_VALUE_BYTES {
        return Err(GenError::TooLarge);
    }
    if let Spec::Chars {
        length,
        charset,
        strict: true,
    } = spec
    {
        let min_classes = charset.classes().len();
        if length < min_classes {
            return Err(GenError::StrictTooShort {
                length,
                charset: charset.cli_name(),
                min_classes,
            });
        }
    }
    // Check with a tiny epsilon so exact 128.0-bit specs (e.g. 32 hex chars,
    // 16 bytes) are never rejected by floating-point rounding.
    if !allow_weak && spec.entropy_bits() + 1e-9 < MIN_ENTROPY_BITS {
        return Err(GenError::Weak {
            bits: spec.approx_bits(),
        });
    }
    Ok(())
}

/// Largest byte value `< 256` accepted for an alphabet of size `len`, so
/// `0..limit` divides evenly into `len` buckets with zero modulo bias.
///
/// For `len` in `1..=256`, `limit = (256 / len) * len`.
#[must_use]
pub const fn rejection_limit(alphabet_len: usize) -> usize {
    assert!(alphabet_len > 0 && alphabet_len <= 256);
    (256 / alphabet_len) * alphabet_len
}

/// Map one random byte to a symbol in `alphabet`, returning `None` when the
/// byte falls in the biased tail `>= rejection_limit(alphabet.len())`.
#[must_use]
pub fn sample_byte(byte: u8, alphabet: &[u8]) -> Option<u8> {
    let len = alphabet.len();
    let limit = rejection_limit(len);
    let val = usize::from(byte);
    if val < limit {
        Some(alphabet[val % len])
    } else {
        None
    }
}

/// Check whether `value` contains at least one byte from every required
/// character class of `charset`.
#[must_use]
pub fn satisfies_strict(value: &[u8], charset: Charset) -> bool {
    charset
        .classes()
        .iter()
        .all(|class| value.iter().any(|b| class.contains(b)))
}

/// Generate a secret using the OS CSPRNG (`getrandom::fill`).
pub fn generate(spec: Spec, allow_weak: bool) -> Result<SecretValue, GenError> {
    generate_with(spec, allow_weak, |buf| {
        getrandom::fill(buf).map_err(|_| GenError::RngFailed)
    })
}

/// Generate a secret using a caller-provided byte source `fill`.
///
/// All intermediate buffers are `Zeroizing<Vec<u8>>` and pre-allocated to
/// avoid leaving unzeroized copies in freed heap memory.
pub fn generate_with<F>(spec: Spec, allow_weak: bool, mut fill: F) -> Result<SecretValue, GenError>
where
    F: FnMut(&mut [u8]) -> Result<(), GenError>,
{
    validate_spec(spec, allow_weak)?;
    match spec {
        Spec::Bytes { count } => {
            let mut out = Zeroizing::new(vec![0u8; count]);
            fill(&mut out)?;
            Ok(SecretValue::new(std::mem::take(&mut *out)))
        }
        Spec::Chars {
            length,
            charset,
            strict,
        } => {
            let alphabet = charset.alphabet();
            let mut out = Zeroizing::new(vec![0u8; length]);
            // Fixed scratch buffer so rejection sampling never reallocates.
            let chunk_size = length.clamp(64, 4096);
            let mut scratch = Zeroizing::new(vec![0u8; chunk_size]);

            if strict {
                // PLAN-v0.2 7.2: draw the whole value again until each class
                // appears. Forced positions bias the result.
                for _ in 0..MAX_STRICT_ATTEMPTS {
                    draw_chars(&mut out, alphabet, &mut scratch, &mut fill)?;
                    if satisfies_strict(&out, charset) {
                        return Ok(SecretValue::new(std::mem::take(&mut *out)));
                    }
                }
                return Err(GenError::StrictExhausted);
            }

            draw_chars(&mut out, alphabet, &mut scratch, &mut fill)?;
            Ok(SecretValue::new(std::mem::take(&mut *out)))
        }
    }
}

/// Fill `out` with uniformly sampled bytes from `alphabet` via rejection
/// sampling from `fill`.
fn draw_chars<F>(
    out: &mut [u8],
    alphabet: &[u8],
    scratch: &mut [u8],
    fill: &mut F,
) -> Result<(), GenError>
where
    F: FnMut(&mut [u8]) -> Result<(), GenError>,
{
    let mut written = 0;
    let mut rounds = 0usize;
    while written < out.len() {
        if rounds >= MAX_DRAW_ROUNDS {
            return Err(GenError::RngFailed);
        }
        rounds += 1;
        fill(scratch)?;
        for &b in scratch.iter() {
            if let Some(ch) = sample_byte(b, alphabet) {
                out[written] = ch;
                written += 1;
                if written == out.len() {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_CHARSETS: [Charset; 4] = [
        Charset::Alnum,
        Charset::AlnumSymbols,
        Charset::Hex,
        Charset::Base64url,
    ];

    /// Deterministic `SplitMix64` PRNG for tests only (T46 fixed-seed
    /// statistical check). Never used in production.
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
    }

    #[test]
    fn alphabets_have_expected_sizes_and_unique_printable_bytes() {
        assert_eq!(Charset::Alnum.alphabet().len(), 62);
        assert_eq!(Charset::AlnumSymbols.alphabet().len(), 94);
        assert_eq!(Charset::Hex.alphabet().len(), 16);
        assert_eq!(Charset::Base64url.alphabet().len(), 64);

        for charset in ALL_CHARSETS {
            let alpha = charset.alphabet();
            let mut seen = [false; 256];
            for &b in alpha {
                assert!(
                    (0x21..=0x7e).contains(&b),
                    "non-printable byte {b:#x} in {charset:?}"
                );
                assert!(!seen[usize::from(b)], "duplicate byte {b:#x}");
                seen[usize::from(b)] = true;
            }
            // Every class byte must belong to the alphabet, and classes must
            // be disjoint and cover the alphabet.
            let mut covered = [false; 256];
            for class in charset.classes() {
                for &b in *class {
                    assert!(alpha.contains(&b), "class byte {b:#x} not in {charset:?}");
                    assert!(!covered[usize::from(b)], "overlapping class byte {b:#x}");
                    covered[usize::from(b)] = true;
                }
            }
            for &b in alpha {
                assert!(covered[usize::from(b)], "uncovered byte {b:#x}");
            }
        }
    }

    /// T46 deterministic test: running the rejection step over every input
    /// byte value 0..=255 for every charset yields every symbol equally often.
    #[test]
    fn rejection_sampling_is_unbiased_over_every_byte_value() {
        for charset in ALL_CHARSETS {
            let alpha = charset.alphabet();
            let mut counts = vec![0usize; alpha.len()];
            let mut rejected = 0usize;
            for byte in 0u8..=255 {
                if let Some(sym) = sample_byte(byte, alpha) {
                    let idx = alpha.iter().position(|&b| b == sym).unwrap();
                    counts[idx] += 1;
                } else {
                    rejected += 1;
                }
            }
            let expected_per_symbol = 256 / alpha.len();
            let expected_rejected = 256 % alpha.len();
            assert_eq!(rejected, expected_rejected, "{charset:?}");
            for (idx, &c) in counts.iter().enumerate() {
                assert_eq!(
                    c, expected_per_symbol,
                    "{charset:?} symbol {:?} got {c}, expected {expected_per_symbol}",
                    alpha[idx] as char
                );
            }
        }
    }

    /// T46 fixed-seed statistical test: chi-squared goodness-of-fit across
    /// every charset with a fixed-seed test-only RNG.
    #[test]
    fn fixed_seed_statistical_uniformity() {
        let samples = 60_000usize;
        for (i, charset) in ALL_CHARSETS.into_iter().enumerate() {
            let mut rng = TestRng::new(0x5ec7_1700_0000_0001u64.wrapping_add(i as u64));
            let val = generate_with(
                Spec::Chars {
                    length: samples,
                    charset,
                    strict: false,
                },
                false,
                |buf| {
                    rng.fill(buf);
                    Ok(())
                },
            )
            .unwrap();
            let alpha = charset.alphabet();
            let mut counts = vec![0usize; alpha.len()];
            for &b in val.expose() {
                let idx = alpha.iter().position(|&c| c == b).unwrap();
                counts[idx] += 1;
            }
            #[allow(clippy::cast_precision_loss, reason = "test sample counts fit in f64")]
            let expected = (samples as f64) / (alpha.len() as f64);
            #[allow(clippy::cast_precision_loss, reason = "test sample counts fit in f64")]
            let chi_sq: f64 = counts
                .iter()
                .map(|&c| {
                    let diff = (c as f64) - expected;
                    (diff * diff) / expected
                })
                .sum();
            // Generous upper bound well above df + 5*sqrt(2*df) for df <= 93:
            // for df = 93, 93 + 5*sqrt(186) ~ 161.2; for df = 15, ~42.4.
            #[allow(clippy::cast_precision_loss, reason = "alphabet len <= 94")]
            let df = (alpha.len() - 1) as f64;
            let bound = 5.0_f64.mul_add((2.0 * df).sqrt(), df);
            assert!(
                chi_sq < bound,
                "{charset:?}: chi-squared {chi_sq:.2} exceeded bound {bound:.2}"
            );
        }
    }

    #[test]
    fn entropy_arithmetic_and_floor() {
        // Default: 32 alnum chars ~= 190.53 bits -> floor gives 190 (`~190 bits`).
        let default_spec = Spec::Chars {
            length: DEFAULT_LENGTH,
            charset: Charset::Alnum,
            strict: false,
        };
        assert!((default_spec.entropy_bits() - 190.534_28).abs() < 1e-3);
        assert_eq!(default_spec.approx_bits(), 190);
        assert!(validate_spec(default_spec, false).is_ok());

        // Exact 128-bit boundaries: 32 hex chars, 16 bytes, 22 alnum (~131 bits).
        assert_eq!(
            Spec::Chars {
                length: 32,
                charset: Charset::Hex,
                strict: false,
            }
            .approx_bits(),
            128
        );
        assert!(
            validate_spec(
                Spec::Chars {
                    length: 32,
                    charset: Charset::Hex,
                    strict: false,
                },
                false
            )
            .is_ok()
        );
        assert_eq!(
            validate_spec(
                Spec::Chars {
                    length: 31,
                    charset: Charset::Hex,
                    strict: false,
                },
                false
            ),
            Err(GenError::Weak { bits: 124 })
        );
        assert!(
            validate_spec(
                Spec::Chars {
                    length: 31,
                    charset: Charset::Hex,
                    strict: false,
                },
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn entropy_boundaries_for_bytes_base64url_and_symbols() {
        // Bytes: 16 bytes = 128 bits ok, 15 bytes = 120 bits refused.
        assert!(validate_spec(Spec::Bytes { count: 16 }, false).is_ok());
        assert_eq!(
            validate_spec(Spec::Bytes { count: 15 }, false),
            Err(GenError::Weak { bits: 120 })
        );
        assert!(validate_spec(Spec::Bytes { count: 15 }, true).is_ok());

        // Base64url: 22 chars = 132 bits ok, 21 chars = 126 bits refused.
        assert!(
            validate_spec(
                Spec::Chars {
                    length: 22,
                    charset: Charset::Base64url,
                    strict: false,
                },
                false
            )
            .is_ok()
        );
        assert_eq!(
            validate_spec(
                Spec::Chars {
                    length: 21,
                    charset: Charset::Base64url,
                    strict: false,
                },
                false
            ),
            Err(GenError::Weak { bits: 126 })
        );

        // AlnumSymbols: 20 chars ~= 131.09 bits ok, 19 chars ~= 124.54 bits refused.
        assert!(
            validate_spec(
                Spec::Chars {
                    length: 20,
                    charset: Charset::AlnumSymbols,
                    strict: false,
                },
                false
            )
            .is_ok()
        );
        assert_eq!(
            validate_spec(
                Spec::Chars {
                    length: 19,
                    charset: Charset::AlnumSymbols,
                    strict: false,
                },
                false
            ),
            Err(GenError::Weak { bits: 124 })
        );
    }

    #[test]
    fn strict_redraws_whole_value_until_all_classes_appear() {
        // First call yields all 'A' (index 0 in ALNUM -> byte 0); second call
        // yields indices 0 ('A'), 26 ('a'), 52 ('0'), 1 ('B') -> satisfies all
        // 3 alnum classes.
        let mut call = 0usize;
        let val = generate_with(
            Spec::Chars {
                length: 4,
                charset: Charset::Alnum,
                strict: true,
            },
            true,
            |buf| {
                call += 1;
                if call == 1 {
                    buf.fill(0);
                } else {
                    for (i, slot) in buf.iter_mut().enumerate() {
                        *slot = match i % 4 {
                            0 => 0,  // 'A'
                            1 => 26, // 'a'
                            2 => 52, // '0'
                            _ => 1,  // 'B'
                        };
                    }
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(call, 2);
        assert!(val.ct_eq(b"Aa0B"));
        assert!(satisfies_strict(val.expose(), Charset::Alnum));
    }

    #[test]
    fn strict_works_for_every_charset_with_test_rng() {
        let mut rng = TestRng::new(0x1234_5678_9abc_def0);
        for charset in ALL_CHARSETS {
            for _ in 0..32 {
                let val = generate_with(
                    Spec::Chars {
                        length: 24,
                        charset,
                        strict: true,
                    },
                    true,
                    |buf| {
                        rng.fill(buf);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(val.expose().len(), 24);
                assert!(satisfies_strict(val.expose(), charset), "{charset:?}");
            }
        }
    }

    #[test]
    fn strict_refuses_length_shorter_than_class_count() {
        assert_eq!(
            validate_spec(
                Spec::Chars {
                    length: 2,
                    charset: Charset::Alnum,
                    strict: true,
                },
                true
            ),
            Err(GenError::StrictTooShort {
                length: 2,
                charset: "alnum",
                min_classes: 3,
            })
        );
        assert_eq!(
            validate_spec(
                Spec::Chars {
                    length: 3,
                    charset: Charset::AlnumSymbols,
                    strict: true,
                },
                true
            ),
            Err(GenError::StrictTooShort {
                length: 3,
                charset: "alnum-symbols",
                min_classes: 4,
            })
        );
    }

    #[test]
    fn zero_and_over_max_length_are_refused() {
        assert_eq!(
            validate_spec(
                Spec::Chars {
                    length: 0,
                    charset: Charset::Alnum,
                    strict: false,
                },
                true
            ),
            Err(GenError::ZeroLength)
        );
        assert_eq!(
            validate_spec(Spec::Bytes { count: 0 }, true),
            Err(GenError::ZeroLength)
        );
        assert_eq!(
            validate_spec(
                Spec::Bytes {
                    count: MAX_VALUE_BYTES + 1
                },
                false
            ),
            Err(GenError::TooLarge)
        );
        assert!(
            validate_spec(
                Spec::Bytes {
                    count: MAX_VALUE_BYTES
                },
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn os_csprng_generates_expected_lengths() {
        let text = generate(
            Spec::Chars {
                length: DEFAULT_LENGTH,
                charset: Charset::Alnum,
                strict: false,
            },
            false,
        )
        .unwrap();
        assert_eq!(text.expose().len(), DEFAULT_LENGTH);
        assert!(text.expose().iter().all(|b| ALNUM.contains(b)));

        let raw = generate(Spec::Bytes { count: 32 }, false).unwrap();
        assert_eq!(raw.expose().len(), 32);
    }

    #[test]
    fn rng_error_propagates_as_rng_failed() {
        let chars_err = generate_with(
            Spec::Chars {
                length: DEFAULT_LENGTH,
                charset: Charset::Alnum,
                strict: false,
            },
            false,
            |_buf| Err(GenError::RngFailed),
        );
        assert!(matches!(chars_err, Err(GenError::RngFailed)));

        let bytes_err = generate_with(Spec::Bytes { count: 16 }, false, |_buf| {
            Err(GenError::RngFailed)
        });
        assert!(matches!(bytes_err, Err(GenError::RngFailed)));
    }

    #[test]
    fn rejected_byte_exhaustion_returns_rng_failed() {
        // For ALNUM (len 62), rejection_limit is 248, so 0xff is always rejected.
        let mut calls = 0usize;
        let err = generate_with(
            Spec::Chars {
                length: DEFAULT_LENGTH,
                charset: Charset::Alnum,
                strict: false,
            },
            false,
            |buf| {
                calls += 1;
                buf.fill(0xff);
                Ok(())
            },
        );
        assert!(matches!(err, Err(GenError::RngFailed)));
        assert_eq!(calls, MAX_DRAW_ROUNDS);
    }

    #[test]
    fn strict_exhaustion_returns_strict_exhausted() {
        // Byte 0 always maps to 'A', which lacks lowercase and digit classes.
        let mut calls = 0usize;
        let err = generate_with(
            Spec::Chars {
                length: DEFAULT_LENGTH,
                charset: Charset::Alnum,
                strict: true,
            },
            false,
            |buf| {
                calls += 1;
                buf.fill(0);
                Ok(())
            },
        );
        assert!(matches!(err, Err(GenError::StrictExhausted)));
        assert_eq!(calls, MAX_STRICT_ATTEMPTS);
    }
}
