{
  description = "secrit: store secrets in a sops + age file, with no value on the command line";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane/v0.24.0";
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      forLinuxSystems =
        f: nixpkgs.lib.genAttrs [ "x86_64-linux" ] (system: f nixpkgs.legacyPackages.${system});

      parts =
        pkgs:
        let
          craneLib = crane.mkLib pkgs;
          # The cargo sources plus README.md (agent-variable sync test) and
          # .config/nextest.toml (per-binary Keychain test timeout).
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              (craneLib.fileset.commonCargoSources ./.)
              ./README.md
              ./.config/nextest.toml
            ];
          };
          sopsBin = "${pkgs.sops}/bin/sops";
          ageKeygenBin = "${pkgs.age}/bin/age-keygen";
          gpgBin = "${pkgs.gnupg}/bin/gpg";
          sshKeygenBin = "${pkgs.openssh}/bin/ssh-keygen";
          commonArgs = {
            inherit src;
            strictDeps = true;
          };
          # Baked into the binary with option_env! (PLAN 10.2): installing
          # secrit through Nix installs the exact sops, age-keygen, gpg and
          # ssh-keygen it runs.
          # Kept out of buildDepsOnly, so a sops or age bump does not rebuild
          # the dependencies (NIX-2).
          bakedEnv = {
            SECRIT_SOPS_BIN = sopsBin;
            SECRIT_AGE_KEYGEN_BIN = ageKeygenBin;
            SECRIT_GPG_BIN = gpgBin;
            SECRIT_SSH_KEYGEN_BIN = sshKeygenBin;
          };
          # The age-plugin-unencrypted example of rage: a stand-in for a
          # hardware plugin in the plugin identity tests (v0.2 plan S8). It
          # wraps the file key with no secret, so it needs no token.
          agePluginUnencrypted = pkgs.rage.overrideAttrs (old: {
            pname = "age-plugin-unencrypted";
            cargoBuildFlags = [
              "-p"
              "age-plugin"
              "--example"
              "age-plugin-unencrypted"
            ];
            doCheck = false;
            nativeBuildInputs = builtins.filter (
              p: (p.pname or "") != "installShellFiles"
            ) old.nativeBuildInputs;
            postBuild = "";
            preInstall = "";
            postInstall = "";
            installPhase = ''
              runHook preInstall
              install -Dm755 -t $out/bin "$(find target -path '*/release/examples/age-plugin-unencrypted' -type f | head -n1)"
              runHook postInstall
            '';
            meta = old.meta // {
              mainProgram = "age-plugin-unencrypted";
            };
          });
          # The integration tests run the real tools against a temp dir only.
          testEnv = {
            SECRIT_TEST_SOPS = sopsBin;
            SECRIT_TEST_AGE_KEYGEN = ageKeygenBin;
            SECRIT_TEST_SSH_KEYGEN = "${pkgs.openssh}/bin/ssh-keygen";
            SECRIT_TEST_GIT = "${pkgs.git}/bin/git";
            SECRIT_TEST_AGE_PLUGIN_UNENCRYPTED = "${agePluginUnencrypted}/bin/age-plugin-unencrypted";
            SECRIT_TEST_GPG = gpgBin;
            SECRIT_TEST_PASS = "${pkgs.pass}/bin/pass";
            SECRIT_TEST_GOPASS = "${pkgs.gopass}/bin/gopass";
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            # The Secret Service fixture (v0.2 plan S10): a private session
            # bus and gnome-keyring per test, read back with secret-tool.
            SECRIT_TEST_DBUS_DAEMON = "${pkgs.dbus}/bin/dbus-daemon";
            SECRIT_TEST_DBUS_SEND = "${pkgs.dbus}/bin/dbus-send";
            SECRIT_TEST_DBUS_CONFIG = "${pkgs.dbus}/share/dbus-1/session.conf";
            SECRIT_TEST_GNOME_KEYRING = "${pkgs.gnome-keyring}/bin/gnome-keyring-daemon";
            SECRIT_TEST_SECRET_TOOL = "${pkgs.libsecret}/bin/secret-tool";
          };
          # ssh-keygen, stty, cmp, git, the test age plugin, gpg/gpgconf, pass
          # and gopass on every platform; util-linux (script, setsid, kill) and
          # dbus-daemon/gnome-keyring-daemon/secret-tool on Linux only (v0.2
          # plan 8.2, S17).
          testTools = [
            pkgs.openssh
            pkgs.coreutils
            pkgs.diffutils
            pkgs.git
            agePluginUnencrypted
            pkgs.gnupg
            pkgs.pass
            pkgs.gopass
          ]
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            pkgs.util-linux
            pkgs.dbus
            pkgs.gnome-keyring
            pkgs.libsecret
          ];
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          secrit = craneLib.buildPackage (
            commonArgs
            // bakedEnv
            // {
              inherit cargoArtifacts;
              # The test suite runs in checks.nextest.
              doCheck = false;
              nativeBuildInputs = [ pkgs.installShellFiles ];
              postInstall = ''
                installShellCompletion --cmd secrit \
                  --bash <($out/bin/secrit completions bash) \
                  --fish <($out/bin/secrit completions fish) \
                  --zsh <($out/bin/secrit completions zsh)
              '';
              meta = {
                description = "Store secrets in a sops + age file, with no value on the command line";
                license = with pkgs.lib.licenses; [
                  mit
                  asl20
                ];
                mainProgram = "secrit";
                platforms = pkgs.lib.platforms.unix;
              };
            }
          );
        in
        {
          inherit
            craneLib
            src
            commonArgs
            bakedEnv
            testEnv
            testTools
            cargoArtifacts
            secrit
            ;
        };

      # The home-manager module, with the package built from the consumer's
      # nixpkgs as the default.
      hmModule =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/hm-module.nix ];
          programs.secrit.package = lib.mkDefault (parts pkgs).secrit;
        };

      # The NixOS module for root-owned gated-store pins (v0.2 plan 6.7.8, S8b).
      nixosModule = import ./nix/nixos-module.nix;
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          p = parts pkgs;
        in
        {
          default = p.secrit;
          secrit = p.secrit;
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/secrit";
          meta.description = "Store, list, remove and show secrets in a sops + age file";
        };
      });

      # Builds secrit against the consumer's nixpkgs, sops and age (NIX-2).
      overlays.default = final: _prev: {
        secrit = (parts final).secrit;
      };

      homeManagerModules.default = hmModule;
      nixosModules.default = nixosModule;

      checks = forLinuxSystems (
        pkgs:
        let
          p = parts pkgs;
          # Evaluate the module with stubs for the two home-manager options it
          # sets, so the check needs no home-manager input.
          hmEval = pkgs.lib.evalModules {
            modules = [
              hmModule
              (
                { lib, ... }:
                {
                  options.home.packages = lib.mkOption {
                    type = lib.types.listOf lib.types.package;
                    default = [ ];
                  };
                  options.xdg.configFile = lib.mkOption {
                    type = lib.types.attrsOf (
                      lib.types.submodule { options.source = lib.mkOption { type = lib.types.path; }; }
                    );
                    default = { };
                  };
                  config = {
                    _module.args.pkgs = pkgs;
                    programs.secrit = {
                      enable = true;
                      settings = {
                        default_store = "main";
                        stores.main = {
                          backend = "sops";
                          file = "~/store/secrit.yaml";
                        };
                        # One store of each backend kind (v0.2 plan 5.8).
                        stores.desk = {
                          backend = "secret-service";
                          collection = "default";
                          unlock = "refuse";
                        };
                        stores.pw = {
                          backend = "pass";
                          dir = "~/.password-store";
                          prefix = "secrit";
                          value = "first-line";
                        };
                        lock.timeout_secs = 5;
                      };
                    };
                  };
                }
              )
            ];
          };
          hmPackage = builtins.head hmEval.config.home.packages;
          hmConfig = hmEval.config.xdg.configFile."secrit/config.toml".source;
          # Evaluate nixosModules.default with a minimal stub for
          # environment.etc so the check needs no full NixOS system build.
          nixosEval = pkgs.lib.evalModules {
            modules = [
              nixosModule
              (
                { lib, ... }:
                {
                  options.assertions = lib.mkOption {
                    type = lib.types.listOf lib.types.anything;
                    default = [ ];
                  };
                  options.environment.etc = lib.mkOption {
                    type = lib.types.attrsOf (
                      lib.types.submodule {
                        options.source = lib.mkOption { type = lib.types.path; };
                        options.mode = lib.mkOption {
                          type = lib.types.str;
                          default = "symlink";
                        };
                      }
                    );
                    default = { };
                  };
                  config = {
                    _module.args.pkgs = pkgs;
                    programs.secrit.pins.vault = {
                      dir = "/etc/nixos/secrets/vault";
                      recipients = [
                        "age1yubikey1exampletoken"
                        "age1examplehost"
                        "age1examplebackup"
                      ];
                      plugin = "/run/current-system/sw/bin/age-plugin-yubikey";
                      min_level = "touch";
                      attestation_digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
                      manifest_verify_key = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t";
                    };
                  };
                }
              )
            ];
          };
          nixosPinFile = nixosEval.config.environment.etc."secrit/pins/vault.toml".source;
          nixosPinMode = nixosEval.config.environment.etc."secrit/pins/vault.toml".mode;
          nixosAssertionsOk = builtins.all (a: a.assertion) nixosEval.config.assertions;
        in
        {
          package = p.secrit;

          fmt = p.craneLib.cargoFmt { inherit (p) src; };

          clippy = p.craneLib.cargoClippy (
            p.commonArgs
            // p.bakedEnv
            // {
              inherit (p) cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings";
            }
          );

          nextest = p.craneLib.cargoNextest (
            p.commonArgs
            // p.bakedEnv
            // p.testEnv
            // {
              inherit (p) cargoArtifacts;
              cargoNextestExtraArgs = "--all-features";
              nativeCheckInputs = p.testTools;
            }
          );

          # Advisories need the network; CI runs `cargo deny check` in full.
          deny = p.craneLib.cargoDeny {
            inherit (p) src;
            cargoDenyChecks = "bans licenses sources";
          };

          # T54: the package that ships has no test hooks. A `test-hooks`
          # build names the feature in `--version` (PLAN-v0.2 4.3).
          release-features = pkgs.runCommand "secrit-release-features" { } ''
            ${p.secrit}/bin/secrit --version > version
            cat version
            grep -q '^secrit ' version
            if grep -q test-hooks version; then
              echo "the package has the test-hooks feature" >&2
              exit 1
            fi
            touch $out
          '';

          # PF-2: the module installs the package and writes a config that
          # secrit accepts. secrit parses the generated file (unknown keys are
          # an error) and stops at the missing store file.
          hm-module = pkgs.runCommand "secrit-hm-module-check" { } ''
            export HOME=$TMPDIR/home
            mkdir -m 700 $HOME $HOME/store
            cp ${hmConfig} $HOME/cfg.toml
            chmod 600 $HOME/cfg.toml
            rc=0
            ${hmPackage}/bin/secrit --config $HOME/cfg.toml ls > $HOME/log 2>&1 || rc=$?
            cat $HOME/log
            test "$rc" = 1
            grep -q 'create it first' $HOME/log
            touch $out
          '';

          # S8b: nixosModules.default renders /etc/secrit/pins/<store>.toml
          # with mode 0444 and every required pin key.
          nixos-module = pkgs.runCommand "secrit-nixos-module-check" { } ''
            test "${if nixosAssertionsOk then "ok" else "fail"}" = "ok"
            cat ${nixosPinFile}
            test "${nixosPinMode}" = "0444"
            grep -q '^dir = "/etc/nixos/secrets/vault"$' ${nixosPinFile}
            grep -q '^min_level = "touch"$' ${nixosPinFile}
            grep -q '^plugin = "/run/current-system/sw/bin/age-plugin-yubikey"$' ${nixosPinFile}
            grep -q '^manifest_verify_key = ' ${nixosPinFile}
            grep -q 'age1yubikey1exampletoken' ${nixosPinFile}
            touch $out
          '';
        }
      );

      devShells = forAllSystems (
        pkgs:
        let
          p = parts pkgs;
        in
        {
          default = p.craneLib.devShell (
            p.testEnv
            // {
              checks = self.checks.${pkgs.stdenv.hostPlatform.system} or { };
              packages = [
                pkgs.sops
                pkgs.age
                pkgs.cargo-nextest
                pkgs.cargo-deny
              ]
              ++ p.testTools;
            }
          );
        }
      );
    };
}
