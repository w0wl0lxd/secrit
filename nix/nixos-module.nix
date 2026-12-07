# NixOS module for secrit root-owned gated-store pins (v0.2 plan 6.7.8, S8b).
#
#   programs.secrit.pins.vault = {
#     dir = "/etc/nixos/secrets/vault";
#     recipients = [
#       "age1yubikey1..."
#       "age1host..."
#       "age1backup..."
#     ];
#     plugin = "${pkgs.age-plugin-yubikey}/bin/age-plugin-yubikey";
#     min_level = "touch";
#     manifest_verify_key = "sk-ssh-ed25519@openssh.com AAAA...";
#   };
#
# Renders each pin as a root-owned, read-only file under
# `/etc/secrit/pins/<store>.toml` via `environment.etc`. Because `/etc`
# requires root (a NixOS rebuild), a same-uid process or home-manager switch
# cannot rewrite it.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.secrit;
  toml = pkgs.formats.toml { };

  pinSubmodule = lib.types.submodule {
    options = {
      dir = lib.mkOption {
        type = lib.types.str;
        description = "Absolute path to the gated yaml-dir store directory.";
      };

      recipients = lib.mkOption {
        type = lib.types.nonEmptyListOf lib.types.str;
        description = ''
          Exact list of pinned age recipients (token, host, and backup).
          Every file in the gated store must match this set exactly.
        '';
      };

      plugin = lib.mkOption {
        type = lib.types.str;
        description = "Absolute path to the trusted age plugin binary (e.g. age-plugin-yubikey).";
      };

      min_level = lib.mkOption {
        type = lib.types.enum [
          "touch"
          "session"
          "strict"
        ];
        default = "touch";
        description = ''
          Minimum security level enforced for this gated store. User config
          can raise it and never lower it. Defaults to "touch" until owner
          hardware lab tests LT1-LT8 validate "session".
        '';
      };

      attestation_digest = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Yubico PIV attestation digest for the token slot.";
      };

      manifest_verify_key = lib.mkOption {
        type = lib.types.str;
        description = ''
          SSH public key or allowed-signers line used with `ssh-keygen -Y verify`
          to check `<dir>/MANIFEST.sig` before every gated read.
        '';
      };
    };
  };

  renderPin =
    name: pin:
    let
      attrs = {
        inherit (pin)
          dir
          recipients
          plugin
          min_level
          manifest_verify_key
          ;
      }
      // lib.optionalAttrs (pin.attestation_digest != null) {
        inherit (pin) attestation_digest;
      };
    in
    {
      name = "secrit/pins/${name}.toml";
      value = {
        source = toml.generate "secrit-pin-${name}.toml" attrs;
        mode = "0444";
      };
    };
in
{
  options.programs.secrit.pins = lib.mkOption {
    type = lib.types.attrsOf pinSubmodule;
    default = { };
    description = ''
      Root-owned pins for gated secrit stores, rendered to
      {file}`/etc/secrit/pins/<store>.toml`.
    '';
  };

  config = lib.mkIf (cfg.pins != { }) {
    assertions = lib.concatLists (
      lib.mapAttrsToList (name: pin: [
        {
          assertion = builtins.match "^[A-Za-z0-9._-]+$" name != null && name != "." && name != "..";
          message = "programs.secrit.pins.${name}: store name must match ^[A-Za-z0-9._-]+$ (no '/' or '..').";
        }
        {
          assertion = lib.hasPrefix "/" pin.dir;
          message = "programs.secrit.pins.${name}.dir must be an absolute path starting with '/'.";
        }
        {
          assertion = lib.hasPrefix "/" pin.plugin;
          message = "programs.secrit.pins.${name}.plugin must be an absolute path starting with '/'.";
        }
      ]) cfg.pins
    );

    environment.etc = lib.mapAttrs' renderPin cfg.pins;
  };
}
