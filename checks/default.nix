{ pkgs, hostChecks }:
let
  source = pkgs.lib.fileset.toSource {
    root = ../.;
    fileset = pkgs.lib.fileset.union ../flake.lock (
      pkgs.lib.fileset.fileFilter
        (file: file.hasExt "nix" || file.hasExt "sh" || file.hasExt "py"
          || file.hasExt "json" || file.hasExt "html") ../.
    );
  };
in
pkgs.lib.mapAttrs (name: result:
  pkgs.runCommand "vps-check-${name}" {
    # Force candidate evaluation without building or activating the system.
    checkedHost = builtins.unsafeDiscardStringContext (builtins.toJSON result);
    passAsFile = [ "checkedHost" ];
  } ''
    cp "$checkedHostPath" "$out"
  '') hostChecks // {
    syntax = pkgs.runCommand "vps-source-syntax" {
      nativeBuildInputs = [ pkgs.python3 ];
    } ''
      cd ${source}
      shopt -s globstar dotglob nullglob
      for file in **/*.nix; do
        ${pkgs.nix}/bin/nix-instantiate --store dummy:// --parse -- "$file" >/dev/null
      done
      for file in **/*.sh; do bash -n -- "$file"; done
      python3 -I -X pycache_prefix="$TMPDIR/pycache" -m compileall -q .
      touch "$out"
    '';
    regression = pkgs.runCommand "vps-regression" {
      nativeBuildInputs = [ pkgs.python3 pkgs.openssl ];
    } ''
      cd ${source}
      python3 -B -m unittest discover -s scripts
      touch "$out"
    '';
  }
