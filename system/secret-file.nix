# Only encrypted age files; the trusted input is provisioned separately.
inputs: name:
let
  path = inputs.vps-secrets.outPath + "/" + name;
  example = (builtins.fromJSON (builtins.readFile (inputs.vps-secrets.outPath + "/site/parameters.json"))).example or false;
in
if example then builtins.toFile "evaluation-only" ""
else if builtins.pathExists path then
  builtins.path { inherit path; }
else throw "Missing encrypted VPS input: ${name}. Supply --override-input vps-secrets from a trusted source."
