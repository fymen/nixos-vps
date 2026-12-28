{ lib, inputs, site, ... }:
let
  inbounds = (builtins.fromJSON (builtins.readFile (site.file "hosts/racknerd-vps/xray-template.json"))).inbounds;
  reality = lib.findFirst (i: i.tag == "reality") null inbounds;
in {
  imports = [
    (import ../../system/relay-monitor {
      name = "racknerd-monitor";
      title = "RackNerd";
      aliases = (import ../../system/secret-file.nix inputs "hosts/racknerd-vps/secrets/aliases.age");
      port = 9091;
      realityPort = reality.port;
      websocket = true;
    })
  ];
}
