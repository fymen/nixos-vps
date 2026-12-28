{ inputs, site, ... }: {
  imports = [ (import ../../system/tsubasa.nix {
  name = "RackNerd";
  interface = "eth0";
  address = site.hosts."racknerd-vps".tsubasaAddress;
  tunnel = "10.93.0.1/24";
  secret = import ../../system/secret-file.nix inputs "hosts/racknerd-vps/secrets/tsubasa.age";
}) ];
}
