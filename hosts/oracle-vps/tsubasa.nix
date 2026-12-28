{ inputs, site, ... }: {
  imports = [ (import ../../system/tsubasa.nix {
  name = "Oracle";
  interface = "ens3";
  address = site.hosts."oracle-vps".tsubasaAddress;
  tunnel = "10.94.0.1/24";
  secret = import ../../system/secret-file.nix inputs "hosts/oracle-vps/secrets/tsubasa.age";
}) ];
}
