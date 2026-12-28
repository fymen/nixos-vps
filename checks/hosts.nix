# Evaluate only the requested host. Never force desktop secrets in public checks.
{ name, spec, host, lib }:
let
  c = host.config;
  home = c.home-manager.users.${spec.username};
  fw = c.networking.firewall;
  ssh = c.services.openssh.settings;
  interactive = ssh.KbdInteractiveAuthentication;
  opens = rules: port: builtins.elem port rules.allowedTCPPorts
    || lib.any (range: range.from <= port && port <= range.to) rules.allowedTCPPortRanges;
  stateVersions = {
    vps = "25.05";
    oracle-vps = "26.05";
    racknerd-vps = "26.05";
    "104-vps" = "26.11";
  };
  monitor = { "104-vps" = "relay-monitor"; racknerd-vps = "racknerd-monitor"; };
  tests = {
    system-version = c.system.stateVersion == stateVersions.${name};
    platform = host.pkgs.stdenv.hostPlatform.system == spec.system;
    firewall = fw.enable;
    ssh = c.services.openssh.enable && !ssh.PasswordAuthentication
      && (!interactive || (ssh.UsePAM && !c.security.pam.services.sshd.unixAuth))
      && builtins.elem ssh.PermitRootLogin [ "no" "prohibit-password" ];
    nix-trust = !(builtins.elem "@wheel" c.nix.settings.trusted-users);
    critical-services = lib.all (s: c.systemd.services.${s}.enable or false) spec.criticalServices;
    activation = (c.services.comin.enable or false) == spec.useComin;
  } // lib.optionalAttrs spec.useComin {
    comin-metrics = let exporter = c.services.comin.exporter; in
      exporter.listen_address == "127.0.0.1" && exporter.port == 4243
      && !exporter.openFirewall && !(opens fw exporter.port)
      && lib.all (rules: !(opens rules exporter.port)) (builtins.attrValues fw.interfaces);
    comin-acceptance = let
      service = c.systemd.services.comin-acceptance;
      timer = c.systemd.timers.comin-acceptance;
    in c.services.comin.postDeploymentCommand != null && service.enable && timer.enable
      && builtins.elem "timers.target" timer.wantedBy
      && service.serviceConfig.Type == "oneshot"
      && service.serviceConfig.NoNewPrivileges;
    comin-target = c.systemd.services.comin.enable
      && map (r: { inherit (r) name url; branch = r.branches.main.name; }) c.services.comin.remotes == [{
        name = "origin";
        url = "https://github.com/fymen/nixos-vps.git";
        branch = "deploy/${name}";
      }];
  } // lib.optionalAttrs spec.useHomeManager {
    home-version = home.home.stateVersion == "25.05";
  } // lib.optionalAttrs (builtins.hasAttr name monitor) {
    private-monitor = let unit = c.systemd.services.${monitor.${name}}.serviceConfig; in
      unit.DynamicUser && unit.IPAddressDeny == "any" && unit.IPAddressAllow == "localhost"
      && !(lib.any (opens fw) [ 9091 9092 ]);
  };
  failures = builtins.attrNames (lib.filterAttrs (_: ok: !ok) tests);
in
if failures != [] then
  throw "${name} failed checks: ${lib.concatStringsSep ", " failures}"
else {
  drv = c.system.build.toplevel.drvPath;
  checks = builtins.attrNames tests;
}
