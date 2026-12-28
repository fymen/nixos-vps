{ config, inputs, lib, pkgs, site, ... }:
let
  xray = lib.getExe pkgs.xray;
  xrayConfig = "\${CREDENTIALS_DIRECTORY}/config.json";
in {
  imports = [
    (site.file "hosts/104-vps/hardware-configuration.nix")
    ./disk-config.nix
    inputs.disko.nixosModules.disko
    ../../system/system.nix
    (import ../../system/relay-monitor {
      name = "relay-monitor";
      title = "104 VPS";
      aliases = (import ../../system/secret-file.nix inputs "hosts/104-vps/secrets/aliases.age");
      port = 9092;
      realityPort = 443;
      websocket = false;
    })
  ];

  networking = {
    hostName = "104-vps";
    useDHCP = false;
    useNetworkd = true;
    firewall.allowedTCPPorts = [22 443];
  };
  systemd.network = {
    links = {
      "10-wan" = {
        matchConfig.MACAddress = site.hosts."104-vps".wanMac;
        linkConfig = {Name = "ens7"; MTUBytes = 1450;};
      };
      "10-lan" = {
        matchConfig.MACAddress = site.hosts."104-vps".lanMac;
        linkConfig = {Name = "ens8"; MTUBytes = 1450;};
      };
    };
    networks = {
      "10-wan" = {
        matchConfig.Name = "ens7";
        address = [site.hosts."104-vps".wanAddress];
        gateway = [site.hosts."104-vps".wanGateway];
        dns = ["8.8.8.8"];
      };
      "10-lan" = {
        matchConfig.Name = "ens8";
        address = [site.hosts."104-vps".lanAddress];
        linkConfig.RequiredForOnline = "no";
      };
    };
  };

  time.timeZone = "Asia/Shanghai";
  services = {
    qemuGuest.enable = true;
    resolved.enable = true;
    # Restore this machine's existing state before starting the daemon.
    tailscale = {
      enable = true;
      openFirewall = true;
    };
    openssh = {
      enable = true;
      settings = {
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        PermitRootLogin = "prohibit-password";
      };
    };
  };

  users.users.root.openssh.authorizedKeys.keys = site.hosts."104-vps".rootKeys;

  users.groups.${site.hosts."104-vps".adminName}.gid = 1002;
  users.groups.${site.hosts."104-vps".extraName}.gid = 1003;
  users.users.${site.hosts."104-vps".adminName} = {
    isNormalUser = true;
    uid = 1002;
    group = site.hosts."104-vps".adminName;
    openssh.authorizedKeys.keys = [ (builtins.head config.users.users.root.openssh.authorizedKeys.keys) ];
  };
  users.users.${site.hosts."104-vps".extraName} = {
    isNormalUser = true;
    uid = 1003;
    group = site.hosts."104-vps".extraName;
    hashedPasswordFile = config.age.secrets.henry.path;
  };

  age.secrets.henry.file = (import ../../system/secret-file.nix inputs "hosts/104-vps/secrets/henry.age");
  age.secrets.relay-xray.file = (import ../../system/secret-file.nix inputs "hosts/104-vps/secrets/xray.age");
  systemd.services.xray = {
    description = "104 VLESS REALITY relay";
    wantedBy = [ "multi-user.target" ];
    wants = [ "network-online.target" ];
    after = [ "network-online.target" ];
    restartTriggers = [ (import ../../system/secret-file.nix inputs "hosts/104-vps/secrets/xray.age") ];
    serviceConfig = {
      DynamicUser = true;
      LoadCredential = "config.json:${config.age.secrets.relay-xray.path}";
      ExecStartPre = "${xray} run -test -format json -config ${xrayConfig}";
      ExecStart = "${xray} run -format json -config ${xrayConfig}";
      AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
      CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
      NoNewPrivileges = true;
      ProtectHome = true;
      ProtectSystem = "strict";
      PrivateTmp = true;
      Restart = "on-failure";
      RestartSec = 5;
    };
  };

  environment.systemPackages = [ pkgs.curl ];
  system.stateVersion = "26.11";
}
