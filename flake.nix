{
  description = "nixos-vps: isolated server configuration candidates";

  inputs = {
    vps-secrets = {
      url = "path:./secret-input";
      flake = false;
    };
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";
    disko = {
      url = "https://codeload.github.com/nix-community/disko/tar.gz/2e99380b326b8007a24c3ab27551a9de8c652e1c";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    agenix = {
      url = "github:ryantm/agenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    comin = {
      url = "github:nlewo/comin";
      inputs.nixpkgs.follows = "nixpkgs";
    };

  };

  outputs = { nixpkgs, home-manager, ... } @inputs:
    let
      # Share non-secret host metadata with the offline planner and Make.
      metadata = builtins.fromJSON (builtins.readFile ./inventory/hosts.json);
      params = builtins.fromJSON (builtins.readFile (inputs.vps-secrets.outPath + "/site/parameters.json"));
      example = params.example or false;
      site = params // {
        file = name: builtins.path { path = inputs.vps-secrets.outPath + "/site/" + name; };
      };
      hosts = builtins.mapAttrs (name: spec: spec // { username = params.hosts.${name}.username; }) metadata;
      candidates = builtins.mapAttrs mkHost hosts;
      mkHost = hostname: {
        system, username, useHomeManager, useStylix, useAgenix,
        allowSystemSubstitutes, useComin, ci, ...
      }:
        nixpkgs.lib.nixosSystem {
          inherit system;
          specialArgs = {
            inherit system inputs username site;
            host = hostname;
          };
          modules = [
            ./hosts/${hostname}/configuration.nix
          ]
          ++ nixpkgs.lib.optionals allowSystemSubstitutes [
            # Reuse complete systems published by the VPS cache workflow.
            { system.systemBuilderArgs.allowSubstitutes = true; }
          ]
          ++ nixpkgs.lib.optionals useComin [
            inputs.comin.nixosModules.comin
            ./system/comin-acceptance.nix
            {
              services.comin = {
                enable = true;
                exporter = {
                  listen_address = "127.0.0.1";
                  port = 4243;
                  openFirewall = false;
                };
                remotes = [{
                  name = "origin";
                  url = "https://github.com/fymen/nixos-vps.git";
                  branches = {
                    main = {
                      name = "deploy/${hostname}";
                      operation = if ci == "boot" then "boot" else "switch";
                    };
                  } // nixpkgs.lib.optionalAttrs (ci == "boot") {
                    # Never let the default testing branch activate a live session.
                    testing.name = "";
                  };
                }];
              };
            }
          ]
          ++ nixpkgs.lib.optionals useStylix [
            inputs.stylix.nixosModules.stylix
          ]
          ++ nixpkgs.lib.optionals useAgenix [
            inputs.agenix.nixosModules.default
          ]
          ++ nixpkgs.lib.optionals useHomeManager [
            home-manager.nixosModules.home-manager
            {
              home-manager.extraSpecialArgs = {
                inherit username inputs site;
                host = hostname;
              };
              home-manager.useGlobalPkgs = true;
              home-manager.useUserPackages = true;
              home-manager.backupFileExtension = "hm_backup";
              home-manager.users.${username} = import ./hosts/${hostname}/home.nix;
            }
          ];
        };
    in
    {
      nixosConfigurations = nixpkgs.lib.optionalAttrs (!example) candidates;
      lib.hostChecks = builtins.mapAttrs (name: spec: import ./checks/hosts.nix {
        inherit name spec;
        inherit (nixpkgs) lib;
        host = candidates.${name};
      }) hosts;

      lib.publicHostChecks = inputs.self.lib.hostChecks;
      checks.x86_64-linux =
        let
          checkPublicOutput = marker: configurations:
            assert (!marker || builtins.attrNames configurations == []);
            true;
        in
        # Check the input marker independently of the variable controlling the output.
        assert checkPublicOutput (params.example or false) inputs.self.nixosConfigurations;
        # Simulate a public input accidentally exporting a deployable candidate.
        assert (builtins.tryEval (checkPublicOutput true { leaked = null; })).success == false;
        assert checkPublicOutput false { candidate = null; };
        import ./checks/default.nix {
          pkgs = nixpkgs.legacyPackages.x86_64-linux;
          hostChecks = inputs.self.lib.hostChecks;
        };
    };
}
