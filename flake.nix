{
  description = "figaro-approvals: the owner approvals page for figaro role forms";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      overlays.default = final: prev: {
        figaro-approvals = final.buildGoModule {
          pname = "figaro-approvals";
          version = "0.1.0";
          src = self;
          vendorHash = "sha256-fSQvlt/9k59AHesK5uXUuTSyyn1SWZ2OrKCMNZRMuOI=";
          env.CGO_ENABLED = 0;
          ldflags = [
            "-s"
            "-w"
          ];
          meta = {
            description = "Serve the owner approvals page for elicit.* requests on figaro role forms";
            mainProgram = "figaro-approvals";
            platforms = final.lib.platforms.unix;
          };
        };
      };

      packages = forAllSystems (
        pkgs:
        let
          pkg = (self.overlays.default pkgs pkgs).figaro-approvals;
        in
        {
          figaro-approvals = pkg;
          default = pkg;
        }
      );

      checks = forAllSystems (pkgs: {
        build = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        vet = self.packages.${pkgs.stdenv.hostPlatform.system}.default.overrideAttrs (old: {
          pname = "figaro-approvals-vet";
          buildPhase = ''
            runHook preBuild
            go vet ./...
            test -z "$(gofmt -l cmd internal)"
            runHook postBuild
          '';
          doCheck = false;
          installPhase = "touch $out";
        });
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell { packages = [ pkgs.go pkgs.gopls ]; };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);
    };
}
