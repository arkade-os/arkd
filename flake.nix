{
  description = "arkd-signer and its AWS Nitro Enclave image";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/d5cc6833999746cffdfe0598f7bc801a57b887a9";
    enclave.url = "github:ArkLabsHQ/enclave/04c2caa9a9a01693f8210ef63f3146c8a8b8e62e"; # v0.1.0
  };

  outputs =
    { nixpkgs, enclave, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      lib = pkgs.lib;

      go = pkgs.go_1_27.overrideAttrs (
        finalAttrs: _: {
          version = "1.27.4";
          src = pkgs.fetchurl {
            url = "https://go.dev/dl/go${finalAttrs.version}.src.tar.gz";
            hash = "sha256-c8+4VxrsDAEXdofbhxY9Rqog6XeWcncokaoXZU2aYJk=";
          };
        }
      );
      buildGoModule = pkgs.buildGoModule.override { inherit go; };

      # Version here needs to be bumped to match arkd prior to a new EIF tag and deployment.
      version = "0.9.27-rc.6";

      arkd-signer = buildGoModule {
        pname = "arkd-signer";
        inherit version;

        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./api-spec
            ./cmd/arkd-signer
            ./pkg/ark-lib
            ./pkg/arkd-signer
            ./pkg/errors
          ];
        };

        modRoot = "pkg/arkd-signer";
        postPatch = ''
          install -Dm644 cmd/arkd-signer/main.go pkg/arkd-signer/cmd/arkd-signer/main.go
        '';
        subPackages = [ "cmd/arkd-signer" ];

        proxyVendor = true;

        # This value needs to be updated whenever dependencies change for reproducibility. To do so,
        # set the value temporarily, on a local environment, to `lib.fakeHash` and run:
        # `nix build .#arkd-signer`. Then copy the output hash after "got:" to the `vendorHash` value
        # below.
        vendorHash = "sha256-ciUG2hzCna37O6jKsFM/4nEomg9SGX+0jMrCNJYornc=";

        env.CGO_ENABLED = "0";
        ldflags = [
          "-s"
          "-w"
          "-X"
          "main.Version=${version}"
        ];

        doCheck = false;

        meta.mainProgram = "arkd-signer";
      };

      eif-mutinynet = enclave.lib.buildEif {
        inherit pkgs;
        app = arkd-signer;
        overrideAllowlist = [
          "ARKD_SIGNER_LOG_LEVEL"
          "ARKD_SIGNER_EMULATOR_COMPUTE_LIMITS"
        ];
        env = {
          ENCLAVE_NAMESPACE = "ark/mutinynet";
          ENCLAVE_APP_NAME = "arkd-signer";
          # HISTORY
          # =======
          # 2026-11-17: 747719b v0.9.27-rc.5 (genesis)
          ENCLAVE_PREVIOUS_PCR0 = "747719b900ecdd9a947580ff748c75236bb5f5e7accbd7a4998986142cacfea4d620aa35fceafb824a4a466f627494df";
          ENCLAVE_DEV = "false";
          ENCLAVE_METRICS = "true";
          ENCLAVE_MIGRATION_COOLDOWN = "30m";
          ENCLAVE_VERIFY_CLOCK_SOURCE = "true";
          ENCLAVE_AWS_REGION = "eu-central-1";
          ENCLAVE_UPSTREAM = "h2c";
          ENCLAVE_APP_PORT = "6061";
          ENCLAVE_FQDN = "enclave-signer.mutinynet.arkade.sh";
          ENCLAVE_USE_ACME = "true";
          ENCLAVE_ACME_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory";
          ENCLAVE_ACME_EMAIL = "ops@arklabs.xyz";
          ENCLAVE_OTEL_ENDPOINT_ENV = "ARKD_SIGNER_OTEL_COLLECTOR_ENDPOINT";
          ENCLAVE_OTEL_TOKEN_ENV = "ARKD_SIGNER_OTEL_TOKEN";
          ENCLAVE_INHERIT_SECRETS_CONFIG = builtins.toJSON [
            {
              name = "signer-key";
              env_var = "ARKD_SIGNER_SECRET_KEY";
              type = "publicKey";
              value = [ "03301078808e4f7bc0dadfe29e34b1df8eaf0108ef06b1722274075ebc107a127a" ];
            }
            {
              name = "deprecated-signer-keys";
              env_var = "ARKD_SIGNER_DEPRECATED_KEYS";
              type = "publicKey";
              value = [
                # 2026-06-15, v0.9.9: Deprecated arkd key
                "03fa73c6e4876ffb2dfc961d763cca9abc73d4b88efcb8f5e7ff92dc55e9aa553d"
                # 2026-11-19, v0.9.27-rc.6: Standalone emulator key
                "03f823b9b2febc81f4af967e77aed2f541cbd3397c6d8f5a72e32eb7b471af889a"
              ];
            }
          ];
          ARKD_SIGNER_PORT = "6061";
          ARKD_SIGNER_LOG_LEVEL = "5";
        };
      };
    in
    {
      packages.${system} = {
        inherit arkd-signer eif-mutinynet;
        default = arkd-signer;
      };
    };
}
