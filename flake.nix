{
  description = "arkd-signer and its AWS Nitro Enclave image";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/d5cc6833999746cffdfe0598f7bc801a57b887a9";
    enclave.url = "github:ArkLabsHQ/enclave/d4fb3f5b07f41cdd1dfdbb5fe181f880486b2d5e"; # v0.3.0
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
      version = "0.9.28";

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
        vendorHash = "sha256-WuCrOoC2PCcHclrIrvRYTSaFo2mWzzFvnkeSR4rytcw=";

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

      #
      # EIF Configurations
      #

      eif-prod = enclave.lib.buildEif {
        inherit pkgs;
        app = arkd-signer;
        overrideAllowlist = [
          "ARKD_SIGNER_LOG_LEVEL"
          "ARKD_SIGNER_EMULATOR_COMPUTE_LIMITS"
        ];
        env = rec {
          ENCLAVE_NAMESPACE = "ark/prod";
          ENCLAVE_APP_NAME = "arkd-signer";
          # HISTORY
          # =======
          # 2026-11-25: 75384a5 v0.9.27 (genesis)
          # 2026-12-08: afff4f5 v0.9.28
          ENCLAVE_PREVIOUS_PCR0 = "afff4f532823161d71c449795a7e1b4366c265a5219337753361ccb7451dfb5db470161fd8a6a4479e00c3f1b7a87233";
          ENCLAVE_DEV = "false";
          ENCLAVE_METRICS = "true";
          ENCLAVE_MIGRATION_COOLDOWN = "30m";
          ENCLAVE_VERIFY_CLOCK_SOURCE = "true";
          ENCLAVE_AWS_REGION = "eu-central-1";
          ENCLAVE_UPSTREAM = "h2c";
          ENCLAVE_APP_PORT = "6061";
          ENCLAVE_OTEL_ENDPOINT_ENV = "ARKD_SIGNER_OTEL_COLLECTOR_ENDPOINT";
          ENCLAVE_OTEL_TOKEN_ENV = "ARKD_SIGNER_OTEL_TOKEN";
          ENCLAVE_INHERIT_SECRETS_CONFIG = builtins.toJSON [
            {
              name = "signer-key";
              env_var = "ARKD_SIGNER_SECRET_KEY";
              type = "publicKey";
              value = [ "038202bebddeb1f7442803897a85eaf3ce9254d07df0172fc3725ab5f0d097779c" ];
            }
            {
              name = "deprecated-signer-keys";
              env_var = "ARKD_SIGNER_DEPRECATED_KEYS";
              type = "publicKey";
              value = [
                # 2026-07-04, v0.9.9: Deprecated arkd key
                "022b74c2011af089c849383ee527c72325de52df6a788428b68d49e9174053aaba:1783159200"
                # 2026-12-03, v0.9.28: Standalone prod emulator key
                "0239c196415da47b26456a101daaa12ba9e445bfe153197f1e2b750bf40e52092e"
              ];
            }
          ];
          ARKD_SIGNER_PORT = "6061";
          ARKD_SIGNER_LOG_LEVEL = "5";
          ARKD_SIGNER_OTEL_ENVIRONMENT = ENCLAVE_NAMESPACE;
        };
      };

      eif-staging = enclave.lib.buildEif {
        inherit pkgs;
        app = arkd-signer;
        overrideAllowlist = [
          "ARKD_SIGNER_LOG_LEVEL"
          "ARKD_SIGNER_EMULATOR_COMPUTE_LIMITS"
        ];
        env = rec {
          ENCLAVE_NAMESPACE = "ark/staging";
          ENCLAVE_APP_NAME = "arkd-signer";
          # HISTORY
          # =======
          # 2026-11-24: 48b722f v0.9.27 (genesis)
          # 2026-12-08: 319443f v0.9.28
          ENCLAVE_PREVIOUS_PCR0 = "319443fe2fbbd174083c2f08ab1cdeb1045a4086319614d26701c464a444b428eff948b1713e57f2be13389c3d219f89";
          ENCLAVE_DEV = "false";
          ENCLAVE_METRICS = "true";
          ENCLAVE_MIGRATION_COOLDOWN = "30m";
          ENCLAVE_VERIFY_CLOCK_SOURCE = "true";
          ENCLAVE_AWS_REGION = "eu-central-1";
          ENCLAVE_UPSTREAM = "h2c";
          ENCLAVE_APP_PORT = "6061";
          ENCLAVE_OTEL_ENDPOINT_ENV = "ARKD_SIGNER_OTEL_COLLECTOR_ENDPOINT";
          ENCLAVE_OTEL_TOKEN_ENV = "ARKD_SIGNER_OTEL_TOKEN";
          ENCLAVE_INHERIT_SECRETS_CONFIG = builtins.toJSON [
            {
              name = "signer-key";
              env_var = "ARKD_SIGNER_SECRET_KEY";
              type = "publicKey";
              value = [ "02cd3ac7b0df4b985c00cab131e4595d570971211024974b2f0391240c8e216be6" ];
            }
            {
              name = "deprecated-signer-keys";
              env_var = "ARKD_SIGNER_DEPRECATED_KEYS";
              type = "publicKey";
              value = [
                # 2026-06-17, v0.9.9: Deprecated arkd key
                "03fa73c6e4876ffb2dfc961d763cca9abc73d4b88efcb8f5e7ff92dc55e9aa553d:1781654400"
                # 2026-12-03, v0.9.28: Standalone staging emulator key
                "02f46d44d16e58f317cc81d5c7190c0769be9f7c565f8f93fbc2fa6d3bd32cb9c1"
              ];
            }
          ];
          ARKD_SIGNER_PORT = "6061";
          ARKD_SIGNER_LOG_LEVEL = "5";
          ARKD_SIGNER_OTEL_ENVIRONMENT = ENCLAVE_NAMESPACE;
        };
      };

      eif-mutinynet = enclave.lib.buildEif {
        inherit pkgs;
        app = arkd-signer;
        overrideAllowlist = [
          "ARKD_SIGNER_LOG_LEVEL"
          "ARKD_SIGNER_EMULATOR_COMPUTE_LIMITS"
        ];
        env = rec {
          ENCLAVE_NAMESPACE = "ark/mutinynet";
          ENCLAVE_APP_NAME = "arkd-signer";
          # HISTORY
          # =======
          # 2026-11-17: 747719b v0.9.27-rc.5 (genesis)
          # 2026-11-23: 25b9f6a v0.9.27-rc.7
          # 2026-12-02: 2ac7403 v0.9.28-dev
          # 2026-12-07: 3ceb92a v0.9.28
          ENCLAVE_PREVIOUS_PCR0 = "3ceb92a9f830e8a901f6a3c164ec6a3357b939f603df1e58b7243773cfef9257e2dfbc717fa57235f037cfc14b0624c8";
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
                "03fa73c6e4876ffb2dfc961d763cca9abc73d4b88efcb8f5e7ff92dc55e9aa553d:1782000000"
                # 2026-11-27, v0.9.28-dev: Standalone emulator key
                "03f823b9b2febc81f4af967e77aed2f541cbd3397c6d8f5a72e32eb7b471af889a"
              ];
            }
          ];
          ARKD_SIGNER_PORT = "6061";
          ARKD_SIGNER_LOG_LEVEL = "5";
          ARKD_SIGNER_OTEL_ENVIRONMENT = ENCLAVE_NAMESPACE;
        };
      };
    in
    {
      packages.${system} = {
        inherit arkd-signer eif-mutinynet eif-staging eif-prod;
        default = arkd-signer;
      };
    };
}
