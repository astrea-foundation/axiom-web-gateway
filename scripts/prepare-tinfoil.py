#!/usr/bin/env python3
"""Generate measured Tinfoil configuration for this repository; deploy nothing."""
import argparse
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


def origin(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment or value != "https://" + parsed.netloc):
        raise ValueError("canonical HTTPS origin required")
    host = parsed.hostname
    if not host:
        raise ValueError("canonical HTTPS origin required")
    host = "[" + host.lower() + "]" if ":" in host else host.encode("idna").decode().lower()
    if parsed.port == 443 or value != "https://" + host + (":" + str(parsed.port) if parsed.port is not None else ""):
        raise ValueError("canonical HTTPS origin required")
    return value


def prepare(args):
    if not re.fullmatch(r"[a-z0-9./_-]+@sha256:[0-9a-f]{64}", args.image):
        raise ValueError("immutable lowercase OCI image reference required")
    if not re.fullmatch(r"[0-9a-f]{64}", args.publisher_key):
        raise ValueError("pinned Ed25519 publisher public key required")
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.cvm_version):
        raise ValueError("released CVM version required")
    if tuple(map(int, args.cvm_version.split("."))) < (0, 14, 13):
        raise ValueError("CVM 0.14.13 or newer required for this deployment contract")
    if not 1 <= args.concurrency <= 128 or not 1 <= args.sessions <= 1024:
        raise ValueError("invalid capacity")
    browsers = list(dict.fromkeys(origin(value) for value in args.browser_origin))
    if not browsers or len(browsers) > 16:
        raise ValueError("one to sixteen explicit browser origins required")
    runtime = json.loads((ROOT / "deploy/config.example.json").read_text())
    runtime.update(public_origin=origin(args.gateway_origin), backend_origin=origin(args.backend_origin),
                   publisher_key=args.publisher_key, browser_origins=browsers,
                   max_concurrency=args.concurrency, max_sessions=args.sessions)
    # Inference goes through the account-scoped ciphertext relay. These extra
    # public hosts supply upstream attestation/provenance and vendor collateral.
    allow = sorted({urlsplit(args.backend_origin).hostname, "inference.tinfoil.sh",
                    "github-proxy.tinfoil.sh", "kds-proxy.tinfoil.sh", "api.github.com",
                    "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
                    "raw.githubusercontent.com", "api.trustedservices.intel.com",
                    "certificates.trustedservices.intel.com", "nras.attestation.nvidia.com", "kdsintf.amd.com",
                    "rekor.sigstore.dev", "fulcio.sigstore.dev", "tuf-repo-cdn.sigstore.dev"})
    staging = getattr(args, "astreaai_staging", False)
    production = getattr(args, "astreaai_production", False)
    if staging and production:
        raise ValueError("one AstreaAI environment required")
    direct = staging or production
    if direct:
        suffix = "-staging" if staging else ""
        expected_backend = f"https://api{suffix}.ai.astrea.systems"
        expected_gateway = f"https://axiom-gateway{suffix}.axiomai.containers.tinfoil.dev"
        allowed_browsers = {
            f"https://chat{suffix}.ai.astrea.systems",
            f"https://auth{suffix}.ai.astrea.systems",
            f"https://chat{suffix}.axiom.stream",
            f"https://auth{suffix}.axiom.stream",
        }
        telegram = f"https://tg{suffix}.ai.astrea.systems"
        if telegram in browsers:
            if not allowed_browsers.issubset(browsers):
                raise ValueError("Telegram requires all four existing browser origins")
            allowed_browsers.add(telegram)
        if args.backend_origin == f"https://api{suffix}.axiom.stream":
            env_name = "staging" if staging else "production"
            raise ValueError(
                f"AstreaAI {env_name} requires canonical backend_origin {expected_backend} to match "
                f"/etc/axiom/astreaai-{env_name}.json; legacy browsers still use {args.backend_origin} "
                "against shared platform state"
            )
        if (args.backend_origin != expected_backend
                or args.gateway_origin != expected_gateway
                or not set(browsers) <= allowed_browsers):
            raise ValueError("AstreaAI requires its selected environment's exact origins")
        direct_hosts = {
            "95-133-254-84.nodes.verda.host",
            "fghtjrsktqohnoxhcfvd.storage.supabase.co",
            f"api{suffix}.ai.astrea.systems",
            f"api{suffix}.axiom.stream",
            f"worker{suffix}.ai.astrea.systems",
            f"worker{suffix}.axiom.stream",
            f"media{suffix}.ai.astrea.systems",
            f"media{suffix}.axiom.stream",
        }
        for extra in getattr(args, "direct_worker_host", None) or []:
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", extra):
                raise ValueError("canonical lowercase direct worker hostname required")
            direct_hosts.add(extra)
        allow = sorted(set(allow) | direct_hosts)
    elif getattr(args, "direct_worker_host", None):
        raise ValueError("direct worker hosts require an AstreaAI environment")
    chutes = getattr(args, "chutes_image_overflow", False)
    if chutes:
        if not direct:
            raise ValueError("Chutes image overflow requires an AstreaAI environment")
        runtime["chutes_images"] = {"api_key_env": "CHUTES_API_KEY"}
        allow = sorted(set(allow) | {"api.chutes.ai"})
    config = {"cvm-version": args.cvm_version, "cpus": 2, "memory": 4096,
              "networks": {"verification": {"egress": "allowlist", "allow": allow}},
              "attested-keys": [{"id": "axiom-encryption", "key": "x25519", "uid": 10001, "gid": 10001},
                                {"id": "axiom-authorization", "key": "ed25519", "uid": 10001, "gid": 10001}],
              "containers": [{"name": "gateway", "image": args.image, "user": "10001:10001",
                              "attestation": True, "keys": ["axiom-encryption", "axiom-authorization"],
                              "read_only": True, "networks": ["verification"], "restart": "on-failure",
                              "healthcheck": {"test": ["CMD", "/usr/local/bin/axiom-gateway-health"],
                                              "interval": "20s", "timeout": "5s", "retries": 3, "start_period": "120s"},
                              "memory": "3072m", "pids_limit": 128,
                              "env": [{"AXIOM_GATEWAY_CONFIG_JSON": json.dumps(runtime, separators=(",", ":"))}]}],
              "shim": {"upstream-port": 8080, "upstream-container": "gateway",
                       "origins": browsers, "paths": ["/healthz", "/v1/attestation", "/v1/session", "/v1/rpc"]}}
    if direct:
        config["containers"][0]["env"].append(
            {"AXIOM_DIRECT_CLIENT_CONFIG_FILE": "/etc/axiom/astreaai-" +
                ("staging" if staging else "production") + ".json"})
    if chutes:
        config["containers"][0]["secrets"] = ["CHUTES_API_KEY"]
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    # JSON is a strict YAML subset, accepted by the canonical Tinfoil parser.
    (output / "tinfoil-config.yml").write_text(json.dumps(config, indent=2) + "\n")
    return config


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--cvm-version", required=True)
    parser.add_argument("--gateway-origin", required=True)
    parser.add_argument("--backend-origin", required=True)
    parser.add_argument("--browser-origin", action="append", required=True)
    parser.add_argument("--publisher-key", required=True)
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument("--sessions", type=int, default=512)
    direct = parser.add_mutually_exclusive_group()
    direct.add_argument("--astreaai-staging", action="store_true")
    direct.add_argument("--astreaai-production", action="store_true")
    parser.add_argument("--direct-worker-host", action="append", default=[])
    parser.add_argument("--chutes-image-overflow", action="store_true")
    parser.add_argument("--output", required=True)
    prepare(parser.parse_args())


if __name__ == "__main__":
    main()
