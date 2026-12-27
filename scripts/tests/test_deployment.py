import argparse
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prepare = load("prepare-tinfoil")
publisher = load("publish-documents")
health = load("check-gateway-health")


class DeploymentTests(unittest.TestCase):
    def test_health_diagnostics_never_echo_unknown_or_oversized_content(self):
        with tempfile.TemporaryDirectory() as output:
            status = Path(output) / "status"
            for value in [b"synthetic-private-content", b"keys" + b" " * 100, b"\xff"]:
                status.write_bytes(value)
                self.assertEqual(health.phase(status), "initializing")
            status.write_text("backend-admission")
            self.assertEqual(health.phase(status), "backend-admission")

    def args(self, output):
        return argparse.Namespace(image="ghcr.io/astrea-foundation/axiom-web-gateway@sha256:" + "12" * 32,
                                  publisher_key="34" * 32, cvm_version="0.14.13",
                                  gateway_origin="https://gateway.example", backend_origin="https://api.example",
                                  browser_origin=["https://app.example"], concurrency=32, sessions=512, output=output)

    def test_confidential_topology_and_measured_configuration(self):
        with tempfile.TemporaryDirectory() as output:
            config = prepare.prepare(self.args(output))
            container = config["containers"][0]
            self.assertTrue(container["attestation"])
            self.assertTrue(container["read_only"])
            self.assertEqual(container["user"], "10001:10001")
            self.assertNotIn("ports", container)
            self.assertNotIn("cvm_admin", container)
            self.assertNotIn("secrets", container)
            self.assertEqual(set(container["keys"]), {"axiom-encryption", "axiom-authorization"})
            self.assertEqual(config["networks"]["verification"]["egress"], "allowlist")
            # The pinned Rust verifier obtains signed release evidence and
            # AMD certificates through these public proxies before inference.
            self.assertTrue({"github-proxy.tinfoil.sh", "kds-proxy.tinfoil.sh"}
                            <= set(config["networks"]["verification"]["allow"]))
            runtime = json.loads(container["env"][0]["AXIOM_GATEWAY_CONFIG_JSON"])
            self.assertEqual(runtime["publisher_key"], "34" * 32)
            self.assertEqual(runtime["public_origin"], "https://gateway.example")
            self.assertEqual(runtime["attestation_socket"], "/tinfoil/attestation.sock")
            self.assertTrue((Path(output) / "tinfoil-config.yml").is_file())

    def test_configuration_rejects_mutable_images_and_bad_origins(self):
        with tempfile.TemporaryDirectory() as output:
            for field, value in [("image", "ghcr.io/example/gateway:latest"),
                                 ("gateway_origin", "http://gateway.example"),
                                 ("backend_origin", "https://user:secret@api.example"),
                                 ("publisher_key", "00"), ("concurrency", 0)]:
                with self.subTest(field=field):
                    args = self.args(output)
                    setattr(args, field, value)
                    with self.assertRaises(ValueError):
                        prepare.prepare(args)

    def test_near_collateral_is_reachable_without_enabling_astreaai(self):
        with tempfile.TemporaryDirectory() as output:
            config = prepare.prepare(self.args(output))
            network = config["networks"]["verification"]
            self.assertEqual(network["egress"], "allowlist")
            # DCAP obtains Intel's root CRL from the certificate distribution
            # point, separately from the PCS API. NEAR also appraises its GPU.
            self.assertTrue({"api.trustedservices.intel.com",
                             "certificates.trustedservices.intel.com",
                             "nras.attestation.nvidia.com"} <= set(network["allow"]))
            self.assertFalse(any("*" in host for host in network["allow"]))
            self.assertNotIn("95-133-254-84.nodes.verda.host", network["allow"])
            self.assertNotIn("fghtjrsktqohnoxhcfvd.storage.supabase.co", network["allow"])
            self.assertNotIn("api.chutes.ai", network["allow"])

    def env_spec(self, environment):
        if environment == "staging":
            return {
                "direct_file": "/etc/axiom/astreaai-staging.json",
                "gateway_origin": "https://axiom-gateway-staging.axiomai.containers.tinfoil.dev",
                "backend_origin": "https://api-staging.ai.astrea.systems",
                "browser_origins": [
                    "https://chat-staging.ai.astrea.systems",
                    "https://auth-staging.ai.astrea.systems",
                    "https://chat-staging.axiom.stream",
                    "https://auth-staging.axiom.stream",
                ],
                "allow_hosts": {
                    "95-133-254-84.nodes.verda.host",
                    "fghtjrsktqohnoxhcfvd.storage.supabase.co",
                    "api-staging.ai.astrea.systems",
                    "api-staging.axiom.stream",
                    "worker-staging.ai.astrea.systems",
                    "worker-staging.axiom.stream",
                    "media-staging.ai.astrea.systems",
                    "media-staging.axiom.stream",
                    "nras.attestation.nvidia.com",
                },
            }
        if environment == "production":
            return {
                "direct_file": "/etc/axiom/astreaai-production.json",
                "gateway_origin": "https://axiom-gateway.axiomai.containers.tinfoil.dev",
                "backend_origin": "https://api.ai.astrea.systems",
                "browser_origins": [
                    "https://chat.ai.astrea.systems",
                    "https://auth.ai.astrea.systems",
                    "https://chat.axiom.stream",
                    "https://auth.axiom.stream",
                ],
                "allow_hosts": {
                    "95-133-254-84.nodes.verda.host",
                    "fghtjrsktqohnoxhcfvd.storage.supabase.co",
                    "api.ai.astrea.systems",
                    "api.axiom.stream",
                    "worker.ai.astrea.systems",
                    "worker.axiom.stream",
                    "media.ai.astrea.systems",
                    "media.axiom.stream",
                    "nras.attestation.nvidia.com",
                },
            }
        raise AssertionError(f"unexpected environment: {environment}")

    def assert_environment_config(self, config, raw_text=None, *, direct_worker_host=(), chutes_image_overflow=False):
        container = config["containers"][0]
        direct_files = [
            entry["AXIOM_DIRECT_CLIENT_CONFIG_FILE"]
            for entry in container["env"]
            if "AXIOM_DIRECT_CLIENT_CONFIG_FILE" in entry
        ]
        self.assertEqual(len(direct_files), 1)
        environment = {
            "/etc/axiom/astreaai-staging.json": "staging",
            "/etc/axiom/astreaai-production.json": "production",
        }[direct_files[0]]
        spec = self.env_spec(environment)
        runtime = json.loads(next(v["AXIOM_GATEWAY_CONFIG_JSON"] for v in container["env"]
                                  if "AXIOM_GATEWAY_CONFIG_JSON" in v))
        self.assertEqual(runtime["public_origin"], spec["gateway_origin"])
        self.assertEqual(runtime["backend_origin"], spec["backend_origin"])
        self.assertEqual(runtime["browser_origins"], spec["browser_origins"])
        self.assertEqual(config["shim"]["origins"], spec["browser_origins"])
        self.assertTrue(spec["allow_hosts"] <= set(config["networks"]["verification"]["allow"]))
        expected, _, _ = publisher.expected_config(
            config,
            direct_worker_host=direct_worker_host,
            chutes_image_overflow=chutes_image_overflow,
        )
        self.assertEqual(expected, config)
        if chutes_image_overflow:
            self.assertIn("api.chutes.ai", config["networks"]["verification"]["allow"])
            self.assertEqual(runtime.get("chutes_images"), {"api_key_env": "CHUTES_API_KEY"})
            self.assertEqual(container.get("secrets"), ["CHUTES_API_KEY"])
        else:
            self.assertNotIn("api.chutes.ai", config["networks"]["verification"]["allow"])
            self.assertNotIn("chutes_images", runtime)
            self.assertNotIn("secrets", container)
        for extra_host in direct_worker_host:
            self.assertIn(extra_host, config["networks"]["verification"]["allow"])
        if raw_text is not None:
            self.assertEqual(json.dumps(expected, indent=2) + "\n", raw_text)
        return environment

    def reject_duplicate_keys(self, pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError(f"duplicate JSON property: {key}")
            seen[key] = value
        return seen

    def load_reviewed_options(self, options_path):
        data = json.loads(
            Path(options_path).read_text(),
            object_pairs_hook=self.reject_duplicate_keys,
        )
        if not isinstance(data, dict) or set(data.keys()) != {"direct_worker_host", "chutes_image_overflow"}:
            raise ValueError("reviewed options must declare exact keys direct_worker_host and chutes_image_overflow")
        hosts = data["direct_worker_host"]
        chutes = data["chutes_image_overflow"]
        if not isinstance(chutes, bool):
            raise ValueError("chutes_image_overflow must be a boolean")
        if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts):
            raise ValueError("direct_worker_host must be a list of strings")
        if len(hosts) != len(set(hosts)):
            raise ValueError("duplicate direct_worker_host entries are not allowed")
        host_pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
        for host in hosts:
            if not re.fullmatch(host_pattern, host):
                raise ValueError(f"canonical lowercase direct worker hostname required: {host}")
        return {"direct_worker_host": tuple(hosts), "chutes_image_overflow": chutes}

    def validate_root_config(self, config_path, options_path):
        raw_text = Path(config_path).read_text()
        options = self.load_reviewed_options(options_path)
        return self.assert_environment_config(
            json.loads(raw_text, object_pairs_hook=self.reject_duplicate_keys),
            raw_text,
            direct_worker_host=options["direct_worker_host"],
            chutes_image_overflow=options["chutes_image_overflow"],
        )

    def test_telegram_origin_is_additive_and_environment_bound(self):
        for environment in ("staging", "production"):
            with self.subTest(environment=environment), tempfile.TemporaryDirectory() as output:
                spec = self.env_spec(environment)
                args = self.args(output)
                setattr(args, "astreaai_" + environment, True)
                args.gateway_origin = spec["gateway_origin"]
                args.backend_origin = spec["backend_origin"]
                base = spec["browser_origins"]
                telegram = "https://tg-staging.ai.astrea.systems"
                other = "https://tg.ai.astrea.systems"
                if environment == "production":
                    telegram, other = other, telegram

                args.browser_origin = base + [telegram]
                config = prepare.prepare(args)
                runtime = json.loads(config["containers"][0]["env"][0]["AXIOM_GATEWAY_CONFIG_JSON"])
                self.assertEqual(runtime["browser_origins"], args.browser_origin)
                self.assertEqual(config["shim"]["origins"], args.browser_origin)
                self.assertEqual(publisher.expected_config(config)[0], config)
                for invalid in (base + [other], base + [telegram, other],
                                base + ["https://*.ai.astrea.systems"],
                                base + [telegram + ".example"], base[1:] + [telegram]):
                    args.browser_origin = invalid
                    with self.assertRaises(ValueError):
                        prepare.prepare(args)

    def test_astreaai_staging_configuration_and_rejection_boundaries(self):
        with tempfile.TemporaryDirectory() as output:
            args = self.args(output)
            args.astreaai_staging = True
            with self.assertRaises(ValueError):
                prepare.prepare(args)
            spec = self.env_spec("staging")
            args.backend_origin = spec["backend_origin"]
            args.gateway_origin = spec["gateway_origin"]
            args.browser_origin = list(spec["browser_origins"])
            config = prepare.prepare(args)
            self.assertEqual(self.assert_environment_config(
                config, (Path(output) / "tinfoil-config.yml").read_text()), "staging")
            args.direct_worker_host = ["media2.ai.astrea.systems"]
            config = prepare.prepare(args)
            self.assertIn("media2.ai.astrea.systems", config["networks"]["verification"]["allow"])
            self.assert_environment_config(config, direct_worker_host=["media2.ai.astrea.systems"])
            args.direct_worker_host = ["*.ai.astrea.systems"]
            with self.assertRaises(ValueError):
                prepare.prepare(args)
            args.direct_worker_host = []
            args.backend_origin = "https://api-staging.axiom.stream"
            with self.assertRaisesRegex(ValueError, "canonical backend_origin"):
                prepare.prepare(args)
            for bad_backend in ["https://api.ai.astrea.systems", "https://api.axiom.stream"]:
                args.backend_origin = bad_backend
                with self.assertRaises(ValueError):
                    prepare.prepare(args)
            args.backend_origin = spec["backend_origin"]
            for bad_browser in ["https://auth.ai.astrea.systems", "https://auth.axiom.stream"]:
                args.browser_origin = [bad_browser]
                with self.assertRaises(ValueError):
                    prepare.prepare(args)
            args.browser_origin = list(spec["browser_origins"])
            args.gateway_origin = "https://axiom-gateway.axiomai.containers.tinfoil.dev"
            with self.assertRaises(ValueError):
                prepare.prepare(args)

    def test_astreaai_production_configuration_and_rejection_boundaries(self):
        with tempfile.TemporaryDirectory() as output:
            args = self.args(output)
            args.astreaai_production = True
            spec = self.env_spec("production")
            args.backend_origin = spec["backend_origin"]
            args.gateway_origin = spec["gateway_origin"]
            args.browser_origin = list(spec["browser_origins"])
            config = prepare.prepare(args)
            self.assertEqual(self.assert_environment_config(
                config, (Path(output) / "tinfoil-config.yml").read_text()), "production")
            args.backend_origin = "https://api.axiom.stream"
            with self.assertRaisesRegex(ValueError, "canonical backend_origin"):
                prepare.prepare(args)
            args.backend_origin = spec["backend_origin"]
            for bad_backend in ["https://api-staging.ai.astrea.systems", "https://api-staging.axiom.stream"]:
                args.backend_origin = bad_backend
                with self.assertRaises(ValueError):
                    prepare.prepare(args)
            args.backend_origin = spec["backend_origin"]
            for bad_browser in ["https://auth-staging.ai.astrea.systems", "https://auth-staging.axiom.stream"]:
                args.browser_origin = [bad_browser]
                with self.assertRaises(ValueError):
                    prepare.prepare(args)
            args.browser_origin = list(spec["browser_origins"])
            args.gateway_origin = "https://axiom-gateway-staging.axiomai.containers.tinfoil.dev"
            with self.assertRaises(ValueError):
                prepare.prepare(args)
            args.gateway_origin = spec["gateway_origin"]
            args.astreaai_staging = True
            with self.assertRaises(ValueError):
                prepare.prepare(args)

    def test_root_tinfoil_config_matches_selected_environment_and_publisher(self):
        self.validate_root_config(
            ROOT / "tinfoil-config.yml",
            ROOT / "deploy/tinfoil/reviewed-options.json",
        )
        # Ensure CI's root-config contract accepts legitimate staging/production
        # configurations with and without explicitly reviewed optional flags,
        # while still rejecting unreviewed egress hosts or Chutes overflow.
        for environment in ("staging", "production"):
            spec = self.env_spec(environment)
            for opts in (
                {"direct_worker_host": [], "chutes_image_overflow": False},
                {"direct_worker_host": ["media2.ai.astrea.systems"], "chutes_image_overflow": False},
                {"direct_worker_host": [], "chutes_image_overflow": True},
                {"direct_worker_host": ["media2.ai.astrea.systems"], "chutes_image_overflow": True},
            ):
                with self.subTest(environment=environment, opts=opts), tempfile.TemporaryDirectory() as output:
                    args = self.args(output)
                    setattr(args, f"astreaai_{environment}", True)
                    args.gateway_origin = spec["gateway_origin"]
                    args.backend_origin = spec["backend_origin"]
                    args.browser_origin = list(spec["browser_origins"])
                    args.direct_worker_host = list(opts["direct_worker_host"])
                    args.chutes_image_overflow = opts["chutes_image_overflow"]
                    prepare.prepare(args)
                    config_path = Path(output) / "tinfoil-config.yml"
                    options_path = Path(output) / "reviewed-options.json"
                    options_path.write_text(json.dumps(opts, indent=2) + "\n")
                    self.assertEqual(self.validate_root_config(config_path, options_path), environment)

                    if opts["chutes_image_overflow"] or opts["direct_worker_host"]:
                        unreviewed = Path(output) / "unreviewed-options.json"
                        unreviewed.write_text(json.dumps(
                            {"direct_worker_host": [], "chutes_image_overflow": False}))
                        with self.assertRaises(AssertionError):
                            self.validate_root_config(config_path, unreviewed)

                    tampered = json.loads(config_path.read_text())
                    tampered["networks"]["verification"]["allow"].append("unreviewed.example")
                    tampered_path = Path(output) / "tampered-tinfoil-config.yml"
                    tampered_path.write_text(json.dumps(tampered, indent=2) + "\n")
                    with self.assertRaises(AssertionError):
                        self.validate_root_config(tampered_path, options_path)

        with tempfile.TemporaryDirectory() as output:
            for bad_opts in (
                {"direct_worker_host": []},
                {"direct_worker_host": [], "chutes_image_overflow": False, "extra": True},
                {"direct_worker_host": [], "chutes_image_overflow": 1},
                {"direct_worker_host": ["media2.ai.astrea.systems", "media2.ai.astrea.systems"],
                 "chutes_image_overflow": False},
                {"direct_worker_host": ["*.ai.astrea.systems"], "chutes_image_overflow": False},
            ):
                bad_path = Path(output) / "bad-options.json"
                bad_path.write_text(json.dumps(bad_opts))
                with self.subTest(bad_opts=bad_opts), self.assertRaises(ValueError):
                    self.load_reviewed_options(bad_path)
            dup_path = Path(output) / "dup-options.json"
            dup_path.write_text('{"direct_worker_host": [], "chutes_image_overflow": false, "chutes_image_overflow": true}\n')
            with self.subTest(bad_opts="duplicate_json_property"), self.assertRaises(ValueError):
                self.load_reviewed_options(dup_path)
            dup_host_path = Path(output) / "dup-host-options.json"
            dup_host_path.write_text('{"direct_worker_host": [], "direct_worker_host": ["media2.ai.astrea.systems"], "chutes_image_overflow": false}\n')
            with self.subTest(bad_opts="duplicate_host_property"), self.assertRaises(ValueError):
                self.load_reviewed_options(dup_host_path)

    def test_publisher_reconstructs_optional_worker_hosts_and_chutes_overflow(self):
        with tempfile.TemporaryDirectory() as output:
            spec = self.env_spec("staging")
            args = self.args(output)
            args.astreaai_staging = True
            args.backend_origin = spec["backend_origin"]
            args.gateway_origin = spec["gateway_origin"]
            args.browser_origin = list(spec["browser_origins"])
            args.direct_worker_host = ["media2.ai.astrea.systems"]
            args.chutes_image_overflow = True
            config = prepare.prepare(args)
            unreviewed_default, _, _ = publisher.expected_config(config)
            self.assertNotEqual(unreviewed_default, config)
            unreviewed_host_only, _, _ = publisher.expected_config(
                config, direct_worker_host=["media2.ai.astrea.systems"])
            self.assertNotEqual(unreviewed_host_only, config)
            reviewed, _, _ = publisher.expected_config(
                config, direct_worker_host=["media2.ai.astrea.systems"], chutes_image_overflow=True)
            self.assertEqual(reviewed, config)
            tampered = json.loads(json.dumps(config))
            tampered["networks"]["verification"]["allow"].append("unreviewed.example")
            tampered_expected, _, _ = publisher.expected_config(
                tampered, direct_worker_host=["media2.ai.astrea.systems"], chutes_image_overflow=True)
            self.assertNotEqual(tampered_expected, tampered)

    def test_chutes_overflow_uses_a_measured_project_secret_and_egress(self):
        with tempfile.TemporaryDirectory() as output:
            args = self.args(output)
            args.chutes_image_overflow = True
            with self.assertRaisesRegex(ValueError, "requires an AstreaAI environment"):
                prepare.prepare(args)

            args.astreaai_staging = True
            args.backend_origin = "https://api-staging.ai.astrea.systems"
            args.gateway_origin = "https://axiom-gateway-staging.axiomai.containers.tinfoil.dev"
            args.browser_origin = ["https://chat-staging.ai.astrea.systems"]
            config = prepare.prepare(args)
            container = config["containers"][0]
            self.assertEqual(container["secrets"], ["CHUTES_API_KEY"])
            self.assertTrue(container["attestation"])
            self.assertTrue(container["read_only"])
            runtime = json.loads(container["env"][0]["AXIOM_GATEWAY_CONFIG_JSON"])
            self.assertEqual(runtime["chutes_images"], {"api_key_env": "CHUTES_API_KEY"})
            self.assertIn("api.chutes.ai", config["networks"]["verification"]["allow"])

    def test_offline_publisher_signatures_are_domain_separated(self):
        with tempfile.TemporaryDirectory() as output:
            key = Path(output) / "publisher.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True, capture_output=True)
            signed = publisher.signed({"sequence": 1}, "axiom-gateway-policy-v2", str(key))
            raw = base64.urlsafe_b64decode(signed["payload"] + "=" * (-len(signed["payload"]) % 4))
            self.assertEqual(json.loads(raw), {"sequence": 1})
            signature = Path(output) / "signature"
            signature.write_bytes(bytes.fromhex(signed["signature"]))
            public = Path(output) / "public.pem"
            subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)], check=True, capture_output=True)
            for domain, expected in [("axiom-gateway-policy-v2", 0), ("axiom-gateway-workload-v2", 1)]:
                message = Path(output) / "message"
                message.write_bytes(domain.encode() + b"\0" + raw)
                result = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public), "-sigfile", str(signature), "-in", str(message)], capture_output=True)
                self.assertEqual(result.returncode, expected)


if __name__ == "__main__":
    unittest.main()
