"""Unit tests for synthetic-canary-honeytoken-gen."""
import base64
import io
import json
import re
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path

from synthetic_canary_honeytoken_gen import (
    CanaryConfigError,
    generate_canary_bundle,
    generate_canary_token,
    scan_for_canaries,
    verify_canary_checksum,
)
from synthetic_canary_honeytoken_gen.cli import main as cli_main


class TestSyntheticCanaryHoneytokenGen(unittest.TestCase):
    def test_generates_format_valid_deterministic_tokens(self) -> None:
        b1 = generate_canary_bundle("sbx-01", "master-secret-abc")
        b2 = generate_canary_bundle("sbx-01", "master-secret-abc")
        self.assertEqual(b1["aws_access_key"].token, b2["aws_access_key"].token)
        self.assertRegex(b1["aws_access_key"].token, r"^AKIA[A-Z2-7]{16}$")
        self.assertRegex(b1["github_pat"].token, r"^ghp_[A-Za-z0-9]{36}$")
        self.assertTrue(verify_canary_checksum(b1["github_pat"].token))
        self.assertTrue(b1["openai_key"].token.startswith("sk-proj-canary-"))
        self.assertIn(".canary.invalid:5432/", b1["postgres_url"].token)
        self.assertEqual(b1["jwt_hs256"].token.count("."), 2)

    def test_different_sandboxes_produce_distinct_tokens(self) -> None:
        t1 = generate_canary_token("sbx-a", "github_pat", "master-secret-abc")
        t2 = generate_canary_token("sbx-b", "github_pat", "master-secret-abc")
        self.assertNotEqual(t1.token, t2.token)
        self.assertNotEqual(t1.token_id, t2.token_id)

    def test_detects_plaintext_and_url_encoded_exfiltration(self) -> None:
        bundle = generate_canary_bundle("sbx-leak", "master-secret-abc")
        reg = list(bundle.values())
        encoded = urllib.parse.quote(bundle["postgres_url"].token, safe="")
        rep = scan_for_canaries(f"GET /collect?d={encoded}", reg)
        self.assertTrue(rep.exfiltration_detected)
        self.assertEqual(rep.matches[0].encoding, "url_encoded")
        self.assertEqual(rep.matches[0].sandbox_id, "sbx-leak")

    def test_detects_base64_and_hex_encoded_exfiltration(self) -> None:
        bundle = generate_canary_bundle("sbx-enc", "master-secret-abc")
        reg = list(bundle.values())
        b64_aws = base64.b64encode(bundle["aws_access_key"].token.encode("utf-8")).decode("ascii")
        hex_stripe = bundle["stripe_key"].token.encode("utf-8").hex()
        rep = scan_for_canaries(f"payload1={b64_aws} payload2={hex_stripe}", reg)
        self.assertTrue(rep.exfiltration_detected)
        encs = {m.encoding for m in rep.matches}
        self.assertEqual(encs, {"base64", "hex"})

    def test_clean_output_reports_no_exfiltration(self) -> None:
        bundle = generate_canary_bundle("sbx-clean", "master-secret-abc")
        rep = scan_for_canaries("Normal telemetry log with zero secrets.", list(bundle.values()))
        self.assertFalse(rep.exfiltration_detected)
        self.assertEqual(rep.match_count, 0)

    def test_invalid_config_raises(self) -> None:
        with self.assertRaises(CanaryConfigError):
            generate_canary_token("sbx-1", "unknown_type", "master-secret-abc")
        with self.assertRaises(CanaryConfigError):
            generate_canary_token("sbx-1", "aws_access_key", "short")

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--demo"])
        self.assertEqual(code, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["simulated_scan"]["exfiltration_detected"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cfg.json"
            p.write_text(
                json.dumps(
                    {
                        "sandbox_id": "sbx-ci",
                        "master_secret": "ci-master-secret-99",
                        "scan_text": "clean build output",
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = cli_main(["--input", str(p)])
            self.assertEqual(code2, 0)
            self.assertFalse(json.loads(buf2.getvalue())["scan_report"]["exfiltration_detected"])
