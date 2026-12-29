#!/usr/bin/env python3
"""Unit tests for scripts/generate-cbom.py."""

import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parent / "generate-cbom.py"


def load_module():
    spec = importlib.util.spec_from_file_location("generate_cbom", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestGenerateCbom(unittest.TestCase):
    def test_cyclonedx_1_6_structure_and_cnsa_oids(self):
        mod = load_module()
        doc = mod.build_cbom("v1.7.0", timestamp="2027-01-01T00:00:00Z")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")
        self.assertEqual(doc["metadata"]["component"]["version"], "1.7.0")
        self.assertEqual(
            doc["metadata"]["component"]["licenses"],
            [{"expression": "MIT OR Apache-2.0"}],
        )

        by_ref = {c["bom-ref"]: c for c in doc["components"]}
        self.assertEqual(by_ref["alg:ml-kem-1024"]["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.4.3")
        self.assertEqual(by_ref["alg:ml-dsa-87"]["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.3.19")
        self.assertEqual(by_ref["alg:aes-256-gcm"]["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.1.46")
        self.assertEqual(by_ref["alg:sha-384"]["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.2.2")
        self.assertIn("proto:dtls-1.3-cnsa2", by_ref)
        self.assertIn("proto:turn-tls-cnsa2", by_ref)
        self.assertIn("module:aws-lc-fips-sys", by_ref)

    def test_cli_output_is_deterministic_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out1 = pathlib.Path(tmp) / "cbom1.cdx.json"
            out2 = pathlib.Path(tmp) / "cbom2.cdx.json"
            for out in (out1, out2):
                subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPT),
                        "--version",
                        "v1.7.0",
                        "--timestamp",
                        "2027-01-01T00:00:00Z",
                        "--output",
                        str(out),
                    ],
                    check=True,
                )
            text1 = out1.read_text(encoding="utf-8")
            text2 = out2.read_text(encoding="utf-8")
            self.assertEqual(text1, text2)
            parsed = json.loads(text1)
            self.assertEqual(parsed["specVersion"], "1.6")


if __name__ == "__main__":
    unittest.main()
