#!/usr/bin/env python3
"""Unit tests for scripts/generate-vex.py."""

import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parent / "generate-vex.py"


def load_module():
    spec = importlib.util.spec_from_file_location("generate_vex", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestGenerateVex(unittest.TestCase):
    def test_cyclonedx_1_6_vex_structure(self):
        mod = load_module()
        doc = mod.build_vex("v1.7.1", timestamp="2027-01-01T00:00:00Z")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")
        self.assertEqual(doc["metadata"]["component"]["version"], "1.7.1")
        self.assertEqual(doc["vulnerabilities"], [])
        props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
        self.assertEqual(props["rtci:vex-status"], "no-known-exploitable-vulnerabilities")

    def test_cli_output_is_deterministic_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out1 = pathlib.Path(tmp) / "vex1.cdx.json"
            out2 = pathlib.Path(tmp) / "vex2.cdx.json"
            for out in (out1, out2):
                subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPT),
                        "--version",
                        "v1.7.1",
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
            self.assertEqual(json.loads(text1)["vulnerabilities"], [])


if __name__ == "__main__":
    unittest.main()
