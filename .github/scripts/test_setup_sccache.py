#!/usr/bin/env python3
"""Unit tests for .github/scripts/setup_sccache.sh."""

import http.server
import os
import socketserver
import subprocess
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "setup_sccache.sh")


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


class _Server(socketserver.TCPServer):
    allow_reuse_address = True


class SetupSccacheTests(unittest.TestCase):
    def run_script(self, extra_env, with_fake_sccache=True):
        with tempfile.TemporaryDirectory() as tmp:
            gh_env = os.path.join(tmp, "github_env")
            open(gh_env, "w").close()
            path_entries = []
            if with_fake_sccache:
                bin_dir = os.path.join(tmp, "bin")
                os.mkdir(bin_dir)
                fake = os.path.join(bin_dir, "sccache")
                with open(fake, "w") as f:
                    f.write("#!/bin/sh\necho 'sccache 0.10.0'\n")
                os.chmod(fake, 0o755)
                path_entries.append(bin_dir)
            path_entries.append(os.environ.get("PATH", ""))
            env = {
                "PATH": os.pathsep.join(path_entries),
                "GITHUB_ENV": gh_env,
                **extra_env,
            }
            proc = subprocess.run(
                ["bash", SCRIPT],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            with open(gh_env, encoding="utf-8") as f:
                written = dict(
                    line.split("=", 1)
                    for line in f.read().splitlines()
                    if "=" in line
                )
            return proc.stdout, written

    def test_cache_off_forces_empty_wrappers(self):
        out, written = self.run_script(
            {
                "CACHE_OFF": "true",
                "RUNNER_ENVIRONMENT": "self-hosted",
                "SCCACHE_WEBDAV_ENDPOINT": "http://127.0.0.1:9/cache/",
            }
        )
        self.assertIn("hermetic", out)
        self.assertEqual(written.get("RUSTC_WRAPPER"), "")
        self.assertEqual(written.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
        self.assertEqual(written.get("CMAKE_C_COMPILER_LAUNCHER"), "")
        self.assertEqual(written.get("CMAKE_CXX_COMPILER_LAUNCHER"), "")

    def test_tag_ref_forces_empty_wrappers(self):
        out, written = self.run_script(
            {
                "GITHUB_REF_TYPE": "tag",
                "RUNNER_ENVIRONMENT": "self-hosted",
                "SCCACHE_WEBDAV_ENDPOINT": "http://127.0.0.1:9/cache/",
            }
        )
        self.assertIn("hermetic", out)
        self.assertEqual(written.get("RUSTC_WRAPPER"), "")

    def test_github_hosted_is_noop(self):
        out, written = self.run_script(
            {
                "RUNNER_ENVIRONMENT": "github-hosted",
                "SCCACHE_WEBDAV_ENDPOINT": "http://127.0.0.1:9/cache/",
            }
        )
        self.assertIn("sccache: off", out)
        self.assertEqual(written, {})

    def test_self_hosted_enabled_when_reachable(self):
        server = _Server(("127.0.0.1", 0), _QuietHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{port}/sccache"
            out, written = self.run_script(
                {
                    "RUNNER_ENVIRONMENT": "self-hosted",
                    "SCCACHE_WEBDAV_ENDPOINT": endpoint,
                }
            )
            self.assertIn("sccache: enabled", out)
            self.assertEqual(written.get("RUSTC_WRAPPER"), "sccache")
            self.assertEqual(written.get("CARGO_BUILD_RUSTC_WRAPPER"), "sccache")
            self.assertEqual(written.get("CMAKE_C_COMPILER_LAUNCHER"), "sccache")
            self.assertEqual(written.get("CMAKE_CXX_COMPILER_LAUNCHER"), "sccache")
            self.assertEqual(written.get("SCCACHE_WEBDAV_ENDPOINT"), endpoint)
            self.assertEqual(written.get("CARGO_INCREMENTAL"), "0")
        finally:
            server.shutdown()
            server.server_close()

    def test_unreachable_endpoint_fails_open(self):
        out, written = self.run_script(
            {
                "RUNNER_ENVIRONMENT": "self-hosted",
                "SCCACHE_WEBDAV_ENDPOINT": "http://127.0.0.1:9/unreachable",
            }
        )
        self.assertIn("unreachable", out)
        self.assertEqual(written.get("RUSTC_WRAPPER"), "")
        self.assertEqual(written.get("CMAKE_C_COMPILER_LAUNCHER"), "")


if __name__ == "__main__":
    unittest.main()
