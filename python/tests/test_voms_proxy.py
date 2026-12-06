"""End-to-end tests for the `voms_proxy` Python API and CLI."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import voms_proxy
from voms_proxy import cli


def _has_openssl() -> bool:
    return shutil.which("openssl") is not None


def _generate_user_pem(tmpdir: Path, passphrase: str | None = None) -> tuple[Path, Path]:
    """Generate a self-signed 2048-bit RSA user certificate and key via OpenSSL."""
    cert = tmpdir / "usercert.pem"
    key = tmpdir / "userkey.pem"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-days",
        "2",
        "-subj",
        "/O=voms-proxy-py tests/CN=Test Researcher",
    ]
    if passphrase:
        cmd.extend(["-passout", f"pass:{passphrase}"])
    else:
        cmd.append("-nodes")
    subprocess.run(cmd, check=True, capture_output=True)
    os.chmod(key, 0o600)
    os.chmod(cert, 0o600)
    return cert, key


class TestVomsProxyPython(unittest.TestCase):
    def test_version_and_servers(self) -> None:
        self.assertEqual(voms_proxy.__version__, "0.2.0")
        servers = voms_proxy.known_servers()
        self.assertEqual(servers["cms"], "voms-cms-auth.cern.ch")
        self.assertIn("atlas", servers)
        self.assertIn("alice", servers)
        self.assertIn("lhcb", servers)

    def test_utc_and_now(self) -> None:
        self.assertEqual(voms_proxy.utc(0), "1970-01-01T00:00:00Z")
        self.assertEqual(voms_proxy.utc(-86400), "1969-12-31T00:00:00Z")
        self.assertGreater(voms_proxy.now(), 1_700_000_000)

    def test_missing_proxy_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "nonexistent")
            creds = voms_proxy.Credentials.found(proxy=missing, places=voms_proxy.Places())
            st = voms_proxy.status(creds)
            self.assertEqual(st.state, "missing")
            self.assertFalse(st.usable)
            self.assertTrue(st.renew)
            self.assertEqual(st.to_dict()["state"], "missing")

    def test_no_proxy_found(self) -> None:
        creds = voms_proxy.Credentials.found(places=voms_proxy.Places())
        st = voms_proxy.status(creds)
        self.assertEqual(st.state, "none")
        self.assertFalse(st.usable)
        self.assertIsNone(voms_proxy.organisation(creds))

    def test_parse_pem_and_errors(self) -> None:
        blocks = voms_proxy.parse_pem(
            "-----BEGIN TEST-----\nTWFu\n-----END TEST-----\n"
        )
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0].label, "TEST")
        self.assertEqual(blocks[0].der, b"Man")
        # Truncated PEM block is skipped.
        self.assertEqual(
            voms_proxy.parse_pem("-----BEGIN TEST-----\nTWFu\n"),
            [],
        )

    @unittest.skipUnless(_has_openssl(), "openssl binary required for credential fixture generation")
    def test_end_to_end_proxy_lifecycle_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            globus = root / ".globus"
            globus.mkdir()
            cert, key = _generate_user_pem(globus, passphrase="test-passphrase")

            # Encrypted PEM discovery & reading
            src = voms_proxy.UserSource.find(globus_dir=globus)
            self.assertEqual(src.kind, "pem")
            self.assertEqual(Path(src.key_path), key)
            src.check_private()
            self.assertTrue(src.is_encrypted())

            with self.assertRaises(voms_proxy.VomsProxyError):
                src.read("wrong-passphrase")

            user = src.read("test-passphrase")
            self.assertEqual(user.subject(), "/O=voms-proxy-py tests/CN=Test Researcher")
            self.assertNotIn("BEGIN", repr(user))

            # Reject malformed VOMS attribute bytes
            with self.assertRaises(voms_proxy.VomsProxyError):
                voms_proxy.make_proxy(user, attributes=b"invalid-der", lifetime=3600)

            # Create proxy and write atomically via MadeProxy.write
            made = voms_proxy.make_proxy(user, lifetime=7200)
            self.assertNotIn("PRIVATE KEY", repr(made))
            proxy_path = root / "x509up_test"
            made.write(proxy_path)
            if os.name == "posix":
                mode = stat.S_IMODE(os.stat(proxy_path).st_mode)
                self.assertEqual(mode, 0o600)

            # Inspect proxy via Python API
            creds = voms_proxy.Credentials.found(proxy=str(proxy_path), places=voms_proxy.Places())
            st = voms_proxy.status(creds)
            self.assertEqual(st.state, "valid")
            self.assertTrue(st.usable)
            self.assertEqual(st.identity, "/O=voms-proxy-py tests/CN=Test Researcher")
            self.assertIsNotNone(st.seconds_left)
            assert st.seconds_left is not None
            self.assertGreater(st.seconds_left, 7100)

            # Inspect parsed leaf certificate
            pem_blocks = voms_proxy.parse_pem(made.text)
            self.assertEqual(len(pem_blocks), 3)
            leaf = voms_proxy.read_certificate(pem_blocks[0].der)
            self.assertIsNotNone(leaf)
            assert leaf is not None
            self.assertTrue(leaf.proxy)
            self.assertEqual(leaf.issuer, "/O=voms-proxy-py tests/CN=Test Researcher")

            # World-readable proxy must be refused as unsafe on POSIX
            if os.name == "posix":
                os.chmod(proxy_path, 0o644)
                st_open = voms_proxy.status(creds)
                self.assertEqual(st_open.state, "unsafe")
                self.assertFalse(st_open.usable)
                os.chmod(proxy_path, 0o600)

            # Test CLI `info --json`, `info --exists`, `info --timeleft`, `servers`
            proc = subprocess.run(
                [sys.executable, "-m", "voms_proxy", "info", "--proxy", str(proxy_path), "--json"],
                check=True,
                capture_output=True,
                text=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["state"], "valid")
            self.assertTrue(payload["usable"])

            self.assertEqual(cli.main(["info", "--proxy", str(proxy_path), "--exists"]), 0)
            self.assertEqual(cli.main(["servers"]), 0)

            # Test CLI `init --no-voms --pwstdin`
            cli_out = root / "x509up_cli"
            proc_init = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "voms_proxy",
                    "init",
                    "--no-voms",
                    "--globus-dir",
                    str(globus),
                    "--out",
                    str(cli_out),
                    "--valid",
                    "2:30",
                    "--pwstdin",
                ],
                input="test-passphrase\n",
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Created proxy", proc_init.stdout)
            st_cli = voms_proxy.status(
                voms_proxy.Credentials.found(proxy=str(cli_out), places=voms_proxy.Places())
            )
            self.assertEqual(st_cli.state, "valid")
            assert st_cli.seconds_left is not None
            self.assertGreater(st_cli.seconds_left, 8900)


if __name__ == "__main__":
    unittest.main()
