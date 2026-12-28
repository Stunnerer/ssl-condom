#!/usr/bin/env python3
"""Offline regression checks using a disposable upstream CA."""
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("rebuild", Path(__file__).with_name("rebuild-certs.py"))
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


class RebuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory()
        cls.upstream = Path(cls.fixture.name) / "root.crt"
        cls.upstream_key = Path(cls.fixture.name) / "root.key"
        rebuild.openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", cls.upstream_key)
        rebuild.openssl("req", "-new", "-x509", "-key", cls.upstream_key, "-days", "365",
                        "-subj", "/CN=Disposable Test Upstream",
                        "-addext", "basicConstraints=critical,CA:TRUE",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                        "-out", cls.upstream)
        cls.real_pin = rebuild.SOURCE_SHA256
        rebuild.SOURCE_SHA256 = hashlib.sha256(
            rebuild.openssl("x509", "-in", cls.upstream, "-outform", "DER", binary=True)
        ).hexdigest()

    @classmethod
    def tearDownClass(cls):
        rebuild.SOURCE_SHA256 = cls.real_pin
        cls.fixture.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def build(self, additions=(), *, allow_wildcards=False):
        with contextlib.redirect_stdout(io.StringIO()):
            rebuild.rebuild(self.base, list(additions), self.upstream, allow_wildcards=allow_wildcards)

    def test_root_and_key_stay_identical_when_domains_change(self):
        self.build()
        root = (self.base / "ca.crt").read_bytes()
        key = (self.base / "private/ca.key").read_bytes()
        self.build(["vtb.ru"])
        self.assertEqual(root, (self.base / "ca.crt").read_bytes())
        self.assertEqual(key, (self.base / "private/ca.key").read_bytes())
        self.assertEqual("rzd.ru\nvtb.ru\n", (self.base / "domains.txt").read_text())
        self.assertEqual(0o600, (self.base / "private/ca.key").stat().st_mode & 0o777)
        self.assertEqual(0o700, (self.base / "private").stat().st_mode & 0o777)
        self.assertEqual(root, (self.base / "private/ca.crt").read_bytes())

    def test_missing_private_key_does_not_rotate_root(self):
        self.build()
        root = (self.base / "ca.crt").read_bytes()
        (self.base / "private/ca.key").unlink()
        with self.assertRaisesRegex(RuntimeError, "Неполное хранилище"):
            self.build(["vtb.ru"])
        self.assertEqual(root, (self.base / "ca.crt").read_bytes())

    def test_invalid_input_does_not_change_certificates(self):
        self.build()
        cross = (self.base / "cross.crt").read_bytes()
        for bad in ["https://vtb.ru", "*.vtb.ru", "vtb.ru,permitted;DNS:evil.test", "127.0.0.1", "ru"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.build([bad])
        self.assertEqual(cross, (self.base / "cross.crt").read_bytes())
        (self.base / "domains.txt").write_text("# empty\n")
        with self.assertRaisesRegex(ValueError, "пуст"):
            self.build()

    def test_wrong_upstream_fingerprint_fails_before_creating_root(self):
        other = self.base / "other.crt"
        rebuild.openssl("req", "-new", "-x509", "-key", self.upstream_key, "-days", "365",
                        "-subj", "/CN=Wrong Upstream", "-out", other)
        with self.assertRaisesRegex(ValueError, "Отпечаток"):
            rebuild.rebuild(self.base, [], other)
        self.assertFalse((self.base / "private").exists())

    def test_domain_constraints_accept_allowed_and_reject_outside_and_ip(self):
        self.build(["*.wildcard.test"], allow_wildcards=True)
        leaf_key = self.base / "leaf.key"
        csr = self.base / "leaf.csr"
        rebuild.openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", leaf_key)
        rebuild.openssl("req", "-new", "-key", leaf_key, "-subj", "/CN=Test Server", "-out", csr)
        for san, allowed in [("DNS:rzd.ru", True), ("DNS:ticket.rzd.ru", True),
                             ("DNS:sub.wildcard.test", True), ("DNS:wildcard.test", False),
                             ("DNS:sberbank.ru", False), ("DNS:rzd.ru.evil.test", False),
                             ("IP:127.0.0.1", False), ("IP:::1", False)]:
            with self.subTest(san=san):
                config = self.base / "leaf.cnf"
                config.write_text("basicConstraints=critical,CA:FALSE\n"
                                  "keyUsage=critical,digitalSignature\n"
                                  "extendedKeyUsage=serverAuth\nsubjectAltName=" + san + "\n")
                leaf = self.base / "leaf.crt"
                rebuild.openssl("x509", "-req", "-in", csr, "-CA", self.upstream,
                                "-CAkey", self.upstream_key, "-set_serial", "123", "-days", "10",
                                "-extfile", config, "-out", leaf)
                result = subprocess.run(["openssl", "verify", "-no-CApath", "-no-CAstore",
                                         "-CAfile", str(self.base / "ca.crt"), "-untrusted",
                                         str(self.base / "cross.crt"), "-purpose", "sslserver", str(leaf)],
                                        capture_output=True, text=True)
                self.assertEqual(allowed, result.returncode == 0, result.stderr)
                if not allowed:
                    self.assertIn("subtree violation", result.stderr)


if __name__ == "__main__":
    unittest.main()
