import base64
import datetime as dt
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID


spec = importlib.util.spec_from_file_location(
    "ct_domains", Path(__file__).resolve().parents[1] / "collect-ct-domains.py"
)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CertificateLogTests(unittest.TestCase):
    def test_bad_certificate_does_not_hide_later_dns_names(self):
        now = dt.datetime.now(dt.timezone.utc)
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
        root_key = ec.generate_private_key(ec.SECP256R1())
        template = (
            x509.CertificateBuilder().issuer_name(root_name).public_key(root_key.public_key())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
        )
        root = template.subject_name(root_name).serial_number(1).sign(root_key, hashes.SHA256())

        def leaf_entry(serial, dns, extension):
            certificate = (
                template.subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns)]))
                .serial_number(serial).add_extension(extension, critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
                .sign(root_key, hashes.SHA256())
            )
            der = certificate.public_bytes(serialization.Encoding.DER)
            return {
                "leaf_input": base64.b64encode(bytes(12) + len(der).to_bytes(3, "big") + der).decode(),
                "extra_data": "AAAA",
            }

        # BasicConstraints with CA=FALSE and pathLenConstraint=0 cannot be parsed as X.509.
        malformed = x509.UnrecognizedExtension(ExtensionOID.BASIC_CONSTRAINTS, bytes.fromhex("3006010100020100"))
        entries = [
            leaf_entry(2, "bad.example", malformed),
            leaf_entry(3, "valid.example", x509.BasicConstraints(ca=False, path_length=None)),
        ]
        log = {"url": "https://ct.example/", "description": "Test CT"}
        with patch.object(collector, "get_json", side_effect=[{"tree_size": 2}, {"entries": entries}]):
            state = collector.collect_log(log, {}, root, now, None)

        self.assertEqual(state["cursor"], 2)
        self.assertEqual(set(state["domains"]), {"valid.example"})
