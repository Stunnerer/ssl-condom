#!/usr/bin/env python3
"""Collect active DNS SANs chaining to the pinned Russian Trusted Root CA."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import importlib.util
import json
from pathlib import Path
import ssl
import time
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import urlopen

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm


REPO = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("rebuild_certs", REPO / "rebuild-certs.py")
rebuild = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rebuild)

LOG_LIST = "https://browser-resources.s3.yandex.net/ctlog/ctlog.json"
LOG_OPERATORS = {"Yandex", "VK LLC", "The Ministry of Digital Development and Communications"}
BATCH_SIZE = 256
INVALID_CERTIFICATE = (ValueError, x509.InvalidVersion, x509.DuplicateExtension, x509.UnsupportedGeneralNameType)
UNVERIFIED_ISSUER = INVALID_CERTIFICATE + (InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound)


def get_json(url, context=None):
    for attempt in range(3):
        try:
            with urlopen(url, timeout=30, context=context) as response:
                return json.load(response)
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def active_logs(listing, now):
    for operator in listing["operators"]:
        if operator["name"] not in LOG_OPERATORS:
            continue
        for log in operator["logs"]:
            end = log["temporal_interval"]["end_exclusive"]
            if dt.datetime.fromisoformat(end.replace("Z", "+00:00")) <= now:
                continue
            if {"usable", "qualified", "readonly"}.isdisjoint(log["state"]):
                continue
            url = urlparse(log["url"])
            if url.scheme != "https" or url.username or url.password:
                raise ValueError(f"Invalid HTTPS CT log URL: {log['url']}")
            yield log


def vector(data):
    if len(data) < 3:
        raise ValueError("Truncated CT vector length")
    size = int.from_bytes(data[:3], "big")
    if size + 3 > len(data):
        raise ValueError("Truncated CT vector")
    return data[3:size + 3], data[size + 3:]


def entry_certificates(entry):
    leaf = base64.b64decode(entry["leaf_input"], validate=True)
    extra = base64.b64decode(entry["extra_data"], validate=True)
    if len(leaf) < 12 or leaf[:2] != b"\x00\x00":
        raise ValueError("Unexpected RFC 6962 leaf format")
    entry_type = int.from_bytes(leaf[10:12], "big")
    if entry_type == 0:
        certificate, _ = vector(leaf[12:])
    elif entry_type == 1:
        certificate, extra = vector(extra)
    else:
        raise ValueError(f"Unexpected RFC 6962 entry type: {entry_type}")

    chain, trailing = vector(extra)
    if trailing:
        raise ValueError("Unexpected bytes after CT chain")
    intermediates = []
    while chain:
        issuer, chain = vector(chain)
        intermediates.append(issuer)
    return certificate, tuple(intermediates)


def verified_issuers(encoded_chain, pinned_root):
    """Verify the supplied chain back to the exact pinned root."""
    issuer = pinned_root
    valid_from = issuer.not_valid_before_utc
    valid_until = issuer.not_valid_after_utc
    for encoded in reversed(encoded_chain):
        try:
            certificate = x509.load_der_x509_certificate(encoded)
            if certificate == pinned_root and issuer == pinned_root:
                continue
            ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            if not ca.ca or not usage.key_cert_sign:
                return None
            certificate.verify_directly_issued_by(issuer)
        except UNVERIFIED_ISSUER:
            return None
        issuer = certificate
        valid_from = max(valid_from, issuer.not_valid_before_utc)
        valid_until = min(valid_until, issuer.not_valid_after_utc)
    return issuer, valid_from, valid_until


def dns_names(certificate):
    extensions = certificate.extensions
    basic = next((extension.value for extension in extensions if isinstance(extension.value, x509.BasicConstraints)), None)
    if basic and basic.ca:
        return
    try:
        san = extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return
    for name in san.get_values_for_type(x509.DNSName):
        # A certificate name must be literal DNS syntax, never a domains.txt comment.
        if not name or not name.isascii() or "#" in name or name != name.strip():
            continue
        try:
            yield rebuild.normalize_domains([name], allow_wildcards=True)[0]
        except ValueError:
            continue


def collect_log(log, previous, root, now, ministry_context):
    api = log["url"].rstrip("/") + "/ct/v1/"
    ministry = urlparse(api).hostname.endswith(".ctlog.digital.gov.ru")
    context = ministry_context if ministry else None
    cursor = previous.get("cursor", 0)
    size = get_json(api + "get-sth", context)["tree_size"]
    if size < cursor:
        raise ValueError(f"CT tree shrank from {cursor} to {size}: {log['url']}")

    domains = {}
    for domain, periods in previous.get("domains", {}).items():
        remaining = {(start, end) for start, end in periods if end > now.timestamp()}
        if remaining:
            domains[domain] = remaining

    issuers = {}
    invalid = 0
    for start in range(cursor, size, BATCH_SIZE):
        end = min(start + BATCH_SIZE, size) - 1
        while cursor <= end:
            result = get_json(f"{api}get-entries?start={cursor}&end={end}", context)
            entries = result["entries"]
            if not entries or len(entries) > end - cursor + 1:
                raise ValueError(f"Unexpected CT batch at {cursor}: {log['url']}")
            for entry in entries:
                encoded, chain = entry_certificates(entry)
                if chain not in issuers:
                    issuers[chain] = verified_issuers(chain, root)
                if issuers[chain] is None:
                    continue
                issuer, chain_start, chain_end = issuers[chain]
                try:
                    certificate = x509.load_der_x509_certificate(encoded)
                    certificate.verify_directly_issued_by(issuer)
                    valid_from = max(chain_start, certificate.not_valid_before_utc)
                    valid_until = min(chain_end, certificate.not_valid_after_utc)
                    if valid_until <= max(now, valid_from):
                        continue
                    names = list(dns_names(certificate))
                except INVALID_CERTIFICATE:
                    invalid += 1
                    continue
                except (InvalidSignature, UnsupportedAlgorithm):
                    continue
                for domain in names:
                    domains.setdefault(domain, set()).add((valid_from.timestamp(), valid_until.timestamp()))
            cursor += len(entries)

    print(f"{log['description']}: {size} записей, {len(domains)} DNS-имён, {invalid} некорректных сертификатов", flush=True)
    return {"cursor": size, "domains": {domain: sorted(periods) for domain, periods in domains.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    root_path = REPO / "release/official-root.crt"
    intermediate = REPO / "release/ministry-intermediate.crt"
    rebuild.check_source(root_path)
    rebuild.openssl("verify", "-no-CApath", "-no-CAstore", "-CAfile", root_path, intermediate)
    root = x509.load_pem_x509_certificate(root_path.read_bytes())
    ministry_context = ssl.create_default_context(cafile=str(root_path))
    ministry_context.load_verify_locations(cafile=str(intermediate))
    ministry_context.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN

    logs = list(active_logs(get_json(LOG_LIST), now))
    if not logs:
        raise RuntimeError("Список действующих CT-журналов пуст")
    previous = json.loads(args.cache.read_text()) if args.cache.exists() else {}
    with ThreadPoolExecutor(max_workers=3) as executor:
        jobs = {
            log["log_id"]: executor.submit(
                collect_log, log, previous.get(log["log_id"], {}), root, now, ministry_context
            )
            for log in logs
        }
        state = {log_id: job.result() for log_id, job in jobs.items()}

    active = {
        domain for log in state.values() for domain, periods in log["domains"].items()
        if any(start <= now.timestamp() < end for start, end in periods)
    }
    if not active:
        raise RuntimeError("CT-журналы не вернули действующих DNS-имён")
    extra = (REPO / "release/extra-domains.txt").read_text().splitlines()
    domains = sorted(rebuild.normalize_domains(list(active) + extra, allow_wildcards=True))
    args.output.write_text("\n".join(domains) + "\n")
    args.cache.parent.mkdir(parents=True, exist_ok=True)
    staged_cache = args.cache.with_suffix(".tmp")
    staged_cache.write_text(json.dumps(state, separators=(",", ":")))
    staged_cache.replace(args.cache)
    print(f"Действующих DNS-имён в CT: {len(active)}. Доменов для релиза: {len(domains)}.")


if __name__ == "__main__":
    main()
