#!/usr/bin/env python3
"""Keep a local CA stable and reissue a domain-constrained cross certificate."""

import argparse
import datetime as dt
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.request

SOURCE_URL = "https://gu-st.ru/content/Other/doc/russian_trusted_root_ca.cer"
SOURCE_SHA256 = "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"


def openssl(*args, binary=False):
    result = subprocess.run(
        ["openssl", *map(str, args)], capture_output=True, text=not binary
    )
    if result.returncode:
        error = result.stderr.decode(errors="replace") if binary else result.stderr
        raise RuntimeError(error.strip() or "Ошибка OpenSSL")
    return result.stdout


def normalize_domains(lines, *, allow_wildcards=False):
    domains = {}
    for line in lines:
        value = line.split("#", 1)[0].strip().lower().rstrip(".")
        if not value:
            continue
        wildcard = allow_wildcards and value.startswith("*.")
        hostname = value[2:] if wildcard else value
        try:
            domain = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError(f"Некорректный домен: {value}") from None
        labels = domain.split(".")
        if (len(domain) > 253 or len(labels) < 2
                or re.fullmatch(r"[0-9.]+", domain)
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in labels)):
            raise ValueError(f"Некорректный домен: {value}. Укажите имя без https://, пути и *.")
        domains["*." + domain if wildcard else domain] = None
    if not domains:
        raise ValueError("Список доменов пуст; сертификат без ограничений не выпускается.")
    return list(domains)


def constraints(domains):
    config = (
        "basicConstraints = critical, CA:TRUE, pathlen:1\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always,issuer\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
        "extendedKeyUsage = serverAuth\n"
        "nameConstraints = critical, @allowed_names\n\n"
        "[allowed_names]\n"
        "excluded;IP.1 = 0.0.0.0/0.0.0.0\n"
        "excluded;IP.2 = 0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0\n"
    )
    return config + "".join(
        f"permitted;DNS.{index} = {domain.removeprefix('*')}\n"
        for index, domain in enumerate(domains, start=1)
    )


def check_source(path):
    der = openssl("x509", "-in", path, "-outform", "DER", binary=True)
    if hashlib.sha256(der).hexdigest() != SOURCE_SHA256:
        raise ValueError("Отпечаток официального корня изменился. Автоматическая замена запрещена.")
    openssl("verify", "-check_ss_sig", "-CAfile", path, path)
    openssl("x509", "-in", path, "-noout", "-checkend", "86400")


def remaining_days(path):
    date = openssl("x509", "-in", path, "-noout", "-enddate").strip().split("=", 1)[1]
    expires = dt.datetime.strptime(date, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=dt.timezone.utc)
    return (expires - dt.datetime.now(dt.timezone.utc)).days


def publish(source, destination, mode=0o644):
    os.chmod(source, mode)
    os.replace(source, destination)


def rebuild(base, additions, source_override=None, *, allow_wildcards=False):
    domains_file = base / "domains.txt"
    lines = domains_file.read_text().splitlines() if domains_file.exists() else ["rzd.ru"]
    domains = normalize_domains(lines + additions, allow_wildcards=allow_wildcards)
    previous_config = base / "cross.cnf"
    previous_domains = set()
    if previous_config.exists():
        previous_names = re.findall(r"permitted;DNS(?::|\.\d+\s*=\s*)([^,\s]+)", previous_config.read_text())
        previous_domains = {"*" + name if name.startswith(".") else name for name in previous_names}
    removed_domains = previous_domains - set(domains)
    private = base / "private"
    key = private / "ca.key"
    root = private / "ca.crt"
    # A missing key must never silently rotate an established CA.
    if private.exists() and (not key.exists() or not root.exists()):
        raise RuntimeError("Неполное хранилище private/. Восстановите ca.key и ca.crt из резервной копии.")

    with tempfile.TemporaryDirectory(prefix=".cert-build-", dir=base) as temp:
        stage = Path(temp)
        official = stage / "official-root.crt"
        cached = base / "source" / "official-root.crt"
        if source_override or cached.exists():
            shutil.copyfile(source_override or cached, official)
        else:
            with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
                official.write_bytes(response.read(1_048_576))
        check_source(official)
        # Normalize PEM, including its final newline, before concatenating.
        official.write_text(openssl("x509", "-in", official, "-outform", "PEM"))
        first_run = not private.exists()
        staged_key = stage / "ca.key"
        staged_root = stage / "ca.crt"
        if first_run:
            openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                    "-out", staged_key)
            os.chmod(staged_key, 0o600)
            openssl("req", "-new", "-x509", "-sha256", "-key", staged_key, "-days", "3650",
                    "-subj", "/CN=Local Restricted Websites Root CA " + secrets.token_hex(6),
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:2",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-addext", "subjectKeyIdentifier=hash", "-out", staged_root)
            signing_key = staged_key
        else:
            shutil.copyfile(root, staged_root)
            if openssl("pkey", "-in", key, "-pubout") != openssl("x509", "-in", root, "-pubkey", "-noout"):
                raise RuntimeError("Ключ private/ca.key не соответствует private/ca.crt.")
            openssl("verify", "-check_ss_sig", "-CAfile", root, root)
            signing_key = key

        days = min(1825, remaining_days(staged_root), remaining_days(official))
        if days < 1:
            raise RuntimeError("Корень скоро истекает. Требуется явная замена цепочки.")
        config = stage / "cross.cnf"
        config.write_text(constraints(domains))
        cross = stage / "cross.crt"
        openssl("x509", "-in", official, "-CA", staged_root, "-CAkey", signing_key,
                "-set_serial", "0x" + secrets.token_hex(16), "-days", str(days), "-sha256",
                "-clrext", "-extfile", config, "-out", cross)
        openssl("verify", "-no-CApath", "-no-CAstore", "-CAfile", staged_root, cross)
        if openssl("x509", "-in", cross, "-pubkey", "-noout") != openssl("x509", "-in", official, "-pubkey", "-noout"):
            raise RuntimeError("Публичный ключ cross.crt не совпадает с официальным.")
        (stage / "ca-bundle.pem").write_bytes(staged_root.read_bytes() + cross.read_bytes())
        (stage / "domains.txt").write_text("\n".join(domains) + "\n")

        backup_names = ["ca.crt", "cross.crt", "cross.cnf", "ca-bundle.pem", "domains.txt"]
        if any((base / name).exists() for name in backup_names):
            backup = base / "backups" / (dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3))
            backup.mkdir(parents=True, mode=0o700)
            for name in backup_names:
                if (base / name).exists():
                    shutil.copyfile(base / name, backup / name)

        if first_run:
            # Install the pair as one directory, so a failed first run cannot leave half a CA.
            state = stage / "private"
            state.mkdir(mode=0o700)
            shutil.copyfile(staged_key, state / "ca.key")
            os.chmod(state / "ca.key", 0o600)
            shutil.copyfile(staged_root, state / "ca.crt")
            os.chmod(state / "ca.crt", 0o600)
            os.replace(state, private)
        else:
            os.chmod(private, 0o700)
            os.chmod(key, 0o600)
        (base / "source").mkdir(exist_ok=True)
        publish(official, cached)
        for name in ["ca.crt", "cross.crt", "cross.cnf", "ca-bundle.pem", "domains.txt"]:
            publish(stage / name, base / name)

    print("Домены: " + ", ".join(domains))
    print("Создан новый постоянный корень. Импортируйте ca.crt и cross.crt в Firefox."
          if first_run else "Корень ca.crt сохранён. Замените только cross.crt в Firefox.")
    print("cross.crt импортируйте БЕЗ галочек доверия.")
    if removed_domains:
        print("Удалены из нового cross.crt: " + ", ".join(sorted(removed_domains)))
        print("Ранее выпущенные cross.crt сохраняют эти разрешения до истечения срока. "
              "Для строгого сужения доверия нужен новый корень.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--add", nargs="+", default=[], metavar="DOMAIN",
                        help="добавить домены, сохранив текущий список")
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent / "state",
                        help="рабочая папка (по умолчанию state/ рядом со скриптом)")
    parser.add_argument("--source-root", type=Path,
                        help="локальный официальный корень; отпечаток всё равно проверяется")
    parser.add_argument("--allow-wildcards", action="store_true",
                        help="разрешить *.домен в списке для сборки из CT")
    args = parser.parse_args()
    os.umask(0o077)
    base = args.output_dir.resolve()
    base.mkdir(parents=True, exist_ok=True)
    try:
        with (base / ".rebuild.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rebuild(base, args.add, args.source_root, allow_wildcards=args.allow_wildcards)
    except (OSError, ValueError, RuntimeError) as error:
        print("Ошибка: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
