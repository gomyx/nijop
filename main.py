#!/usr/bin/env python3
"""nijop: Decodes each certificate in a PEM file and reports those signed with SHA-1, MD5 or another broken hash, naming the subject CN.

Usage: python3 main.py [--json] [--quiet] [--max N] FILE [FILE ...]
Exit status: 0 nothing found, 1 findings, 2 a file could not be read.
MIT License. See LICENSE.
"""
import argparse
import json
import os
import sys

import base64
import binascii
import re

BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")
CERTS = ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")


def _blocks(text):
    """Yield (line, label, der bytes or None) for each PEM block."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = BEGIN.match(lines[i].strip())
        if not m:
            i += 1
            continue
        start, body = i + 1, []
        i += 1
        while i < len(lines) and not lines[i].strip().startswith("-----END"):
            if ":" not in lines[i]:
                body.append(lines[i].strip())
            i += 1
        try:
            der = base64.b64decode("".join(body), validate=True)
        except (binascii.Error, ValueError):
            der = None
        yield start, m.group(1), der
        i += 1


def _tlv(b, i):
    tag, size = b[i], b[i + 1]
    i += 2
    if size & 0x80:
        k = size & 0x7F
        size = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + size > len(b):
        raise ValueError("truncated DER")
    return tag, b[i:i + size], i + size


def _kids(b):
    out, i = [], 0
    while i < len(b):
        tag, val, i = _tlv(b, i)
        out.append((tag, val))
    return out


def _oid(v):
    top = min(v[0] // 40, 2)
    parts, n = [top, v[0] - 40 * top], 0
    for byte in v[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def _cert(der):
    """Return (tbs fields without version, outer signature OID, inner signature OID)."""
    cert = _kids(_kids(der)[0][1])
    tbs = _kids(cert[0][1])
    if tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    return tbs, _oid(_kids(cert[1][1])[0][1]), _oid(_kids(tbs[1][1])[0][1])


def _cn(tbs):
    for _, rdn in _kids(tbs[4][1]):
        for _, atv in _kids(rdn):
            k = _kids(atv)
            if _oid(k[0][1]) == "2.5.4.3":
                return k[1][1].decode("utf-8", "replace")
    return "no CN"

WEAK = {"1.2.840.113549.1.1.2": "MD2 with RSA", "1.2.840.113549.1.1.3": "MD4 with RSA",
        "1.2.840.113549.1.1.4": "MD5 with RSA", "1.2.840.113549.1.1.5": "SHA-1 with RSA",
        "1.3.14.3.2.29": "SHA-1 with RSA", "1.2.840.10040.4.3": "DSA with SHA-1",
        "1.2.840.10045.4.1": "ECDSA with SHA-1"}


def check(text, base="."):
    """Return (line, message) for certificates with a weak signature hash."""
    out = []
    for line, label, der in _blocks(text):
        if label not in CERTS:
            continue
        try:
            tbs, outer, inner = _cert(der)
            cn = _cn(tbs)
        except (TypeError, IndexError, ValueError):
            out.append((line, "certificate block could not be decoded"))
            continue
        if outer in WEAK:
            out.append((line, f"certificate {cn} is signed with {WEAK[outer]}"))
        if inner != outer:
            out.append((line, f"certificate {cn} names two different signature algorithms"))
    return out



def main(argv=None):
    ap = argparse.ArgumentParser(prog="nijop", description="Decodes each certificate in a PEM file and reports those signed with SHA-1, MD5 or another broken hash, naming the subject CN.")
    ap.add_argument("files", nargs="+", help="files to check ('-' reads standard input)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per finding")
    ap.add_argument("--quiet", action="store_true", help="print nothing; only set the exit status")
    ap.add_argument("--max", type=int, default=0, metavar="N", help="stop after N findings (0 = no limit)")
    args = ap.parse_args(argv)
    total = 0
    for path in args.files:
        try:
            raw = sys.stdin.buffer.read() if path == "-" else open(path, "rb").read()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            print(f"nijop: {path}: {e}", file=sys.stderr)
            return 2
        base = "." if path == "-" else os.path.dirname(path) or "."
        for line, message in sorted(check(text, base)):
            total += 1
            if not args.quiet:
                if args.json:
                    print(json.dumps({"file": path, "line": line, "message": message}))
                else:
                    print(f"{path}:{line}: {message}")
            if args.max and total >= args.max:
                return 1
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
