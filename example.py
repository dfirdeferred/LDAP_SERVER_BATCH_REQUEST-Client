#!/usr/bin/env python3
"""
Runnable demo for the AD BATCH_REQUEST client.

By default this is NON-DESTRUCTIVE: it sends a batch of two base-scoped searches and prints
the per-operation results, plus two sanity probes (empty value, minimal empty batch).

Usage:
    pip install ldap3 pycryptodome
    python example.py --dc dc01.example.com --user "EXAMPLE\\svc" --password '...' \
                      --base "DC=example,DC=com"

    # or take the password from an env var:
    python example.py --dc dc01.example.com --user "EXAMPLE\\svc" --base "DC=example,DC=com"
    #   (reads $LDAP_PASSWORD)

Only run this against a directory you are authorized to test.
"""
import argparse
import os
import sys

from ldap3 import Server, Connection, NTLM, ALL

from ad_batch import OID, build_batch, search_op, parse_batch_response


def send_batch(conn, value: bytes):
    """Send a raw BATCH_REQUEST value and return (extended_result_code, parsed_ops)."""
    conn.extended(OID, value, no_encode=True)          # no_encode: pass our raw bytes through
    rc = conn.result.get("result")                      # extended-op envelope result code
    parsed = parse_batch_response(conn.result.get("responseValue") or b"")
    return rc, parsed


def main() -> int:
    ap = argparse.ArgumentParser(description="AD BATCH_REQUEST client demo")
    ap.add_argument("--dc", required=True, help="DC hostname or IP")
    ap.add_argument("--user", required=True, help=r"bind user, e.g. DOMAIN\\user")
    ap.add_argument("--password", default=os.environ.get("LDAP_PASSWORD"),
                    help="bind password (default: $LDAP_PASSWORD)")
    ap.add_argument("--base", required=True, help="a base DN to search, e.g. DC=example,DC=com")
    args = ap.parse_args()
    if not args.password:
        ap.error("no password (pass --password or set $LDAP_PASSWORD)")

    server = Server(args.dc, get_info=ALL)
    conn = Connection(server, user=args.user, password=args.password, authentication=NTLM)
    if not conn.bind():
        print("bind failed:", conn.result, file=sys.stderr)
        return 1

    is_ext = OID in (server.info.supported_extensions_list
                     if hasattr(server.info, "supported_extensions_list") else [])
    print(f"BATCH_REQUEST ({OID}) in supportedExtension: {OID in [e[0] for e in (server.info.supported_extensions or [])]}")

    # --- sanity probe 1: empty extended value -> protocolError(2)
    rc, _ = send_batch(conn, b"")
    print(f"\n[sanity] empty value            -> extended result={rc} (expect protocolError=2)")

    # --- sanity probe 2: minimal empty batch (SEQUENCE {}) -> success(0)
    rc, ops = send_batch(conn, build_batch([]))
    print(f"[sanity] empty batch (30 00)    -> extended result={rc} (expect success=0)")

    # --- the real thing: a 2-search batch (non-destructive)
    value = build_batch([
        search_op(args.base),
        search_op(args.base),
    ])
    rc, ops = send_batch(conn, value)
    print(f"\n[batch]  two base searches      -> extended result={rc}")
    print("         per-operation results:")
    for name, code in ops:
        print(f"           {name:<16} resultCode={code}")

    print("\nNote: to test WRITE batches (modify_add_op / add_op) or cross-operation access "
          "checks, build those ops instead — but only in a lab you control. AD enforces per-op "
          "ACLs and rolls the whole batch back on the first denied op (no responseValue is "
          "returned on rollback).")
    conn.unbind()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
