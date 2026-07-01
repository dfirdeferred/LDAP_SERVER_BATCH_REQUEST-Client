"""
Hand-built BER encoder/decoder for the Active Directory BATCH_REQUEST extended operation
(LDAP_SERVER_BATCH_REQUEST_OID = 1.2.840.113556.1.4.2212).

BATCH_REQUEST is an AD *extended operation* (advertised in rootDSE `supportedExtension`,
NOT `supportedControl`). Per MS-ADTS 3.1.1.3.4.2.5 its request value is a
`SEQUENCE OF OCTET STRING`, where each octet string wraps a complete RFC 4511 LDAPMessage.
The inner operations run **sequentially and atomically** on the DC — the batch rolls back
on the first non-success result.

No mainstream LDAP library implements this operation, so this module builds the wire format
by hand. It has **no dependencies** for building/parsing; you only need an LDAP library
(e.g. ldap3) to actually send the bytes:

    from ldap3 import Connection
    from ad_batch import OID, build_batch, search_op, parse_batch_response

    value = build_batch([search_op("DC=example,DC=com"),
                         search_op("CN=Users,DC=example,DC=com")])
    resp = conn.extended(OID, value, no_encode=True)          # ldap3: send raw value
    print(parse_batch_response(conn.result.get("responseValue") or b""))

See README.md for background, examples, and the security-research context.
"""
from __future__ import annotations

OID = "1.2.840.113556.1.4.2212"  # LDAP_SERVER_BATCH_REQUEST_OID

__all__ = [
    "OID", "tlv", "ldap_message", "search_op", "modify_add_op", "add_op",
    "build_batch", "parse_batch_response",
]


# --------------------------------------------------------------------- BER helpers

def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = []
    while n:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(b)]) + bytes(b)


def tlv(tag: int, content: bytes) -> bytes:
    """Tag-Length-Value: one BER element."""
    return bytes([tag]) + _length(len(content)) + content


def _int(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    b = []
    while n:
        b.insert(0, n & 0xFF)
        n >>= 8
    if b[0] & 0x80:
        b.insert(0, 0)
    return bytes(b)


# --------------------------------------------------------------------- inner ops

def ldap_message(msgid: int, protocol_op: bytes) -> bytes:
    """Wrap a protocolOp in an LDAPMessage SEQUENCE { messageID, protocolOp }."""
    return tlv(0x30, tlv(0x02, _int(msgid)) + protocol_op)


def search_op(base: str, present_attr: str = "objectClass") -> bytes:
    """SearchRequest [APPLICATION 3]: base scope, presence filter `(attr=*)`, no attrs returned."""
    body = (tlv(0x04, base.encode())            # baseObject
            + tlv(0x0A, b"\x00")                # scope: base(0)
            + tlv(0x0A, b"\x00")                # derefAliases: never(0)
            + tlv(0x02, b"\x00")                # sizeLimit 0
            + tlv(0x02, b"\x00")                # timeLimit 0
            + tlv(0x01, b"\x00")                # typesOnly FALSE
            + tlv(0x87, present_attr.encode())  # filter: present [7]
            + tlv(0x30, b""))                   # attributes {}
    return tlv(0x63, body)


def modify_add_op(dn: str, attr: str, value: str) -> bytes:
    """ModifyRequest [APPLICATION 6] adding one value to one attribute. (Writes — lab use.)"""
    partial = tlv(0x30, tlv(0x04, attr.encode()) + tlv(0x31, tlv(0x04, value.encode())))
    change = tlv(0x30, tlv(0x0A, b"\x00") + partial)   # operation: add(0)
    body = tlv(0x04, dn.encode()) + tlv(0x30, change)
    return tlv(0x66, body)


def add_op(dn: str, attributes: "list[tuple[str, list[str]]]") -> bytes:
    """AddRequest [APPLICATION 8]. `attributes` = [(attrName, [values]), ...]. (Writes — lab use.)"""
    attr_list = b""
    for t, vals in attributes:
        valset = b"".join(tlv(0x04, v.encode()) for v in vals)
        attr_list += tlv(0x30, tlv(0x04, t.encode()) + tlv(0x31, valset))
    body = tlv(0x04, dn.encode()) + tlv(0x30, attr_list)
    return tlv(0x68, body)


# --------------------------------------------------------------------- batch envelope

def build_batch(ops: "list[bytes]") -> bytes:
    """Wrap each inner LDAPMessage (from *_op) in an OCTET STRING and SEQUENCE them.

    The result is the BatchRequestValue to pass as the extended request value.
    """
    return tlv(0x30, b"".join(tlv(0x04, op) for op in ops))


# --------------------------------------------------------------------- response parsing

# Response protocol-op tag -> name (RFC 4511 APPLICATION tags).
_RESP_TAGS = {0x64: "searchResEntry", 0x65: "searchResDone", 0x67: "modifyResponse",
              0x69: "addResponse", 0x6B: "delResponse", 0x6F: "compareResponse",
              0x78: "extendedResp"}


def _read_tlv(b: bytes, i: int):
    tag = b[i]; i += 1
    ln = b[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big"); i += n
    return tag, b[i:i + ln], i + ln


def parse_batch_response(value: bytes):
    """Decode BatchRequestResponseValue (SEQUENCE OF LDAPMessage) -> [(opname, resultCode)].

    `resultCode` is the LDAP result-code integer (0 = success) or None for entry rows.
    Returns [] for an empty/rolled-back batch (the DC returns no responseValue on rollback).
    """
    out = []
    if not value:
        return out
    try:
        _, content, _ = _read_tlv(value, 0)          # outer SEQUENCE
        i = 0
        while i < len(content):
            _, mcontent, i = _read_tlv(content, i)    # LDAPMessage
            j = 0
            _, _, j = _read_tlv(mcontent, j)          # messageID
            ptag, pcontent, _ = _read_tlv(mcontent, j)  # protocolOp
            code = None
            if pcontent and pcontent[0] == 0x0A:      # LDAPResult -> resultCode ENUM
                _, rc, _ = _read_tlv(pcontent, 0)
                code = int.from_bytes(rc, "big")
            out.append((_RESP_TAGS.get(ptag, hex(ptag)), code))
    except Exception:  # noqa: BLE001  (best-effort decoder)
        pass
    return out
