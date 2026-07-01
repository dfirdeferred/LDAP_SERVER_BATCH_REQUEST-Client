# AD BATCH_REQUEST client

A small, dependency-free Python client for the **Active Directory `BATCH_REQUEST` extended
operation** — `LDAP_SERVER_BATCH_REQUEST_OID = 1.2.840.113556.1.4.2212`. It hand-builds the BER
wire format (no LDAP library implements this operation) so you can run **multiple LDAP operations
sequentially and atomically** in a single request, and decodes the per-operation response.

As far as we can tell, this is the first public working implementation of the operation.

## What `BATCH_REQUEST` is

`BATCH_REQUEST` is an AD **extended operation** — it is advertised in the rootDSE
`supportedExtension` list, **not** `supportedControl` (a common point of confusion; it is *not* a
request control). Per **MS-ADTS 3.1.1.3.4.2.5**, its request value is:

```
BatchRequestValue ::= SEQUENCE OF OCTET STRING   -- each OCTET STRING wraps one RFC 4511 LDAPMessage
```

The DC runs the inner operations **sequentially and atomically**: it stops and **rolls back the
whole batch on the first non-success** result. This is Active Directory's atomic-transaction
mechanism (AD does not implement RFC 5805 transactions; `BATCH_REQUEST` is the equivalent).

## Install

The `ad_batch` module itself has **no dependencies** (it only builds and parses `bytes`). To
actually send a batch you need an LDAP library — the example uses [`ldap3`], and `pycryptodome`
supplies MD4 for NTLM binds on modern OpenSSL:

```bash
pip install ldap3 pycryptodome
```

## Quick start

```python
from ldap3 import Server, Connection, NTLM
from ad_batch import OID, build_batch, search_op, parse_batch_response

conn = Connection(Server("dc01.example.com"), user=r"EXAMPLE\svc",
                  password="...", authentication=NTLM)
conn.bind()

# A batch of two base-scoped searches (non-destructive):
value = build_batch([
    search_op("DC=example,DC=com"),
    search_op("CN=Users,DC=example,DC=com"),
])

conn.extended(OID, value, no_encode=True)              # no_encode: pass our raw BER through
print(parse_batch_response(conn.result.get("responseValue") or b""))
# -> [('searchResEntry', None), ('searchResDone', 0), ('searchResEntry', None), ('searchResDone', 0)]
```

Or run the included demo (non-destructive by default):

```bash
python example.py --dc dc01.example.com --user 'EXAMPLE\svc' --password '...' \
                  --base 'DC=example,DC=com'
```

## Building a multi-operation batch

The point of a batch is running several operations **atomically** — they all commit, or none do.
Mix any of the inner ops (`search_op`, `modify_add_op`, `add_op`) and `build_batch` them in order:

```python
from ad_batch import OID, build_batch, search_op, modify_add_op, add_op, parse_batch_response

target = "CN=svc-test,OU=Lab,DC=example,DC=com"
value = build_batch([
    add_op(target, [("objectClass", ["user"]),
                    ("sAMAccountName", ["svc-test"]),
                    ("userAccountControl", ["514"])]),        # 1) create a disabled user
    modify_add_op(target, "description", "made via BATCH_REQUEST"),  # 2) set an attribute
    search_op(target),                                        # 3) confirm it exists
])

conn.extended(OID, value, no_encode=True)
for name, code in parse_batch_response(conn.result.get("responseValue") or b""):
    print(name, code)
# addResponse 0
# modifyResponse 0
# searchResEntry None
# searchResDone 0
```

If any op is denied or fails, the DC rolls the **entire** batch back (see below). Only run write
batches against a directory you own and are authorized to test.

## Interpreting the response

`parse_batch_response(value)` returns a list of `(operationName, resultCode)` in operation order:

- **`resultCode == 0`** → that inner op succeeded. A non-zero code is the standard LDAP result code
  — e.g. `50` insufficientAccessRights, `68` entryAlreadyExists, `19` constraintViolation.
- **`searchResEntry` rows** have `resultCode == None` (they carry returned data, not a result); the
  matching **`searchResDone`** row carries that search's result code.
- **An empty list `[]`** means the batch was **rolled back** — AD returns no `responseValue` when any
  inner op fails, so nothing in the batch took effect. The extended-op *envelope*
  (`conn.result["result"]`) may still read `success`, so don't trust it alone: inspect the parsed
  inner results and the actual directory state.

## API

| Function | Purpose |
|---|---|
| `OID` | the extended-operation OID string (`1.2.840.113556.1.4.2212`) |
| `search_op(base, present_attr="objectClass")` | build a base-scoped SearchRequest LDAPMessage (`(attr=*)` filter) |
| `modify_add_op(dn, attr, value)` | build a ModifyRequest that adds one attribute value **(writes)** |
| `add_op(dn, [(attr, [values]), ...])` | build an AddRequest **(writes)** |
| `build_batch([op, ...])` | wrap inner LDAPMessages into the `SEQUENCE OF OCTET STRING` request value |
| `parse_batch_response(value)` | decode the response into `[(opName, resultCode), ...]` |
| `tlv(tag, content)`, `ldap_message(msgid, op)` | low-level BER helpers if you want to build other inner ops |

`parse_batch_response` returns `[]` for an empty or **rolled-back** batch — AD returns no
`responseValue` when the batch is rolled back.

## Behavior notes (validated against Windows Server 2022)

- **Empty extended value** → `protocolError` (2).
- **Minimal empty batch** (`SEQUENCE {}` = bytes `30 00`) → `success` (0).
- **Per-operation ACLs are enforced under the bound identity.** If any inner op is denied, the
  batch rolls back and no side effects persist; a denied-first op short-circuits the rest.
- The extended-op **envelope** returns `success` even when an inner op was denied (per MS-ADTS) —
  inspect the parsed inner results / the ground-truth directory state, not just the envelope.

## Why this exists (security-research context)

This client was built to answer a specific question: **can you smuggle a *denied* operation past
an *allowed* one inside a single atomic batch, or obtain inconsistent per-operation access
checks?** (e.g. `ADD(allowed)` + `modify → Domain Admins(denied)` in one batch). The tested
answer was a clean **negative** — AD enforces per-op ACLs, rolls the batch back atomically, and
short-circuits — so there is no cross-operation bypass or escalation. The reusable client is the
lasting artifact.

## Safety

`search_op` is read-only. `modify_add_op` and `add_op` **write to the directory**. Only run write
batches against a directory you own and are authorized to test. This is research/testing tooling.

## License

MIT — see [LICENSE](LICENSE) (fill in your name/year).
