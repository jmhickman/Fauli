# Stage 6 lab report

Lab: AD-LAB.LOCAL @ 192.168.10.38 (AD-Server-01.ad-lab.local), MIT Kerberos
client tooling on this host. Accounts: `ad-test-low` (low privilege) and
`administrator`. Password sourced from `FAULI_LAB_PASSWORD`, never logged.

## Gate 1 — ccache interop with genuine MIT-written v4 files: FINDING

Fresh `kinit` per account into separate ccaches
(`/tmp/lab-low.ccache`, `/tmp/lab-admin.ccache`), plus the overseer's
original `/tmp/krb5cc_0`. All three are real MIT `kinit` outputs
(`klist` reads them).

Ground truth per file (MIT `klist -e`, cross-checked by an independent
Python walker that traverses each file to EOF using the published MIT
grammar):

| file | principal | sname | enctype | key | ticket |
|---|---|---|---|---|---|
| lab-low | ad-test-low@AD-LAB.LOCAL | krbtgt/AD-LAB.LOCAL@AD-LAB.LOCAL | 18 (aes256-cts-hmac-sha1-96) | 32 B | 1222 B |
| lab-admin | administrator@AD-LAB.LOCAL | krbtgt/AD-LAB.LOCAL@AD-LAB.LOCAL | 18 | 32 B | 1256 B |
| krb5cc_0 | administrator@AD-LAB.LOCAL | krbtgt/AD-LAB.LOCAL@AD-LAB.LOCAL | 18 | 32 B | 1256 B |

(`enctype list`: exactly one enctype per credential — MIT v4 stores one
keyblock, no repetition; the 1a5fd54 single-enctype reading is confirmed
correct by the walk.)

Observed via Fauli `parseCcache`: **`InvalidCcacheFormat` on all three
files.** Expected: successful parse with the fields above.

### Root cause

MIT's published grammar (`keyblock ::= enctype (16 bits) data`,
`data ::= length (32 bits) value`) gives the key data a **32-bit** length.
Fauli's reader (`ccacheReadKeyBlockV4`) and writer
(`writeSessionKeyBlock`) both use **16-bit** key lengths. On a real file
the reader consumes 2 bytes too few at the keyblock, desyncs every
subsequent field, the credential scan aborts with no credentials found,
and `parseCcache` returns `InvalidCcacheFormat`.

Blast radius is bidirectional: `klist FILE:/tmp/fauli-written.ccache`
(Fauli `writeCcache` output) fails with `Bad format in credentials
cache`. MIT tools cannot read what Fauli writes either.

Why the suite missed it: the v4 golden fixture keyblock is
`0012 0020 5555…` — a 16-bit length, i.e. the fixture encodes the same
16/32-bit deviation as the reader. The MIT-derived fixtures were built
from the grammar doc but with the wrong field width, so reader, writer
and fixtures are mutually consistent and only real MIT files expose it.
This is exactly the fixture-circularity risk the interop gate existed to
catch.

Secondary observation: real `kinit` files carry a
`X-CACHECONF:/krb5_ccache_conf_data/pa_type/…` config credential before
the TGT (179-byte record, zero-length keyblock, 1-byte ticket). The
reader's config-skip path anticipates that shape and was never reached
because the desync happens first; it will need re-verification after any
keyblock-width fix.

No production edits made (Stage 6 rule). Fix belongs to a follow-up: one
constant-width change in reader + writer, plus fixture keyblock repair —
three wire pins assert the 16-bit shape and will need re-pinning to
32-bit-correct values.

## Gate 2 — Fiewport consumption of refactored HEAD: PASS

`Fauli.2026.8.23.nupkg` packed from HEAD into Fiewport's local feed; the
only Fiewport edit is the `PackageReference` version bump. Build: 0
errors; tests: 189/189 green. Pre-existing benign NU1605 (FSharp.Core
9.0.201→9.0.101 downgrade in Fiewport.Tests, identical with 2026.8.22).
Fiewport commit `4b9b966`.

## Gates 3/4 — LabRunner on the live DC: 16/20

Harness: `tests/lab` (not in the unit suite), internal handlers driven
via the `Fauli.Tests` InternalsVisibleTo identity. All bind/session
gates pass for both accounts: LDAP GSS-API bind (Kerberos), LDAP
SASL-NTLM bind, SMB session setup Kerberos+signing and NTLM+signing
(dialect 0x0311, SigningKey present, nonzero SessionId), LDAP
enumeration of users (sizeLimit=4 with entries — server administrative
limit), groups and OUs.

Wire findings for the owner:

1. **NTLM Type1 flags** — probe message `0xE2888235` at MS-NLMP 2.2.1.1
   offset 12: missing MUST bit `NEGOTIATE_OEM` (0x2) and SHOULD bit
   `NEGOTIATE_TARGET_TYPE_SERVER` (0x20000). Servers accepted it.
   Per-transport values differ (owner stance data, one run):
   | transport | Type1 (sent) | Type2 (received) | Type3 (sent) |
   |---|---|---|---|
   | LDAP | 0xA2883205 | 0x5E49E5EA | **0x00000000** |
   | SMB  | 0xE288B235 | 0x645DCADD | **0x00100010** |
   Type3 carries almost no flags on either transport (LDAP literally
   zero); MS-NLMP 2.2.1.3 says the Type3 flags "can be different" but
   session-security bits normally mirror the negotiated set. Both binds
   succeed regardless.

2. **SMB3 encryption rejected by the DC** — signed plain TREE_CONNECT to
   ADMIN$/IPC$/shares returns `STATUS_ACCESS_DENIED` (MS-SMB2 3.3.5.8:
   session encryption required); unsigned returns connection RST (signing
   enforced, and Fauli's signatures are accepted). Fauli's own
   `encryptSmbMessage` transform on an encrypt-required session is
   **RST by the server** — i.e. Windows rejects Fauli's SMB3 transport
   encryption framing. Consequence: no tree connect is possible today on
   this DC through Fauli-produced traffic. Harness-side PDU correctness
   was established first (PathOffset 72, status at 8, monotonic ids).

3. **fileShare discovery** — `objectClass=fileShare` search succeeds
   (resultCode=0) with zero entries: this AD registers no share objects,
   so the low account's share name is not discoverable via LDAP; the
   share-read gate additionally blocks on finding 2.

Harness bugs found and fixed during iteration (probe offset, zero-length
BER INTEGER, message-id reuse, wrong header offsets, referral handling)
are listed in commit `0fbaecd`.
