# Stage 6 lab report

Lab: AD-LAB.LOCAL @ 192.168.10.38 (AD-Server-01.ad-lab.local), MIT Kerberos
client tooling on this host. Accounts: `ad-test-low` (low privilege) and
`administrator`. Password sourced from `FAULI_LAB_PASSWORD`, never logged.
Harness: `tests/lab` (LabRunner, not in the unit suite), dialect 0x0311.

Final state at HEAD: **18/20 gates** — every bind/session/enum gate green for
both accounts on both mechanisms; signed tree connects green; the two
*encrypted* tree gates still RST (open defect, evidence below).

## Gate table (all accounts, all mechanisms, all modes)

| Gate | Account | Mechanism | Mode | Observed | Verdict |
|---|---|---|---|---|---|
| LDAP GSS-API bind | administrator | Kerberos | — | `Ok method=Kerberos AuthLdap` | PASS |
| LDAP SASL bind | administrator | NTLM | — | `Ok method=NetNTLMv2` Type1 `0xA2883205`→Type2 `0xA2890205`→Type3 `0xA2880205` | PASS |
| SMB session setup | administrator | Kerberos | signed | `sessionId=0x500034000015 dialect=0x0311 signing=true` | PASS |
| SMB session setup | administrator | NTLM | signed | `sessionId=0x500030000061 signing=true` | PASS |
| LDAP enumerate users | administrator | Kerberos | — | resultCode=4 (sizeLimit), 40 entries | PASS |
| LDAP enumerate groups | administrator | Kerberos | — | resultCode=0, 40 entries | PASS |
| LDAP enumerate OUs | administrator | Kerberos | — | resultCode=0, 22 entries | PASS |
| TREE `ADMIN$` | administrator | Kerberos | **signed** | `0x00000000 treeId=1` (first variant: msgid+0/fqdn) | PASS |
| TREE `ADMIN$` | administrator | Kerberos | **encrypted** | RST (connection reset) on first transform | **FAIL — open** |
| fileShare discovery | administrator | Kerberos | — | resultCode=0, zero entries (no share objects in AD) | FINDING |
| LDAP GSS-API bind | ad-test-low | Kerberos | — | `Ok method=Kerberos` | PASS |
| LDAP SASL bind | ad-test-low | NTLM | — | `Ok method=NetNTLMv2` | PASS |
| SMB session setup | ad-test-low | Kerberos | signed | `sessionId=0x500030000071 signing=true` | PASS |
| SMB session setup | ad-test-low | NTLM | signed | `sessionId=0x500034000011 signing=true` | PASS |
| LDAP enumerate users/groups/OUs | ad-test-low | Kerberos | — | resultCode 4/0/0, nonempty | PASS |
| TREE `it` | ad-test-low | Kerberos | **signed** | `0x00000000 treeId=1` | PASS |
| TREE `it` | ad-test-low | Kerberos | **encrypted** | gcm: RST; ccm: RST (first transform) | **FAIL — open** |
| NTLM token tap LDAP | — | NTLM | — | Type2/Type3 flag DWORDs logged, bind succeeds | PASS |
| NTLM token tap SMB | — | NTLM | — | Type1 `0xE288B235` missing MUST `NEGOTIATE_OEM` + SHOULD `NEGOTIATE_TARGET_TYPE_SERVER` | FINDING |
| ccache interop (Gate 1) | both | Kerberos | — | see below — defect fixed in `2370ade` | PASS |

## Production defects the lab found, and their fixes

| # | Defect | Evidence | Fix commit |
|---|---|---|---|
| 1 | ccache v4 keyblock length read/written as 16-bit; MIT uses 32-bit — `parseCcache` failed on every real `kinit` file and `klist` failed on every Fauli-written file | two-way oracle, Gate 1 below | `2370ade` |
| 2 | 3.1.1 signing/cipher key derivation folded the SESSION_SETUP *response* (and earlier reversed the preauth fold); keys must derive from the chain through the SS *request* | byte-level KDF equality with the accepted reference + transform acceptance after fix | `a2e82a3`→`681b4f9`→`3f3dfb2`, finalized `b2802f9` |
| 3 | TREE_CONNECT body emitted a 4-byte PathLength; DC-accepted shape is PathOffset(2)@68 + PathLength(2)@70 + path@72 — the 4-byte field shifted the path 2 bytes and the DC answered ACCESS_DENIED to every tree connect | byte-diff vs DC-accepted impacket request; gate flipped ACCESS_DENIED→SUCCESS | `ffdaecc` |
| 4 | Kerberos signing/cipher KDF base used the full 32-byte AES-256 ticket session key; Windows/impacket (`smb3.py:885`) use the key **truncated to 16 bytes** (no AP-REP subkey from this DC — observed `secLen=0`) | replay of Fauli-shaped TREE_CONNECT under impacket keys rejected only while Fauli's full-base key was in play; signed gates flipped `0xC0000022`→`0x00000000 treeId=1` for both accounts | `c91a700` |
| 5 | Encrypted messages were not signed: the inner SMB2 message inside the transform carried Flags=0x00000000 and a zero signature; the DC-accepted inner carries **Flags=0x00000008 + CMAC** (sign THEN encrypt) | field diff of decrypted DC-accepted inner vs Fauli inner | `da7e520` |

Open (owner decision): **first-transform RST**. Everything measurable about
the frame matches the accepted reference (see Open defect below).

## Independent-oracle proofs

**1. MIT ccache two-way (Gate 1).** Fresh `kinit` per account produced real
MIT v4 files (`klist` reads them; independent Python grammar-walker agrees on
principal/enctype/keylen/ticket size). Pre-fix, Fauli's `parseCcache` returned
`InvalidCcacheFormat` on all three and MIT's `klist` rejected Fauli's written
file (`Bad format in credentials cache`) — a bidirectional failure pinning the
keyblock-width defect to production code, not to fixture interpretation. The
fixture set had encoded the same 16-bit deviation, so only real MIT files
could expose it. Fixed in `2370ade` with the three wire pins re-pinned.

**2. impacket replay/oracle.** Against the same DC and accounts, impacket
(completely independent stack) completes: signed TREE `it` → treeId=1,
**encrypted** TREE `it` → treeId=1. Two sharper probes used it as a key
oracle:
- Fauli's own transform, captured on the wire, decrypts with Python-derived
  keys (`KDF base == Fauli encKey: True`) to a well-formed TREE_CONNECT, and
  re-encrypting the plaintext reproduces Fauli's ciphertext+tag byte-for-byte
  — the transform is byte-perfect.
- Hand-built transforms sealed with *impacket's own* session keys: sent as
  the **first** encrypted message of a fresh session → RST; sent as the
  **second** message, immediately after impacket's own accepted connectTree →
  `0x00000000 treeId=5`. The DC's acceptance therefore depends on prior
  encrypted traffic in the session, not on the frame's bytes.

## Falsified hypotheses (tested on this DC, do not re-litigate)

- **Negotiate-context header order** — spec-order `Id|Reserved|DataLength|
  Reserved` returns STATUS_INVALID_PARAMETER from this DC; the wire truth
  (captured accepted request) is `Id|DataLength(2)|Reserved(4)` — Fauli's
  original. Reverted; documented in `Handler.fs`.
- **SESSION_SETUP body layout / "zero SecurityBufferLength never arms
  encryption keys"** — Fauli's body is byte-identical to the DC-accepted
  reference (`SecOff=88@12, Len@14, Prev@16, blob@24`); a spec-order variant
  regressed (INVALID_PARAMETER) and the accepted shape returns SUCCESS with
  SessionFlags=0x0 while the first transform still RSTs. Comment in
  `buildSessionSetupRequest` warns against re-fixing.
- **Nonce form** — alphabet nonces (impacket-style) and replay-ID <2^63
  variants: no effect; random nonces accepted by the DC in the second-slot
  probe.
- **GCM nonce shape / CCM nonce length** — CCM nonce is 11 bytes (was already
  correct after `3f3dfb2`); GCM counter-vs-random nonce: no effect.
- **TreeId=0xFFFFFFFF literal** — rejected by this DC; TreeId=0 accepted
  (`ffdaecc`).

## Gate 2 — Fiewport consumption of refactored HEAD: PASS

`Fauli.2026.8.23.nupkg` packed from HEAD into Fiewport's local feed; the only
Fiewport edit is the `PackageReference` version bump. Build: 0 errors; tests:
189/189 green. Pre-existing benign NU1605 (FSharp.Core 9.0.201→9.0.101
downgrade in Fiewport.Tests, identical with 2026.8.22). Fiewport commit
`4b9b966`.

## Open defect — first-transform RST (for the overseer)

State at HEAD (`da7e520`): signed set fully green; the first transform of any
Fauli session RSTs on both ciphers; the identical-bytes probe on an impacket
session is accepted once that session has completed one impacket-sealed
transform. Captured artifacts (workspace): first transform hex + inner dump
(`last-transform-{gcm,ccm}.bin`, `labrun43.txt`), SS response
`SUCCESS SessionFlags=0x0 blob=22`. Remaining suspects, in order: (a) a
session-state difference between Fauli's SS and impacket's that the DC uses
for key arming but the response does not reveal (e.g. per-mechanism key
choice for Kerb vs NTLM — Fauli's probe session was Kerberos, impacket's was
too, so weak); (b) transform-header field the DC checks only for the first
frame of a session (replay-id initialization); (c) preauth-hash divergence
between Fauli's SS-request-chain derivation and the DC's — would produce
exactly "keys wrong until first accepted frame re-syncs". Each is a
one-probe experiment with the harness already in place.
