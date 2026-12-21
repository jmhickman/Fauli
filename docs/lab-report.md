# Stage 6 lab report

Lab: AD-LAB.LOCAL @ 192.168.10.38 (AD-Server-01.ad-lab.local), MIT Kerberos
client tooling on this host. Accounts: `ad-test-low` (low privilege) and
`administrator`. Password sourced from `FAULI_LAB_PASSWORD`, never logged.
Harness: `tests/lab` (LabRunner, not in the unit suite), dialect 0x0311.

Final state at HEAD: **19/20 gates**. Every bind/session/enum gate is green
for both accounts on both mechanisms, and **all encrypted tree connects
now return `0x00000000`** (ADMIN$ as administrator; `it` as ad-test-low on
both AES-128-CCM negotiation paths). The root cause of the first-transform
RST was found and fixed (`f839f9f`, cipher-advertisement inconsistency —
see Resolved below). The single remaining FINDING, `LDAP fileShare
discovery`, is environmental: the DC returns resultCode=0 with zero DFS
roots configured; the owner supplied the share name directly.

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
| TREE `ADMIN$` | administrator | Kerberos | **signed** | `0x00000000 treeId=1` (first variant: msgid+0/fqdn; predicted ACCESS_DENIED flip after the SecurityMode change did NOT materialize — the signed ladder runs on the un-armed 0x01 session, unchanged) | PASS |
| TREE `ADMIN$` | administrator | Kerberos | **encrypted** | `0x00000000 treeId=1` (armed session, CCM after `f839f9f`) | PASS |
| fileShare discovery | administrator | Kerberos | — | resultCode=0, zero entries (no share objects in AD) | FINDING |
| LDAP GSS-API bind | ad-test-low | Kerberos | — | `Ok method=Kerberos` | PASS |
| LDAP SASL bind | ad-test-low | NTLM | — | `Ok method=NetNTLMv2` | PASS |
| SMB session setup | ad-test-low | Kerberos | signed | `sessionId=0x500030000071 signing=true` | PASS |
| SMB session setup | ad-test-low | NTLM | signed | `sessionId=0x500034000011 signing=true` | PASS |
| LDAP enumerate users/groups/OUs | ad-test-low | Kerberos | — | resultCode 4/0/0, nonempty | PASS |
| TREE `it` | ad-test-low | Kerberos | **signed** | `0x00000000 treeId=1` | PASS |
| TREE `it` | ad-test-low | Kerberos | **encrypted** | `0x00000000 treeId=1` negotiated path and `0x00000000 treeId=1` CCM override (after `f839f9f` + probe decrypt-key fix) | PASS |
| NTLM token tap LDAP | — | NTLM | — | Type2/Type3 flag DWORDs logged, bind succeeds | PASS |
| NTLM token tap SMB | — | NTLM | — | Type1 `0xE28C8237` — `NEGOTIATE_OEM` + `NEGOTIATE_TARGET_TYPE_SERVER` now set (`d0aa32f`); gate flipped FINDING → PASS | PASS |
| ccache interop (Gate 1) | both | Kerberos | — | see below — defect fixed in `2370ade` | PASS |

## Production defects the lab found, and their fixes

| # | Defect | Evidence | Fix commit |
|---|---|---|---|
| 1 | ccache v4 keyblock length read/written as 16-bit; MIT uses 32-bit — `parseCcache` failed on every real `kinit` file and `klist` failed on every Fauli-written file | two-way oracle, Gate 1 below | `2370ade` |
| 2 | 3.1.1 signing/cipher key derivation folded the SESSION_SETUP *response* (and earlier reversed the preauth fold); keys must derive from the chain through the SS *request* | byte-level KDF equality with the accepted reference + transform acceptance after fix | `a2e82a3`→`681b4f9`→`3f3dfb2`, finalized `b2802f9` |
| 3 | TREE_CONNECT body emitted a 4-byte PathLength; DC-accepted shape is PathOffset(2)@68 + PathLength(2)@70 + path@72 — the 4-byte field shifted the path 2 bytes and the DC answered ACCESS_DENIED to every tree connect | byte-diff vs DC-accepted impacket request; gate flipped ACCESS_DENIED→SUCCESS | `ffdaecc` |
| 4 | Kerberos signing/cipher KDF base used the full 32-byte AES-256 ticket session key; Windows/impacket (`smb3.py:885`) use the key **truncated to 16 bytes** (no AP-REP subkey from this DC — observed `secLen=0`) | replay of Fauli-shaped TREE_CONNECT under impacket keys rejected only while Fauli's full-base key was in play; signed gates flipped `0xC0000022`→`0x00000000 treeId=1` for both accounts | `c91a700` |
| 5 | Encrypted messages were not signed: the inner SMB2 message inside the transform carried Flags=0x00000000 and a zero signature; the DC-accepted inner carries **Flags=0x00000008 + CMAC** (sign THEN encrypt) | field diff of decrypted DC-accepted inner vs Fauli inner | `da7e520` |
| 6 | No API surface to request session-encryption arming (SS SecurityMode hardcoded 0x01) | parameterized; wire-tested neutral on this DC (see falsified list) — kept as the spec-correct request path | `1ff550a` |
| 7 | **Cipher-advertisement inconsistency**: Fauli advertised ENCRYPTION_CAPABILITIES [GCM,CCM] and client-side-preferred GCM, sealing CipherId=2 frames while the DC armed the session for CCM — the cipher the accepted reference client advertises (`CipherCount=1 ids=[1]`, cipher-audit.py). First frame undecryptable server-side → RST; our own Python decrypted the capture because we held the same wrong-suite keys the server never had | advertisement-vs-declare byte dump both sides (`IMPADV ids=[1]` vs Fauli `[2,1]`; transform `CipherId@42=2`) → encrypted gates flipped RST → `0x00000000 treeId=1` | `f839f9f` |
| 8 | NTLM Type1 missing `NEGOTIATE_OEM` + `NEGOTIATE_TARGET_TYPE_SERVER`; three NegotiateFlags constants shifted one slot from MS-NLMP 2.2.2.5 (`NON_NT_SESSION_KEY=*** `TARGET_TYPE_DOMAIN=0x20000`, `TARGET_TYPE_SERVER=0x00040000`) | lab gate "NTLM Type1 flags DWORD" flipped FINDING → PASS; suite pins updated | `d0aa32f` |

Resolved (this session): **first-transform RST** — cipher-advertisement
inconsistency, fixed in `f839f9f` (defect 7 above).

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

- **Client-side GCM preference in cipher selection** — falsified: the DC
  arms CCM (what the accepted reference client advertises, `ids=[1]`);
  re-preferencing GCM made Fauli declare a cipher the server did not arm
  and was the actual first-transform RST cause (`f839f9f`). The earlier
  "prefer GCM" ruling was superseded by the advertisement audit.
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
- **SESSION_SETUP SecurityMode arming (0x03 = SIGNING|ENCRYPT_DATA)** —
  tested on the wire 2026-12-21 (`1ff550a`): the DC returns SUCCESS with
  **SessionFlags=0x0 (no echo)** — Windows sets ENCRYPT_DATA only when it
  *requires* encryption (MS-SMB2 2.2.5.1) — and the first transform still
  RSTs. Decisively: the DC-accepted reference client **never sends
  ENCRYPT_DATA** (its SS code sets SecurityMode 0x01/0x02 signing-only) and
  its transforms are accepted with SessionFlags=0x0. SecurityMode is not
  the discriminator on this DC; the parameter is kept (spec-correct,
  default path byte-identical).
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

## The first-transform RST — hunt trail and resolution

### Key equality adjudicated EQUAL (overseer step 1, `5843558`)

- **KDF cross-check on fixed inputs (base = 00..0F, context = 64 zero
  bytes): byte-identical across implementations.**
  signing `2FAB293C2407AEE00540E02B1C496633`,
  enc `2F792EA11306D36224F28512E7203C1A`,
  dec `8771E17377878E77B6D5D005055DA91B` — Fauli `KDFX` == impacket
  `IMPKDFX` (labrun48.txt vs keydump-impacket.py output). Labels,
  contexts, counter-mode and lengths all agree.
- **Source audit complete**: the reference client uses the AP-REP
  subkey *only when one is present* (smb3.py:882 `apSessionKey`); this
  DC sends secLen=0, so it falls back to the 16-byte ticket session key
  — the same base Fauli uses since `c91a700`. The subkey-vs-ticket-key
  divergence cannot occur against this DC.
- Live session-key hex cannot match across runs by construction (KDC
  mints a fresh TGS session key per login; NTLM exports a random key);
  dumps for the record: `KEYDUMP admin-kerb/low-kerb/low-ntlm` lines.

### Replay-window probes (overseer step 2, `5843558`)

- P-B double-send: flaky — accepted in labrun49/51 (transform response
  returned), RST in labrun50/53; pipelined first-frame pairs are
  timing-sensitive on this DC and no longer central.
- P-C UNSIGNED inner: accepted once the cipher was consistent —
  inner-CMAC was never the trigger.
- P-D: at msgId `NextMessageId+1` the first message of an armed session
  was RST; at the exact next id (`NextMessageId`) it is accepted —
  **this DC enforces strict MessageID continuity on the first frame of
  a session** (gaps tolerated later on un-armed sessions). Earlier
  "plaintext-on-armed RST" observation retracted: it was the msgId gap,
  not encryption enforcement.

### Resolution (family one hit)

The discriminator was the **cipher suite**, not keys, frame, arming,
SecurityMode or sequencing: the accepted reference client advertises
`ENCRYPTION_CAPABILITIES CipherCount=1 ids=[1]` (CCM) and the DC arms
CCM; Fauli advertised `[2,1]` with a client-side GCM preference and
sealed `CipherId=2` frames the CCM-armed server could not decrypt —
RST on the first frame, while our own Python decrypted the capture
because we derived the same GCM keys the server never held (the exact
X1-paradox shape: correct-looking bytes, wrong suite from the server's
point of view). Fix `f839f9f`: advertise CCM only, take the server's
first-listed cipher per MS-SMB2, corrected `sessionFlagEncryptData` to
0x0001. All encrypted gates flipped `RST → 0x00000000 treeId=1`.

X1/X2 in hindsight: the hand-seal's suite/counter state was copied from
a session whose negotiate had selected CCM, but its first-frame position
made any suite/continuity mismatch fatal only for the first frame —
consistent with the owner's "stale counter" hypothesis being the same
continuity effect P-D isolated; with the cipher and msgId continuity
fixed, Fauli's own first frames are accepted and the X-family anomaly
no longer reproduces.

## Stage 6 close-out

### Final tally

**19 PASS / 1 FINDING / 0 FAIL.** The FINDING is `LDAP fileShare
discovery` — environmental (resultCode=0, zero DFS roots configured in
the lab AD; the owner supplied the share name directly). No protocol
gate fails. Unit suite **326/326** at HEAD.

### Downstream gate (Fiewport)

Fauli **2026.8.24** packed locally (contains the wire-visible era:
`f839f9f` cipher advertisement + selection, `d0aa32f` Type1 flags and
corrected MS-NLMP constants, `1ff550a` `requestSessionEncryption` API).
Fiewport dependency updated 2026.8.23 → 2026.8.24, **zero code edits**,
restore resolves `Fauli/2026.8.24`, full suite **189/189 PASS**.

### Production defects found by the lab, with fix commits

Seven defects plus one API gap: `b2802f9` (key-derivation point),
`2370ade` (ccache interop), `b2802f9`/`ffdaecc` (TREE_CONNECT PathLength
wire shape), `c91a700` (Kerberos 16-byte KDF base), `da7e520`
(sign-inner-before-transform), `f839f9f` (**cipher advertisement/seal
mismatch — the first-transform RST root cause**), `d0aa32f` (NTLM Type1
flags + three shifted MS-NLMP constants); plus `1ff550a`
(`requestSessionEncryption` arming API, wire-neutral on this DC).

### Oracle proofs (independent verification, both held)

1. **Replay oracle**: Fauli-shaped TREE_CONNECT replayed under the
   reference client's keys is rejected only while Fauli's own key base
   was in play — flipping the base flipped `0xC0000022 → 0x00000000`.
2. **Decrypt oracle**: Fauli's captured transform decrypts with
   independently derived Python keys and re-encrypts byte-identically —
   the frame was never the defect; the suite the server armed was.

### Known limitations — deliberate

- **AES-256 suites are unreachable end-to-end.** The enum maps ids
  3/4, the 3.1.1 KDF derives 32-byte keys, and the GCM seal round-trips
  with them (pinned by `1bce084`), but the negotiate context advertises
  ids 2/1 only, so a server can never select 256. Documented gap, not
  faked: Samba 4.24.10 removed all cipher-restriction loadparm knobs
  (`testparm --parameters` lists none), so a 256-only oracle could not
  be built to prove what cannot be negotiated anyway.
- **CCM is proven against the DC; GCM against Samba 4.24 and Mitsuki.**
  Fauli advertises AES-128-GCM-then-CCM (owner ruling, `2c19901`); each
  server's first-listed pick wins. This DC picks CCM (19/19 DC gates
  byte-identical before/after the restore); the Samba oracle and
  Mitsuki both picked GCM and the full encrypted read path is green
  there.
- `P-B` pipelined double-send of first frames is timing-flaky on this
  DC (accepted in two runs, RST in two); single frames are deterministic.

### Owner decisions — RULINGS (2026-12-21, supersedes the recommendations below)

1. **`buildApReqMutual` — KEEP.** Owner plumbed it deliberately for
   eventual mutual-auth consumers. Annotated in-code (`8cf7e1b`):
   mutual-auth AP-REP verification path, intentionally unwired until a
   consumer requests mutual authentication; the AP-REQ itself is wired
   and exercised by every Kerberos bind; this DC observed sending no
   AP-REP (secLen=0). Dead-code reviews must not re-propose deletion.
2. **`getTgtWithEtype` — DELETE.** Approved and executed (`d1b84f0`):
   function removed, no unit test existed, doc mentions updated in
   `docs/deadcode-report.md` (A3).
3. **Type3 intersection vs passthrough — PENDING.** Owner rules after
   receiving the overseer explanation; nothing changed in `src/Ntlm`.
   The lab carries an informational gate reporting the pending state
   (`5f6c8e4`), which is why it appears as a FINDING in the tally.

*Original recommendations, kept for the record: 1 delete, 2 delete,
3 unify on intersection.*

## Stage 7 — non-DC endpoints, the framing defect, and the discriminator matrix

Stage 6 closed with a CCM-only advertisement; the owner overruled it
(GCM-only servers are a real failure surface for Fiewport). Stage 7
restored the advertisement, stood up two non-Windows endpoints, and
found the defect that the DC's leniency had hidden.

### Endpoints

| Endpoint | What it is | Negotiated cipher |
|---|---|---|
| `192.168.10.38` AD-Server-01 | the lab DC | AES-128-CCM (first-listed from `[GCM,CCM]`) |
| `127.0.0.2` Samba 4.24.10 | scratch-rooted standalone, NTLM local user, `smb encrypt = required` share, GCM-first policy | AES-128-GCM |
| `192.168.10.5` Mitsuki | Samba-derived NAS, NTLM local user, dialect 3.11, signing enforced | AES-128-GCM |

### The NTLM-vs-encryption discriminator matrix (owner-ordered, 2026-12-21)

| Experiment | Result | What it settled |
|---|---|---|
| Signed-only NTLM vs Samba | PASS (session, signing, tree; plaintext IO denied by share policy, not crypto) | NTLM key path is good against Samba; transforms were the only suspect |
| Mitsuki encrypted vs Samba encrypted, pre-fix | Mitsuki tree ACCEPTED, Samba closed the connection | owner's branch (a): NTLM cipher keys fine, fault isolated to GCM framing |
| Relay byte-diff, Samba's own accepted GCM transform | Samba writes FLAGS=1 at offset 42 (`smb2_constants.h SMB2_TF_FLAGS`, `smb2_signing.c`) | framing root cause, see defect 9 |

### Defect 9 — transform header offset 42 is FLAGS, not a CipherId (`b90f65c`)

Every frame the DC ever accepted was AES-128-CCM, whose cipher id (1)
numerically equals `SMB2_TF_FLAGS_ENCRYPTED` (1); the "CipherId at 42"
reading was indistinguishable from the flag reading on CCM-only
evidence. Samba requires the flag and closes on any frame carrying 2
there. Fix: always write 1. Status flips: Samba first transform
connection-close -> `0x00000000`; DC frames byte-identical (CCM carries
1 under both readings); suite green. The GCM seal, KDF labels and
12-byte nonce are now positively proven against a server that chose
GCM (`labrun70`: encrypted tree, encrypted CREATE+QUERY+CLOSE,
`entries=3`).

### CREATE-body finding — Windows-only leniency (standing Fiewport note)

Samba (both 4.24.10 and the Mitsuki derivative) rejects a 56-byte SMB2
CREATE body with `STATUS_INVALID_PARAMETER` at generic dispatch: the
minimum in-body size is StructureSize (57). Windows accepts 56.
Relay byte-diff of smbclient's accepted CREATE against the same oracle
showed the accepted shape: 57-byte body (56 fixed + 1 pad),
`NameOffset=120`, `NameLength=0`, `Impersonation=2`. Harness now sends
that shape (`3e59f3b`). **Any Fauli production change that hand-builds
CREATE must pad the body to StructureSize or Samba-derived NAS devices
(Downstream: Fiewport's entire device pool) will reject it.** Related
Samba-only strictness catalogued the same day: no tree-relative
all-FF-FID QUERY_DIRECTORY (use CREATE+QUERY+CLOSE).

### Mitsuki wire truth

The owner's data point said Mitsuki's negotiate context advertises CCM
only. On the wire (three runs) Mitsuki's response lists GCM first and
Fauli negotiates AES-128-GCM. Owner accepted the wire truth
(2026-12-21); the gate expectation now reads AES-128-GCM and the bind
gate is a PASS observation (`5f6c8e4`). Everything else matched the
owner's data exactly: dialect 3.11, signing enforced, 42 entries in
`\data` (signed AND encrypted reads, `outLen=3928`).

### Stage 7 tally — FINAL

28 gates: **26 PASS, 2 FINDING, 0 FAIL** (`labrun71`). FINDINGS, both
known-intentional: the environmental LDAP fileShare discovery from
Stage 6, and the Type3 intersection-vs-passthrough gate holding the
owner's PENDING ruling. DC regression set unchanged at 19 PASS + the
same environmental FINDING. Suite 327/327 at every commit.

### Commit chain (Stage 7 + rulings)

`2c19901` advertisement restore + Samba oracle gates -> `b90f65c`
FLAGS@42 framing fix -> `3e59f3b` Samba-compat read path with relay
byte-diff evidence -> `1bce084` AES-256 audit proof (327/327) ->
`6babbd9` Stage 7 report -> `5c294f6` release 2026.12.1 -> Fiewport
`18380ec` (189/189) -> `5f6c8e4` mitsuki wire-truth + Type3-pending
gate -> `8cf7e1b` KEEP annotation -> `d1b84f0` DELETE executed -> this
report.

## Stage 8 — Type3 unified on intersection (owner third ruling, 2026-12-21)

**Ruling:** Type3 negotiate-flag selection UNIFIED ON INTERSECTION across
both transports — SMB pass-through (`type3Flags = id`) became
Type1-and-Type2 like LDAP. `NtlmSpnegoPolicy` field shape kept; both
call sites intersect. (`8fb0ae5`, matrix `021444f`.)

### Wire proof (DC taps, labrun73)

| Tap | Type1 (ours) | Type2 (DC) | Type3 (ours) | Intersect |
|---|---|---|---|---|
| SMB | `0xE28C8237` | `0xE2898235` | `0xE2888235` | `0xE2898235 &&{ & } ; 0xE28C8237 = 0xE2888235` ✓ |
| LDAP | `0xA2880205` | `0xA2890205` | `0xA2880205` | `0xA2890205 &&{ & } ; 0xA2880205 = 0xA2880205` ✓ |

The discriminating bit is `REQUEST_NON_NT_SESSION_KEY` (0x00010000): the
DC sets it in both Type2 responses, neither of our Type1 sets carries
it. Under pass-through it entered SMB Type3; under intersection it is
dropped on both transports. Every NTLM gate — DC, Samba-GCM and Mitsuki
binds, signed and encrypted reads — stays green with the new SMB Type3
DWORD: all three servers accept the intersecting stance.

### Tier-1 resilience matrix (unit suite)

Table-driven crafted-Type2 matrix through the production policies
(`NtlmType3IntersectionTests.fs`): server mirrors our set / adds
TARGET_INFO to a minimal set / DOMAIN vs SERVER target-type variants /
ESS off / SEAL-without-SIGN / 128-only / 56-only / neither / unrequested
extras — each asserting Type3 equals the hand-written expected set
exactly, plus an LDAP mirror row and a negative control proving the old
pass-through stance would fail the extras row (the matrix cannot
degenerate into a tautology). Suite 327 -> **330**.

### Stage 8 tally — FINAL

28 gates: **27 PASS, 1 FINDING, 0 FAIL** (`labrun73`). The sole FINDING
is the environmental LDAP fileShare discovery. The former Type3-pending
gate is now a PASS asserting `Type3 == Type2 &&{ & } ; Type1` on both wire
taps. Suite 330/330 at every commit.

### Commit chain (Stage 8)

`c0428bb` (Stage 7 close) -> `8fb0ae5` intersection ruling + tap-gate
flip + spnego-map/refactor-plan adjudication -> `021444f` Tier-1
mutation matrix (330/330) -> this report -> release 2026.12.2.
