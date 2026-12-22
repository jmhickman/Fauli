# Fauli Refactor Plan

**Date:** 2026-12-21 (rev 11 — Stages 1–5 complete, Stage 6 awaiting lab) · **Baseline:** `master` @ `32fff96` · **Audience:** implementation agent working under review

---

## 1. Current state

Fauli is an authentication solver for Active Directory environments: given a credential, a target host, and a protocol, it selects an authentication method (Kerberos or NetNTLMv2 today), acquires the necessary material, and returns a live, authenticated connection handle for SMB or LDAP/LDAPS.

- ~9,000 lines of F# across 19 modules, targeting `net9.0`, with **no external runtime dependencies**. All wire formats (BER/DER, SPNEGO, NTLMSSP, SMB2, LDAP, ccache/kirbi) and all cryptography (MD4, RC4, AES-CTS-HMAC, AES-CMAC, KDF in counter mode) are hand-rolled. This is a deliberate constraint and stays.
- Architecture is clean: `Domain` defines the vocabulary (validated single-case types, a unified `AuthError`, a solver→handler pipeline through `Solver`); `MethodSelection` and `ServiceDiscovery` are data-driven; protocol handlers (`Smb.Handler`, `Ldap.Handler`) consume solver output; `Kerberos.*` and `Ntlm.*` provide material acquisition; `GssApi` handles SPNEGO wrapping.
- The codebase has been through an aggressive flattening pass. Nesting depth is at most three to four levels, concentrated in `Kerberos/Encryption.fs`, `Kerberos/Auth.fs`, `Kerberos/TicketIngestion.fs`, and `Ldap/Handler.fs`. Deep nesting is not the remaining problem.
- The handler entry points use named-step pipelines (`openConnection |> establishTransportStream |> performSaslBind |> wrapResponse`). This is the intended house architecture.
- `tests/Fauli.Tests` contains 187 attributed tests, including some genuine spec vectors (RFC 4493 AES-CMAC, RFC 4757 string-to-key, NIST KDF counter mode). Coverage of the hand-rolled primitives is partial; much of the remainder is round-trip or self-consistency testing, which cannot detect an implementation that is consistently wrong relative to the spec.

Areas in good shape and not subject to this refactor: `Smb/Signing.fs` (helpers named per RFC 4493 concepts), `Kerberos/Encoding.fs` (wire-spec-as-record encoding), `MethodSelection.fs`, `ServiceDiscovery.fs`, `Solver.fs`, and the smart-constructor pattern in `Domain.fs`.

The remaining problems are: wire-format correctness defects (Stage 1 below), systematic duplication of low-level wire primitives, several modules whose structure is an artifact of hand-threaded `Result` plumbing rather than of the protocol, and gaps in spec-vector coverage around exactly the places where agent-authored constants were transcribed without verification.

## 2. Stage 1 — bug fixes (do these first, before any structural work)

### 2.1 Wire-visible: NTLMSSP NegotiateFlags table

Five of the flag constants in `src/Ntlm/Encoding.fs` (`module NtlmFlags`, lines 102–123) do not match [MS-NLMP] §2.2.2.5. The remaining thirteen are correct, which is why the defect has not been externally visible.

| Constant | Fauli | Correct ([MS-NLMP] §2.2.2.5) | Effect of the error |
|---|---|---|---|
| `RequestTarget` | 0x00000080 | 0x00000004 | Type1 sets NEGOTIATE_LM_KEY instead |
| `NegotiateSign` | 0x00000020 | 0x00000010 | sets NEGOTIATE_SEAL instead |
| `NegotiateSeal` | 0x00000040 | 0x00000020 | sets NEGOTIATE_DATAGRAM instead |
| `NegotiateDatagram` | 0x00000010 | 0x00000040 | sets NEGOTIATE_SIGN instead |
| `NegotiateLmKey` | 0x00000200 | 0x00000080 | duplicates NEGOTIATE_NTLM |

The library works against real servers because of compensating facts: ESS (0x00080000, correct) is always set and takes precedence over LM_KEY per spec; SMB signing is negotiated via SMB2 header flags rather than NTLM flags; Type3 reuses the server's challenge flags. Two consequences are not benign:

1. Type1 messages advertise NEGOTIATE_DATAGRAM and request LM_KEY, and never request SIGN or REQUEST_TARGET.
2. `Ldap/Handler.fs:516` computes Type3 flags as `challenge.negotiateFlags &&& ldapNtlmType1Flags`; with incorrect constants the intersection is semantically accidental rather than "the subset the client requested."

**Fix:** correct the five values. Add a unit test that encodes a Type1 with each named flag and asserts the resulting DWORD bit-for-bit, so future edits to the table cannot regress silently. Follow-on (recommended, not required, and only after Stage 3): represent flags as a DU with the wire values in a single mapping table and combine via set operations, so duplicate-value bugs like `LmKey == Ntlm` are visible in one place.

### 2.2 Wire-visible: silent crypto failure in AS-REQ construction

`encryptBytes` (`Kerberos/Auth.fs:79-82`) swallows crypto errors and emits an empty ciphertext on failure; the failure then surfaces later as an opaque `KRB-ERROR` from the KDC. Return `Result` and propagate.

### 2.3 Non-wire-visible fixes (same stage, separate commits)

| Item | Location | Action |
|---|---|---|
| NTProofStr computed twice (once directly, once inside `computeNtV2Response`) | `Ntlm/Crypto.fs:184-185` | Compute once; `ntResponse = ntProofStr \|\| clientBlob` |
| `UsageMarkerEncrypt = 0x55` / `UsageMarkerDecrypt = 0xAA`: values are correct per RFC 3961 §5.3 (Ki = usage\|0x55, Ke = usage\|0xAA) but the names are role-inverted and the docstrings state the swapped values | `Constants.fs:32-37` | Rename to `UsageMarkerKi` / `UsageMarkerKe`; correct docstrings. **Do not change the values** |
| `keySize` parameter unused in `aesEncrypt` and `aesDecrypt` | `Kerberos/Encryption.fs:307, 337` | Remove |
| `buildNegotiateMessage` is a pure alias of `encodeNegotiateMessage` | `Ntlm/Auth.fs:65-66` | Remove alias |
| Type1 flags are encoded, then overwritten byte-by-byte (`overwriteNtlmFlags`); two sources of truth for one field | Smb/Handler:800-814, Ldap/Handler:441-455 | Add a `flags` parameter to `encodeNegotiateMessage`; delete the patch |
| `parseBindResponse` treats the first two OCTET STRINGs as matchedDN/diagnosticMessage positionally | `Ldap/Handler.fs:352-355` | Keep behavior; document the assumption explicitly |

Stage 1 exit criteria: `dotnet test` green; one commit per logical fix; no other files touched; the uncommitted `Fauli.fsproj` version bump present in the working tree must remain uncommitted and unstaged.

## 3. Structural issues (Stages 2+)

### 3.1 Duplicated wire primitives

Low-level byte and TLV helpers were re-implemented per module instead of being promoted to a shared module. Verified counts:

| Primitive | Copies | Locations |
|---|---|---|
| `concat2` | 5 | Smb/Handler:82, Ntlm/Crypto:29, GssApi:12, Kerberos/Encoding:57, Kerberos/Encryption:55 |
| `concatMany` | 6 | the above five plus `Auth.BerEncode` (Auth.fs:918) |
| BER/DER definite-length encode | 3 | `Encoding.encodeLength`:91, `GssApi.derLength`:37, `BerEncode.berLen`:930 |
| BER/DER definite-length decode | 3 | `Parsing.parseLength`:126, `Ldap.decodeLengthAt`:253 (+ stream variant :155), `TicketIngestion.decodeDefiniteLength`:233 |
| Little-endian read/write kits | 6 dialects | `le16/32/64` (Smb/Handler, Smb/Encryption), `write/readUint16Le` (Ntlm/Encoding), `uint32FromLe/ToLe` (Kerberos/Encryption), inline writes in `overwriteNtlmFlags` (Smb/Handler:801, Ldap/Handler:442) |
| `EncryptionKey ::= [0] keytype [1] keyvalue` parse | 4 | `Auth.extractSessionKeyBytes`:442, `Auth.extractServiceKey`:777, `GssApi.encryptionKeyValue`:512, `TicketIngestion.parseEncryptionKey`:136 |
| `integerAtOr` / `octetStringAtOrEmpty` | 2 | `Kerberos/Parsing.fs` and `TicketIngestion.fs`, verbatim |

Additional related items:

- `GssApi.fs` defines `derTlv` (line 51) and then constructs OID TLVs inline as `concatMany [| derTag 0 false 6; derLength oid.Length; oid |]` at five sites (134, 138, 185, 186, 194). A `derOid` helper is the missing name.
- `Auth.BerEncode` (Auth.fs:917–987) re-encodes parsed `BerValue`s but re-implements the TLV primitives that `Kerberos/Encoding.fs` already provides. Keep the `BerValue -> bytes` recursion; share the primitives.
- NTLM-over-SPNEGO plumbing is duplicated between `Smb/Handler.fs` (786–843) and `Ldap/Handler.fs` (414–489): `clampWorkstationName`, `ntlmWorkstationName`, `overwriteNtlmFlags`, `looksLikeNtlmType2`, `findNtlmPayload`, `extractNtlmType2*`. Promote to a shared NTLM-SPNEGO module parameterized by the Type1 flag set.

**Goal:** a single internal `Fauli.Wire` module (concatenation, TLV encode/decode, definite-length, LE/BE integers) consumed by every encoding and parsing site; a single `parseEncryptionKey` in `Kerberos/Parsing`; one NTLM-SPNEGO helper module.

### 3.2 Hand-threaded `Result` scaffolding

Four areas consist largely of single-use functions whose only role is to unbind the previous `Result`. These are the target for restructuring (§6).

- **ccache reader** (`Kerberos/TicketIngestion.fs`): `ccacheReadPrincipal` is a four-function chain (422–437); `ccacheReadKeyBlockV4` is four functions (442–465); the `CredentialTail` chain (522–635) is ten one-shot functions, eight of which share the identical body `match tail with Error e -> Error e | Ok t -> continueTail ...`. The spec concepts are Principal, KeyBlock, and Credential; the intermediate functions are not concepts and should not exist as named functions.
- **BER parser** (`Kerberos/Parsing.fs`): ~15 hand-wired hops; `parseTlvAfterTag`, `attachLongTagNumber`, `tagFromFirstByte`, `parseLongLength`, `parseTlvValue` are scaffolding around `readByte`/`readBytes`.
- **Challenge pipeline** (`Ntlm/Encoding.fs`): `requireChallengeHeader`, `requireNtlmsspSignature`, `requireChallengeMessageType`, `readFixedChallengeFields`, `readTargetName`, `readTargetInfo`, `finishChallengeMessage` and their per-field `*FromSlice`/`*FromPairs` companions exist to thread `Result` and a `ChallengeParseState` record through the decode.
- **AS exchange** (`Kerberos/Auth.fs`): `runTgtAcquisition` (662–670) nests three Result matches; `extractTgtSessionKey` (477–499) stacks three more. The `requestedEtype` option additionally maintains a parallel "WithEtype" API (`acquireTgt`/`acquireTgtWithEtype`, `buildAndSendPreAuthAsReq`/`...WithEtype`, `sendPreAuthAsReq`/`sendPreAuthAsReqWithEtype`, `extractTgtSessionKeyFromRep`/`...WithEtype`, lines 504–564) that exists to serve two call sites.

**Goal for all four:** restructure so that each protocol concept is one named function, and the sequencing within a function body does not consume a function per step. See §6 for the permitted mechanism.

### 3.3 AS-REQ construction duplication

`Kerberos/Auth.fs` contains three ~40-line AS-REQ builders: `buildInitialAsReqWithParams` (252–293), `buildAsReqWithPreAuth` (296–324), `buildPreauthAsReqForProver` (331–358). The latter two differ only in nonce sourcing; all three recompute the same preamble (PA-PAC-REQUEST, kdc-options, cname, realm, sname, till/rtime). Collapse to one body-construction helper plus one request-construction helper, with padata and etype list as parameters.

### 3.4 Deferred items

- `encodeNegotiateMessage` four-arm copy **collapsed `c604cee`** to the field-list layout pattern (`NegotiateField` list + fold over `writeNegotiateField`, mirroring `writeAuthenticatePayloads`); byte-identity pinned by the presence matrix, empty-field offset quirk preserved and documented.
- **ccache v4 double-enctype interop defect — FIXED `1a5fd54`** (confirmed Stage 2 against MIT `ccache_file_format.rst`: "keyblock ::= enctype (16 bits) [repeated twice in version 3]"). Reader duplicate-consumption deleted, writer emits enctype once, MIT-grammar vector converted to passing with the doc quote retained as provenance, v4 write round-trip pinned. Several legacy fixtures had encoded Fauli's own wrong dialect and were corrected rather than the fix weakened. Skip counter now zero.
- **NTLM Type1 presence bits — FIXED `7910f64`** (found Stage 1): each bit is now set when its field is emitted non-empty per MS-NLMP §2.2.2.5, owner-authorized wire-visible change 2026-12-21; wire pins upgraded to exact DWORDs with dated authorization, four-case domain×workstation matrix in place. AD-lab verification scheduled Stage 6.
- **`BerEncode.berLen` truncated at ≥64 KB content — FIXED `e3b08c1`** (found Stage 3; owner prioritized 2026-12-21): `berLen` emitted `82` + low-16-bit length (declaring 0 bytes at exactly 65536); sole caller `encodeTagged` migrated to `Wire.derLength`, `berLen` deleted. Pinned vectors: 65536 → `04 83 01 00 00`, 65535 → `82 FF FF`, 127/128 boundaries byte-identical, 64 KB full-path round-trip.
- **Length decoders: policy-parameterized merge (supersedes initial no-merge ruling)** — `Parsing.parseLength`, `TicketIngestion.decodeDefiniteLength`, and `Ldap.decodeLengthAt` differ only on enumerable policy axes. Ruling: one mechanism in `Wire.decodeLength`, parameterized by a named `LengthPolicy` record with exactly the observed axes — `Indefinite : Reject | AcceptAsZero`, `MaxOctetCount : int option` (`Some 4` strict DER, `None` unbounded), `AllowZeroOctets : bool` — and no speculative knobs. Each parser keeps a thin adapter that selects its named policy (`lenientBer` / `strictDer`) and maps the shared `LengthError` into its own channel; the error channel is boundary-owned and stays distinct. Zero behavior change per parser, proven by a table-driven matrix test (policy × edge-input grid) pinning every stance. Ldap's stream variant pre-reads the length octets into a buffer and calls the shared decoder — no reader abstraction introduced. The truncation case in `decodeDefiniteLength` threw `IndexOutOfRange` (total-function violation); fixed to return its error value with a pinning test. Fourth axis added by ruling after the merge exposed a mask-width divergence (low-7-bits vs low-nibble count reading): `LengthOctetCountMask : Nibble | Low7Bits`, `lenientBer = Nibble` (documented legacy BER leniency; X.690 reads the low 7 bits), `strictDer = Low7Bits` — restoring Ldap's exact pre-merge acceptance.
- **No external prover suite exists** (owner confirmed 2026-12-21): the `InternalsVisibleTo` comments citing a prover test suite are stale, the `buildPreauthAsReqForProver` Result-return concern is moot, and the prover-only functions join the Stage 4 dead-code review.
- **NTLM transport stances kept as parameters, not unified** (Stage 4 batch 2 ruling): SMB vs Ldap differ in Type1 flag sets (SMB adds SIGN/SEAL/ALWAYS_SIGN/KEY_EXCH), Type3 flag selection (SMB echoes server flags verbatim; Ldap intersects with its Type1), and blank-workstation fallback labels. Overseer check of MS-NLMP v20261110 §2.2.1.3: connection-oriented Type3 NegotiateFlags is "the set of bit flags negotiated in the previous messages" and the document contains **no MUST-copy clause** — both readings defensible, pass-through matches Windows/Samba/Impacket de facto. Unification is wire-visible: owner decision after Stage 6 lab observation. Reasoning recorded as comments on the policy fields. **ADJUDICATED 2026-12-21 (owner third ruling): Type3 UNIFIED ON INTERSECTION across both transports — SMB pass-through became Type1-and-Type2 like LDAP; Type1 sets and fallback labels remain per-transport. Wire-verified on Windows DC, Samba and a Samba-derived NAS taps; mutation matrix pinned in the unit suite.**

## 4. Refactor goals

1. **Correctness:** NTLMSSP flag table matches [MS-NLMP] §2.2.2.5; wire-level test pins every flag's bit; no silent crypto failures in request construction.
2. **Spec anchoring:** every hand-rolled primitive and message codec is covered by at least one published-vector test (§7). Round-trip tests may supplement but not substitute.
3. **One definition per primitive:** shared `Fauli.Wire` module; duplication inventory in §3.1 reduced to zero. No new external runtime dependencies.
4. **Structure:** the four areas in §3.2 read as named steps at protocol-concept granularity, with no named function whose sole purpose is `Result` plumbing; the AS-REQ trio and the WithEtype family collapse as described.
5. **Behavior:** no wire-visible behavior change other than the corrected NTLM flags and the propagated `encryptBytes` error. Existing integration behavior against real AD/SMB/LDAP must be preserved and re-verified.

## 5. Skill precedence

The implementation agent's `fsharp-programmer` skill is loaded and its pipeline discipline (named steps only; no monadic operators between pipes) matches this plan. Where any skill rule conflicts with §6, **§6 governs**. In particular: the skill's "do not nest conditionals — create small, pure helper functions" must **not** be applied as helper extraction; see the binding rule in §6.

## 6. Guidelines for the agent

- **Named-step pipelines are the architecture.** A step is a function `A -> Result<B, E>` that owns its error handling internally. Pipelines at module entry points never mention `Result.bind`. Do not introduce `Result.bind` or `>>=?` at call sites.
- **Inside a step body**, where three or more sequential fallible operations share one error channel, a `result { }` computation expression (defined once, internal) is permitted and preferred over a chain of single-use helper functions. `Result.bind` may appear only inside such bodies. The computation expression never replaces a named step and never appears in a public pipeline.
- **Extract a helper only when the extracted step names a concept** from the protocol, the RFC, or the domain vocabulary (compare `doubleBlock`, `generateSubkeys`, `cmacLayout` in `Smb/Signing.fs`). If the honest name is "after the previous read", do not extract; bind the intermediate value inside the step.
- **Match on booleans with `match expr with | true -> ... | false -> ...` is house style and must remain.** Do not convert boolean matches to `if/then/else`, and do not "simplify" existing ones during unrelated edits.
- **Flatten by discriminant, not by extraction:** before adding a nesting level, check whether it shares a discriminant with an adjacent condition and can be tested simultaneously (see `readDerLengthAt` in `GssApi.fs` for the pattern).
- **Preserve total-function discipline** in parsers: malformed input yields an error value or a documented fallback, never an exception crossing a module boundary.
- **Every new or moved wire primitive gets a spec-vector test** with the spec section cited in the test name (existing style: `` ``AES-CMAC empty message matches reference vector`` ``).
- **Do not touch** `Smb/Signing.fs`, `MethodSelection.fs`, `ServiceDiscovery.fs`, `Solver.fs`, `Domain.fs` beyond renames required by shared-module extraction.
- **Do not change** the zero-external-dependency policy, the public API surface, or the `AuthError` vocabulary without an explicit instruction.
- Work in reviewable increments by stage (see §9). Each increment leaves the test suite green and ends with a report: diff summary, test output, and anything found that contradicts this document.

## 7. Golden-vector test plan

Sources are published test data, not agent recall. Where a source provides intermediate values (subkeys, derived keys), pin the intermediates, not only the final output.

| Primitive / component | Source | Status today |
|---|---|---|
| AES-CMAC, K1/K2 subkeys | RFC 4493 A.1–A.4 / NIST SP 800-38B | Covered |
| KDF counter mode (SMB3 signing/encryption labels) | NIST SP 800-108 examples; Samba `SMB2AESCMAC`/`SMBSigningKey` test data | Partial — add SMB3.1.1 preauth-context case |
| RC4-HMAC-MD5 string-to-key | RFC 4757 §2 | Covered |
| RC4-HMAC-MD5 encrypt/decrypt | RFC 4757 §5 test data; usage-9 fallback per errata | Round-trip only — add spec ciphertexts |
| AES128/256-CBC string-to-key, DK/DR, usage constants 0x55/0xAA | RFC 3961 A.1–A.3 | Missing |
| AES-CTS encrypt/decrypt | RFC 3962 / RFC 3961 A.5 | Round-trip only |
| MD4 | RFC 1320 appendix | Missing |
| NTLMv2 end-to-end (NTProofStr, session base key, LMv2, MIC) | MS-NLMP §4.1–4.5 worked examples | Missing |
| NTLM Type1/2/3 encode/decode, flag table | MS-NLMP §4 + corrected §2.2.2.5 table | Missing |
| SPNEGO NegTokenInit/NegTokenResp shape | RFC 4178 §4.2 examples | Partial |
| ccache v4 read/write, kirbi parse | Fixture files (known-good .kirbi/.ccache bytes) | Partial — add byte-exact fixtures |
| SMB2 preauth integrity hash chain | MS-SMB2 §3.1.1.4 worked values / Samba tests | Missing |

## 8. Out of scope

OAuth/SAML/certificate placeholder cases in `Domain.fs` and `AuthError`; unwired `ConnectionType` cases (WinRM, RDP, HTTP, MSSql, DNS, RPC, Exchange); the positional OCTET STRING heuristic in LDAP BindResponse (documented, not fixed); any change to public API or package versioning policy.

## 9. Execution order

1. **Stage 1 — bug fixes** (§2): NTLM flag correction + wire test; `encryptBytes` propagation; the §2.3 mechanical fixes. Each a separate commit. Stop and report.
2. **Stage 2 — golden-vector battery** (§7 rows marked Missing), before structural changes, so the battery pins current behavior.
3. **Stage 3 — `Fauli.Wire` extraction** and per-consumer migration (§3.1).
4. **Stage 4 — CLOSED 2026-12-21** (`8ba6e1c..a2812da`, suite 321/0/321): SPNEGO duplication map + `Fauli.Ntlm.Spnego` module + both transport migrations; AS-REQ collapse behind pre-committed wire pins; WithEtype collapse; dead-code report with rulings — legacy `authenticateWithNtlmV2` island and `kerberosSolve` pair deleted (175 lines), `defaultNegotiateFlags` kept as public API, `getTgtWithEtype` kept for Stage 6, prover hooks kept with corrected docstrings, `buildApReqMutual` conditional recorded. Transport stances (Type1 flags, Type3 selection, fallback labels) kept as policy parameters per the MS-NLMP §2.2.1.3 ruling. Final adjudication: unreferenced internal `NtlmMessage`/`NtlmChallenge` wrapper types delete at Stage 5 start.
5. **Stage 5 — CLOSED 2026-12-21** (`e00056e..f3085d9`, suite 321/0/321): wrapper types deleted; five restructure sites done with the CE confined to step bodies — CredentialTail 114→22 lines, principal/keyblock chains to named steps, challenge pipeline 96→43 with spec gates kept, AS exchange nested matches to one body with once-asserted error path, BER TLV parser collapsed with `parseTag` kept (two real consumers; folding it would move truncated-input behavior). Style scan clean: zero `Result.bind` in pipelines, zero if-then conversions. Site-mapping note: `readKrbCredTicket`/`parseNegotiateChallenge` were descriptive labels; coverage mapped to §3.2's actual areas (kirbi + NegTokenResp unwrap verified already chain-free).
6. **Stage 6 — AD lab verification gate** (owner will provision an AD server at the end of scoped work): live Kerberos and NTLM auth over SMB and LDAP, signing and encryption on each; verify the wire-visible fixes end-to-end — ccache v4 against real MIT-written v4 files if a Linux side with `kinit` exists, Type1 presence bits against a conformant server, large-token PAC paths against a many-group test user. Nothing after Stage 4 may claim interop without passing this gate.

Each stage ends with a report and waits for review before the next begins.
