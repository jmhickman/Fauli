# Dead-code report — Stage 4 batch 3 (report only, nothing deleted)

**Ruling status (owner, 2026-12-21): A1 APPROVED with carve-out, A2 APPROVED,
A3 + B1–B6 KEEP as recommended. Deletions applied in a7dfe11; docstring fixes
and this status update in the following commit. Details per item below.**

Method: (1) compiler unused-warning sweep — `dotnet build` emits zero FS1182
warnings, so every `private` binding is reachable from *some* live binding; (2)
enumeration of all 68 `let internal` definitions in `src/` with word-boundary
reference counts across `src/` and `tests/` (doc-comment mentions excluded);
(3) island analysis — references located inside an already-dead function body
do not count as live callers. `public` bindings are library API surface and are
not judged dead here. Evidence lines are at HEAD `ff3681b`.

## A. Zero callers anywhere (src and tests)

### A1. `authenticateWithNtlmV2` — legacy standalone NTLM exchange — `src/Ntlm/Auth.fs:136`
Internal, zero references outside its own definition. Superseded by the
Handler-based transports (`Smb/Handler`, `Ldap/Handler`) and the shared
`Ntlm/Spnego` pipeline.
Dead island it roots (all references confined to `Ntlm/Auth.fs` lines 32–143):
`appendChunkIfPresent` (:32), `drainStream` (:43), `sendNtlmMessage` (:56),
`defaultWorkstation` (:65), `packageNtlmResult` (:94),
`completeNtlmV2AfterChallenge` (:102), `continueAfterChallenge` (:118),
`mapNtlmTransportException` (:128), and the `NtlmResult` type (:24, referenced
nowhere outside this file).
`defaultNegotiateFlags` (`Ntlm/Encoding.fs:131`, public) is referenced only
from line 137 inside this island.
`buildAuthenticateMessage` (:75) is NOT part of the island — the shared
Spnego pipeline consumes it.
**Recommendation: delete the island** (~110 lines) plus demote or delete
`defaultNegotiateFlags`. Nothing observable depends on it.
**RULING — APPROVED with carve-out: island deleted (a7dfe11) including the
`NtlmResult` type; `defaultNegotiateFlags` KEPT as public API surface the
owner may reference from consuming apps. The "if FS1182 or the suite
complains" clause did not trigger: the constant is public, so the compiler
never warns on it, and the build is warning-clean with zero test failures.**

### A2. `kerberosSolve` — superseded solve entry — `src/Kerberos/Auth.fs:1044`
Internal, zero references. The live solve path is
`Solver.fs:80 → getTgt → acquireTgt None → runTgtAcquisition`; `kerberosSolve`
is a pre-pipeline remnant. Its private helper `kerberosSolvePassword` (:1032)
has exactly one caller — `kerberosSolve` at :1050 — so it joins the island.
**Recommendation: delete both.** The kirbi/ccache/windows-ticket branches are
duplicated by the live method-selection path.
**RULING — APPROVED, deleted (a7dfe11). Execution note: the island ran four
private helpers deeper than the report's `let internal` scan showed —
`acquireServiceTicketParams`, `continueAfterServiceTicket`,
`packageServiceTicketParams`, `clientNameBytesFromOption` were only reachable
from `kerberosSolvePassword` — so they were deleted with it; leaving them
would have produced four FS1182 warnings. Solver.fs carries its own live
copies of the equivalents.**

### A3. `getTgtWithEtype` — explicit-etype entry — `src/Kerberos/Auth.fs:695`
Internal, zero references anywhere. The WithEtype collapse (ff3681b) kept it as
the only entry that can pass `Some etype` into `acquireTgt`; today nobody does.
**Recommendation: keep for now.** Stage 6 lab observation of Type3 flag
behavior (ruling of 2026-12-21) is exactly the use case that needs an explicit
etype; deleting it would force re-plumbing. Re-evaluate at Stage 6 close.
**RULING — KEEP (confirmed).**

## B. Test-only / prover-only (internal, zero src callers, consumed only by tests)

### B1. `buildInitialAsReqForProver` — `src/Kerberos/Auth.fs:343`
### B2. `buildPreauthAsReqForProver` — `src/Kerberos/Auth.fs:357`
Docstrings formerly said "Only exposed via InternalsVisibleTo for use by the
prover test suite", but no prover suite exists in this repo; the only
consumers are the AsReqWirePins wire pins (ec6d774), which need fixed nonces.
**Recommendation: keep.**
**RULING — KEEP, docstrings fixed to reference the wire pins instead of a
prover suite (this commit).**

### B3. `buildGssInitContextToken` — `src/GssApi.fs:75`
### B4. `wrapSpnego` — `src/GssApi.fs:86`
Referenced only from `KerberosPureTests` (130/133, 144/147). Production uses
the purpose-built `wrapNtlmSpnego`/`wrapNtlmNegTokenResp`, not these generic
constructors.
**Recommendation: keep** — they pin the generic SPNEGO encoding contract in
pure tests and are cheap; alternatively fold them into the test helpers if the
owner prefers zero test-only production surface.
**RULING — KEEP (confirmed).**

### B5. `buildApReqMutual` — `src/Kerberos/Auth.fs:1116`
Referenced only from `KerberosPureTests` (114, 119; comments at 6, 73). Mutual
auth is not wired into either transport; the one-way `buildApReq` (:1142) is
the live path.
**Recommendation: keep** — expected first consumer is the mutual-auth feature;
deleting it now would delete the only regression coverage of the mutual AP-REQ
shape.
**RULING — KEEP, with the conditional recorded: delete `buildApReqMutual` at
Stage 6 close if mutual auth is still unwired into either transport.**

### B6. `writeCcache` — `src/Kerberos/TicketIngestion.fs:894`
21 test references (round-trip and v4-vector suites); production only *reads*
ccaches. The writer exists to prove the reader and the v4 double-enctype fix
(1a5fd54).
**Recommendation: keep** — it is the reader's oracle; the v4 round-trip vector
is its regression justification.
**RULING — KEEP (confirmed).**

## C. Notes

- Found while applying A1: the wrapper types `NtlmMessage` (`Ntlm/Auth.fs:14`)
  and `NtlmChallenge` (`Ntlm/Auth.fs:19`) have zero references outside their
  definitions (the `NtlmChallengeFailed` error case is a different identifier).
  They are not part of the A1 island and were NOT touched — awaiting
  adjudication.
- `overwriteNtlmFlags` (plan §3.1 duplication list) no longer exists — removed
  with the encodeNegotiateMessage rewrite (7910f64/c604cee). Nothing to do.
- The WithEtype family (batch item 2) left no new dead code: all removed
  variants were deleted in-place; `getTgtWithEtype` (A3) is pre-existing.
- No unreachable `private` bindings exist anywhere else (zero FS1182).
