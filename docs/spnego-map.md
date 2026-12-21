# NTLM-over-SPNEGO duplication map (Smb/Handler ↔ Ldap/Handler)

Produced for Stage 4 batch 2 (plan §3.1: "one NTLM-SPNEGO helper module").
Line numbers are at `c604cee`. Every mechanism the batch touches is listed with
**each site of each**; identical rows collapse into the shared module, divergent
rows become transport parameters (see Divergences at the end).

## 1. SPNEGO token packaging and unpacking

| Mechanism | Smb/Handler | Ldap/Handler | Verdict |
|---|---|---|---|
| Wrap Type1 in NegTokenInit | `wrapNtlmSpnego type1` — `smbNtlmSessionSetup` (:873) | `wrapNtlmSpnego type1` — `performNtlmSaslBind` (:513) | Already shared (`GssApi`); consumed through the new module's build step |
| Wrap Type3 in NegTokenResp | `wrapNtlmNegTokenResp type3` — `completeNtlmSessionAfterChallenge` (:833) | `wrapNtlmNegTokenResp type3` — `buildNtlmType3Token` (:462-470) | Identical call — shared |
| Unwrap NegTokenResp for Type2 | `extractNtlmType2FromBlob` (:790-795): `parseSnegoNegTokenResp` → mech token if `looksLikeNtlmType2` → else `findNtlmPayload` fallback → `[||]` | `extractNtlmType2` (:431-437): same body, same fallback, same `[||]` default | **Byte-identical** — shared |
| `looksLikeNtlmType2` | :770-772 (`t.Length >= 32 && t.[0..6] = 7-byte NTLMSSP prefix`) | :412-414 (same) | **Byte-identical** — shared |
| `findNtlmPayload` scan | :777-787 (8-byte `Constants.ntlmsspSignature`, returns tail) | :419-428 (same, local `ntlmSignature` alias of the same constant) | **Byte-identical** — shared |

## 2. Negotiate and challenge sequencing

| Mechanism | Smb | Ldap | Verdict |
|---|---|---|---|
| Type1 build | `buildSmbNtlmType1` (:764-765) = `encodeNegotiateMessage smbNtlmType1Flags (Some d) (Some w)` | `buildNtlmType1` (:401-402) = same call, `ldapNtlmType1Flags` | Same shape; **flag set differs** → parameter |
| Type1 transport send | SMB2 SESSION_SETUP (`buildSmb2Header` + `buildSessionSetupRequest` + `sendRaw`), `parseSessionSetupResponse` | `exchangeSaslBind 1` (LDAP Bind, `saslMechanism` SPNEGO) | Transport I/O — stays in transports |
| Leg-1 acceptance test | `status1 = STATUS_MORE_PROCESSING_REQUIRED && blob1Opt.IsSome` else `ProtocolAuthenticationRejected` (:877-879) | `br.resultCode = ldapSaslBindInProgress` + `serverSaslCreds` present, else `ProtocolAuthenticationRejected` (`requireSaslInProgress` :441-450) | Same error value, different wire concepts (SMB status vs LDAP resultCode) — stays in transports |
| Type2 minimum length | `continueNtlmAfterType2` `type2Bytes.Length < 32 → ProtocolAuthenticationRejected` (:858-864) | `requireValidType2` `< 32 → ProtocolAuthenticationRejected` (:454-457) | **Identical incl. error value** — shared |
| Challenge decode | `decodeChallengeMessage type2Bytes` in `completeFromDecodedChallenge` (:850-856) | `decodeChallengeMessage` in `continueNtlmAfterType2` (:488-495) | Shared |
| Type3 compute+build | `completeNtlmSessionAfterChallenge` (:828-847): `computeNtlmV2Response` + `buildAuthenticateMessage challenge.negotiateFlags …` | `buildNtlmType3Token` (:462-470): same, flags `challenge.negotiateFlags &&& ldapNtlmType1Flags` | Same shape; **flag selection differs** → parameter |
| Type3 transport send | SMB2 SESSION_SETUP id 2 (`req3`), `parseSessionSetupResponse` | `exchangeSaslBind 2` | Transport I/O — stays |
| Leg-2 success test | `status3 ∈ {SUCCESS, MORE_PROCESSING}` else `ProtocolAuthenticationRejected` | `leg2.resultCode = ldapSuccess` else `ProtocolAuthenticationRejected` | Different wire concepts — stays |
| Finalization | `finalizeSessionState`: `preferSessionId`, `truncateSessionKey exportedSessionKey`, `ntlmPreauthOpt` fold (dialect-gated) | `sessionFromSuccess stream 3` (no key material kept) | Transport-specific — stays |

## 3. MIC and signing/seal interplay

| Mechanism | Smb | Ldap | Verdict |
|---|---|---|---|
| MIC | Computed inside `buildAuthenticateMessage` (Ntlm/Auth:75-86) over (Type1, Type2, Type3) | Same call — same MIC machinery | Already shared; no transport variance |
| Session signing key | `truncateSessionKey ntlmV2.exportedSessionKey` (16-byte truncate) → SMB2 signing/sealing via `Smb/Signing.fs`, per-message `SIGNING` flag from `sessionFlags` | None — LDAP simple SASL bind, channel not signed or sealed after bind | SMB-only; not duplicated. Shared module returns `ntlmV2` so Smb keeps access |
| Preauth-integrity fold | `ntlmPreauthOpt` (:815-823): folds Type1 req/resp + Type3 req into `preauthHash`, SMB 3.1.1 only | No analog | SMB-only — stays |

## 4. Workstation naming

| Mechanism | Smb | Ldap | Verdict |
|---|---|---|---|
| `clampWorkstationName` | :751-757: ≤15 chars uppercase, else truncate; **fallback `"DESKTOP-HRMDRV"`** | :375-381: identical logic; **fallback `"DESKTOP-DKTBI"`** | Same shape; **fallback label differs** → parameter |
| `ntlmWorkstationName` | `clampWorkstationName Environment.MachineName` | same | Shared with fallback parameter |

## Divergences — kept as transport parameters, NOT unified

1. **Type1 flag sets**: SMB advertises SIGN, SEAL, ALWAYS_SIGN, KEY_EXCH in addition to the LDAP set (LDAP: UNICODE, REQUEST_TARGET, NTLM, ESS, TARGET_INFO, VERSION, 128, 56). Wire-visible difference by design.
2. **Type3 flag selection**: ~~SMB passes the server challenge flags verbatim into `buildAuthenticateMessage`; LDAP intersects them with its own Type1 set (`&&& ldapNtlmType1Flags`). Different Type3 DWORDs against the same server.~~ **ADJUDICATED 2026-12-21 (owner third ruling): UNIFIED ON INTERSECTION across both transports.** SMB is now `&&& smbNtlmType1Flags` like LDAP; the pass-through stance is retired as wire-visible-divergent and non-conforming to the "negotiated in the previous messages" reading. The `type3Flags` policy field shape is kept (both call sites intersect); divergence 2 no longer diverges.
3. **Workstation clamp fallback label**: `"DESKTOP-HRMDRV"` (SMB) vs `"DESKTOP-DKTBI"` (LDAP) when `Environment.MachineName` is blank. Wire-visible only on blank machine names.

All three are exposed as `NtlmSpnegoPolicy` fields (`type1Flags`, `type3Flags`,
`workstationFallback`); the shared pipeline itself is stance-free. Flagged for
owner adjudication — unification would be a wire-visible change and needs
authorization per transport.
