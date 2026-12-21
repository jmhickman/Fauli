///
/// Shared NTLM-over-SPNEGO mechanics (refactor-plan §3.1, Stage 4 batch 2):
/// SPNEGO Type2 extraction, workstation naming, Type1/Type3 building and the
/// challenge-sequence core consumed by both SMB and LDAP. Transport I/O,
/// leg-acceptance tests and finalization stay with each transport. Where the
/// transports genuinely differ (Type1 flag set, Type3 flag selection,
/// workstation fallback label) the difference is a parameter of
/// NtlmSpnegoPolicy, never a silent unification — see docs/spnego-map.md.
module internal Fauli.Ntlm.Spnego

open System

open Fauli.Domain
open Fauli.GssApi
open Fauli.Ntlm.Auth
open Fauli.Ntlm.Crypto
open Fauli.Ntlm.Encoding


///
/// Per-transport stances on the shared sequence. Divergences between SMB and
/// LDAP are data here; the pipeline itself is stance-free.
type internal NtlmSpnegoPolicy =
    { /// Flags advertised in the Type1 NegotiateFlags DWORD. Kept per
      /// transport (owner ruling 2026-12-21): the SMB/LDAP flag-set difference
      /// is wire-visible and is not unified.
      type1Flags: uint32
      /// How Type3 NegotiateFlags are chosen from the server challenge flags.
      /// Kept per transport (owner ruling 2026-12-21): SMB passes the challenge
      /// flags through, LDAP intersects with its Type1 set. MS-NLMP v20261110
      /// §2.2.1.3 describes Type3 NegotiateFlags as the set of bit flags
      /// negotiated in the previous messages and contains no MUST-copy clause,
      /// so both readings are defensible; unification is wire-visible and is
      /// deferred to owner decision after Stage 6 lab observation.
      type3Flags: (uint32 -> uint32)
      /// Fallback workstation label when the machine name is unusable. Kept
      /// per transport under the same owner ruling (wire-visible difference).
      workstationFallback: string }


///
/// Credentials threaded through the challenge sequence.
type internal NtlmSpnegoCreds =
    { user: string
      domain: string
      password: string
      workstation: string }


///
/// Completed Type3: the SPNEGO-wrapped token to send plus the response
/// material the transport may need for signing keys.
type internal NtlmType3 =
    { token: byte array
      ntlmV2: NtlmV2Response }


///
/// Clamp a machine name into a 15-char NetBIOS-style workstation label.
let clampWorkstationName (fallback : string) (name : string) : string =
    match String.IsNullOrWhiteSpace name with
    | false when name.Length <= 15 -> name.ToUpperInvariant()
    | false -> name.Substring(0, 15).ToUpperInvariant()
    | _ -> fallback


///
/// Workstation name for NTLM — host-derived, not a hardcoded tool banner.
let ntlmWorkstationName (policy : NtlmSpnegoPolicy) : string =
    clampWorkstationName policy.workstationFallback Environment.MachineName


///
/// True when bytes start with the NTLMSSP signature and are long enough for Type2.
let looksLikeNtlmType2 (t : byte array) : bool =
    t.Length >= 32
    && t.[0..6] = [| 0x4Euy; 0x54uy; 0x4Cuy; 0x4Duy; 0x53uy; 0x53uy; 0x50uy |]


///
/// Scan buffer for NTLMSSP signature and return the tail from that offset.
let findNtlmPayload (blob : byte array) : byte array option =
    let ntlmSig = Fauli.Constants.ntlmsspSignature
    let rec loop i =
        match i + 8 > blob.Length with
        | true -> None
        | false when Array.sub blob i 8 = ntlmSig ->
            Some (Array.sub blob i (blob.Length - i))
        | false -> loop (i + 1)
    loop 0


///
/// Extract NTLMSSP Type2 bytes from a SPNEGO security blob (or raw NTLM):
/// the NegTokenResp mech token when it is present and looks like Type2,
/// otherwise a raw-signature scan, otherwise empty.
let extractType2 (blob : byte array) : byte array =
    let _, mechOpt = parseSnegoNegTokenResp blob
    match mechOpt with
    | Some t when looksLikeNtlmType2 t -> t
    | _ -> defaultArg (findNtlmPayload blob) [||]


///
/// Require a usable Type2 blob length.
let requireValidType2 (type2Bytes : byte array) : Result<byte array, AuthError> =
    match type2Bytes.Length < 32 with
    | true -> ProtocolAuthenticationRejected |> Error
    | false -> type2Bytes |> Ok


///
/// Build the raw NEGOTIATE_MESSAGE under the transport's Type1 flag set.
let buildType1 (policy : NtlmSpnegoPolicy) (creds : NtlmSpnegoCreds) : byte array =
    encodeNegotiateMessage policy.type1Flags (Some creds.domain) (Some creds.workstation)


///
/// Challenge-sequence core: validated Type2 bytes in, SPNEGO-wrapped Type3
/// out. Decodes the challenge, computes the NetNTLMv2 response, builds the
/// Type3 under the transport's flag-selection stance and wraps it.
let completeType3
    (policy : NtlmSpnegoPolicy)
    (creds : NtlmSpnegoCreds)
    (type1 : byte array)
    (type2Result : Result<byte array, AuthError>)
    : Result<NtlmType3, AuthError> =
    match type2Result with
    | Error e -> e |> Error
    | Ok type2Bytes ->
        match decodeChallengeMessage type2Bytes with
        | Error e -> e |> Error
        | Ok challenge ->
            let ntlmV2 = computeNtlmV2Response creds.password creds.user creds.domain challenge
            let type3 =
                buildAuthenticateMessage
                    (policy.type3Flags challenge.negotiateFlags)
                    ntlmV2 type1 type2Bytes creds.domain creds.user creds.workstation
            { token = wrapNtlmNegTokenResp type3
              ntlmV2 = ntlmV2 }
            |> Ok
