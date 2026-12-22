///
///
/// Shared NTLM-over-SPNEGO mechanics: SPNEGO Type2 extraction, workstation
/// naming, Type1/Type3 building and the challenge-sequence core consumed by
/// both SMB and LDAP. Transport I/O, leg-acceptance tests and finalization
/// stay with each transport. Where the transports differ (Type1 flag set,
/// Type3 flag selection, workstation fallback label) the difference is a
/// parameter of NtlmSpnegoPolicy.
///
module internal Fauli.Ntlm.Spnego

open System

open Fauli.Domain
open Fauli.GssApi
open Fauli.Ntlm.Auth
open Fauli.Ntlm.Crypto
open Fauli.Ntlm.Encoding


///
/// Per-transport parameters of the shared challenge sequence. SMB and LDAP
/// divergences are data here; the pipeline code is identical for both.
///
type internal NtlmSpnegoPolicy =
    { /// Flags advertised in the Type1 NegotiateFlags DWORD. Differs per
      /// transport; the difference is wire-visible.
      type1Flags: uint32
      /// How Type3 NegotiateFlags are chosen from the server challenge
      /// flags: the intersection with the transport's own Type1 set, on
      /// both transports.
      type3Flags: (uint32 -> uint32)
      /// Fallback workstation label when the machine name is unusable.
      /// Per transport; wire-visible.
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
///
type internal NtlmType3 =
    { token: byte array
      ntlmV2: NtlmV2Response }


///
/// <summary>
/// Clamp a machine name into a 15-char NetBIOS-style workstation label.
/// </summary>
///
let clampWorkstationName (fallback : string) (name : string) : string =
    match String.IsNullOrWhiteSpace name with
    | false when name.Length <= 15 -> name.ToUpperInvariant()
    | false -> name.Substring(0, 15).ToUpperInvariant()
    | _ -> fallback


///
/// <summary>
/// Workstation name for NTLM — host-derived, not a hardcoded tool banner.
/// </summary>
///
let ntlmWorkstationName (policy : NtlmSpnegoPolicy) : string =
    clampWorkstationName policy.workstationFallback Environment.MachineName


///
/// <summary>
/// True when bytes start with the NTLMSSP signature and are long enough for Type2.
/// </summary>
///
let looksLikeNtlmType2 (t : byte array) : bool =
    t.Length >= 32
    && t.[0..6] = [| 0x4Euy; 0x54uy; 0x4Cuy; 0x4Duy; 0x53uy; 0x53uy; 0x50uy |]


///
/// <summary>
/// Scan buffer for NTLMSSP signature and return the tail from that offset.
/// </summary>
///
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
/// <summary>
/// Extract NTLMSSP Type2 bytes from a SPNEGO security blob (or raw NTLM):
/// the NegTokenResp mech token when it is present and looks like Type2,
/// otherwise a raw-signature scan, otherwise empty.
/// </summary>
///
let extractType2 (blob : byte array) : byte array =
    let _, mechOpt = parseSnegoNegTokenResp blob
    match mechOpt with
    | Some t when looksLikeNtlmType2 t -> t
    | _ -> defaultArg (findNtlmPayload blob) [||]


///
/// <summary>
/// Require a usable Type2 blob length.
/// </summary>
///
let requireValidType2 (type2Bytes : byte array) : Result<byte array, AuthError> =
    match type2Bytes.Length < 32 with
    | true -> ProtocolAuthenticationRejected |> Error
    | false -> type2Bytes |> Ok


///
/// <summary>
/// Build the raw NEGOTIATE_MESSAGE under the transport's Type1 flag set.
/// </summary>
///
let buildType1 (policy : NtlmSpnegoPolicy) (creds : NtlmSpnegoCreds) : byte array =
    encodeNegotiateMessage policy.type1Flags (Some creds.domain) (Some creds.workstation)


///
/// <summary>
/// Challenge-sequence core: validated Type2 bytes in, SPNEGO-wrapped Type3
/// out. Decodes the challenge, computes the NetNTLMv2 response, builds the
/// Type3 with the transport's flag-selection rule and wraps it.
/// </summary>
///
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
