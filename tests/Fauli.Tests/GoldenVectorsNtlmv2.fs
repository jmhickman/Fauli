module Fauli.Tests.GoldenVectorsNtlmv2

open System
open System.Security.Cryptography
open System.Text
open Xunit
open Fauli.Ntlm.Crypto
open Fauli.Ntlm.Encoding
open Fauli.Ntlm.Auth

// ============================================================================
// Golden vectors: NTLMv2, worked example of MS-NLMP section 4.2.4
// (credentials "User"/"Domain"/"Password", server challenge 0123456789abcdef,
// client challenge aaaaaaaaaaaaaaaa, zero timestamp, AV pairs Domain/Server).
// All published byte strings below were parsed mechanically from the spec
// pages (4.2.4.1.1, 4.2.4.2.1, 4.2.4.2.2, 4.2.4.3), and independently
// reconfirmed by pyspnego's tests/_ntlm_raw constants, which reproduce the
// same example.
//
// Provenance classes (per stage rules):
//   "MS-NLMP …"  — spec-published values.
//   "cross-implementation" — computed with Python hashlib HMAC-MD5, an
//   independent implementation; NOT spec-published. Used for the session
//   base key because the MS-NLMP 4.2.4.2 Results page (which publishes it)
//   sits behind the Learn auth wall and could not be fetched; the formula
//   itself (SBK = HMAC_MD5(NTOWFv2, NTProofStr), 4.3.4) is spec text.
//
// MIC status: no published MIC KAT exists (the 4.2.4.3 example predates MIC
// and publishes no NEGOTIATE_MESSAGE, so MIC inputs are incomplete). The
// pyspnego fixture tests/data/ntlm/authenticate (MIC c543cc0d…) is a live
// capture for principal vagrant-domain@DOMAIN.LOCAL whose credentials are
// not published anywhere in the pyspnego test sources we surveyed — so MIC
// reconstruction from the fixture is REPORTED-AND-SKIPPED per overseer
// instruction. What is pinned instead: the MIC placement/zeroing contract
// (MS-NLMP 3.1.5.12: MIC = HMAC_MD5(ExportedSessionKey, N || C || A with
// the 16 MIC bytes zeroized)) as a spec-text invariant plus one
// cross-implementation vector, and the encoder's byte layout.
// ============================================================================

let private toHex (b : byte array) =
    BitConverter.ToString(b).Replace("-", "").ToLowerInvariant()

let private unhex (s : string) : byte array =
    Array.init (s.Length / 2) (fun i -> Convert.ToByte(s.Substring(2 * i, 2), 16))

let private utf16 (s : string) : byte array = Encoding.Unicode.GetBytes s

// MS-NLMP 4.2.4.3 CHALLENGE_MESSAGE (104 bytes), published verbatim.
let private pubChallenge =
    unhex
      "4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef00000000000000002400240044000000060070170000000f53006500720076006500720002000c0044006f006d00610069006e0001000c0053006500720076006500720000000000"

// NTOWFv2("Password","User","Domain"), MS-NLMP 4.2.4.1.1.
let private ntowfv2 = unhex "0c868a403bfd7a93a3001ef22ef02e3f"

// NTProofStr, MS-NLMP 4.2.4.2.2 (HMAC_MD5(NTOWFv2, ServerChallenge || temp)).
let private ntProofStr = unhex "68cd0ab851e51c96aabc927bebef6a1c"

// temp from the 4.2.4.3 AUTHENTICATE_MESSAGE NT response (68 bytes):
// response version, zeroed timestamp, client challenge aa*8, AV pairs, EOL.
let private temp =
    unhex
      "01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c005300650072007600650072000000000000000000"

let private hmacMd5 (key : byte array) (data : byte array) : byte array =
    use h = new HMACMD5(key)
    h.ComputeHash data

[<Fact>]
let ``decodeChallengeMessage parses MS-NLMP 4.2.4.3 published CHALLENGE_MESSAGE`` () =
    match decodeChallengeMessage pubChallenge with
    | Ok msg ->
        Assert.Equal(Some "Server", msg.targetName)
        Assert.Equal(0xe28a8233u, msg.negotiateFlags)
        Assert.Equal("0123456789abcdef", msg.serverChallenge |> toHex)
        let expectedPairs : AvPair list =
            [ { avId = AvId.MsvAvNbDomainName
                value = utf16 "Domain" }
              { avId = AvId.MsvAvNbComputerName
                value = utf16 "Server" } ]

        Assert.Equal<AvPair list>(expectedPairs, msg.targetInfo)
    | Error e -> failwith $"decodeChallengeMessage failed: {e}"

[<Fact>]
let ``computeNtlmV2Hash matches MS-NLMP 4.2.4.1.1 published NTOWFv2`` () =
    let actual = computeNtlmV2Hash (computeNtHash "Password") "User" "Domain"
    Assert.Equal("0c868a403bfd7a93a3001ef22ef02e3f", actual |> toHex)

[<Fact>]
let ``MS-NLMP 4.2.4.2.2 NTProofStr chain reproduces from published inputs`` () =
    // Vector self-consistency (no production call — Fauli randomizes the
    // client challenge inside computeNtlmV2Response): pins the spec chain
    // NTProofStr = HMAC_MD5(NTOWFv2, ServerChallenge || temp) and the
    // transcription of temp used by this family.
    let serverChallenge = unhex "0123456789abcdef"
    let actual = Array.append serverChallenge temp |> hmacMd5 ntowfv2
    Assert.Equal("68cd0ab851e51c96aabc927bebef6a1c", actual |> toHex)

[<Fact>]
let ``MS-NLMP 4.2.4.2.1 LMv2 response reproduces from published inputs`` () =
    // Vector self-consistency: computeLmV2Response is private; the formula
    // HMAC_MD5(NTOWFv2, ServerChallenge || ClientChallenge) ||
    // ClientChallenge is MS-NLMP 4.3.2/4.2.4.2.1.
    let serverChallenge = unhex "0123456789abcdef"
    let clientChallenge = unhex "aaaaaaaaaaaaaaaa"
    let actual =
        Array.append serverChallenge clientChallenge
        |> hmacMd5 ntowfv2
        |> Array.append <| clientChallenge

    Assert.Equal("86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa", actual |> toHex)

[<Fact>]
let ``computeExportedSessionKey matches cross-implementation HMAC-MD5 session base key`` () =
    // SBK = HMAC_MD5(NTOWFv2, NTProofStr) per MS-NLMP 4.3.4; the expected
    // value is a cross-implementation check (Python hashlib), not a
    // spec-published literal — see header for why.
    let actual = computeExportedSessionKey ntowfv2 ntProofStr
    Assert.Equal("8de40ccadbc14a82f15cb0ad0de95ca3", actual |> toHex)

[<Fact>]
let ``encodeAuthenticateMessage reproduces MS-NLMP 4.2.4.3 AUTHENTICATE_MESSAGE layout`` () =
    // Expected bytes = the published 232-byte message with the 16-byte MIC
    // field (zeroed here) inserted at offset 72, payload offsets shifted
    // +16, and the 8-byte Version field zeroed — Fauli always writes MIC
    // and never writes Version; payload field order matches the published
    // order (LM, NT, Domain, User, Workstation, EncryptedSessionKey).
    let expected =
        "4e544c4d5353500003000000180018005800000054005400700000000c000c00c400000008000800d000000010001000d800000010001000e8000000358288e200000000000000000000000000000000000000000000000086c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa68cd0ab851e51c96aabc927bebef6a1c01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c00530065007200760065007200000000000000000044006f006d00610069006e00550073006500720043004f004d0050005500540045005200c5dad2544fc9799094ce1ce90bc9d03e"

    let actual =
        encodeAuthenticateMessage
            { negotiateFlags = 0xe2888235u
              lmResponse =
                unhex "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
              ntResponse = Array.append ntProofStr temp
              domain = "Domain"
              username = "User"
              workstation = "COMPUTER"
              encryptedRandomSessionKey =
                unhex "c5dad2544fc9799094ce1ce90bc9d03e"
              mic = Array.zeroCreate<byte> 16 }

    Assert.Equal(expected, actual |> toHex)

[<Fact>]
let ``computeMic matches cross-implementation HMAC-MD5 over N C A with zeroed MIC`` () =
    // Cross-implementation check (Python hashlib) of the MS-NLMP 3.1.5.12
    // MIC formula on fixed inputs: N = C = published CHALLENGE_MESSAGE,
    // A = the expected encoder output above with its MIC bytes zeroed.
    let sbk = unhex "8de40ccadbc14a82f15cb0ad0de95ca3"
    let auth = unhex "4e544c4d5353500003000000180018005800000054005400700000000c000c00c400000008000800d000000010001000d800000010001000e8000000358288e200000000000000000000000000000000000000000000000086c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa68cd0ab851e51c96aabc927bebef6a1c01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e0001000c00530065007200760065007200000000000000000044006f006d00610069006e00550073006500720043004f004d0050005500540045005200c5dad2544fc9799094ce1ce90bc9d03e"

    Assert.Equal("6e4e14c6a0ef9b38ac89a3adb5ec36de", computeMic sbk pubChallenge pubChallenge auth |> toHex)

[<Fact>]
let ``buildAuthenticateMessage places MIC at offset 72 keyed over zeroed-MIC messages`` () =
    // Spec-text invariant (MS-NLMP 3.1.5.12): the written MIC equals
    // HMAC_MD5(ExportedSessionKey, Negotiate || Challenge || Authenticate)
    // where the Authenticate message's own 16 MIC bytes are treated as
    // zero. Checked cross-primitive: expected via .NET HMACMD5 directly.
    let sbk = unhex "8de40ccadbc14a82f15cb0ad0de95ca3"
    let resp =
        { lmResponse = unhex "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
          ntResponse = Array.append ntProofStr temp
          exportedSessionKey = sbk
          encryptedRandomSessionKey =
            unhex "c5dad2544fc9799094ce1ce90bc9d03e" }

    let out =
        buildAuthenticateMessage 0xe2888235u resp pubChallenge pubChallenge "Domain" "User" "COMPUTER"

    let zeroed = Array.copy out
    Array.fill zeroed 72 16 0uy
    let expected = Array.concat [ pubChallenge; pubChallenge; zeroed ] |> hmacMd5 sbk
    Assert.Equal(expected |> toHex, out.[72 .. 87] |> toHex)
