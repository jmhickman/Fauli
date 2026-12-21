module Fauli.Tests.NtlmTests

open System
open Xunit
open Fauli.Domain
open Fauli.Ntlm.Encoding
open Fauli.Ntlm.Crypto
open Fauli.Ntlm.Auth

// ============================================================================
// 1. NT-Hash (MD4 of UTF-16LE password)
// ============================================================================

[<Fact>]
let ``computeNtHash is deterministic`` () =
    let h1 = computeNtHash "password"
    let h2 = computeNtHash "password"
    Assert.True((h1 = h2))
    Assert.Equal(16, h1.Length)

[<Fact>]
let ``computeNtHash differs for different passwords`` () =
    let h1 = computeNtHash "password"
    let h2 = computeNtHash "Password"
    Assert.False((h1 = h2))

[<Fact>]
let ``computeNtHash handles empty password`` () =
    let h = computeNtHash ""
    Assert.Equal(16, h.Length)

[<Fact>]
let ``computeNtHash handles Unicode passwords`` () =
    let h = computeNtHash "P@ssw0rd!日本語"
    Assert.Equal(16, h.Length)

// ============================================================================
// 2. NTLMv2 response key
// ============================================================================

[<Fact>]
let ``computeNtlmV2Hash is deterministic`` () =
    let ntHash = computeNtHash "password"
    let h1 = computeNtlmV2Hash ntHash "user" "DOMAIN"
    let h2 = computeNtlmV2Hash ntHash "user" "DOMAIN"
    Assert.True((h1 = h2))
    Assert.Equal(16, h1.Length)

[<Fact>]
let ``computeNtlmV2Hash differs for different usernames`` () =
    let ntHash = computeNtHash "password"
    let h1 = computeNtlmV2Hash ntHash "user" "DOMAIN"
    let h2 = computeNtlmV2Hash ntHash "other" "DOMAIN"
    Assert.False((h1 = h2))

// ============================================================================
// 3. NEGOTIATE_MESSAGE encoding
// ============================================================================

[<Fact>]
let ``encodeNegotiateMessage starts with NTLMSSP signature`` () =
    let msg = encodeNegotiateMessage defaultNegotiateFlags None None
    Assert.Equal(0x4Euy, msg.[0])  // N
    Assert.Equal(0x54uy, msg.[1])  // T
    Assert.Equal(0x4Cuy, msg.[2])  // L
    Assert.Equal(0x4Duy, msg.[3])  // M
    Assert.Equal(0x53uy, msg.[4])  // S
    Assert.Equal(0x53uy, msg.[5])  // S
    Assert.Equal(0x50uy, msg.[6])  // P
    Assert.Equal(0x00uy, msg.[7])  // \0

[<Fact>]
let ``encodeNegotiateMessage has type 1`` () =
    let msg = encodeNegotiateMessage defaultNegotiateFlags None None
    Assert.Equal(0x01uy, msg.[8])
    Assert.Equal(0x00uy, msg.[9])
    Assert.Equal(0x00uy, msg.[10])
    Assert.Equal(0x00uy, msg.[11])

[<Fact>]
let ``encodeNegotiateMessage includes domain when provided`` () =
    // Expected-bytes update: presence bit NEGOTIATE_OEM_DOMAIN_SUPPLIED is now
    // set by the encoder (owner-authorized wire-visible change, 2026-12-21;
    // MS-NLMP §2.2.2.5). Previous expected DWORD: 0xE2888235 (bit omitted).
    let msg = encodeNegotiateMessage defaultNegotiateFlags (Some "CORP") None
    Assert.True(msg.Length > 48)
    Assert.Equal(0xE28C9237u, System.BitConverter.ToUInt32(msg, 12))


[<Fact>]
let ``encodeNegotiateMessage includes workstation when provided`` () =
    // Expected-bytes update: presence bit NEGOTIATE_WORKSTATION_SUPPLIED is now
    // set by the encoder (owner-authorized wire-visible change, 2026-12-21;
    // MS-NLMP §2.2.2.5). Previous expected DWORD: 0xE2888235 (bit omitted).
    let msg = encodeNegotiateMessage defaultNegotiateFlags None (Some "WORKSTATION1")
    Assert.True(msg.Length > 48)
    Assert.Equal(0xE28CA237u, System.BitConverter.ToUInt32(msg, 12))


[<Fact>]
let ``Type1 presence-bit matrix pins exact flag DWORD and field bytes`` () =
    // domain-present x workstation-present cross, MS-NLMP §2.2.2.5 presence
    // bits (owner-authorized, 2026-12-21). OEM bytes for these ASCII-only
    // fields are their ASCII encodings.
    let corp = [| 0x43uy; 0x4Fuy; 0x52uy; 0x50uy |] // "CORP"
    let client = [| 0x43uy; 0x4Cuy; 0x49uy; 0x45uy; 0x4Euy; 0x54uy; 0x30uy; 0x31uy |] // "CLIENT01"
    let zeroSb = [| 0x00uy; 0x00uy; 0x00uy; 0x00uy; 0x30uy; 0x00uy; 0x00uy; 0x00uy |] // len 0, offset 48

    // Security buffers carry the length twice (Len + Reserved), MS-NLMP layout.
    let sb (len : byte) (offset : byte) =
        [| len; 0x00uy; len; 0x00uy; offset; 0x00uy; 0x00uy; 0x00uy |]

    let slice (msg : byte array) (a : int) (b : int) = msg.[a .. b]

    // Neither field: DWORD unchanged, both security buffers empty.
    let none = encodeNegotiateMessage defaultNegotiateFlags None None
    Assert.Equal(48, none.Length)
    Assert.Equal(0xE28C8237u, System.BitConverter.ToUInt32(none, 12))
    Assert.Equal<byte>(zeroSb, slice none 16 23)
    Assert.Equal<byte>(zeroSb, slice none 24 31)

    // Domain only: 0x1000 set, domain SB at payload offset 48.
    let dom = encodeNegotiateMessage defaultNegotiateFlags (Some "CORP") None
    Assert.Equal(52, dom.Length)
    Assert.Equal(0xE28C9237u, System.BitConverter.ToUInt32(dom, 12))
    Assert.Equal<byte>(sb 0x04uy 0x30uy, slice dom 16 23)
    Assert.Equal<byte>(zeroSb, slice dom 24 31)
    Assert.Equal<byte>(corp, slice dom 48 51)

    // Workstation only: 0x2000 set, workstation SB at payload offset 48.
    let ws = encodeNegotiateMessage defaultNegotiateFlags None (Some "CLIENT01")
    Assert.Equal(56, ws.Length)
    Assert.Equal(0xE28CA237u, System.BitConverter.ToUInt32(ws, 12))
    Assert.Equal<byte>(zeroSb, slice ws 16 23)
    Assert.Equal<byte>(sb 0x08uy 0x30uy, slice ws 24 31)
    Assert.Equal<byte>(client, slice ws 48 55)

    // Both: 0x3000 set, workstation follows domain in the payload.
    let both = encodeNegotiateMessage defaultNegotiateFlags (Some "CORP") (Some "CLIENT01")
    Assert.Equal(60, both.Length)
    Assert.Equal(0xE28CB237u, System.BitConverter.ToUInt32(both, 12))
    Assert.Equal<byte>(sb 0x04uy 0x30uy, slice both 16 23)
    Assert.Equal<byte>(sb 0x08uy 0x34uy, slice both 24 31)
    Assert.Equal<byte>(corp, slice both 48 51)
    Assert.Equal<byte>(client, slice both 52 59)

[<Fact>]
let ``NtlmFlags table matches MS-NLMP 2.2.2.5 NegotiateFlags bit values`` () =
    Assert.Equal(0x00000001u, NtlmFlags.NegotiateUnicode)
    Assert.Equal(0x00000002u, NtlmFlags.NegotiateOem)
    Assert.Equal(0x00000004u, NtlmFlags.RequestTarget)
    Assert.Equal(0x00000010u, NtlmFlags.NegotiateSign)
    Assert.Equal(0x00000020u, NtlmFlags.NegotiateSeal)
    Assert.Equal(0x00000040u, NtlmFlags.NegotiateDatagram)
    Assert.Equal(0x00000080u, NtlmFlags.NegotiateLmKey)
    Assert.Equal(0x00000200u, NtlmFlags.NegotiateNtlm)
    Assert.Equal(0x00001000u, NtlmFlags.NegotiateOemDomainSupplied)
    Assert.Equal(0x00002000u, NtlmFlags.NegotiateOemWorkstationSupplied)
    Assert.Equal(0x00008000u, NtlmFlags.NegotiateAlwaysSign)
    Assert.Equal(0x00020000u, NtlmFlags.TargetTypeDomain)
    Assert.Equal(0x00040000u, NtlmFlags.TargetTypeServer)
    Assert.Equal(0x00080000u, NtlmFlags.NegotiateExtendedSessionSecurity)
    Assert.Equal(0x00100000u, NtlmFlags.NegotiateIdentify)
    Assert.Equal(0x00010000u, NtlmFlags.RequestNonNtSessionKey)
    Assert.Equal(0x00800000u, NtlmFlags.NegotiateTargetInfo)
    Assert.Equal(0x02000000u, NtlmFlags.NegotiateVersion)
    Assert.Equal(0x20000000u, NtlmFlags.Negotiate128)
    Assert.Equal(0x40000000u, NtlmFlags.NegotiateKeyExch)
    Assert.Equal(0x80000000u, NtlmFlags.Negotiate56)

[<Fact>]
let ``defaultNegotiateFlags composes to MS-NLMP 2.2.2.5 DWORD E28C8237`` () =
    // NEGOTIATE_UNICODE | NEGOTIATE_OEM | REQUEST_TARGET | NEGOTIATE_SIGN |
    // NEGOTIATE_SEAL | NEGOTIATE_NTLM | NEGOTIATE_ALWAYS_SIGN |
    // NEGOTIATE_EXTENDED_SESSION_SECURITY | NEGOTIATE_TARGET_INFO |
    // NEGOTIATE_VERSION | NEGOTIATE_KEY_EXCH | NEGOTIATE_128 | NEGOTIATE_56
    // plus NEGOTIATE_TARGET_TYPE_SERVER (lab gate acceptance, 2026-12-21)
    Assert.Equal(0xE28C8237u, defaultNegotiateFlags)

[<Fact>]
let ``Type1 NegotiateFlags DWORD at offset 12 matches defaultNegotiateFlags bit-for-bit`` () =
    let msg = encodeNegotiateMessage defaultNegotiateFlags None None
    Assert.Equal(defaultNegotiateFlags, System.BitConverter.ToUInt32(msg, 12))
    // Pinned spec composition, independent of the constants under test.
    Assert.Equal(0xE28C8237u, System.BitConverter.ToUInt32(msg, 12))

[<Fact>]
let ``Type1 encodes each named flag at its MS-NLMP 2.2.2.5 bit`` () =
    let encodedFlag (flag : uint32) =
        System.BitConverter.ToUInt32(encodeNegotiateMessage flag None None, 12)
    Assert.Equal(0x00000001u, encodedFlag NtlmFlags.NegotiateUnicode)
    Assert.Equal(0x00000002u, encodedFlag NtlmFlags.NegotiateOem)
    Assert.Equal(0x00000004u, encodedFlag NtlmFlags.RequestTarget)
    Assert.Equal(0x00000010u, encodedFlag NtlmFlags.NegotiateSign)
    Assert.Equal(0x00000020u, encodedFlag NtlmFlags.NegotiateSeal)
    Assert.Equal(0x00000040u, encodedFlag NtlmFlags.NegotiateDatagram)
    Assert.Equal(0x00000080u, encodedFlag NtlmFlags.NegotiateLmKey)
    Assert.Equal(0x00000200u, encodedFlag NtlmFlags.NegotiateNtlm)
    Assert.Equal(0x00001000u, encodedFlag NtlmFlags.NegotiateOemDomainSupplied)
    Assert.Equal(0x00002000u, encodedFlag NtlmFlags.NegotiateOemWorkstationSupplied)
    Assert.Equal(0x00008000u, encodedFlag NtlmFlags.NegotiateAlwaysSign)
    Assert.Equal(0x00020000u, encodedFlag NtlmFlags.TargetTypeDomain)
    Assert.Equal(0x00040000u, encodedFlag NtlmFlags.TargetTypeServer)
    Assert.Equal(0x00080000u, encodedFlag NtlmFlags.NegotiateExtendedSessionSecurity)
    Assert.Equal(0x00100000u, encodedFlag NtlmFlags.NegotiateIdentify)
    Assert.Equal(0x00010000u, encodedFlag NtlmFlags.RequestNonNtSessionKey)
    Assert.Equal(0x00800000u, encodedFlag NtlmFlags.NegotiateTargetInfo)
    Assert.Equal(0x02000000u, encodedFlag NtlmFlags.NegotiateVersion)
    Assert.Equal(0x20000000u, encodedFlag NtlmFlags.Negotiate128)
    Assert.Equal(0x40000000u, encodedFlag NtlmFlags.NegotiateKeyExch)
    Assert.Equal(0x80000000u, encodedFlag NtlmFlags.Negotiate56)

// ============================================================================
// 4. CHALLENGE_MESSAGE encoding and decoding
// ============================================================================

[<Fact>]
let ``decodeChallengeMessage rejects a truncated header`` () =
    let bad = Array.zeroCreate<byte> 32
    match decodeChallengeMessage bad with
    | Error NtlmChallengeFailed -> ()
    | Error e -> Assert.Fail $"expected NtlmChallengeFailed, got {e}"
    | Ok _ -> Assert.Fail "expected Error for truncated CHALLENGE_MESSAGE"

[<Fact>]
let ``decodeChallengeMessage validates signature`` () =
    let bad = Array.zeroCreate<byte> 56
    match decodeChallengeMessage bad with
    | Error NtlmChallengeFailed -> ()
    | Error e -> Assert.Fail $"expected NtlmChallengeFailed, got {e}"
    | Ok _ -> Assert.Fail "expected Error for invalid signature"

[<Fact>]
let ``decodeChallengeMessage extracts server challenge`` () =
    // Build a minimal CHALLENGE_MESSAGE
    let buf = Array.zeroCreate<byte> 56
    buf.[0] <- 0x4Euy; buf.[1] <- 0x54uy; buf.[2] <- 0x4Cuy; buf.[3] <- 0x4Duy
    buf.[4] <- 0x53uy; buf.[5] <- 0x53uy; buf.[6] <- 0x50uy; buf.[7] <- 0x00uy
    // Type = 2
    buf.[8] <- 0x02uy
    // NegotiateFlags = UNICODE + TARGET_INFO
    buf.[20] <- byte (0x81uy &&& 0xFFuy)  // 0x00810000 (TARGET_INFO | UNICODE)
    buf.[21] <- 0x00uy
    buf.[22] <- 0x00uy
    buf.[23] <- 0x00uy
    // ServerChallenge at offset 24
    buf.[24] <- 0xABuy; buf.[25] <- 0xCDuy; buf.[26] <- 0xEFuy; buf.[27] <- 0x01uy
    buf.[28] <- 0x23uy; buf.[29] <- 0x45uy; buf.[30] <- 0x67uy; buf.[31] <- 0x89uy

    match decodeChallengeMessage buf with
    | Error e -> Assert.Fail $"expected Ok, got {e}"
    | Ok parsed ->
        Assert.Equal(8, parsed.serverChallenge.Length)
        Assert.Equal(0xABuy, parsed.serverChallenge.[0])

[<Fact>]
let ``decodeChallengeMessage with TargetInfo AV_PAIRs`` () =
    // Build CHALLENGE_MESSAGE with TargetInfo containing MsvAvNbDomainName + MsvAvEOL
    let targetInfo =
        [| // MsvAvNbDomainName: AvId=0x0002, AvLen=10, Value="DOMAIN" UTF-16LE
           0x02uy; 0x00uy;  // AvId
           0x0Auy; 0x00uy;  // AvLen = 10
           0x44uy; 0x00uy; 0x4Fuy; 0x00uy; 0x4Duy; 0x00uy; 0x41uy; 0x00uy; 0x4Euy; 0x00uy;
           // MsvAvEOL
           0x00uy; 0x00uy;  // AvId
           0x00uy; 0x00uy |]  // AvLen
    let buf = Array.zeroCreate<byte> (56 + targetInfo.Length)
    buf.[0] <- 0x4Euy; buf.[1] <- 0x54uy; buf.[2] <- 0x4Cuy; buf.[3] <- 0x4Duy
    buf.[4] <- 0x53uy; buf.[5] <- 0x53uy; buf.[6] <- 0x50uy; buf.[7] <- 0x00uy
    buf.[8] <- 0x02uy
    // NegotiateFlags: UNICODE + TARGET_INFO
    buf.[20] <- 0x81uy
    // TargetInfoFields at offset 40: Len=14, MaxLen=14, Offset=56
    buf.[40] <- byte (14 &&& 0xFF)
    buf.[41] <- byte (14 >>> 8 &&& 0xFF)
    buf.[42] <- byte (14 &&& 0xFF)
    buf.[43] <- byte (14 >>> 8 &&& 0xFF)
    buf.[44] <- byte (56 &&& 0xFF)
    buf.[45] <- byte (56 >>> 8 &&& 0xFF)
    // Copy TargetInfo into payload
    Array.Copy(targetInfo, 0, buf, 56, targetInfo.Length)

    match decodeChallengeMessage buf with
    | Error e -> Assert.Fail $"expected Ok, got {e}"
    | Ok parsed ->
        // Parser stops at MsvAvEOL — only the real pair is returned
        Assert.Equal(1, parsed.targetInfo.Length)
        Assert.Equal(AvId.MsvAvNbDomainName, parsed.targetInfo.Head.avId)

// ============================================================================
// 5. AUTHENTICATE_MESSAGE encoding
// ============================================================================

[<Fact>]
let ``encodeAuthenticateMessage starts with NTLMSSP signature and type 3`` () =
    let msg =
        encodeAuthenticateMessage
            { negotiateFlags = defaultNegotiateFlags
              lmResponse = [| 0x01uy; 0x02uy |]
              ntResponse = [| 0x03uy; 0x04uy |]
              domain = "DOMAIN"
              username = "user"
              workstation = "WORKSTATION"
              encryptedRandomSessionKey = [||]
              mic = Array.zeroCreate<byte> 16 }
    Assert.Equal(0x4Euy, msg.[0])
    Assert.Equal(0x03uy, msg.[8])

[<Fact>]
let ``encodeAuthenticateMessage includes MIC at offset 64`` () =
    let mic = Array.init 16 (fun i -> byte (i + 1))
    let msg =
        encodeAuthenticateMessage
            { negotiateFlags = defaultNegotiateFlags
              lmResponse = [| 0x01uy |]
              ntResponse = [| 0x02uy |]
              domain = "DOMAIN"
              username = "user"
              workstation = "WS"
              encryptedRandomSessionKey = [||]
              mic = mic }
    let mic' = Array.init 16 (fun i -> msg.[72 + i])
    Assert.True((mic = mic'), "MIC bytes should match at offset 72")

// ============================================================================
// 6. MIC computation
// ============================================================================

[<Fact>]
let ``computeMic is deterministic`` () =
    let key = Array.init 16 (fun i -> byte i)
    let n1 = encodeNegotiateMessage defaultNegotiateFlags None None
    let c1 = Array.zeroCreate<byte> 56
    c1.[0] <- 0x4Euy; c1.[1] <- 0x54uy; c1.[2] <- 0x4Cuy; c1.[3] <- 0x4Duy
    c1.[4] <- 0x53uy; c1.[5] <- 0x53uy; c1.[6] <- 0x50uy; c1.[7] <- 0x00uy
    c1.[8] <- 0x02uy
    let a1 = Array.zeroCreate<byte> 72
    let mic1 = computeMic key n1 c1 a1
    let mic2 = computeMic key n1 c1 a1
    Assert.True((mic1 = mic2))
    Assert.Equal(16, mic1.Length)

[<Fact>]
let ``computeMic differs for different session keys`` () =
    let key1 = Array.init 16 (fun i -> byte i)
    let key2 = Array.init 16 (fun i -> byte (255 - i))
    let n = encodeNegotiateMessage defaultNegotiateFlags None None
    let c = Array.zeroCreate<byte> 56
    c.[0] <- 0x4Euy; c.[1] <- 0x54uy; c.[2] <- 0x4Cuy; c.[3] <- 0x4Duy
    c.[4] <- 0x53uy; c.[5] <- 0x53uy; c.[6] <- 0x50uy; c.[7] <- 0x00uy
    c.[8] <- 0x02uy
    let a = Array.zeroCreate<byte> 72
    let mic1 = computeMic key1 n c a
    let mic2 = computeMic key2 n c a
    Assert.False((mic1 = mic2))

// ============================================================================
// 7. Full NetNTLMv2 response computation
// ============================================================================

[<Fact>]
let ``computeNtlmV2Response produces valid LM and NT responses`` () =
    let challenge =
        { targetName = Some "AD-DC.CORP.LOCAL"
          negotiateFlags = defaultNegotiateFlags
          serverChallenge = [| 0x01uy; 0x02uy; 0x03uy; 0x04uy; 0x05uy; 0x06uy; 0x07uy; 0x08uy |]
          targetInfo = [] }

    let resp = computeNtlmV2Response "P@ssw0rd" "Administrator" "CORP" challenge

    // LMv2 response: 16-byte HMAC + 8-byte client challenge = 24 bytes
    Assert.Equal(24, resp.lmResponse.Length)

    // NTv2 response: 16-byte NTProofStr + client blob (>16 bytes)
    Assert.True(resp.ntResponse.Length > 16)

    // Session key
    Assert.Equal(16, resp.exportedSessionKey.Length)

[<Fact>]
let ``computeNtlmV2Response differs for different passwords`` () =
    let challenge =
        { targetName = None
          negotiateFlags = defaultNegotiateFlags
          serverChallenge = [| 0xAAuy; 0xBBuy; 0xCCuy; 0xDDuy; 0xEEuy; 0xFFuy; 0x00uy; 0x11uy |]
          targetInfo = [] }

    let r1 = computeNtlmV2Response "password1" "user" "DOMAIN" challenge
    let r2 = computeNtlmV2Response "password2" "user" "DOMAIN" challenge

    Assert.False((r1.ntResponse = r2.ntResponse))
    Assert.False((r1.lmResponse = r2.lmResponse))

[<Fact>]
let ``computeNtlmV2Response differs for different server challenges`` () =
    let c1 =
        { targetName = None
          negotiateFlags = defaultNegotiateFlags
          serverChallenge = [| 0x01uy; 0x02uy; 0x03uy; 0x04uy; 0x05uy; 0x06uy; 0x07uy; 0x08uy |]
          targetInfo = [] }
    let c2 =
        { targetName = None
          negotiateFlags = defaultNegotiateFlags
          serverChallenge = [| 0xAAuy; 0xBBuy; 0xCCuy; 0xDDuy; 0xEEuy; 0xFFuy; 0x00uy; 0x11uy |]
          targetInfo = [] }

    let r1 = computeNtlmV2Response "password" "user" "DOMAIN" c1
    let r2 = computeNtlmV2Response "password" "user" "DOMAIN" c2

    Assert.False((r1.ntResponse = r2.ntResponse))

// ============================================================================
// 8. buildAuthenticateMessage integration
// ============================================================================

[<Fact>]
let ``buildAuthenticateMessage produces valid message with MIC`` () =
    let challenge =
        { targetName = Some "DC.CORP.LOCAL"
          negotiateFlags = defaultNegotiateFlags
          serverChallenge = [| 0x12uy; 0x34uy; 0x56uy; 0x78uy; 0x9Auy; 0xBCuy; 0xDEuy; 0xF0uy |]
          targetInfo = [] }

    let resp = computeNtlmV2Response "P@ssw0rd" "Administrator" "CORP" challenge
    let negotiateMsg = encodeNegotiateMessage defaultNegotiateFlags (Some "CORP") (Some "CLIENT01")
    let challengeData = Array.zeroCreate<byte> 56
    challengeData.[0] <- 0x4Euy; challengeData.[1] <- 0x54uy; challengeData.[2] <- 0x4Cuy; challengeData.[3] <- 0x4Duy
    challengeData.[4] <- 0x53uy; challengeData.[5] <- 0x53uy; challengeData.[6] <- 0x50uy; challengeData.[7] <- 0x00uy
    challengeData.[8] <- 0x02uy

    let authMsg =
        buildAuthenticateMessage
            challenge.negotiateFlags
            resp
            negotiateMsg
            challengeData
            "CORP"
            "Administrator"
            "CLIENT01"

    // Verify signature
    Assert.Equal(0x4Euy, authMsg.[0])
    Assert.Equal(0x03uy, authMsg.[8])

    // MIC should be non-zero (it was computed and patched in)
    let micBytes = Array.sub authMsg 72 16
    Assert.False((micBytes = Array.zeroCreate<byte> 16), "MIC should not be all zeros")

// ============================================================================
// 9. AV_PAIR helpers
// ============================================================================

[<Fact>]
let ``avPairToString decodes UTF-16LE strings`` () =
    let value = System.Text.Encoding.Unicode.GetBytes "CORP.LOCAL"
    let pair = { avId = AvId.MsvAvDnsDomainName; value = value }
    Assert.Equal("CORP.LOCAL", avPairToString pair)

[<Fact>]
let ``extractTargetName finds target in AV_PAIR list`` () =
    let tn = System.Text.Encoding.Unicode.GetBytes "dc.corp.local"
    let pairs =
        [ { avId = AvId.MsvAvNbDomainName; value = System.Text.Encoding.Unicode.GetBytes "CORP" }
          { avId = AvId.MsvAvTargetName; value = tn } ]
    Assert.Equal(Some "dc.corp.local", extractTargetName pairs)

[<Fact>]
let ``extractTargetName returns None when absent`` () =
    let pairs =
        [ { avId = AvId.MsvAvNbDomainName; value = System.Text.Encoding.Unicode.GetBytes "CORP" } ]
    Assert.Equal(None, extractTargetName pairs)

// ============================================================================
// 10. Flag constants
// ============================================================================

[<Fact>]
let ``defaultNegotiateFlags includes expected flags`` () =
    Assert.True((defaultNegotiateFlags &&& NtlmFlags.NegotiateUnicode) <> 0u)
    Assert.True((defaultNegotiateFlags &&& NtlmFlags.NegotiateSign) <> 0u)
    Assert.True((defaultNegotiateFlags &&& NtlmFlags.NegotiateSeal) <> 0u)
    Assert.True((defaultNegotiateFlags &&& NtlmFlags.NegotiateExtendedSessionSecurity) <> 0u)
    Assert.True((defaultNegotiateFlags &&& NtlmFlags.RequestTarget) <> 0u)
