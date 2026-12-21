module Fauli.Tests.NtlmType3IntersectionTests

// Owner resilience request Tier-1 (2026-12-21): crafted Type2 flag sets
// against the production policies, asserting Type3 equals EXACTLY the
// intersection on both transports. Pins the third ruling (UNIFIED ON
// INTERSECTION) permanently: any regression to pass-through, or any
// accidental widening of the accepted set, fails a row.

open System
open Xunit

open Fauli.Ntlm.Encoding
open Fauli.Ntlm.Spnego
open Fauli.Smb.Handler
open Fauli.Ldap.Handler


/// Hand-built CHALLENGE_MESSAGE (MS-NLMP 2.2.1.2) carrying exactly the
/// given NegotiateFlags: empty TargetName/TargetInfo, fixed challenge.
let private craftedType2 (flags : uint32) : byte array =
    let b = Array.zeroCreate 56
    Array.Copy(Text.Encoding.ASCII.GetBytes "NTLMSSP", 0, b, 0, 7)
    b.[8] <- 2uy // MessageType = CHALLENGE_MESSAGE
    Array.Copy(BitConverter.GetBytes flags, 0, b, 20, 4)
    for i in 24 .. 31 do
        b.[i] <- byte i
    b


/// NegotiateFlags of the raw Type3 inside the SPNEGO-wrapped token
/// (NTLMSSP signature + MessageType + six security buffers -> flags @ 60).
let private type3FlagsOf (token : byte array) : uint32 =
    let text = Text.Encoding.ASCII.GetString token
    let idx = text.IndexOf "NTLMSSP"
    Assert.True(idx >= 0, "no NTLMSSP blob inside the Type3 token")
    BitConverter.ToUInt32(token, idx + 60)


let private creds : NtlmSpnegoCreds =
    { user = "matrixuser"
      domain = "MATRIX"
      password = "matrixpw"
      workstation = "MACHINE1" }


let private type3FlagsWith (policy : NtlmSpnegoPolicy) (serverFlags : uint32) : uint32 =
    let type1 = buildType1 policy creds
    let type2 = craftedType2 serverFlags
    match completeType3 policy creds type1 (Ok type2) with
    | Ok t3 -> type3FlagsOf t3.token
    | Error e -> failwithf "completeType3 failed for server flags 0x%X: %A" serverFlags e


let private o = smbNtlmType1Flags
let private l = ldapNtlmType1Flags


[<Fact>]
let ``SMB Type3 equals the exact intersection for every crafted Type2 (Tier-1 matrix)`` () =
    let minimal = NtlmFlags.NegotiateNtlm ||| NtlmFlags.NegotiateUnicode ||| NtlmFlags.NegotiateTargetInfo ||| NtlmFlags.Negotiate128
    let domainVariant = (o &&& ~~~NtlmFlags.TargetTypeServer) ||| NtlmFlags.TargetTypeDomain
    let noEss = o &&& ~~~NtlmFlags.NegotiateExtendedSessionSecurity
    let sealNoSign = o &&& ~~~NtlmFlags.NegotiateSign
    let no128no56 = o &&& ~~~(NtlmFlags.Negotiate128 ||| NtlmFlags.Negotiate56)
    // name, server-crafted Type2 flags, hand-written expected Type3:
    // each expected spells the INTENT (which bits the intersection must
    // drop or keep), not a restatement of the implementation formula.
    let rows : (string * uint32 * uint32) array =
        [| "server mirrors our Type1 set", o, o
           "server adds TARGET_INFO to a minimal set", minimal, minimal
           "target-type DOMAIN variant (no SERVER bit)", domainVariant, o &&& ~~~NtlmFlags.TargetTypeServer
           "target-type SERVER variant", o, o
           "ESS off", noEss, noEss
           "SEAL without SIGN", sealNoSign, sealNoSign &&& ~~~NtlmFlags.NegotiateSign
           "128 only (no 56)", o &&& ~~~NtlmFlags.Negotiate56, o &&& ~~~NtlmFlags.Negotiate56
           "56 only (no 128)", o &&& ~~~NtlmFlags.Negotiate128, o &&& ~~~NtlmFlags.Negotiate128
           "neither 128 nor 56", no128no56, no128no56
           "server adds flags we never requested", o ||| NtlmFlags.TargetTypeDomain, o |]
    for name, serverFlags, expected in rows do
        let actual = type3FlagsWith smbNtlmSpnegoPolicy serverFlags
        Assert.True(
            (actual = expected),
            $"[{name}] Type3=0x{actual:X8} expected=0x{expected:X8} (server=0x{serverFlags:X8})")


[<Fact>]
let ``LDAP Type3 keeps intersecting - ruling applies to both transports`` () =
    // SEAL is in the SMB set but NOT in LDAP's Type1: an echoing server
    // must still see it dropped on the LDAP transport.
    let server = l ||| NtlmFlags.NegotiateSeal ||| NtlmFlags.NegotiateSign
    Assert.Equal<uint32>(l, type3FlagsWith ldapNtlmSpnegoPolicy server)


[<Fact>]
let ``matrix is not vacuous - old pass-through stance would fail the extra-flags row`` () =
    // Negative control: with the retired id-passthrough stance the server's
    // extra TargetTypeDomain bit WOULD reach Type3. If this assertion ever
    // breaks, the matrix above stopped discriminating the ruling.
    let passthrough : NtlmSpnegoPolicy =
        { type1Flags = smbNtlmType1Flags
          type3Flags = id
          workstationFallback = "DESKTOP-HRMDRV" }
    let server = o ||| NtlmFlags.TargetTypeDomain
    Assert.Equal<uint32>(server, type3FlagsWith passthrough server)
    Assert.True((type3FlagsWith passthrough server) <> o, "control degenerated")
