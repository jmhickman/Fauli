module Fauli.Tests.WireLengthPolicyTests

open System
open Xunit

open Fauli.Wire
open Fauli.Kerberos.Parsing
open Fauli.Kerberos.TicketIngestion
open Fauli.Ldap.Handler


// ============================================================================
// Policy x edge-input matrix for Wire.decodeLength (refactor-plan 3.4 rev 4,
// ruling B amendment). Every stance of lenientBer and strictDer is pinned
// here; the per-parser adapters are pinned to these acceptance sets in their
// own migration commits.
// ============================================================================

type private Expectation =
    | Accepted of int * int
    | Rejected of LengthError

/// (row name, buffer with the length byte at pos 0, lenientBer verdict, strictDer verdict)
let private matrix : (string * byte array * Expectation * Expectation) list =
    let b (bytes: byte list) = Array.ofList bytes
    [
        "short form below boundary 127", b [ 0x7Buy ], Accepted(0x7B, 1), Accepted(0x7B, 1)
        "short form boundary 127", b [ 0x7Fuy ], Accepted(127, 1), Accepted(127, 1)
        "short form zero", b [ 0x00uy ], Accepted(0, 1), Accepted(0, 1)
        "long form 1 octet", b [ 0x81uy; 0x05uy ], Accepted(5, 2), Accepted(5, 2)
        "long form 2 octets", b [ 0x82uy; 0x01uy; 0x00uy ], Accepted(256, 3), Accepted(256, 3)
        "long form 3 octets", b [ 0x83uy; 0x01uy; 0x00uy; 0x00uy ], Accepted(65536, 4), Accepted(65536, 4)
        "long form 4 octets (strict boundary)",
        b [ 0x84uy; 0x01uy; 0x00uy; 0x00uy; 0x00uy ],
        Accepted(16777216, 5),
        Accepted(16777216, 5)
        "zero octets 0x90 (nibble zero, low7 16)",
        b [ 0x90uy ],
        Accepted(0, 1),
        Rejected(OctetCountTooLarge 16)
        "exotic leading 0x91 (nibble 1, low7 17)",
        b [ 0x91uy; 0x05uy ],
        Accepted(5, 2),
        Rejected(OctetCountTooLarge 17)
        "exotic leading 0x94 (nibble 4, low7 20)",
        b [ 0x94uy; 0x01uy; 0x02uy; 0x03uy; 0x04uy ],
        Accepted(16909060, 5),
        Rejected(OctetCountTooLarge 20)
        "exotic leading 0xA1 (nibble 1, low7 33)",
        b [ 0xA1uy; 0x05uy ],
        Accepted(5, 2),
        Rejected(OctetCountTooLarge 33)
        "exotic leading 0xF4 (nibble 4, low7 116)",
        b [ 0xF4uy; 0x01uy; 0x02uy; 0x03uy; 0x04uy ],
        Accepted(16909060, 5),
        Rejected(OctetCountTooLarge 116)
        "octet count 5",
        b [ 0x85uy; 0x00uy; 0x00uy; 0x00uy; 0x05uy; 0x2Auy ],
        Accepted(1322, 6),
        Rejected(OctetCountTooLarge 5)
        "indefinite 0x80", b [ 0x80uy ], Accepted(0, 1), Rejected IndefiniteRejected
        "truncated long-form octets (3 declared, 2 present)",
        b [ 0x83uy; 0x01uy; 0x02uy ],
        Rejected TruncatedLengthBytes,
        Rejected TruncatedLengthBytes
        "long form at buffer end (no octets present)",
        b [ 0x81uy ],
        Rejected TruncatedLengthBytes,
        Rejected TruncatedLengthBytes
        "buffer end edge (no length byte)",
        b [],
        Rejected TruncatedLengthBytes,
        Rejected TruncatedLengthBytes
    ]

let private check name (buffer: byte array) (policy: LengthPolicy) expectation =
    match decodeLength policy buffer 0, expectation with
    | Ok (length, nextPos), Accepted(expectedLen, expectedNext) ->
        Assert.True(
            (length = expectedLen && nextPos = expectedNext),
            $"{name}: expected Ok({expectedLen}, {expectedNext}), got Ok({length}, {nextPos})")
    | Error e, Rejected expected ->
        Assert.True((e = expected), $"{name}: expected Error {expected}, got Error {e}")
    | Ok (length, nextPos), Rejected expected ->
        Assert.Fail($"{name}: expected Error {expected}, got Ok({length}, {nextPos})")
    | Error e, Accepted _ ->
        Assert.Fail($"{name}: expected acceptance, got Error {e}")

[<Fact>]
let ``decodeLength under lenientBer matches the pinned acceptance set`` () =
    for name, buffer, lenientExpectation, _ in matrix do
        check name buffer lenientBer lenientExpectation


[<Fact>]
let ``decodeLength under strictDer matches the pinned acceptance set`` () =
    for name, buffer, _, strictExpectation in matrix do
        check name buffer strictDer strictExpectation


// ============================================================================
// Adapter pins: each parser must accept exactly its historical set.
// ============================================================================

let private octsTlv (lenBytes: byte list) (contentLen: int) : byte array =
    Array.append
        (Array.ofList ((byte 0x04) :: lenBytes))
        (Array.zeroCreate contentLen)


[<Fact>]
let ``Parsing adapter accepts exactly the lenientBer acceptance set`` () =
    let acceptedRows: (byte list * int) list =
        [
            ([ 0x7Fuy ], 127)
            ([ 0x80uy ], 0)
            ([ 0x90uy ], 0)
            ([ 0x81uy; 0x05uy ], 5)
            ([ 0x82uy; 0x01uy; 0x00uy ], 256)
            ([ 0x83uy; 0x01uy; 0x00uy; 0x00uy ], 65536)
            ([ 0x85uy; 0x00uy; 0x00uy; 0x00uy; 0x05uy; 0x2Auy ], 1322)
        ]
    for lenBytes, contentLen in acceptedRows do
        match parseBer (octsTlv lenBytes contentLen) with
        | BerOctetString content -> Assert.Equal(contentLen, content.Length)
        | other -> Assert.Fail($"length {lenBytes} should be accepted, got {other}")

    let rejectedBuffers: byte list list =
        [
            [ 0x04uy; 0x83uy; 0x01uy; 0x02uy ]
            [ 0x04uy; 0x81uy ]
            [ 0x04uy ]
        ]
    for buffer in rejectedBuffers do
        match parseBer (Array.ofList buffer) with
        | BerRaw _ -> ()
        | other -> Assert.Fail($"buffer {buffer} should be rejected, got {other}")


let private kirbiWithTrailingItem (item : byte list) : byte array =
    let pvno = [ 0xA0uy; 0x03uy; 0x02uy; 0x01uy; 0x05uy ]
    let encPart =
        [ 0xA3uy; 0x0Buy; 0x30uy; 0x09uy; 0xA0uy; 0x01uy; 0x12uy
          0xA2uy; 0x04uy; 0x04uy; 0x02uy; 0x30uy; 0x00uy ]
    let inner = pvno @ encPart @ item
    let content = byte 0x30 :: byte inner.Length :: inner
    Array.ofList (byte 0x76 :: byte content.Length :: content)


[<Fact>]
let ``TicketIngestion adapter accepts exactly the lenientBer acceptance set`` () =
    // The kirbi TLV walker must walk each accepted item (reaching NoTgtFound,
    // no TGT in this fixture) and reject truncated length bytes with the
    // pinned ParseError — matching its historical acceptance set.
    let acceptedItems: byte list list =
        [
            [ 0x05uy; 0x7Fuy ]
            [ 0x05uy; 0x80uy ]
            [ 0x05uy; 0x90uy ]
            [ 0x05uy; 0x81uy; 0x02uy ]
            [ 0x05uy; 0x82uy; 0x01uy; 0x00uy ]
            [ 0x05uy; 0x83uy; 0x01uy; 0x00uy; 0x00uy ]
            [ 0x05uy; 0x85uy; 0x00uy; 0x00uy; 0x00uy; 0x05uy; 0x2Auy ]
        ]
    for item in acceptedItems do
        match parseKirbi (kirbiWithTrailingItem item) with
        | Error NoTgtFound -> ()
        | other -> Assert.Fail($"item {item} should walk, got {other}")

    let rejectedItems: byte list list =
        [
            [ 0x05uy; 0x83uy; 0x01uy; 0x02uy ]
            [ 0x05uy; 0x81uy ]
            [ 0x05uy ]
        ]
    for item in rejectedItems do
        match parseKirbi (kirbiWithTrailingItem item) with
        | Error (ParseError "truncated BER length") -> ()
        | other -> Assert.Fail($"item {item} should truncate, got {other}")


let private bindResponseWithLeadingItem (item : byte list) : byte array =
    let tail =
        [ 0x0Auy; 0x01uy; 0x00uy // resultCode success
          0x04uy; 0x02uy; 0x44uy; 0x4Euy // matchedDN "DN"
          0x04uy; 0x03uy; 0x45uy; 0x52uy; 0x52uy ] // diagnosticMessage "ERR"
    let content = item @ tail
    Array.ofList (byte 0x61 :: byte content.Length :: content)


[<Fact>]
let ``Ldap adapter accepts exactly the strictDer acceptance set`` () =
    // A leading OCTET STRING item: when the strict decoder accepts it the walk
    // continues and its content becomes matchedDN ("+"); when the decoder (or
    // the span check) rejects it the walk stops before any string and
    // matchedDN stays empty — pinning the historical strictDer set.
    let dnOf (item : byte list) =
        match parseBindResponse (bindResponseWithLeadingItem item) with
        | Ok r -> r.matchedDN
        | Error e -> failwith $"bind response parse failed: {e}"

    let acceptedItems: byte list list =
        [
            [ 0x04uy; 0x01uy; 0x2Buy ]
            [ 0x04uy; 0x81uy; 0x01uy; 0x2Buy ]
            [ 0x04uy; 0x82uy; 0x00uy; 0x01uy; 0x2Buy ]
            [ 0x04uy; 0x83uy; 0x00uy; 0x00uy; 0x01uy; 0x2Buy ]
            [ 0x04uy; 0x84uy; 0x00uy; 0x00uy; 0x00uy; 0x01uy; 0x2Buy ]
        ]
    for item in acceptedItems do
        Assert.True(dnOf item = "+", $"item {item} should be walked, matchedDN was wrong")

    let rejectedItems: byte list list =
        [
            [ 0x04uy; 0x80uy ]
            [ 0x04uy; 0x90uy ]
            [ 0x04uy; 0x85uy; 0x00uy; 0x00uy; 0x00uy; 0x00uy; 0x01uy; 0x2Buy ]
            [ 0x04uy; 0x82uy; 0x01uy ]
            // Low7Bits mask: the pre-amendment Ldap decoder rejected these
            // oversized counts (0x7F mask > 4) — the adapter must too.
            [ 0x04uy; 0x91uy; 0x05uy ]
            [ 0x04uy; 0x94uy; 0x01uy; 0x02uy; 0x03uy; 0x04uy ]
            [ 0x04uy; 0xA1uy; 0x05uy ]
            [ 0x04uy; 0xF4uy; 0x01uy; 0x02uy; 0x03uy; 0x04uy ]
        ]
    for item in rejectedItems do
        Assert.True(dnOf item = "", $"item {item} should stop the walk, got matchedDN")
