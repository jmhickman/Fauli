///
/// Pinned vectors for BerEncode re-encode length fields: below 65536 the
/// short and long DER forms; at and above 65536 the 0x83 long form carries
/// the full width (a low-16-bit truncation would declare 0 bytes at exactly
/// 64 KB).
module Fauli.Tests.BerEncodeLengthVectorsTests

open Xunit

open Fauli.Kerberos.Auth
open Fauli.Kerberos.Parsing


let private octets (n : int) = Array.zeroCreate<byte> n


let private prefix (encoded : byte array) (n : int) = encoded.[0 .. n - 1]


[<Fact>]
let ``65536-byte content encodes the 0x83 long form instead of the truncated 0x82 zero`` () =
    // Old berLen emitted 82 00 00 here (length truncated to the low 16 bits).
    let encoded = berEncodeValue (BerOctetString(octets 65536))
    Assert.Equal<byte>([| 0x04uy; 0x83uy; 0x01uy; 0x00uy; 0x00uy; 0x00uy |], prefix encoded 6)


[<Fact>]
let ``65535-byte content encodes 82 FF FF`` () =
    let encoded = berEncodeValue (BerOctetString(octets 65535))
    Assert.Equal<byte>([| 0x04uy; 0x82uy; 0xFFuy; 0xFFuy |], prefix encoded 4)


[<Fact>]
let ``short and long form boundaries at 127 and 128 stay byte-identical to the old berLen`` () =
    Assert.Equal<byte>([| 0x04uy; 0x7Fuy |], prefix (berEncodeValue (BerOctetString(octets 127))) 2)
    Assert.Equal<byte>([| 0x04uy; 0x81uy; 0x80uy |], prefix (berEncodeValue (BerOctetString(octets 128))) 3)


[<Fact>]
let ``64 KB content round-trips through the full BerEncode path`` () =
    let encoded = berEncodeValue (BerOctetString(octets 65536))
    match parseBer encoded with
    | BerOctetString content -> Assert.Equal(65536, content.Length)
    | other -> failwith $"64 KB round-trip should yield the OCTET STRING, got {other.GetType().Name}"
