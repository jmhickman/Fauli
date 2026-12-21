module Fauli.Tests.AsReqWirePins

// AS-REQ wire pins for every builder entry point in Kerberos/Auth (plan §3.3).
// Pinned BEFORE the AS-REQ collapse so the merge has a net: each caller's
// exact bytes must survive the refactor unchanged.
//
// The random-nonce and clock-driven builders are pinned after canonicalizing
// exactly the two non-deterministic fields:
//   - the nonce (KDC-REQ-body [7]) is rewritten to the canonical minimal
//     INTEGER encoding of 42
//   - every GeneralizedTime (18 0F <15 ASCII>) is rewritten to 20991231235959Z
// The whole message is also re-encoded with minimal DER length forms: the
// encoder's length-form choice at the 127-byte boundary depends on the nonce
// value, so form normalization is part of canonicalization. Nothing else is
// touched, so every other byte of the wire format is pinned.

open System
open System.Text
open Xunit

open Fauli.Domain
open Fauli.Kerberos.Auth
open Fauli.Kerberos.Encryption


let private cryptoOk (result : Result<_, AuthError>) =
    match result with
    | Ok v -> v
    | Error e -> failwith $"expected Ok, got {e}"


let private toHex (b : byte array) : string =
    (b |> BitConverter.ToString).Replace("-", "")


let private fixedNow : DateTime = DateTime(2099, 12, 31, 23, 59, 59, DateTimeKind.Utc)


let private fixedKey : Key =
    { enctype = EncryptionType.AES256_CTS_HMAC_SHA1_96
      contents = Array.init 32 (fun i -> byte (i + 42)) }


/// Rewrite every GeneralizedTime value to 20991231235959Z.
let private canonicalTimes (b : byte array) : byte array =
    let out = Array.copy b
    let canon = Encoding.ASCII.GetBytes "20991231235959Z"
    let mutable i = 0
    while i + 17 <= out.Length do
        if out.[i] = 0x18uy && out.[i + 1] = 0x0Fuy then
            Array.blit canon 0 out (i + 2) 15
            i <- i + 17
        else
            i <- i + 1
    out


let private readDerLen (b : byte array) (p : int) : int * int =
    let first = int b.[p]
    match first < 0x80 with
    | true -> first, p + 1
    | false ->
        let n = first &&& 0x7F
        let mutable v = 0
        for k in 1 .. n do
            v <- v * 256 + int b.[p + k]
        v, p + 1 + n


let private derLenBytes (v : int) : byte list =
    match v < 0x80 with
    | true -> [ byte v ]
    | false ->
        let rec octets x acc =
            match x = 0 with
            | true -> acc
            | false -> octets (x >>> 8) (byte (x &&& 0xFF) :: acc)
        let bs = octets v []
        byte (0x80 + List.length bs) :: bs


let private integerBytes (v : int) : byte list =
    // Minimal non-negative INTEGER content.
    let rec octets x acc =
        match x = 0 with
        | true -> acc
        | false -> octets (x >>> 8) (byte (x &&& 0xFF) :: acc)
    match octets v [] with
    | [] -> [ 0x00uy ]
    | (head :: _) as bs when head >= 0x80uy -> 0x00uy :: bs
    | bs -> bs


/// Re-encode the message recursively: minimal DER length forms everywhere,
/// and the nonce context [7] rewritten to INTEGER 42.
let rec private renorm (b : byte array) (pos : int) (endPos : int) : byte list =
    let mutable acc : byte list = []
    let mutable p = pos
    while p < endPos do
        let tag = b.[p]
        let contentLen, next = readDerLen b (p + 1)
        let cs, ce = next, next + contentLen
        let content : byte list =
            let isCipherOctets = tag = 0x04uy && contentLen = 54
            let isWrappedSeq = tag = 0x04uy && contentLen > 0 && b.[cs] = 0x30uy
            if tag = 0xA7uy then
                // nonce context: INTEGER 42
                [ 0x02uy; 0x01uy; 0x2Auy ]
            elif isCipherOctets then
                // PA-ENC-TIMESTAMP cipher: Kerberos encryption prepends a
                // random confounder, so the ciphertext bytes are not
                // deterministic per call. Structure stays pinned; the crypto
                // itself is pinned by KerberosInternalsTests.
                List.replicate 54 0x00uy
            elif (int tag &&& 0x20) <> 0 || isWrappedSeq then
                renorm b cs ce
            else
                [ b.[cs .. ce - 1] |> Array.toList ] |> List.concat
        acc <- acc @ [ tag ] @ derLenBytes (List.length content) @ content
        p <- ce
    acc


let private canonicalize (b : byte array) : string =
    b
    |> fun x -> renorm x 0 x.Length
    |> Array.ofList
    |> canonicalTimes
    |> toHex


// ============================================================================
// Initial (pre-auth discovery) path
// ============================================================================

/// Canonicalized (nonce -> 42, times -> 20991231235959Z, minimal DER lengths).
let private initialPin =
    "6A81AF3081ACA103020105A20302010AA31530133011A10402020080A20904073005A0030101FFA48188308185A00703050050800000A1153013A003020101A10C300A1B087465737475736572A20B1B09544553545245414C4DA31E301CA003020101A11530131B066B72627467741B09544553545245414C4DA511180F32303939313233313233353935395AA611180F32303939313233313233353935395AA70302012AA80B3009020112020111020117"


/// Canonicalized (nonce -> 42, times -> 20991231235959Z, cipher octets -> zeros,
/// minimal DER lengths).
let private preAuthPin =
    "6A81F43081F1A103020105A20302010AA361305F3011A10402020080A20904073005A0030101FF304AA103020102A2430441303FA003020112A2380436000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000A48181307FA00703050050800000A1153013A003020101A10C300A1B087465737475736572A20B1B09544553545245414C4DA31E301CA003020101A11530131B066B72627467741B09544553545245414C4DA511180F32303939313233313233353935395AA611180F32303939313233313233353935395AA70302012AA8053003020112"


[<Fact>]
let ``buildInitialAsReq wire pin (nonce and time canonicalized)`` () =
    let req = buildInitialAsReq "testuser" "TESTREALM"
    Assert.Equal(0x6Auy, req.[0])
    Assert.Equal(initialPin, canonicalize req)


[<Fact>]
let ``buildInitialAsReqForProver wire pin matches buildInitialAsReq`` () =
    let req = buildInitialAsReqForProver "testuser" "TESTREALM" 42
    Assert.Equal(initialPin, canonicalize req)


// ============================================================================
// Pre-authenticated path
// ============================================================================

[<Fact>]
let ``buildAsReqWithPreAuth wire pin (nonce canonicalized, fixed key and time)`` () =
    let req = buildAsReqWithPreAuth "testuser" "TESTREALM" fixedKey fixedNow |> cryptoOk
    Assert.Equal(0x6Auy, req.[0])
    Assert.Equal(preAuthPin, canonicalize req)


[<Fact>]
let ``buildPreauthAsReqForProver wire pin matches buildAsReqWithPreAuth`` () =
    let req = buildPreauthAsReqForProver "testuser" "TESTREALM" fixedKey fixedNow 42 |> cryptoOk
    Assert.Equal(preAuthPin, canonicalize req)
