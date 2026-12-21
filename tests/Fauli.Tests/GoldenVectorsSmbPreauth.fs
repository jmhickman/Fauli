module Fauli.Tests.GoldenVectorsSmbPreauth

open System
open Xunit
open Fauli.Smb.Handler

// ============================================================================
// SMB 3.1.1 preauth integrity hash chain ([MS-SMB2] section 3.2.5.2).
//
// No spec-published worked values exist anywhere surveyed (MS-SMB2 gives the
// algorithm text only), so per overseer disposition this family pins:
//   1. the spec-text invariants (zero initialization, request-then-response
//      fold order, SHA-512 chaining, cross-exchange continuation); and
//   2. cross-implementation vectors computed independently with Python
//      hashlib SHA-512 — cross-implementation checks, NOT spec-published
//      vectors.
// ============================================================================

let private toHex (b : byte array) =
    BitConverter.ToString(b).Replace("-", "").ToLowerInvariant()

let private ascii (s : string) : byte array = System.Text.Encoding.ASCII.GetBytes s

let private zeroHex64 = String('0', 128)

[<Fact>]
let ``MS-SMB2 3.2.5.2 invariant: initial PreauthIntegrityHashValue is 64 zero bytes`` () =
    Assert.Equal(zeroHex64, preauthZero |> toHex)

[<Fact>]
let ``cross-implementation: foldPreauth equals SHA-512 of hash concatenated with message`` () =
    // Python hashlib: sha512(zeros64 || b"NEGO-REQ")
    let expected =
        "9d5b0b155243bbddbcb16319fa8157d8bae4b2d543d99b668b656e7330c778a5"
        + "a255e47641e24c0c0b3ae144836a0c0ab16392cec26fc238b79dffaf39d4377c"

    let actual = foldPreauth preauthZero (ascii "NEGO-REQ") |> toHex
    Assert.Equal(expected, actual)

[<Fact>]
let ``cross-implementation: negotiate chain folds request then response`` () =
    // Python hashlib chain: H0 -> NEGO-REQ -> NEGO-RESP (spec order:
    // hash(zero || negotiate request), then hash(h || negotiate response)).
    let expected =
        "c62da6d509066415a37949ebd5728d608b0b16440fa258a78725c14f6486f799"
        + "b6d5318dd627294255f0e68666806c55129e013184422d53984311468bf13a60"

    let h1 = foldPreauth preauthZero (ascii "NEGO-REQ")
    let actual = foldPreauth h1 (ascii "NEGO-RESP") |> toHex

    Assert.Equal(expected, actual)

[<Fact>]
let ``MS-SMB2 3.2.5.2 invariant: fold order is request-then-response (swap differs)`` () =
    // Python hashlib on the swapped fold order — distinct from the
    // correct-order chain, pinning that the chain is order-sensitive and
    // Fauli's order matches the spec's request-then-response sequence.
    let h1 = foldPreauth preauthZero (ascii "NEGO-RESP")
    let swappedHex = foldPreauth h1 (ascii "NEGO-REQ") |> toHex

    let expectedSwapped =
        "577dd83ab396694a64c975f37376c57aa412149e351e33d80b24387e3a2ffca1"
        + "f053f3646d8bdb625c7fc628a20a00dd6a739ef27c1a6ae37efc81c36b9b3567"

    Assert.Equal(expectedSwapped, swappedHex)

    let correctHex =
        foldPreauth (foldPreauth preauthZero (ascii "NEGO-REQ")) (ascii "NEGO-RESP")
        |> toHex

    Assert.True(correctHex <> swappedHex)

[<Fact>]
let ``cross-implementation: chain continues across exchanges from the last hash`` () =
    // Continuation: the session-setup fold starts from the negotiate-chain
    // result, not from zero (MS-SMB2 3.2.5.2/3.2.5.5 fold sequence).
    let expected =
        "bb8a1a8ab2fb5f52bcf832f123b82015f425f065ddcfb4877f29c6065b969bb9"
        + "5e3f254a0e32c328e69170551bda33e64abe2e0cc0a1a867f564b3104221276e"

    let h2 = foldPreauth (foldPreauth preauthZero (ascii "NEGO-REQ")) (ascii "NEGO-RESP")
    let actual = foldPreauth h2 (ascii "SESSION-SETUP-1") |> toHex

    Assert.Equal(expected, actual)
