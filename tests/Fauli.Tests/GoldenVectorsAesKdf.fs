module Fauli.Tests.GoldenVectorsAesKdf

open System
open System.Text
open Xunit
open Fauli.Kerberos.Encryption

// ============================================================================
// Golden vectors: AES string-to-key, DK, DR.
//
// Provenance (two classes, kept separate by test-name prefix):
//
//   * Published vectors: RFC 3962 appendix B (s2k = DK(PBKDF2 output,
//     "kerberos"), RFC 3962 section 4), MIT krb5 t_derive.c (DK with
//     usage markers; RFC 3961 section 5.1/5.3 semantics), RFC 6070
//     (PBKDF2-HMAC-SHA1).
//
//   * Cross-implementation checks (NOT spec-published): expected values
//     computed independently with Python hashlib.pbkdf2_hmac (see
//     pbkdf2_cross.py in the research notes) to cover the 4096-iteration
//     default that no published vector exercises.
// ============================================================================

let private toHex (b : byte array) =
    BitConverter.ToString(b).Replace("-", "").ToLowerInvariant()

let private unhex (s : string) : byte array =
    Array.init (s.Length / 2) (fun i -> Convert.ToByte(s.Substring(2 * i, 2), 16))

let private kerberosConstant () = Encoding.ASCII.GetBytes "kerberos"

// ---------------------------------------------------------------------------
// RFC 3962 appendix B: key = DK(PBKDF2-HMAC-SHA1 output, "kerberos").
// The published PBKDF2 output is fed to the internal DK step; the
// published AES key is the expected value. 128-bit and 256-bit.
// ---------------------------------------------------------------------------

[<Theory>]
// Iteration count = 1, "password" / "ATHENA.MIT.EDUraeburn"
[<InlineData("cdedb5281bb2f801565a1122b2563515", "42263c6e89f4fc28b8df68ee09799f15")>]
// Iteration count = 2
[<InlineData("01dbee7f4a9e243e988b62c73cda935d", "c651bf29e2300ac27fa469d693bdda13")>]
// Iteration count = 1200
[<InlineData("5c08eb61fdf71e4e4ec3cf6ba1f5512b", "4c01cd46d632d01e6dbe230a01ed642a")>]
// Iteration count = 5, salt = 0x1234567878563412
[<InlineData("d1daa78615f287e6a1c8b120d7062a49", "e9b23d52273747dd5c35cb55be619d8e")>]
// Iteration count = 1200, 64-character pass phrase
[<InlineData("139c30c0966bc32ba55fdbf212530ac9", "59d1bb789a828b1aa54ef9c2883f69ed")>]
// Iteration count = 1200, 65-character pass phrase
[<InlineData("9ccad6d468770cd51b10e6a68721be61", "cb8005dc5f90179a7f02104c0018751d")>]
// Iteration count = 50, g-clef pass phrase, salt "EXAMPLE.COMpianist"
[<InlineData("6b9cf26d45455a43a5b8bb276a403b39", "f149c1f2e154a73452d43e7fe62a56e5")>]
let ``RFC 3962 appendix B s2k DK step matches published 128-bit AES key``
    (pbkdf2Out : string)
    (expectedKey : string)
    =
    let actual = aesDerive (unhex pbkdf2Out) (kerberosConstant ())
    Assert.Equal(expectedKey, actual |> toHex)

[<Theory>]
// Iteration count = 1
[<InlineData(
    "cdedb5281bb2f801565a1122b25635150ad1f7a04bb9f3a333ecc0e2e1f70837",
    "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161")>]
// Iteration count = 2
[<InlineData(
    "01dbee7f4a9e243e988b62c73cda935da05378b93244ec8f48a99e61ad799d86",
    "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff")>]
// Iteration count = 1200
[<InlineData(
    "5c08eb61fdf71e4e4ec3cf6ba1f5512ba7e52ddbc5e5142f708a31e2e62b1e13",
    "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a")>]
// Iteration count = 5, salt = 0x1234567878563412
[<InlineData(
    "d1daa78615f287e6a1c8b120d7062a493f98d203e6be49a6adf4fa574b6e64ee",
    "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31")>]
// Iteration count = 1200, 64-character pass phrase
[<InlineData(
    "139c30c0966bc32ba55fdbf212530ac9c5ec59f1a452f5cc9ad940fea0598ed1",
    "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34")>]
// Iteration count = 1200, 65-character pass phrase
[<InlineData(
    "9ccad6d468770cd51b10e6a68721be611a8b4d282601db3b36be9246915ec82a",
    "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b")>]
// Iteration count = 50, g-clef pass phrase, salt "EXAMPLE.COMpianist"
[<InlineData(
    "6b9cf26d45455a43a5b8bb276a403b39e7fe37a0c41e02c281ff3069e1e94f52",
    "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e")>]
let ``RFC 3962 appendix B s2k DK step matches published 256-bit AES key``
    (pbkdf2Out : string)
    (expectedKey : string)
    =
    let actual = aesDerive (unhex pbkdf2Out) (kerberosConstant ())
    Assert.Equal(expectedKey, actual |> toHex)

// ---------------------------------------------------------------------------
// MIT krb5 t_derive.c: DK(key, keyusage 2 || usage marker) for the
// RFC 3961 derivation. The AES-128 input key is the RFC 3962 appendix B
// iteration-count-1 128-bit AES key; the AES-256 input key is the
// corresponding 256-bit key.
// ---------------------------------------------------------------------------

let private aes128Key () = unhex "42263c6e89f4fc28b8df68ee09799f15"
let private aes256Key () =
    unhex "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"

[<Theory>]
[<InlineData(0x99uy, "34280a382bc92769b2da2f9ef066854b")>]
[<InlineData(0xAAuy, "5b14fc4e250e14ddf9dccf1af6674f53")>]
[<InlineData(0x55uy, "4ed31063621684f09ae8d89991af3e8f")>]
let ``MIT t_derive DK with usage marker matches published AES-128 derivation``
    (marker : byte)
    (expected : string)
    =
    let actual = aesDerive (aes128Key ()) (buildUsageConstant 2 marker)
    Assert.Equal(expected, actual |> toHex)

[<Theory>]
[<InlineData(0x99uy, "bfab388bdcb238e9f9c98d6a878304f04d30c82556375ac507a7a852790f4674")>]
[<InlineData(0xAAuy, "c7cfd9cd75fe793a586a542d87e0d1396f1134a104bb1a9190b8c90ada3ddf37")>]
[<InlineData(0x55uy, "97151b4c76945063e2eb0529dc067d97d7bba90776d8126d91f34f3101aea8ba")>]
let ``MIT t_derive DK with usage marker matches published AES-256 derivation``
    (marker : byte)
    (expected : string)
    =
    let actual = aesDerive (aes256Key ()) (buildUsageConstant 2 marker)
    Assert.Equal(expected, actual |> toHex)

// ---------------------------------------------------------------------------
// RFC 6070: PBKDF2-HMAC-SHA1 published test vectors.
// ---------------------------------------------------------------------------

[<Theory>]
[<InlineData("password", "salt", 1, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6")>]
[<InlineData("password", "salt", 2, 20, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")>]
[<InlineData("password", "salt", 4096, 20, "4b007901b765489abead49d926f721d065a429c1")>]
[<InlineData(
    "passwordPASSWORDpassword",
    "saltSALTsaltSALTsaltSALTsaltSALTsalt",
    4096,
    25,
    "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")>]
[<InlineData("pass\000word", "sa\000lt", 4096, 16, "56fa6aa75548099dcc37d7f03425e0c3")>]
let ``pbkdf2 matches RFC 6070 published vectors``
    (password : string)
    (salt : string)
    (iterations : int)
    (dkLen : int)
    (expected : string)
    =
    let actual =
        pbkdf2
            (Encoding.UTF8.GetBytes password)
            (Encoding.UTF8.GetBytes salt)
            iterations
            dkLen
    Assert.Equal(expected, actual |> toHex)

[<Fact>]
let ``pbkdf2 matches RFC 6070 16777216-iteration vector`` () =
    let actual =
        pbkdf2
            (Encoding.UTF8.GetBytes "password")
            (Encoding.UTF8.GetBytes "salt")
            16_777_216
            20
    Assert.Equal("eefe3d61cd4da4e4e9945b3d6ba2158c2634e984", actual |> toHex)

// ---------------------------------------------------------------------------
// Cross-implementation checks (Python hashlib.pbkdf2_hmac, SHA-1, 4096
// iterations — the RFC 3962 section 4 default that no published vector
// covers). These are NOT spec-published vectors; they pin Fauli's PBKDF2
// layer at the production iteration count against an independent
// implementation.
// ---------------------------------------------------------------------------

[<Theory>]
[<InlineData("password", "ATHENA.MIT.EDUraeburn", 16, "b73983792c591753202b6618400c66c3")>]
[<InlineData(
    "password",
    "ATHENA.MIT.EDUraeburn",
    32,
    "b73983792c591753202b6618400c66c36343168031efc3edc2e95cace62bd561")>]
[<InlineData("Password", "EXAMPLE.COMpuser", 16, "208134847da502192b97e55429b33366")>]
[<InlineData(
    "beefb33fBeef",
    "WIN-5DMBVPFVIK1Administrator",
    32,
    "98f2836a73b96b358a623f7e57a49da6d9f3d34fd47c664883f76e6fd8002ac6")>]
let ``pbkdf2 at 4096 iterations matches Python hashlib cross-implementation value``
    (password : string)
    (salt : string)
    (dkLen : int)
    (expected : string)
    =
    let actual =
        pbkdf2
            (Encoding.UTF8.GetBytes password)
            (Encoding.UTF8.GetBytes salt)
            4096
            dkLen
    Assert.Equal(expected, actual |> toHex)

// ---------------------------------------------------------------------------
// End-to-end composition: the full string-to-key (public stringToKey) at
// the 4096-iteration default equals DK(hashlib PBKDF2 output, "kerberos"),
// pinning salt encoding, iteration count, and layer composition. The
// pbkdf2 layer is cross-checked against Python hashlib above; the DK step
// itself is pinned by the RFC 3962 appendix B vectors.
// ---------------------------------------------------------------------------

[<Fact>]
let ``stringToKey composes hashlib-checked PBKDF2 with DK over kerberos constant`` () =
    let pbkdf2Out = unhex "b73983792c591753202b6618400c66c3"
    let expected = aesDerive pbkdf2Out (kerberosConstant ())
    let actual =
        stringToKey EncryptionType.AES128_CTS_HMAC_SHA1_96 "password" "ATHENA.MIT.EDUraeburn"
    match actual with
    | Error e -> failwith $"stringToKey failed: {e}"
    | Ok key -> Assert.Equal(expected |> toHex, key.contents |> toHex)
