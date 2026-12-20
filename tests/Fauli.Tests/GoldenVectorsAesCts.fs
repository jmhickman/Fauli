module Fauli.Tests.GoldenVectorsAesCts

open System
open System.Text
open Xunit
open Fauli.Kerberos.Encryption

// ============================================================================
// Golden vectors: AES-CBC ciphertext stealing (RFC 3962 section 3/4,
// appendix B "CBC with ciphertext stealing" vectors, all-zero IV) and the
// MIT krb5 t_decrypt.c end-to-end AES-CTS-HMAC vectors (published in the
// MIT reference implementation, exercising RFC 3961 section 5.1 DR key
// derivation plus CTS plus HMAC in the public decrypt path).
// ============================================================================

let private toHex (b : byte array) =
    BitConverter.ToString(b).Replace("-", "").ToLowerInvariant()

let private unhex (s : string) : byte array =
    Array.init (s.Length / 2) (fun i -> Convert.ToByte(s.Substring(2 * i, 2), 16))

// RFC 3962 appendix B CTS key: ASCII "chicken teriyaki".
let private ctsKey () = Encoding.ASCII.GetBytes "chicken teriyaki"

[<Theory>]
// 17-byte input
[<InlineData(
    "4920776f756c64206c696b652074686520",
    "c6353568f2bf8cb4d8a580362da7ff7f97")>]
// 31-byte input
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
    "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5")>]
// 33-byte input
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
    "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584")>]
// 47-byte input
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c",
    "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5")>]
// 48-byte input
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20",
    "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8")>]
// 64-byte input
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20616e6420776f6e746f6e20736f75702e",
    "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8")>]
let ``RFC 3962 appendix B CTS vectors match aesCtsEncrypt (zero IV)``
    (plainHex : string)
    (cipherHex : string)
    =
    Assert.Equal(cipherHex, aesCtsEncrypt (ctsKey ()) (unhex plainHex) |> toHex)

[<Theory>]
[<InlineData(
    "4920776f756c64206c696b652074686520",
    "c6353568f2bf8cb4d8a580362da7ff7f97")>]
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
    "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5")>]
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
    "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584")>]
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c",
    "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5")>]
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20",
    "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8")>]
[<InlineData(
    "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20616e6420776f6e746f6e20736f75702e",
    "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8")>]
let ``RFC 3962 appendix B CTS vectors match aesCtsDecrypt (zero IV)``
    (plainHex : string)
    (cipherHex : string)
    =
    Assert.Equal(plainHex, aesCtsDecrypt (ctsKey ()) (unhex cipherHex) |> toHex)

// ---------------------------------------------------------------------------
// MIT krb5 t_decrypt.c AES vectors: decrypt(key, keyusage, ciphertext) =
// published plaintext. Covers AES-128 and AES-256 CTS-HMAC-SHA1-96,
// keyusage 0..4 (DR with the 0x55 usage marker, RFC 3961 section 5.3).
// ---------------------------------------------------------------------------

let private decryptOk (key : Key) (usage : int) (cipher : byte array) : string =
    match decrypt key usage cipher with
    | Ok plain -> plain |> toHex
    | Error e -> failwith $"decrypt failed: {e}"

[<Theory>]
[<InlineData(0, "5a5c0f0ba54f3828b2195e66ca24a289", "49ff8e11c173d9583a3254fbe7b1f1df36c538e8416784a1672e6676", "")>]
[<InlineData(1, "98450e3f3baa13f5c99beb936981b06f", "f86742f537b35dc2174a4dbaa920faf9042090b065e1ebb1cad9a65394", "31")>]
[<InlineData(2, "9062430c8cda3388922e6d6a509f5b7a", "68fb9679601f45c78857b2bf820fd6e53eca8d42fd4b1d7024a09205abb7cd2ec26c355d2f", "392062797465737373")>]
[<InlineData(3, "033ee6502c54fd23e27791e987983827", "ec366d0327a933bf49330e650e49bc6b974637fe80bf532fe51795b4809718e6194724db948d1fd637", "31332062797465732062797465")>]
[<InlineData(4, "dceeb70b3de76562e689226c76429148", "c96081032d5d8eeb7e32b4089f789d0faa481dea74c0f97cbf3146ddfcf8e800156ecb532fc203e30ff600b63b350939fece510f02d7ff1e7bac", "333020627974657320627974657320627974657320627974657320627974")>]
let ``MIT t_decrypt AES-128-CTS-HMAC-SHA1-96 vectors decrypt to published plaintext``
    (usage : int)
    (keyHex : string)
    (cipherHex : string)
    (plainHex : string)
    =
    let key =
        { enctype = EncryptionType.AES128_CTS_HMAC_SHA1_96
          contents = unhex keyHex }

    Assert.Equal(plainHex, decryptOk key usage (unhex cipherHex))

[<Theory>]
[<InlineData(
    0,
    "17f275f2954f2ed1f90c377ba7f4d6a369aa0136e0bf0c927ad6133c693759a9",
    "e5094c55ee7b38262e2b044280b069379a95bf95bd8376fb3281b435",
    "")>]
[<InlineData(
    1,
    "b9477e1ff0329c0050e20ce6c72d2dff27e8fe541ab0954429a9cb5b4f7b1e2a",
    "406150b97aeb76d43b36b62cc1ecdfbe6f40e95755e0beb5c27825f3a4",
    "31")>]
[<InlineData(
    2,
    "b1ae4cd8462aff1677053cc9279aac30b796fb81ce21474dd3ddbcfea4ec76d7",
    "09957aa25fcaf88f7b39e4406e633012d5fea21853f6478da7065caef41fd454a40824eec5",
    "392062797465737373")>]
[<InlineData(
    3,
    "e5a72be9b7926c1225bafef9c1872e7ba4cdb2b17893d84abd90acdd8764d966",
    "d8f1aafeec84587cc3e700a774e56651a6d693e174ec4473b5e6d96f80297a653fb818ad893e719f96",
    "31332062797465732062797465")>]
[<InlineData(
    4,
    "f1c795e9248a09338d82c3f8d5b567040b0110736845041347235b1404231398",
    "d1137a4d634cfece924dbc3bf6790648bd5cff7de0e7b99460211d0daef3d79a295c688858f3b34b9cbd6eebae81daf6b734d4d498b6714f1c1d",
    "333020627974657320627974657320627974657320627974657320627974")>]
let ``MIT t_decrypt AES-256-CTS-HMAC-SHA1-96 vectors decrypt to published plaintext``
    (usage : int)
    (keyHex : string)
    (cipherHex : string)
    (plainHex : string)
    =
    let key =
        { enctype = EncryptionType.AES256_CTS_HMAC_SHA1_96
          contents = unhex keyHex }

    Assert.Equal(plainHex, decryptOk key usage (unhex cipherHex))
