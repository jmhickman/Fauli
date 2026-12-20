module Fauli.Tests.GoldenVectorsRc4Hmac

open System
open System.Text
open Xunit
open Fauli.Kerberos.Encryption

// ============================================================================
// Golden vectors: RC4-HMAC (etype 23, RFC 4757) — key derivation entry.
//
// Published-vector availability (surveyed): RFC 4757 publishes HMAC-MD5
// vectors only (§1.12.1, raw HMAC-MD5, not reachable through any Fauli
// binding); MIT's t_encrypt/t_decrypt suites omit etype 23; gokrb5 ships
// no etype tests; JtR's krb5asrep$23 format verifies a non-RFC 4757
// variant chain (K1 = HMAC-MD5(K, 08 00 00 00) etc.), so its self-test
// hashes are not RFC 4757 ciphertext KATs. Consequently the only
// spec-published value reachable for this family is the etype-23 key
// itself (the NT hash), published in MS-NLMP §4.2.2.1.2.
//
// Code-reading finding (reported, not asserted here): RFC 4757 §1.4/§1.5
// define K1 = MD5(K || 0x55) and K3 = MD5(K || 0x99), and Ki/Ke/checksum
// all key off K3. Fauli's rc4HmacMd5Encrypt/Decrypt use Key.contents
// directly as the HMAC-MD5 base and no MD5(K || marker) derivation
// exists anywhere in src — so an ARCFOUR key produced by stringToKey
// (raw MD4) is one derivation step short of the RFC. No published
// end-to-end vector exists to demonstrate the mismatch by KAT; see the
// stage report. Production code untouched per stage rules.
// ============================================================================

let private toHex (b : byte array) =
    BitConverter.ToString(b).Replace("-", "").ToLowerInvariant()

[<Fact>]
let ``etype-23 key derivation matches MS-NLMP 4.2.2.1.2 published NTOWFv1`` () =
    // MS-NLMP 4.2.2.1.2: NTOWFv1("Password") = MD4(Unicode("Password"))
    // = a4 f4 9c 40 65 10 bd ca b6 82 4e e7 c3 0f d8 52
    let actual = md4 (Encoding.Unicode.GetBytes "Password") |> toHex
    Assert.Equal("a4f49c406510bdcab6824ee7c30fd852", actual)

[<Fact>]
let ``stringToKey ARCFOUR yields the MD4 key used as the etype-23 key`` () =
    // Same published NT hash, reached through the public s2k surface.
    match stringToKey EncryptionType.ARCFOUR_HMAC_MD5 "Password" "ignored-for-etype-23" with
    | Ok key -> Assert.Equal("a4f49c406510bdcab6824ee7c30fd852", key.contents |> toHex)
    | Error e -> failwith $"stringToKey failed: {e}"
