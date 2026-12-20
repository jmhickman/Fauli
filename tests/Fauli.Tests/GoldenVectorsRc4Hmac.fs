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
// Algorithm note (corrected after overseer review of an earlier draft of
// this comment): the RFC 4757 encrypt/decrypt pseudocode is
//   K1 = HMAC(K, T);  K2 = K1;  Checksum = HMAC(K2, confounder || data);
//   K3 = HMAC(K1, Checksum);  ciphertext = Checksum || RC4(K3, ...).
// Fauli implements exactly this: ki = HMACMD5(key, usageBytes) is the RFC
// K1, the checksum is keyed by ki, ke = HMACMD5(ki, cksum) is the RFC K3,
// and decrypt mirrors section 1.7 including the K2 verification. The
// 0x55/0x99 markers are RFC 3961 simplified-profile constants, not RFC
// 4757 ones; no marker derivation is required by RFC 4757.
//
// Trace-only observations on the usage-9 fallback (report-only, no code
// change, per overseer): in tryRc4Usage9Fallback the local binding is
// named usage8Bytes but holds the value 9, and the function receives the
// already-derived ki, so it computes HMAC(K1, 9) instead of re-deriving
// from the raw key with T = 8 as the MIT usage-8/9 errata fallback
// intends. For keyUsage = 9 the main path already derives with T = 9 via
// rc4MapUsage passthrough, so this fallback can never verify an
// RFC-conforming message: it is reachable only after the primary check
// fails and is effectively dead code whose failure is the same
// MacVerificationFailed.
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
