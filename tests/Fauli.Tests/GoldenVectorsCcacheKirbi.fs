module Fauli.Tests.GoldenVectorsCcacheKirbi

open System
open Xunit
open Fauli.Kerberos.TicketIngestion
open Fauli.Kerberos.Parsing
open Fauli.Kerberos.Encryption
open Fauli.Kerberos.Auth

// ============================================================================
// Fixtures: ccache (MIT FILE format v4, doc/formats/ccache_file_format.rst)
// and kirbi (KRB-CRED, RFC 4120 section 5.3).
//
// Provenance classes (per stage rules):
//   "MIT … fixture" — published binary artifacts from the MIT krb5
//   reference repository (src/tests/fuzzing/fuzz_ccache_seed_corpus).
//   "cross-implementation" — byte fixtures constructed in Python strictly
//   from the published grammars (MIT ccache doc; RFC 4120 section 5.3 with
//   implicit Kerberos tagging) and adjudicated by an independent Python
//   parser before being pinned here. NOT spec-published vectors.
//   "self-consistency" — Fauli writer against Fauli reader; no external
//   authority.
//
// The kirbi enc-part carries the KrbCredInfo unencrypted, which is the
// contract parseKirbi implements (it BER-parses the cipher octets directly);
// real-world kirbi files store it encrypted under the session key. That is
// a design note, not a vector.
// ============================================================================

let private toHex (b : byte array) =
    BitConverter.ToString(b).Replace("-", "").ToLowerInvariant()

let private unhex (s : string) : byte array =
    Array.init (s.Length / 2) (fun i -> Convert.ToByte(s.Substring(2 * i, 2), 16))

let private expectError name (r : Result<'a, TicketParseError>) : unit =
    match r with
    | Error InvalidCcacheFormat -> ()
    | Error e -> failwith $"{name}: expected InvalidCcacheFormat, got {e}"
    | Ok _ -> failwith $"{name}: expected InvalidCcacheFormat, got Ok"

// MIT fuzz seed corpus: v1 ccache, principal REALM/user only (little-endian).
let private mitV1 =
    unhex "05010100000002000000050000005245414c4d0400000075736572"

// MIT fuzz seed corpus: v4 ccache, principal REALM/user only, no header fields.
let private mitV4 =
    unhex "050400000000000100000001000000055245414c4d0000000475736572"

[<Fact>]
let ``MIT v1_principal_only fixture rejected: parseCcache supports version 4 only`` () =
    expectError "v1 fixture" (parseCcache mitV1)

[<Fact>]
let ``MIT v4_principal_only fixture rejected with InvalidCcacheFormat (no credentials)`` () =
    expectError "v4 principal-only fixture" (parseCcache mitV4)

// ---------------------------------------------------------------------------
// Cross-implementation full-credential v4 ccache (MIT grammar; keyblock
// enctype appears ONCE in version 4 — it is duplicated only in version 3).
// ---------------------------------------------------------------------------
let private ccFull =
    unhex (
       "0504000c00010008000000000000000000000001000000010000000b4558"
       + "414d504c452e434f4d000000047573657200000001000000010000000b45"
       + "58414d504c452e434f4d000000047573657200000002000000020000000b"
       + "4558414d504c452e434f4d000000066b72627467740000000b4558414d50"
       + "4c452e434f4d001200205555555555555555555555555555555555555555"
       + "55555555555555555555555567748580677485806775d700677dc00001e1"
       + "00000000000000000000000000000b5449434b4554425954455300000000")

[<Fact(Skip = "FINDING (report-only, production untouched): parseCcache rejects a grammar-valid MIT v4 ccache with InvalidCcacheFormat. MIT doc/formats/ccache_file_format.rst: keyblock enctype is duplicated only in version 3; Fauli ccacheReadKeyBlockV4.skipDuplicateEtype consumes a second enctype field in v4, so a real MIT file misparses. Expected: Ok user@EXAMPLE.COM -> krbtgt, keytype 18, key 55*32, endtime 2025-01-02, ticket TICKETBYTES. Actual: Error InvalidCcacheFormat.")>]
let ``cross-implementation MIT-grammar v4 ccache parses to published-layout fields`` () =
    match parseCcache ccFull with
    | Ok cred ->
        Assert.Equal<string list>([ "user" ], cred.clientName)
        Assert.Equal("EXAMPLE.COM", cred.clientRealm)
        Assert.Equal<string list>([ "krbtgt"; "EXAMPLE.COM" ], cred.serverName)
        Assert.Equal("EXAMPLE.COM", cred.serverRealm)
        Assert.Equal(EncryptionType.AES256_CTS_HMAC_SHA1_96, cred.sessionKey.enctype)
        Assert.Equal(String('5', 64), cred.sessionKey.contents |> toHex)
        Assert.Equal(DateTime(2025, 1, 2, 0, 0, 0, DateTimeKind.Utc), cred.endtime.Value)
        Assert.Equal("5449434b45544259544553", cred.ticketBytes |> toHex) // "TICKETBYTES"
    | Error e -> failwith $"parseCcache rejected a valid MIT-grammar v4 ccache: {e}"

// ---------------------------------------------------------------------------
// Cross-implementation kirbi (RFC 4120 5.3 tags: key[0] cname[1] crealm[2]
// expiry[5] srealm[10] sname[11]; implicit Kerberos tagging).
// ---------------------------------------------------------------------------
let private kirbi =
    unhex (
       "66d230d0a034613230300201051b0b4558414d504c452e434f4da21e8003"
       + "020101a11730151b066b72627467741b0b4558414d504c452e434f4da398"
       + "30968003020112828f6d8d308ba0893087a0293027800302011281205555"
       + "555555555555555555555555555555555555555555555555555555555555"
       + "a10f8003020101a10830061b0475736572820b4558414d504c452e434f4d"
       + "850f32303235303130323030303030305a8a0b4558414d504c452e434f4d"
       + "ab1e8003020101a11730151b066b72627467741b0b4558414d504c452e43"
       + "4f4d")

[<Fact(Skip = "FINDING (report-only, production untouched): parseKirbi rejects an RFC 4120 5.3 conformant KRB-CRED with InvalidKirbiFormat. parseKrbCredInfo reads cname at [2], crealm at [1], serverRealm at [8], serverName at [9], endtime at [6]; RFC 4120 5.3 KrbCredInfo defines cname[1], crealm[2], expiry[5], authz-data[8], ticket[9], srealm[10], sname[11] - with the RFC tags serverName can never match krbtgt. Expected: Ok user@EXAMPLE.COM -> krbtgt, keytype 18, key 55*32, endtime 2025-01-02. Actual: Error InvalidKirbiFormat.")>]
let ``cross-implementation RFC-4120 kirbi parses to section-5.3 fields`` () =
    match parseKirbi kirbi with
    | Ok cred ->
        Assert.Equal<string list>([ "user" ], cred.clientName)
        Assert.Equal(Some "EXAMPLE.COM", cred.clientRealm)
        Assert.Equal<string list>([ "krbtgt"; "EXAMPLE.COM" ], cred.serverName)
        Assert.Equal(Some "EXAMPLE.COM", cred.serverRealm)
        Assert.Equal(EncryptionType.AES256_CTS_HMAC_SHA1_96, cred.sessionKey.enctype)
        Assert.Equal(String('5', 64), cred.sessionKey.contents |> toHex)
        Assert.Equal(DateTime(2025, 1, 2, 0, 0, 0, DateTimeKind.Utc), cred.endtime.Value)
    | Error e -> failwith $"parseKirbi rejected an RFC-4120-conformant kirbi: {e}"

[<Fact>]
let ``self-consistency: parseCcache accepts writeCcache output with matching fields`` () =
    // No external authority — pins writer/reader agreement only.
    let serverTime = DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc)
    let tgt =
        { ticketBytes = unhex "610b300902010504026465"
          sessionKey =
            { enctype = EncryptionType.AES256_CTS_HMAC_SHA1_96
              contents = Array.zeroCreate<byte> 32 }
          sessionKeyType = 18
          cname =
            Some(BerSequence [ BerContext(1, BerSequence [ BerGeneralString "user" ]) ])
          crealm = Some "EXAMPLE.COM"
          serverTime = Some serverTime }

    match parseCcache (writeCcache tgt) with
    | Ok cred ->
        Assert.Equal<string list>([ "user" ], cred.clientName)
        Assert.Equal("EXAMPLE.COM", cred.clientRealm)
        Assert.Equal<string list>([ "krbtgt"; "EXAMPLE.COM" ], cred.serverName)
        Assert.Equal(String('0', 64), cred.sessionKey.contents |> toHex)
        Assert.Equal(serverTime.AddHours 24.0, cred.endtime.Value)
    | Error e -> failwith $"round-trip failed: {e}"
