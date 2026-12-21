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
// Cross-implementation MIT-grammar v4 ccache (MIT doc/formats/
// ccache_file_format.rst: "enctype (16 bits) [repeated twice in version 3]" —
// provenance for the double-enctype fix: the duplication is version 3 only,
// enctype appears ONCE in version 4). Pinned as a skipped defect at d52bb34,
// converted to a passing vector by the Stage 4 fix (owner ruling, plan rev 5).
// ---------------------------------------------------------------------------
let private ccFull =
    unhex (
       "0504000c00010008000000000000000000000001000000010000000b4558"
       + "414d504c452e434f4d000000047573657200000001000000010000000b45"
       + "58414d504c452e434f4d000000047573657200000002000000020000000b"
       + "4558414d504c452e434f4d000000066b72627467740000000b4558414d50"
       + "4c452e434f4d001200000020"
       + System.String('5', 64)
       + "67748580677485806775d700677dc00001e1"
       + "00000000000000000000000000000b5449434b4554425954455300000000")

[<Fact>]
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


// Self-consistency with a wire pin: writeCcache must emit the v4 keyblock with
// the enctype ONCE (16-bit) then a 32-bit length: 00 12 00 00 00 20 before
// 32*0x55 key bytes. Re-pinned 2026-12-21: the previous 16-bit length pin
// (00 12 00 20) contradicted MIT kinit output — lab-low.ccache carries
// 0012 | 00000020 — and the overseer adjudicated 32-bit keyblock lengths for
// all versions (MIT ccache_file_format.rst). The v3 duplicate-enctype shape
// (00 12 00 12 00 20) must still not appear.
[<Fact>]
let ``writeCcache emits a single-enctype 32-bit-length v4 keyblock and round-trips through parseCcache`` () =
    let tgt : TgtResult =
        { TgtResult.ticketBytes = [| 0x01uy; 0x02uy; 0x03uy |]
          sessionKey =
            { enctype = EncryptionType.AES256_CTS_HMAC_SHA1_96
              contents = Array.init 32 (fun _ -> 0x55uy) }
          sessionKeyType = 18
          cname = None
          crealm = Some "ROUNDTRIP.COM"
          serverTime = None }
    let written = writeCcache tgt
    let hex = toHex written
    Assert.True(hex.Contains "0012000000205555", "keyblock must be enctype-once 16-bit + 32-bit length: 00 12 00 00 00 20 then key bytes")
    Assert.False(hex.Contains "0012001200000020", "duplicate v3 enctype must not appear in a v4 keyblock")
    match parseCcache written with
    | Ok cred ->
        Assert.Equal("ROUNDTRIP.COM", cred.clientRealm)
        Assert.Equal<string list>([ "krbtgt"; "ROUNDTRIP.COM" ], cred.serverName)
        Assert.Equal(EncryptionType.AES256_CTS_HMAC_SHA1_96, cred.sessionKey.enctype)
        Assert.Equal(String('5', 64), cred.sessionKey.contents |> toHex)
        Assert.Equal("010203", cred.ticketBytes |> toHex)
    | Error e -> failwith $"writeCcache output failed to round-trip through parseCcache: {e}"

// ---------------------------------------------------------------------------
// Cross-implementation kirbi, RFC 4120 section 5.3 ASN.1 verbatim:
//   KRB-CRED    ::= [APPLICATION 22] SEQUENCE { pvno [0], msg-type [1],
//                     tickets [2] SEQUENCE OF Ticket, enc-part [3] EncryptedData }
//   KrbCredInfo ::= SEQUENCE { key [0], prealm [1], pname [2], flags [3],
//                     authtime [4], starttime [5], endtime [6], renew-till [7],
//                     srealm [8], sname [9], caddr [10] }
// Context values are EXPLICITLY tagged (inner TLV present), which is the
// convention Fauli's BER layer decodes (Parsing.tryParseContextInner) and the
// one its own kirbi encoder and the pre-existing TicketIngestionTests use.
// Real-world kirbi files tag implicitly and encrypt the enc-part under the
// session key; that is a design note, not a vector.
// ---------------------------------------------------------------------------
let private kirbi =
    unhex (
       "7682013430820130a003020105a103020116a2383036613430320201051b"
       + "0b4558414d504c452e434f4da220301ea003020102a11730151b066b7262"
       + "7467741b0b4558414d504c452e434f4da381e93081e6a003020112a281de"
       + "0481db7d81d83081d5a081d23081cf3081cca02b3029a003020112a12204"
       + "205555555555555555555555555555555555555555555555555555555555"
       + "555555a10d1b0b4558414d504c452e434f4da211300fa003020101a10830"
       + "061b0475736572a411180f32303235303130313030303030305aa511180f"
       + "32303235303130313030303030305aa611180f3230323530313032303030"
       + "3030305aa711180f32303235303130383030303030305aa80d1b0b455841"
       + "4d504c452e434f4da920301ea003020102a11730151b066b72627467741b"
       + "0b4558414d504c452e434f4d")

[<Fact>]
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
        // ticket paired from the KRB-CRED tickets [2] field, not from KrbCredInfo
        Assert.Equal
            ("613430320201051b0b4558414d504c452e434f4da220301ea003020102a11730151b"
             + "066b72627467741b0b4558414d504c452e434f4d",
             cred.ticketBytes |> toHex)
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
