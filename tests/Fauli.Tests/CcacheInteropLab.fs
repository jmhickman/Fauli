module Fauli.Tests.CcacheInteropLab

open Xunit
open Fauli.Domain
open Fauli.Kerberos.TicketIngestion

// Real-world pin: fixtures/lab-low.ccache, captured from a genuine MIT kinit
// of ad-test-low@AD-LAB.LOCAL against a live DC and committed byte-for-byte.
// The v4 keyblock length is 32-bit in MIT output (enctype 0012, length
// 00000020) while the enctype stays 16-bit; this pin keeps parsing honest
// against the implementation whose format doc we cite. The file also carries
// an X-CACHECONF config entry (enctype 0, key length 0, one-byte ticket)
// which must be skipped per the MIT format doc, not parsed as a credential.

let private labLowBytes () : byte array =
    let asm = System.Reflection.Assembly.GetExecutingAssembly()
    let name =
        asm.GetManifestResourceNames()
        |> Array.find (fun (n : string) -> n.EndsWith "lab-low.ccache")
    use stream = asm.GetManifestResourceStream name
    use ms = new System.IO.MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

[<Fact>]
let ``MIT kinit ccache from the AD lab parses end-to-end`` () =
    let raw = labLowBytes ()
    // The pin must really contain the config entry it claims to exercise.
    let text = System.Text.Encoding.ASCII.GetString raw
    Assert.True(text.Contains "X-CACHECONF:", "fixture must carry an X-CACHECONF config entry")

    match parseCcache raw with
    | Ok cred ->
        Assert.Equal<string list>([ "ad-test-low" ], cred.clientName)
        Assert.Equal("AD-LAB.LOCAL", cred.clientRealm)
        Assert.Equal<string list>([ "krbtgt"; "AD-LAB.LOCAL" ], cred.serverName)
        Assert.Equal("AD-LAB.LOCAL", cred.serverRealm)
        // Ground truth (MIT klist on this file): aes256-cts-hmac-sha1-96,
        // 32-byte session key, 1222-byte ticket.
        Assert.Equal(18, int cred.sessionKey.enctype)
        Assert.Equal(32, cred.sessionKey.contents.Length)
        Assert.Equal(1222, cred.ticketBytes.Length)
        match cred.endtime with
        | Some dt -> Assert.True(dt > System.DateTime(2026, 12, 21), $"endtime {dt}")
        | None -> Assert.Fail("Expected endtime")
    | Error e ->
        Assert.Fail($"MIT kinit output must parse, got: {e}")

[<Fact>]
let ``extractTgtFromCcache accepts the MIT lab ccache regardless of wall clock`` () =
    // A live capture ages; KerberosTGTExpired is the parser correctly
    // reading the ticket's endtime, not a grammar failure, so it is an
    // acceptable outcome here — only parse-error channels are bugs.
    let raw = labLowBytes ()
    let text = System.Text.Encoding.ASCII.GetString raw
    Assert.True(text.Contains "X-CACHECONF:", "fixture must carry an X-CACHECONF config entry")
    match parseCcache raw with
    | Ok cred ->
        Assert.Equal<string list>([ "ad-test-low" ], cred.clientName)
        Assert.Equal("AD-LAB.LOCAL", cred.clientRealm)
        Assert.Equal<string list>([ "krbtgt"; "AD-LAB.LOCAL" ], cred.serverName)
        Assert.Equal(18, int cred.sessionKey.enctype)
        Assert.Equal(32, cred.sessionKey.contents.Length)
        Assert.Equal(1222, cred.ticketBytes.Length)
    | Error e ->
        Assert.Fail($"MIT kinit grammar must parse, got: {e}")
    match extractTgtFromCcache raw with
    | Ok tgt ->
        Assert.Equal(18, int tgt.sessionKey.enctype)
        Assert.Equal(32, tgt.sessionKey.contents.Length)
        Assert.Equal(Some "AD-LAB.LOCAL", tgt.crealm)
    | Error KerberosTGTExpired -> ()
    | Error e ->
        Assert.Fail($"extraction may only age into KerberosTGTExpired, got: {e}")
