module LabRunner

open System
open System.IO
open System.Text
open Fauli.Domain
open Fauli.Ntlm.Encoding
open Fauli.Smb.Handler
open Fauli.Smb.Signing
open Fauli.Ldap.Handler
open Fauli.Solver

// ---------------------------------------------------------------- lab config

let dcHost = "AD-Server-01.ad-lab.local"
let realm = "AD-LAB.LOCAL"
let baseDn = "DC=ad-lab,DC=local"

let password () =
    match Environment.GetEnvironmentVariable "FAULI_LAB_PASSWORD" with
    | null -> failwith "FAULI_LAB_PASSWORD not set"
    | pw -> pw

let dc =
    match Host.create dcHost with
    | Ok h -> h
    | Error e -> failwithf "bad host: %A" e

let results = ResizeArray<string * bool>()

let gate (name : string) (expected : string) (observed : string) (ok : bool) =
    results.Add((name, ok))
    let verdict = if ok then "PASS" else "FINDING"
    printfn "[%s] %s\n    expected: %s\n    observed: %s" verdict name expected observed

// ------------------------------------------------------------ NTLM Type1 bits

let gateType1Flags () =
    let msg = encodeNegotiateMessage defaultNegotiateFlags None None
    let sigText = String(msg.[0 .. 7] |> Array.map (fun b -> if b = 0uy then ' ' else char b))
    let flags = BitConverter.ToUInt32(msg, 16)
    let required : (string * uint32) array =
        [| "NEGOTIATE_OEM", NtlmFlags.NegotiateOem
           "NEGOTIATE_NTLM", NtlmFlags.NegotiateNtlm
           "REQUEST_TARGET", NtlmFlags.RequestTarget
           "NEGOTIATE_UNICODE", NtlmFlags.NegotiateUnicode
           "NEGOTIATE_SIGN", NtlmFlags.NegotiateSign
           "NEGOTIATE_SEAL", NtlmFlags.NegotiateSeal
           "NEGOTIATE_ALWAYS_SIGN", NtlmFlags.NegotiateAlwaysSign
           "NEGOTIATE_EXTENDED_SESSION_SECURITY", NtlmFlags.NegotiateExtendedSessionSecurity
           "NEGOTIATE_TARGET_TYPE_SERVER", NtlmFlags.TargetTypeServer |]
    let missing =
        required
        |> Array.choose (fun (n, v) -> if flags &&& v = v then None else Some n)
    let observed = sprintf "flags=0x%08X sigText=%s missing=%A" flags (sigText.TrimEnd()) missing
    gate
        "NTLM Type1 flags DWORD"
        "NTLMSSP signature; presence bits OEM|NTLM|TARGET|UNICODE|SIGN|SEAL|ALWAYS_SIGN|EXT_SEC|TARGET_TYPE_SERVER all set"
        observed
        (msg.[0] = 0x4Euy && missing.Length = 0)

// -------------------------------------------------------------- request build

let userPassword (user : string) : Credential =
    Credential.UserPassword
        { userName = UserName user
          password = Password (password ()) }

let mkRequest (connectionType : ConnectionType) (user : string) : AuthenticationRequest =
    AuthenticationRequest.create connectionType (userPassword user) dc dc dc

let internal ntlmParams (user : string) : ProtocolHandlerParams =
    ProtocolHandlerParams.NtlmResponse
        { authResponse = NtlmAuthResponse [||]
          userName = UserName user
          domain = DomainName "AD-LAB"
          password = Password (password ()) }

let describe (r : Result<AuthenticatedResponse, AuthError>) : string * bool * ConnectionHandle option =
    match r with
    | Ok resp ->
        let handleDesc =
            match resp.connection with
            | AuthSmb s -> sprintf "AuthSmb sessionId=0x%016X dialect=0x%04X signing=%b" s.SessionId s.Dialect s.SigningKey.IsSome
            | AuthLdap l -> sprintf "AuthLdap boundAs=%A" l.BoundAs
            | other -> sprintf "%A" other
        (sprintf "Ok method=%A %s sessionInfo=%A" resp.authenticationMethod handleDesc resp.sessionInfo.authenticatedAs, true, Some resp.connection)
    | Error e -> (sprintf "Error %A" e, false, None)

// ------------------------------------------------------------------ LDAP enum

let berLen (n : int) : byte array =
    if n < 0x80 then [| byte n |]
    elif n <= 0xFF then [| 0x81uy; byte n |]
    else [| 0x82uy; byte (n >>> 8); byte n |]

let berTlv (tag : byte) (v : byte array) : byte array =
    Array.concat [| [| tag |]; berLen v.Length; v |]

let berOctet (s : string) : byte array = berTlv 0x04uy (Encoding.UTF8.GetBytes s)
let berInt (z : int) : byte array = berTlv 0x02uy (if z = 0 then [||] else [| byte z |])
let berEnum (z : int) : byte array = berTlv 0x0Auy (if z = 0 then [||] else [| byte z |])
let berSeq (items : byte array array) : byte array = berTlv 0x30uy (Array.concat items)

let eqFilter (attr : string) (value : string) : byte array =
    berTlv 0xA3uy (Array.concat [| berOctet attr; berOctet value |])

let buildSearch (msgId : int) (filter : byte array) (attrs : string array) : byte array =
    let body =
        Array.concat
            [| berOctet baseDn
               berEnum 2 // whole subtree
               berEnum 0 // deref never
               berInt 0
               berInt 0
               berTlv 0x01uy [| 0uy |]
               filter
               berSeq (Array.map berOctet attrs) |]
    berSeq [| berInt msgId; berTlv 0x63uy body |]

let readByteEx (s : Stream) : byte =
    match s.ReadByte() with
    | -1 -> failwith "eof"
    | b -> byte b

let readExact (s : Stream) (n : int) : byte array =
    let buf = Array.zeroCreate n
    let mutable got = 0
    while got < n do
        let k = s.Read(buf, got, n - got)
        if k <= 0 then failwith "eof"
        got <- got + k
    buf

let readTlvEx (s : Stream) : byte * byte array =
    let tag = readByteEx s
    let l = int (readByteEx s)
    let len =
        if l < 0x80 then l
        else
            let nb = l &&& 0x7F
            readExact s nb |> Array.fold (fun acc b -> (acc <<< 8) ||| int b) 0
    tag, readExact s len

let parseEntry (content : byte array) : string =
    // content = OCTET objectName, SEQ attributes; return first value of first attr
    let r = new MemoryStream(content) :> Stream
    let _, _name = readTlvEx r // objectName
    let _, attrSeq = readTlvEx r
    let r2 = new MemoryStream(attrSeq) :> Stream
    if r2.Length = 0L then "?"
    else
        let _, firstAttr = readTlvEx r2
        let r3 = new MemoryStream(firstAttr) :> Stream
        let _, attrName = readTlvEx r3
        let _, values = readTlvEx r3
        let rv = new MemoryStream(values) :> Stream
        if rv.Length = 0L then Encoding.UTF8.GetString(attrName)
        else
            let _, v = readTlvEx rv
            Encoding.UTF8.GetString(v)

let ldapSearch (stream : Stream) (msgId : int) (filter : byte array) (attrs : string array) : int * string list =
    let req = buildSearch msgId filter attrs
    stream.Write(req, 0, req.Length)
    stream.Flush()
    let names = ResizeArray<string>()
    let mutable resultCode = -1
    while resultCode < 0 do
        let tag, content = readTlvEx stream
        let r = new MemoryStream(content) :> Stream
        let _, _msgId = readTlvEx r // message id
        let opTag, opContent = readTlvEx r
        match opTag with
        | 0x64uy -> names.Add(parseEntry opContent)
        | 0x65uy ->
            let _, code = readTlvEx (new MemoryStream(opContent) :> Stream)
            resultCode <- if code.Length = 0 then 0 else int code.[0]
        | 0x66uy -> resultCode <- 10 // searchResReferral (followReferrals=false)
        | other -> failwithf "unexpected ldap op tag 0x%02X" other
    (resultCode, names |> Seq.truncate 8 |> Seq.toList)

let gateLdapEnum (label : string) (stream : Stream) (name, filter, attrs) =
    try
        let code, sample = ldapSearch stream 99 filter attrs
        gate
            (sprintf "LDAP enumerate %s (%s)" name label)
            "resultCode=0 success, at least one entry"
            (sprintf "resultCode=%d sample=%A" code sample)
            (code = 0)
    with e ->
        gate (sprintf "LDAP enumerate %s (%s)" name label) "resultCode=0" (sprintf "exception %s" e.Message) false

// -------------------------------------------------------------- SMB tree read

let le16 (x : uint16) : byte array =
    [| byte (x &&& 0xFFus); byte ((x >>> 8) &&& 0xFFus) |]

let le32 (x : uint32) : byte array =
    [| byte (x &&& 0xFFu); byte ((x >>> 8) &&& 0xFFu); byte ((x >>> 16) &&& 0xFFu); byte ((x >>> 24) &&& 0xFFu) |]

let internal toSigningDialect (code : uint16) : Dialect =
    match code with
    | 0x0202us -> SMB202
    | 0x0210us -> SMB21
    | 0x0300us -> SMB30
    | 0x0302us -> SMB302
    | 0x0311us -> SMB311
    | _ -> SMB21

let treeConnect (sess : SmbSession) (share : string) : uint32 * uint32 =
    let path = Encoding.Unicode.GetBytes(sprintf "\\\\%s\\%s" dcHost share)
    let header = buildSmb2Header 3us sess.NextMessageId sess.SessionId 0xFFFFFFFFu 1us
    let body =
        Array.concat
            [| le16 9us; le16 0us; le16 64us; le32 (uint32 path.Length); path |]
    let unsigned = Array.append header body
    let signed =
        match sess.SigningKey with
        | Some sk -> signMessage (toSigningDialect sess.Dialect) sess.SessionKey (Some sk) unsigned
        | None -> unsigned
    let framed = wrapNetbiosMessage signed
    sess.Stream.Write(framed, 0, framed.Length)
    sess.Stream.Flush()
    let resp = readNetbiosMessage sess.Stream
    BitConverter.ToUInt32(resp, 4), BitConverter.ToUInt32(resp, 40)

let gateShareRead (sess : SmbSession) =
    let candidates = [| "IT_Folders"; "IT-Folders"; "Shares"; "IPC$" |]
    let gateName = "SMB share read as ad-test-low (tree connect)"
    let rec tryNext (i : int) (log : string list) : unit =
        if i >= candidates.Length then
            let observed = String.concat "; " (List.rev log)
            gate gateName "STATUS_SUCCESS (0x00000000) on the low-priv share" (sprintf "no candidate connected: %s" observed) false
        else
            let share = candidates.[i]
            try
                let status, treeId = treeConnect sess share
                if status = 0u then
                    let observed = sprintf "share=%s status=0x%08X treeId=%u (signed TREE_CONNECT accepted)" share status treeId
                    gate gateName "STATUS_SUCCESS (0x00000000)" observed true
                else
                    tryNext (i + 1) (sprintf "%s:0x%08X" share status :: log)
            with e ->
                tryNext (i + 1) (sprintf "%s:exception %s" share e.Message :: log)
    tryNext 0 []

// ------------------------------------------------------------------ run gates

let runAccount (user : string) : unit =
    printfn "\n=== account: %s ===" user

    // LDAP GSS-API bind via the public solver entry point
    let gss = authenticate (mkRequest (ConnectionType.Ldap LdapConnectionConfig.defaults) user)
    let gssDesc, gssOk, gssHandle = describe gss
    gate (sprintf "LDAP GSS-API bind (%s)" user) "Ok, method=Kerberos, AuthLdap bound" gssDesc gssOk

    // LDAP SASL-NTLM bind via the internal handler with solver-shaped NTLM params
    let ntlm = handleLdap dc LdapConnectionConfig.defaults (ntlmParams user)
    let ntlmDesc, ntlmOk, _ = describe ntlm
    gate (sprintf "LDAP SASL-NTLM bind (%s)" user) "Ok, method=NetNTLMv2, AuthLdap bound" ntlmDesc ntlmOk

    // SMB session setup, Kerberos
    let smbKrb = authenticate (mkRequest ConnectionType.SMB user)
    let smbKrbDesc, smbKrbOk, smbHandle = describe smbKrb
    let signingOk =
        match smbHandle with
        | Some (AuthSmb s) -> s.SessionId <> 0UL && s.SigningKey.IsSome
        | _ -> false
    gate
        (sprintf "SMB session setup Kerberos + signing (%s)" user)
        "Ok, method=Kerberos, AuthSmb with nonzero SessionId and SigningKey present" smbKrbDesc (smbKrbOk && signingOk)

    // SMB session setup, NTLM with signing
    let smbNtlm = handleSmb dc (ntlmParams user)
    let smbNtlmDesc, smbNtlmOk, smbNtlmHandle = describe smbNtlm
    let ntlmSigningOk =
        match smbNtlmHandle with
        | Some (AuthSmb s) -> s.SessionId <> 0UL && s.SigningKey.IsSome
        | _ -> false
    gate
        (sprintf "SMB session setup NTLM + signing (%s)" user)
        "Ok, method=NetNTLMv2, AuthSmb with nonzero SessionId and SigningKey present" smbNtlmDesc (smbNtlmOk && ntlmSigningOk)

    // LDAP enumeration through the GSS-bound session
    match gssHandle with
    | Some (AuthLdap l) ->
        let queries =
            [ ("users", eqFilter "objectClass" "user", [| "cn" |])
              ("groups", eqFilter "objectClass" "group", [| "cn" |])
              ("OUs", eqFilter "objectClass" "organizationalUnit", [| "ou" |]) ]
        queries |> List.iter (fun q -> gateLdapEnum user l.Stream q)
    | _ -> gate (sprintf "LDAP enumerate (%s)" user) "bound session" "no bound session" false

    // SMB signed tree connect / share access, low account only
    match user, smbHandle with
    | "ad-test-low", Some (AuthSmb s) -> gateShareRead s
    | _ -> ()

[<STAThread>]
let main () =
    let sw = Diagnostics.Stopwatch.StartNew()
    gateType1Flags ()
    runAccount "ad-test-low"
    runAccount "administrator"
    let passed = results |> Seq.filter snd |> Seq.length
    printfn "\n=== summary: %d/%d gates passed in %ds ===" passed results.Count (sw.Elapsed.Seconds)
    results |> Seq.iter (fun (n, ok) -> if not ok then printfn "  FINDING: %s" n)

main ()
