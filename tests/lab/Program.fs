module LabRunner

open System
open System.IO
open System.Text
open Fauli.Domain
open Fauli.Ntlm.Encoding
open Fauli.Smb.Handler
open Fauli.Smb.Signing
open Fauli.Smb.Encryption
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

let hex (b : byte array) (n : int) : string =
    b |> Seq.take (min n b.Length) |> Seq.map (sprintf "%02X") |> String.concat ""

// ------------------------------------------------------------ NTLM Type1 bits

let gateType1Flags () =
    let msg = encodeNegotiateMessage defaultNegotiateFlags None None
    let flags = BitConverter.ToUInt32(msg, 12) // NegotiateFlags per MS-NLMP 2.2.1.1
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
    let missingText = String.concat "," missing
    let observed = sprintf "flags=0x%08X head40=%s missing=[%s]" flags (hex msg 40) missingText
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

// Arming variant: SESSION_SETUP SecurityMode 0x03 (SIGNING|ENCRYPT_DATA)
// so the DC arms the session's encryption keys; encrypted probes must use
// this or their first transform RSTs (2026-12-21).
let mkRequestEnc (connectionType : ConnectionType) (user : string) : AuthenticationRequest =
    { mkRequest connectionType user with requestSessionEncryption = true }

let internal ntlmParams (user : string) : ProtocolHandlerParams =
    ProtocolHandlerParams.NtlmResponse
        { authResponse = NtlmAuthResponse [||]
          userName = UserName user
          domain = DomainName "AD-LAB"
          password = Password (password ()) }

let internal describe (r : Result<AuthenticatedResponse, AuthError>) : string * bool * ConnectionHandle option =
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
let berInt (z : int) : byte array = berTlv 0x02uy [| byte z |]
let berEnum (z : int) : byte array = berTlv 0x0Auy [| byte z |]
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

let parseEntryAttrs (content : byte array) : (string * string) list =
    // content = OCTET objectName, SEQ attributes -> (attr, firstValue) list
    let r = new MemoryStream(content) :> Stream
    let _, _objName = readTlvEx r
    let _, attrSeq = readTlvEx r
    let r2 = new MemoryStream(attrSeq) :> Stream
    let out = ResizeArray<string * string>()
    while r2.Position < r2.Length do
        let _, one = readTlvEx r2
        let r3 = new MemoryStream(one) :> Stream
        let _, an = readTlvEx r3
        if r3.Position < r3.Length then
            let _, vals = readTlvEx r3
            let rv = new MemoryStream(vals) :> Stream
            if rv.Length > 0L then
                let _, v = readTlvEx rv
                out.Add((Encoding.UTF8.GetString(an), Encoding.UTF8.GetString(v)))
    out |> Seq.toList

let ldapSearch (stream : Stream) (msgId : int) (filter : byte array) (attrs : string array) : int * (string * string) list list =
    // settle then drain: the bind phase's final LDAPMessage may still be in flight
    Threading.Thread.Sleep 200
    let leftover = ResizeArray<byte>()
    match stream with
    | :? Net.Sockets.NetworkStream as ns ->
        let mutable keepGoing = true
        while keepGoing do
            if ns.DataAvailable then
                let buf = Array.zeroCreate 4096
                let k = ns.Read(buf, 0, buf.Length)
                leftover.AddRange(buf.[0 .. k - 1])
                Threading.Thread.Sleep 50
            else keepGoing <- false
    | _ -> ()
    if leftover.Count > 0 then
        printfn "    (drained %d leftover stream bytes: %s)" leftover.Count (hex (leftover.ToArray()) 32)
    let req = buildSearch msgId filter attrs
    stream.Write(req, 0, req.Length)
    stream.Flush()
    let entries = ResizeArray<(string * string) list>()
    let mutable resultCode = -1
    let mutable guard = 0
    while resultCode < 0 && guard < 50000 do
        guard <- guard + 1
        let tag, content = readTlvEx stream
        let r = new MemoryStream(content) :> Stream
        let _, _msgId = readTlvEx r // message id
        let opTag, opContent = readTlvEx r
        match opTag with
        | 0x64uy -> entries.Add(parseEntryAttrs opContent)
        | 0x65uy ->
            let _, code = readTlvEx (new MemoryStream(opContent) :> Stream)
            resultCode <- if code.Length = 0 then 0 else int code.[0]
        | 0x73uy -> () // SearchResultReference: not terminal with followReferrals=false
        | other ->
            // unsolicited notification (extendedResponse etc.): record and keep reading
            let dump = Encoding.UTF8.GetString(opContent) |> String.collect (fun c -> if System.Char.IsControl c && c <> '\n' then "?" else string c)
            printfn "    (skipped ldap op 0x%02X: %s)" other (if dump.Length > 120 then dump.[0 .. 119] else dump)
    (resultCode, entries |> Seq.truncate 40 |> Seq.toList)

let gateLdapEnum (label : string) (stream : Stream) (name, filter, attrs) =
    try
        let code, entries = ldapSearch stream 99 filter attrs
        let sample =
            entries
            |> List.truncate 8
            |> List.map (fun e -> match e with | (_, v) :: _ -> v | [] -> "?")
        gate
            (sprintf "LDAP enumerate %s (%s)" name label)
            "resultCode=0 (or 4 sizeLimit) success, at least one entry"
            (sprintf "resultCode=%d entries=%d sample=%A" code entries.Length sample)
            (code = 0 || (code = 4 && entries.Length > 0))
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

let private decryptSmbTransform (enc : SmbEncryption) (packet : byte array) : byte array =
    // TRANSFORM_HEADER: id(4) sig(16) nonce16(20..36) origLen+flags(36..44) sessionId(44..52) ct(52..)
    let nLen =
        match enc.Cipher with
        | Aes128Ccm | Aes256Ccm -> 11
        | _ -> 12
    let nonce = packet.[20 .. 20 + nLen - 1]
    let aad = packet.[20 .. 51]
    let tag = packet.[4 .. 19]
    let ct = packet.[52 ..]
    let pt = Array.zeroCreate ct.Length
    match enc.Cipher with
    | Aes128Ccm | Aes256Ccm ->
        use ccm = new Security.Cryptography.AesCcm(enc.DecryptionKey)
        ccm.Decrypt(nonce, ct, tag, pt, aad)
    | _ ->
        use gcm = new Security.Cryptography.AesGcm(enc.DecryptionKey, 16)
        gcm.Decrypt(nonce, ct, tag, pt, aad)
    pt

let internal treeConnectEx (sess : SmbSession) (msgId : uint64) (hostStr : string) (share : string) (mode : int) (encOverride : SmbEncryption option) : uint32 * uint32 * string =
    // mode: 0 = plain, 1 = signed, 2 = encrypted (transform header);
    // encOverride swaps the session cipher for the encrypted variant probes.
    let path = Encoding.Unicode.GetBytes(sprintf "\\\\%s\\%s" hostStr share)
    // Windows on this DC rejects the MS-SMB2 2.2.9 TreeId=0xFFFFFFFF literal
    // with ACCESS_DENIED and accepts TreeId=0 (impacket-on-the-wire + A/B
    // probe against the same session: 0xFFFFFFFF -> denied, 0 -> treeId=1;
    // creditRequest/procId mutations are innocent, 2026-12-21).
    let header = buildSmb2Header 3us msgId sess.SessionId 0u 1us
    // MS-SMB2 2.2.9 TREE_CONNECT: StructureSize(2) Reserved(2)
    // PathOffset(2) PathLength(2!) — 2-byte length, path starts at the
    // declared offset. (A 4-byte PathLength here shifted the path by 2 and
    // the DC answered ACCESS_DENIED to every tree connect; byte-diffed
    // against a Windows-accepted impacket request, 2026-12-21.)
    let body =
        Array.concat
            [| le16 9us; le16 0us; le16 72us; le16 (uint16 path.Length); path |]
    let unsigned = Array.append header body
    let encFor = defaultArg encOverride (match sess.Encryption with Some e -> e | None -> { Cipher = Aes128Gcm; EncryptionKey = [||]; DecryptionKey = [||] })
    let wire =
        match mode, sess.SigningKey with
        | 2, _ ->
            // Encrypted messages carry the signature too: the reference
            // (impacket sendSMB signs whenever SigningActivated, then wraps
            // in the transform) puts SMB2_FLAGS_SIGNED + CMAC inside the
            // ciphertext; an unsigned inner made Fauli's transforms look
            // like protocol violations to the DC (RST) while the transform
            // itself was byte-perfect — inner byte-diff vs a Windows-accepted
            // request 2026-12-21.
            let inner =
                match sess.SigningKey with
                | Some sk ->
                    signMessage (toSigningDialect sess.Dialect) sess.SessionKey (Some sk) unsigned
                | None -> unsigned
            let pkt = encryptSmbMessage encFor sess.SessionId inner
            printfn "    (transform: cipher=%A wireLen=%d head=%s" encFor.Cipher pkt.Length (hex pkt 52)
            printfn "     inner-plain: %s)" (hex inner 48)
            let dbg =
                let nm =
                    match encFor.Cipher with
                    | Aes128Ccm -> "last-transform-ccm.bin"
                    | _ -> "last-transform-gcm.bin"
                match System.Environment.GetEnvironmentVariable "BH_AGENT_WORKSPACE" with
                | null -> nm
                | ws -> System.IO.Path.Join(ws, nm)
            System.IO.File.WriteAllBytes(dbg, pkt)
            pkt
        | 1, Some sk -> signMessage (toSigningDialect sess.Dialect) sess.SessionKey (Some sk) unsigned
        | _ -> unsigned
    let framed = wrapNetbiosMessage wire
    sess.Stream.Write(framed, 0, framed.Length)
    sess.Stream.Flush()
    let resp = readNetbiosMessage sess.Stream
    let plain = if resp.Length > 0 && resp.[0] = 0xFDuy then decryptSmbTransform encFor resp else resp
    // SMB2 header: Status at 8, TreeId at 36
    BitConverter.ToUInt32(plain, 8), BitConverter.ToUInt32(plain, 36), hex plain 64

let internal treeConnect (sess : SmbSession) (msgId : uint64) (share : string) : uint32 * uint32 * string =
    treeConnectEx sess msgId dcHost share 1 None

let internal gateAdminControl (sess : SmbSession) : unit =
    let gateName = "SMB ADMIN$ control connect (administrator)"
    let plainVariants =
        [ ("signed/msgid+0/fqdn", sess.NextMessageId, dcHost, 1)
          ("signed/msgid+0/ip", sess.NextMessageId + 1UL, "192.168.10.38", 1)
          ("signed/msgid+0/short", sess.NextMessageId + 2UL, "AD-Server-01", 1)
          ("signed/msgid+7/fqdn", sess.NextMessageId + 7UL, dcHost, 1)
          ("unsigned/msgid+2/fqdn", sess.NextMessageId + 2UL, dcHost, 0) ]
    let rec tryPlain (i : int) (log : string list) : unit =
        if i >= plainVariants.Length then
            tryEncrypted (String.concat "; " (List.rev log))
        else
            let label, msgId, hostStr, mode = plainVariants.[i]
            try
                let status, treeId, dump = treeConnectEx sess msgId hostStr "ADMIN$" mode None
                if status = 0u then
                    // Forced encrypted probe (step 5): same session, next
                    // msgId. Success proves the transform writer end to end;
                    // RST would mean the DC could not parse/decrypt it.
                    let encProbe =
                        // Encrypted probe runs on its own ARMED session
                        // (SecurityMode 0x03); the signed ladder's 0x01
                        // session is deliberately left un-armed.
                        match authenticate (mkRequestEnc ConnectionType.SMB "administrator") with
                        | Ok { connection = AuthSmb s3 } ->
                            try
                                let st2, tid2, _ =
                                    treeConnectEx s3 s3.NextMessageId hostStr "ADMIN$" 2 None
                                sprintf "0x%08X treeId=%u" st2 tid2
                            with e -> sprintf "RST (%s)" e.Message
                        | Error er -> sprintf "%A" er
                        | _ -> "no-session"
                    gate gateName "STATUS_SUCCESS on some variant"
                        (sprintf "%s -> 0x%08X treeId=%u; encrypted-probe: %s" label status treeId encProbe) true
                else
                    tryPlain (i + 1) (sprintf "%s:0x%08X[%s]" label status dump :: log)
            with e ->
                tryPlain (i + 1) (sprintf "%s:exc %s" label e.Message :: log)

    and tryEncrypted (plainLog : string) : unit =
        // ADMIN$/IPC$/SYSVOL on a DC are encryption-required shares: retry on a
        // fresh session with Fauli's own transform writer.
        match authenticate (mkRequestEnc ConnectionType.SMB "administrator") with
        | Ok { connection = AuthSmb s } ->
            match s.Encryption with
            | Some enc ->
                printfn "    (keys: sessKey=%s" (hex s.SessionKey 32)
                printfn "     preauth=%s)" (match s.PreauthHash with Some h -> hex h 64 | None -> "none")
                printfn "     encKey=%s" (hex enc.EncryptionKey 16)
                printfn "     decKey=%s)" (hex enc.DecryptionKey 16)
                try
                    let status, treeId, _ = treeConnectEx s s.NextMessageId dcHost "ADMIN$" 2 None
                    gate gateName "STATUS_SUCCESS on some variant"
                        (sprintf "plain: %s; encrypted/fresh-session/msgid+1 -> 0x%08X treeId=%u" plainLog status treeId) (status = 0u)
                with e ->
                    // Cipher-stance probe: server may want CCM despite GCM
                    // being listed. Fresh session (RST killed the GCM one),
                    // AES-128-CCM keys from the same KDF inputs.
                    let ccmProbe =
                        match authenticate (mkRequestEnc ConnectionType.SMB "administrator") with
                        | Ok { connection = AuthSmb s2 } ->
                            match deriveEncryptionKeys SMB311 s2.SessionKey Aes128Ccm s2.PreauthHash with
                            | Ok (kEnc, kDec) ->
                                printfn "    (ccm-keys: sessKey=%s preauth=%s encKey=%s decKey=%s)"
                                    (hex s2.SessionKey 32)
                                    (match s2.PreauthHash with Some h -> hex h 64 | None -> "none")
                                    (hex kEnc 16) (hex kDec 16)
                                let ccm =
                                    { Cipher = Aes128Ccm
                                      EncryptionKey = kEnc
                                      DecryptionKey = kDec }
                                try
                                    let st, tid, _ = treeConnectEx s2 s2.NextMessageId dcHost "ADMIN$" 2 (Some ccm)
                                    sprintf "ccm-probe -> 0x%08X treeId=%u" st tid
                                with e2 ->
                                    sprintf "ccm-probe: exception %s" e2.Message
                            | Error er -> sprintf "ccm-probe: derive failed %A" er
                        | _ -> "ccm-probe: fresh session setup failed"
                    gate gateName "STATUS_SUCCESS on some variant"
                        (sprintf "plain: %s; encrypted/negotiated: exception %s; %s" plainLog e.Message ccmProbe) false
            | None ->
                gate gateName "STATUS_SUCCESS on some variant" (sprintf "plain: %s; no encryption context on fresh session" plainLog) false
        | _ -> gate gateName "STATUS_SUCCESS on some variant" (sprintf "plain: %s; fresh session setup failed" plainLog) false
    tryPlain 0 []

let internal gateShareRead (discovered : string array) (sess : SmbSession) =
    // Owner-supplied share name "it" leads; discovery results and historical
    // guesses follow (2026-12-21: discovery returned 0 entries, owner gave
    // the name directly).
    let candidates =
        Array.append discovered [| "it"; "IT_Folders"; "IT-Folders"; "Shares"; "IPC$" |]
        |> Array.filter (fun s -> s.Length > 0)
        |> Array.distinct
    let gateName = "SMB share read as ad-test-low (tree connect)"
    let encNote = sprintf "encrypted-session=%b" sess.Encryption.IsSome
    let mutable msgId = sess.NextMessageId
    // Signed-plaintext ladder first (session survives ACCESS_DENIED); the
    // encrypted variant runs last because a rejected transform RSTs the
    // transport and would cut the ladder short.
    let rec trySigned (i : int) (log : string list) : unit =
        if i >= candidates.Length then tryEncrypted log
        else
            let share = candidates.[i]
            // "it" additionally gets the oracle's exact accepted form:
            // IP-host path \\192.168.10.38\it (impacket got treeId=1 with it).
            let hostStr = if share = "it" && i = 0 then "192.168.10.38" else dcHost
            try
                let status, treeId, dump = treeConnectEx sess msgId hostStr share 1 None
                msgId <- msgId + 1UL
                if status = 0u then
                    let encProbe =
                        match sess.Encryption with
                        | Some enc ->
                            printfn "    (share-gate keys: sessKey=%s preauth=%s encKey=%s)"
                                (hex sess.SessionKey 32)
                                (match sess.PreauthHash with Some h -> hex h 64 | None -> "none")
                                (hex enc.EncryptionKey 16)
                            let gcm =
                                match authenticate (mkRequestEnc ConnectionType.SMB "ad-test-low") with
                                | Ok { connection = AuthSmb s3 } ->
                                    try
                                        let st2, tid2, _ =
                                            treeConnectEx s3 s3.NextMessageId hostStr share 2 None
                                        sprintf "negotiated:0x%08X treeId=%u" st2 tid2
                                    with e -> sprintf "negotiated:RST"
                                | Error er -> sprintf "negotiated:%A" er
                                | _ -> "negotiated:no-session"
                            // Fresh session for CCM: the GCM probe may have
                            // RST the socket.
                            let ccm =
                                match authenticate (mkRequestEnc ConnectionType.SMB "ad-test-low") with
                                | Ok { connection = AuthSmb s2 } ->
                                    match deriveEncryptionKeys SMB311 s2.SessionKey Aes128Ccm s2.PreauthHash with
                                    | Ok (kEnc, kDec) ->
                                        printfn "     (ccm keys: sessKey=%s preauth=%s encKey=%s)"
                                            (hex s2.SessionKey 32)
                                            (match s2.PreauthHash with Some h -> hex h 64 | None -> "none")
                                            (hex kEnc 16)
                                        let cc =
                                            { Cipher = Aes128Ccm
                                              EncryptionKey = kEnc
                                              DecryptionKey = kDec }
                                        try
                                            let st3, tid3, _ =
                                                treeConnectEx s2 s2.NextMessageId hostStr share 2 (Some cc)
                                            sprintf "ccm-override:0x%08X treeId=%u" st3 tid3
                                        with e -> sprintf "ccm-override:RST"
                                    | Error er -> sprintf "ccm-override:derive %A" er
                                    | _ -> "ccm-override:no-session"
                            sprintf "%s; %s" gcm ccm
                        | None -> "no-context"
                    gate gateName "STATUS_SUCCESS (0x00000000)"
                        (sprintf "%s; share=%s signed-plaintext status=0x%08X treeId=%u; encrypted-probe: %s head=%s"
                            encNote share status treeId encProbe dump)
                        true
                else
                    trySigned (i + 1) (sprintf "%s signed:0x%08X" share status :: log)
            with e ->
                msgId <- msgId + 1UL
                trySigned (i + 1) (sprintf "%s signed:exception %s" share e.Message :: log)
    and tryEncrypted (log : string list) =
        match sess.Encryption with
        | None ->
            gate gateName "STATUS_SUCCESS (0x00000000)"
                (sprintf "%s; no encryption context; signed ladder: %s" encNote (String.concat "; " (List.rev log)))
                false
        | Some _ ->
            let share = if candidates.Length > 0 then candidates.[0] else "it"
            try
                let status, treeId, dump = treeConnectEx sess msgId dcHost share 2 None
                msgId <- msgId + 1UL
                if status = 0u then
                    gate gateName "STATUS_SUCCESS (0x00000000)"
                        (sprintf "%s; share=%s encrypted status=0x%08X treeId=%u head=%s" encNote share status treeId dump)
                        true
                else
                    gate gateName "STATUS_SUCCESS (0x00000000)"
                        (sprintf "%s; encrypted share=%s status=0x%08X; signed ladder: %s"
                            encNote share status (String.concat "; " (List.rev log)))
                        false
            with e ->
                gate gateName "STATUS_SUCCESS (0x00000000)"
                    (sprintf "%s; encrypted share=%s exception %s; signed ladder: %s"
                        encNote share e.Message (String.concat "; " (List.rev log)))
                    false
    trySigned 0 []

// ------------------------------------------------------------- NTLM token tap
// Loopback-forwarded transports so the NTLM blobs Fauli actually puts on the
// wire can be captured per transport: Type1 flags at 12 (MS-NLMP 2.2.1.1),
// Type2 flags at 20 (2.2.1.2), Type3 flags at 60 (2.2.1.3).

let tapLog = ResizeArray<string>()
let tapSeen = System.Collections.Generic.HashSet<string>()
let tapIntersect = System.Collections.Generic.Dictionary<string, bool>()

let private scanNtlm (dir : string) (buf : byte array) (from : int) : int =
    let text = Encoding.ASCII.GetString(buf)
    let mutable idx = max 0 (text.IndexOf("NTLMSSP", max 0 (from - 8)))
    while idx >= 0 do
        let mt = if idx + 12 <= buf.Length then BitConverter.ToUInt32(buf, idx + 8) else 0u
        let flagOffset =
            match mt with
            | 1u -> 12
            | 2u -> 20
            | 3u -> 60
            | _ -> -1
        if flagOffset >= 0 && idx + flagOffset + 4 <= buf.Length then
            let fl = BitConverter.ToUInt32(buf, idx + flagOffset)
            let key = sprintf "%s-%d-0x%08X" dir mt fl
            lock tapLog (fun () ->
                if tapSeen.Add(key) then tapLog.Add(sprintf "%s NTLM type%d flags=0x%08X" dir mt fl))
        idx <- text.IndexOf("NTLMSSP", idx + 8)
    buf.Length

let private startTap (listenPort : int) (remoteHost : string) (remotePort : int) : unit =
    let listener = Net.Sockets.TcpListener(Net.IPAddress.Loopback, listenPort)
    listener.Start()
    let pump (dir : string) (fromS : Stream) (toS : Stream) : unit =
        Threading.Tasks.Task.Run(fun () ->
            let acc = ResizeArray<byte>()
            let raw =
                match System.Environment.GetEnvironmentVariable "BH_AGENT_WORKSPACE" with
                | null -> null
                | ws -> System.IO.File.Create(System.IO.Path.Join(ws, sprintf "tap-%d-%s.bin" listenPort dir))
            let buf = Array.zeroCreate 16384
            try
                let mutable running = true
                while running do
                    let n = fromS.Read(buf, 0, buf.Length)
                    if n > 0 then
                        toS.Write(buf, 0, n)
                        toS.Flush()
                        if raw <> null then (raw.Write(buf, 0, n); raw.Flush())
                        acc.AddRange(buf.[0 .. n - 1])
                        ignore (scanNtlm dir (acc.ToArray()) (acc.Count - n))
                    else running <- false
            with _ -> ()
            if raw <> null then (raw :> System.IDisposable).Dispose()
            try toS.Close() with _ -> ())
        |> ignore
    Threading.Tasks.Task.Run(fun () ->
        try
            while true do
                let client = listener.AcceptTcpClient()
                let up = client.GetStream() :> Stream
                let forward = new Net.Sockets.TcpClient()
                forward.Connect(remoteHost, remotePort)
                let down = forward.GetStream() :> Stream
                pump "C>S" up down
                pump "S>C" down up
        with _ -> ())
    |> ignore

let internal gateTapRun
    (transport : string)
    (type1Flags : uint32)
    (f : unit -> Result<AuthenticatedResponse, AuthError>)
    =
    let before = tapLog.Count
    let res = f ()
    Threading.Thread.Sleep 300
    let newLines = tapLog |> Seq.skip before |> Seq.toList
    let desc, ok, _ = describe res
    let keyNote =
        match res with
        | Ok { connection = AuthSmb s } ->
            sprintf " [sessKey=%s preauth=%s]"
                (hex s.SessionKey 32)
                (match s.PreauthHash with Some h -> hex h 64 | None -> "none")
        | _ -> ""
    let flagsOf (kind : string) (dir : string) =
        let hits =
            newLines
            |> List.choose (fun s ->
                if s.Contains(dir) && s.Contains(kind) then
                    let i = s.IndexOf("flags=0x")
                    if i < 0 then None
                    else Some(System.Convert.ToUInt32(s.Substring(i + 8, 8), 16))
                else None)
        match hits with
        | [] -> None
        | xs -> List.last xs |> Some
    // Owner ruling 2026-12-21: Type3 UNIFIED ON INTERSECTION on both
    // transports - assert Type3 == Type2 &&& this transport's Type1.
    let saw2 = newLines |> List.exists (fun s -> s.Contains "type2")
    let saw3 = newLines |> List.exists (fun s -> s.Contains "type3")
    let intersectOk =
        match flagsOf "type2" "S>C", flagsOf "type3" "C>S" with
        | Some t2, Some t3 -> t3 = (t2 &&& type1Flags)
        | _ -> false
    lock tapIntersect (fun () -> tapIntersect.[transport] <- intersectOk)
    let observed =
        sprintf "%s tokens: %s%s intersect=%b (type1=0x%08X)"
            desc (String.concat " | " newLines) keyNote intersectOk type1Flags
    gate
        (sprintf "NTLM token tap %s (Type2/Type3 flags)" transport)
        "bind Ok; Type3 flags == Type2 &&& transport Type1 (intersection, owner ruling 2026-12-21)"
        observed
        (ok && saw2 && saw3 && intersectOk)

// ------------------------------------------------------------ share discovery

let internal discoverShares (handle : ConnectionHandle option) : string array =
    let gateName = "LDAP fileShare discovery (administrator)"
    match handle with
    | Some (AuthLdap l) ->
        try
            let code, entries = ldapSearch l.Stream 99 (eqFilter "objectClass" "fileShare") [| "cn"; "dnsRoot" |]
            let names =
                entries
                |> List.choose (fun e -> List.tryPick (fun (a, v) -> if a = "dnsRoot" then Some v else None) e)
                |> List.map (fun dns -> dns.TrimEnd('\\').Split([| '\\' |]) |> Array.last)
                |> List.distinct
            let observed = sprintf "resultCode=%d dnsRoots=%A" code names
            gate gateName ">=1 fileShare object with dnsRoot" observed (code = 0 && names.Length > 0)
            Array.ofList names
        with e ->
            gate gateName ">=1 fileShare object" (sprintf "exception %s" e.Message) false
            [||]
    | _ ->
        gate gateName "bound admin session" "no bound session" false
        [||]

// ------------------------------------------------------------------ run gates

let internal runAccount (user : string) : ConnectionHandle option * ConnectionHandle option =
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
    let smbNtlm = handleSmb dc false (ntlmParams user)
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

    (gssHandle, smbHandle)

[<STAThread>]
let internal keyDump (label : string) (s : SmbSession) : unit =
    printfn "    (KEYDUMP %s sessKey=%s signing=%s encKey=%s decKey=%s preauth=%s)"
        label (hex s.SessionKey 32)
        (match s.SigningKey with Some k -> hex k 16 | None -> "none")
        (match s.Encryption with Some e -> hex e.EncryptionKey 16 | None -> "none")
        (match s.Encryption with Some e -> hex e.DecryptionKey 16 | None -> "none")
        (match s.PreauthHash with Some h -> hex h 64 | None -> "none")

let internal kdfCrossCheck () : unit =
    // Implementation-level KDF equality on FIXED inputs (session keys differ
    // per run by construction: the KDC mints a fresh TGS session key each
    // login and NTLM exports a random key, so cross-session hex cannot
    // match). Feed Fauli's KDF the same base/context the reference client
    // uses and diff the hex against impacket's KDF_CounterMode.
    let base_ = Array.init 16 (fun i -> byte i)
    let ctx = Array.zeroCreate 64
    let signing = kdfCounterMode base_ (Array.append (Encoding.ASCII.GetBytes "SMBSigningKey") [| 0uy |]) ctx 128
    match deriveEncryptionKeys SMB311 base_ Aes128Gcm (Some ctx) with
    | Ok (enc, dec) ->
        printfn "    (KDFX signing=%s enc=%s dec=%s)" (hex signing 16) (hex enc 16) (hex dec 16)
    | Error e -> printfn "    (KDFX derive failed %A)" e

let internal replayProbes (user : string) : unit =
    // Overseer step 2 (keys equal ⇒ sequencing/replay window):
    //  P-B: two transforms back-to-back on one armed session, single read.
    //  P-C: UNSIGNED inner transform (isolates inner-CMAC verification).
    //  P-D: is the connection alive after the RST attempt?
    let frameFor (s : SmbSession) (msgId : uint64) (sign : bool) : byte array =
        let path = Encoding.Unicode.GetBytes(sprintf "\\\\%s\\it" dcHost)
        let body =
            Array.concat [| le16 9us; le16 0us; le16 72us; le16 (uint16 path.Length); path |]
        let unsigned = Array.append (buildSmb2Header 3us msgId s.SessionId 0u 1us) body
        let inner =
            match sign, s.SigningKey with
            | true, Some sk -> signMessage (toSigningDialect s.Dialect) s.SessionKey (Some sk) unsigned
            | _ -> unsigned
        match s.Encryption with
        | Some e -> encryptSmbMessage e s.SessionId inner
        | None -> unsigned
    let sendRecv (s : SmbSession) (frames : byte array list) : string =
        try
            for f in frames do
                let w = wrapNetbiosMessage f
                s.Stream.Write(w, 0, w.Length)
            s.Stream.Flush()
            let r = readNetbiosMessage s.Stream
            sprintf "resp len=%d head=%s" r.Length (hex r 24)
        with e -> sprintf "dead: %s" e.Message
    match authenticate (mkRequestEnc ConnectionType.SMB user) with
    | Ok { connection = AuthSmb s } ->
        printfn "    (REPLAY P-B double-send: %s)"
            (sendRecv s [ frameFor s s.NextMessageId true
                          frameFor s (s.NextMessageId + 1UL) true ])
    | _ -> printfn "    (REPLAY P-B: no session)"
    match authenticate (mkRequestEnc ConnectionType.SMB user) with
    | Ok { connection = AuthSmb s } ->
        printfn "    (REPLAY P-C unsigned-inner: %s)"
            (sendRecv s [ frameFor s s.NextMessageId false ])
    | _ -> printfn "    (REPLAY P-C: no session)"
    match authenticate (mkRequestEnc ConnectionType.SMB user) with
    | Ok { connection = AuthSmb s } ->
        // P-D: plaintext signed first (proves the session works), then the
        // transform, then another plaintext signed — does anything survive?
        let plain = frameFor s s.NextMessageId true
        let signedPlain =
            let path = Encoding.Unicode.GetBytes(sprintf "\\\\%s\\it" dcHost)
            let body =
                Array.concat [| le16 9us; le16 0us; le16 72us; le16 (uint16 path.Length); path |]
            let unsigned = Array.append (buildSmb2Header 3us s.NextMessageId s.SessionId 0u 1us) body
            match s.SigningKey with
            | Some sk -> signMessage (toSigningDialect s.Dialect) s.SessionKey (Some sk) unsigned
            | None -> unsigned
        ignore plain
        let r1 = sendRecv s [ signedPlain ]
        let tf = frameFor s (s.NextMessageId + 1UL) true
        let r2 =
            try
                let w = wrapNetbiosMessage tf
                s.Stream.Write(w, 0, w.Length)
                s.Stream.Flush()
                let r = readNetbiosMessage s.Stream
                sprintf "transform resp len=%d head=%s" r.Length (hex r 24)
            with e -> sprintf "transform dead: %s" e.Message
        let r3 =
            try
                let sp2 =
                    let path = Encoding.Unicode.GetBytes(sprintf "\\\\%s\\it" dcHost)
                    let body =
                        Array.concat [| le16 9us; le16 0us; le16 72us; le16 (uint16 path.Length); path |]
                    let unsigned = Array.append (buildSmb2Header 3us (s.NextMessageId + 2UL) s.SessionId 0u 1us) body
                    let inner =
                        match s.SigningKey with
                        | Some sk -> signMessage (toSigningDialect s.Dialect) s.SessionKey (Some sk) unsigned
                        | None -> unsigned
                    wrapNetbiosMessage inner
                s.Stream.Write(sp2, 0, sp2.Length)
                s.Stream.Flush()
                let r = readNetbiosMessage s.Stream
                sprintf "post-RST plaintext resp len=%d" r.Length
            with e -> sprintf "post-RST plaintext dead: %s" e.Message
        printfn "    (REPLAY P-D: %s | %s | %s)" r1 r2 r3
    | _ -> printfn "    (REPLAY P-D: no session)"

// ------------------------------------------------- Samba GCM oracle (127.0.0.2)
// The GCM seal/KDF-label/nonce path was never exercised by a server that
// actually SELECTED GCM — this DC arms CCM (the reference client
// advertises CCM-only). A local Samba 4.24 instance restricted to
// AES-128-GCM (standalone, tdbsam local user) is the oracle: cipher lists
// intersect at GCM only, so a green gate here is positive proof of the
// GCM code path against a real server. Owner ruling 2026-12-21.
let sambaHost =
    match Host.create "127.0.0.2" with
    | Ok h -> h
    | Error e -> failwithf "samba host: %A" e

let sambaPassword () =
    match Environment.GetEnvironmentVariable "FAULI_SAMBA_PASSWORD" with
    | null -> failwith "FAULI_SAMBA_PASSWORD not set"
    | pw -> pw

let internal sambaNtlm : ProtocolHandlerParams =
    ProtocolHandlerParams.NtlmResponse
        { authResponse = NtlmAuthResponse [||]
          userName = UserName "smbtest"
          domain = DomainName "SMBTEST"
          password = Password (sambaPassword ()) }

let private sambaCipherOf (s : SmbSession) =
    match s.Encryption with
    | Some e -> sprintf "%A" e.Cipher
    | None -> "no-encryption-context"

let private sambaChoseGcm (s : SmbSession) =
    match s.Encryption with
    | Some e -> e.Cipher = Aes128Gcm
    | None -> false

/// QUERY_DIRECTORY on an established tree; mode 1 = signed plaintext,
/// mode 2 = encrypted (sign-inner-then-transform). Returns
/// (status, outputBufferLength, entryCount) — entryCount walks the
/// FILE_DIRECTORY_INFO NextEntryOffset chain.
let private sealSendRecv (sess : SmbSession) (mode : int) (msgId : uint64) (cmd : uint16) (treeId : uint32) (body : byte array) : byte array =
    let unsigned = Array.append (buildSmb2Header cmd msgId sess.SessionId treeId 1us) body
    let inner =
        match sess.SigningKey with
        | Some sk -> signMessage (toSigningDialect sess.Dialect) sess.SessionKey (Some sk) unsigned
        | None -> unsigned
    let wire =
        match mode with
        | 2 ->
            let enc =
                match sess.Encryption with
                | Some e -> e
                | None -> failwith "sealSendRecv: no encryption context"
            encryptSmbMessage enc sess.SessionId inner
        | _ -> inner
    let framed = wrapNetbiosMessage wire
    sess.Stream.Write(framed, 0, framed.Length)
    sess.Stream.Flush()
    let resp = readNetbiosMessage sess.Stream
    let isTf = resp.Length > 0 && resp.[0] = 0xFDuy
    // Samba with `smb encrypt = required` answers plaintext IO on the
    // encrypt-required share with an ENCRYPTED denial; decrypt with the
    // session keys to read the real status in mode 1 too.
    match sess.Encryption with
    | Some e -> if isTf then decryptSmbTransform e resp else resp
    | None -> resp


let private queryDirectoryRaw (sess : SmbSession) (msgId : uint64) (treeId : uint32) (mode : int) : uint32 * uint32 * int =
    // Samba (unlike Windows) has no tree-relative all-FF FID path for
    // QUERY_DIRECTORY: the all-FF FID fails its open-table lookup with
    // NT_STATUS_FILE_CLOSED. Real clients (smbclient's `ls`, verified
    // against 127.0.0.2 via opcode counts) do CREATE + QUERY + CLOSE.
    // MS-SMB2 2.2.13 CREATE (impacket SMB2Create, 56B fixed):
    //   SS(2)=57 | SecFlags(1) | Oplock(1) | Impersonation(4)=2
    //   | SmbCreateFlags(8) | Reserved(8) | DesiredAccess(4)=0x00100089
    //   | FileAttributes(4)=0x80 | ShareAccess(4)=7 | Disposition(4)=1
    //   | Options(4)=0x20 (FILE_DIRECTORY_FILE) | NameOffset(2)=0
    //   | NameLength(2)=0 | CtxOffset(4) | CtxLength(4)   [name = share root]
    // (Samba's parser: dyn_offset = 64 + actual body length; NameOffset
    // must be 0 when NameLength is 0, else >= dyn_offset (120 for the
    // 56-byte fixed body — an earlier 88 got INVALID_PARAMETER).
    // Response FileId at 64+64 = 128.
    // RELAY BYTE-DIFF (127.0.0.3:4445 capture, smbclient accepted CREATE
    // body, 2026-12-21): smbclient sends a 57-BYTE body — the 56-byte
    // fixed part plus one trailing pad byte — with NameOffset=120,
    // NameLength=0, Impersonation=2, SS=57. A 56-byte body is rejected
    // with STATUS_INVALID_PARAMETER by Samba's generic dispatch
    // (minimum in-body size = StructureSize); Windows accepts it.
    // That leniency gap is the whole CREATE finding — Fiewport note.)
    let createBody =
        Array.concat
            [| le16 57us; [| 0uy; 0uy |]; le32 2u; Array.zeroCreate 16
               le32 0x00100089u; le32 0x80u; le32 7u; le32 1u; le32 0x20u
               le16 120us; le16 0us; le32 0u; le32 0u; [| 0uy |] |]
    let createResp = sealSendRecv sess mode msgId 5us treeId createBody
    let createSt = BitConverter.ToUInt32(createResp, 8)
    if createSt <> 0u then createSt, 0u, -1
    else
        let fid = createResp.[128 .. 143]
        let pattern = Encoding.Unicode.GetBytes "*"
        let qBody =
            Array.concat
                [| le16 33us; [| 1uy; 0uy |]; le32 0u
                   fid
                   le16 96us; le16 (uint16 pattern.Length); le32 65536u
                   pattern |]
        let plain = sealSendRecv sess mode (msgId + 1UL) 14us treeId qBody
        let st = BitConverter.ToUInt32(plain, 8)
        // SMB2 QUERY_DIRECTORY response body @64: SS(2)=9,
        // OutputBufferOffset(2)@66, OutputBufferLength(4)@68.
        let outLen = BitConverter.ToUInt32(plain, 68)
        printfn "    (QDIR mode=%d head=%s)" mode (hex plain 48)
        let mutable count = 0
        if st = 0u && outLen > 0u then
            let off = int (BitConverter.ToUInt16(plain, 66))
            let start = if off >= 64 then off else 72
            let mutable p = start
            while p + 4 <= plain.Length && count < 4096 do
                count <- count + 1
                let nxt = int (BitConverter.ToUInt32(plain, p))
                if nxt = 0 then p <- plain.Length else p <- p + nxt
        // CLOSE the handle (msgId+2) so the session leaves no open FIDs.
        let cBody = Array.concat [| le16 24us; le16 0us; le32 0u; fid |]
        ignore (sealSendRecv sess mode (msgId + 2UL) 6us treeId cBody)
        st, outLen, count

let gateSambaGcm () =
    match handleSmb sambaHost false sambaNtlm with
    | Ok resp ->
        let (AuthSmb s) = resp.connection
        gate "Samba negotiate + NTLM session (GCM-only server)"
            "session up, signing on, server-selected cipher AES-128-GCM"
            (sprintf "sessionId=0x%016X signing=%b cipher=%s"
                s.SessionId s.SigningKey.IsSome (sambaCipherOf s))
            (s.SigningKey.IsSome && sambaChoseGcm s)
        // NTLM signed-only discriminator against Samba: SS + signing +
        // plaintext tree connect + signed read. If this fails, the NTLM
        // key path itself disagrees with Samba and transforms are
        // irrelevant; if it passes, the fault is isolated to cipher keys
        // or GCM framing. (Owner-directed experiment order, 2026-12-21.)
        try
            let stP, tidP, dumpP = treeConnectEx s s.NextMessageId "127.0.0.2" "testshare" 1 None
            printfn "    (samba signed tree head=%s)" dumpP
            if stP = 0u then
                let qSt, qLen, qCnt =
                    queryDirectoryRaw s (s.NextMessageId + 1UL) tidP 1
                gate "Samba NTLM signed tree + read (plaintext)"
                    "0x00000000 tree; read SUCCESS or ACCESS_DENIED (encrypt-required share policy)"
                    (sprintf "tree=0x%08X treeId=%u read=0x%08X outLen=%u entries=%d"
                        stP tidP qSt qLen qCnt)
                    ((qSt = 0u && qLen > 0u) || qSt = 0xC0000022u)
            else
                gate "Samba NTLM signed tree + read (plaintext)"
                    "0x00000000 tree + directory read (NTLM signing vs Samba proven)"
                    (sprintf "tree=0x%08X (plaintext tree connect rejected on encrypt-required share)" stP) false
        with e ->
            gate "Samba NTLM signed tree + read (plaintext)"
                "0x00000000 tree + directory read (NTLM signing vs Samba proven)"
                (sprintf "exception %s" e.Message) false
        match handleSmb sambaHost true sambaNtlm with
        | Ok resp2 ->
            let (AuthSmb s2) = resp2.connection
            try
                let status, treeId, dumpE =
                    treeConnectEx s2 s2.NextMessageId "127.0.0.2" "testshare" 2 None
                printfn "    (samba encrypted tree head=%s)" dumpE
                gate "Samba encrypted tree connect (GCM seal round-trip)"
                    "0x00000000 treeId>=1, transform response decrypted"
                    (sprintf "cipher=%s status=0x%08X treeId=%u"
                        (sambaCipherOf s2) status treeId)
                    (status = 0u && sambaChoseGcm s2)
                // real share read: QUERY_DIRECTORY over the encrypted tree
                if status = 0u then
                    let qStatus, outLen, qCnt =
                        queryDirectoryRaw s2 (s2.NextMessageId + 1UL) treeId 2
                    gate "Samba share read (encrypted QUERY_DIRECTORY)"
                        "0x00000000, OutputBufferLength>0 (directory entry decrypted)"
                        (sprintf "status=0x%08X outputLength=%u entries=%d" qStatus outLen qCnt)
                        (qStatus = 0u && outLen > 0u)
            with e ->
                gate "Samba encrypted tree connect (GCM seal round-trip)"
                    "0x00000000, transform response decrypted"
                    (sprintf "exception %s" e.Message) false
        | Error er ->
            gate "Samba encrypted tree connect (GCM seal round-trip)"
                "0x00000000" (sprintf "armed session: %A" er) false
    | Error er ->
        gate "Samba negotiate + NTLM session (GCM-only server)"
            "session up with AES-128-GCM" (sprintf "%A" er) false

let mitsukiHost =
    match Host.create "192.168.10.5" with
    | Ok h -> h
    | Error e -> failwithf "mitsuki host: %A" e

let internal mitsukiNtlm : ProtocolHandlerParams =
    let pw =
        match Environment.GetEnvironmentVariable "FAULI_MITSUKI_PASSWORD" with
        | null -> failwith "FAULI_MITSUKI_PASSWORD not set"
        | v -> v
    ProtocolHandlerParams.NtlmResponse
        { authResponse = NtlmAuthResponse [||]
          userName = UserName "person"
          domain = DomainName "MITSUKI"
          password = Password pw }

/// Third-party NAS (Samba-derived), dialect 3.11, signing enforced.
/// Owner data said "negotiate context advertises CCM ONLY"; the wire
/// shows GCM-first and AES-128-GCM negotiated in every run - expectation
/// updated to wire truth (owner accepted, 2026-12-21). This is the same
/// suite Samba picks, so Mitsuki green + Samba green proves the NTLM
/// cipher keys and framing against two independent third-party servers.
/// Discriminator role unchanged: mitsuki-green + samba-red would have
/// proven a GCM-framing-only fault (it did, pre-b90f65c).
let gateMitsuki () =
    match handleSmb mitsukiHost false mitsukiNtlm with
    | Ok resp ->
        let (AuthSmb s) = resp.connection
        gate "Mitsuki NTLM bind + negotiate (GCM-first, wire truth)"
            "session up, signing on, cipher AES-128-GCM (3.11)"
            (sprintf "sessionId=0x%016X signing=%b cipher=%s"
                s.SessionId s.SigningKey.IsSome (sambaCipherOf s))
            (s.SigningKey.IsSome
             && (match s.Encryption with
                 | Some e -> e.Cipher = Aes128Gcm
                 | None -> false))
        try
            let stP, tidP, dumpP = treeConnectEx s s.NextMessageId "192.168.10.5" "data" 1 None
            printfn "    (mitsuki signed tree head=%s)" dumpP
            let qSt, qLen, qCnt =
                if stP = 0u then queryDirectoryRaw s (s.NextMessageId + 1UL) tidP 1
                else (stP, 0u, -1)
            gate "Mitsuki signed tree + read (42 entries expected)"
                "0x00000000 tree, read status 0, entries=42"
                (sprintf "tree=0x%08X treeId=%u read=0x%08X outLen=%u entries=%d"
                    stP tidP qSt qLen qCnt)
                (stP = 0u && qSt = 0u && qCnt = 42)
        with e ->
            gate "Mitsuki signed tree + read (42 entries expected)"
                "0x00000000 tree, read status 0, entries=42"
                (sprintf "exception %s" e.Message) false
        match handleSmb mitsukiHost true mitsukiNtlm with
        | Ok resp2 ->
            let (AuthSmb s2) = resp2.connection
            try
                let stE, tidE, dumpE =
                    treeConnectEx s2 s2.NextMessageId "192.168.10.5" "data" 2 None
                printfn "    (mitsuki encrypted tree head=%s)" dumpE
                if stE = 0u then
                    let qSt, qLen, qCnt =
                        queryDirectoryRaw s2 (s2.NextMessageId + 1UL) tidE 2
                    gate "Mitsuki encrypted tree + read (NTLM cipher keys, GCM)"
                        "0x00000000 tree + encrypted read, entries=42"
                        (sprintf "tree=0x%08X read=0x%08X outLen=%u entries=%d"
                            stE qSt qLen qCnt)
                        (qSt = 0u && qCnt = 42)
                else
                    gate "Mitsuki encrypted tree + read (NTLM cipher keys, GCM)"
                        "0x00000000 tree + encrypted read, entries=42"
                        (sprintf "tree=0x%08X" stE) false
            with e ->
                gate "Mitsuki encrypted tree + read (NTLM cipher keys, GCM)"
                    "0x00000000 tree + encrypted read, entries=42"
                    (sprintf "exception %s" e.Message) false
        | Error er ->
            gate "Mitsuki encrypted tree + read (NTLM cipher keys, GCM)"
                "0x00000000 tree + encrypted read, entries=42"
                (sprintf "armed session: %A" er) false
    | Error er ->
        gate "Mitsuki NTLM bind + negotiate (GCM-first, wire truth)"
            "session up with AES-128-GCM" (sprintf "%A" er) false

let main () =
    let sw = Diagnostics.Stopwatch.StartNew()
    gateType1Flags ()
    // NTLM token capture on loopback-forwarded transports (owner decision data)
    let tapHost =
        match Host.create "127.0.0.1" with
        | Ok h -> h
        | Error e -> failwithf "tap host: %A" e
    startTap 389 dcHost 389
    startTap 445 dcHost 445
    gateTapRun "LDAP" ldapNtlmType1Flags (fun () -> handleLdap tapHost LdapConnectionConfig.defaults (ntlmParams "ad-test-low"))
    gateTapRun "SMB" smbNtlmType1Flags (fun () -> handleSmb tapHost false (ntlmParams "ad-test-low"))
    // Owner ruling 2026-12-21 (third ruling): Type3 flags UNIFIED ON
    // INTERSECTION across both transports. This gate was the PENDING
    // placeholder; it now PASSes only if both tap runs above observed
    // Type3 == Type2 &&& transport Type1 on the wire.
    let bothIntersected =
        [ "SMB"; "LDAP" ]
        |> List.forall (fun t ->
            match tapIntersect.TryGetValue t with
            | true, v -> v
            | _ -> false)
    gate "Type3 flag derivation: intersection vs passthrough"
        "UNIFIED ON INTERSECTION - Type3 == Type2 &&& Type1 on SMB and LDAP taps"
        (sprintf "tap intersect verdicts: %A"
            [ for t in [ "SMB"; "LDAP" ] ->
                t, (match tapIntersect.TryGetValue t with
                    | true, v -> v | _ -> false) ])
        bothIntersected

    // admin first: GSS session discovers the real share names
    let adminGss, adminSmb = runAccount "administrator"
    match adminSmb with
    | Some (AuthSmb s) -> gateAdminControl s
    | _ -> ()
    let shares = discoverShares adminGss
    let _lowGss, lowSmb = runAccount "ad-test-low"
    match lowSmb with
    | Some (AuthSmb s) -> gateShareRead shares s
    | _ -> gate "SMB share read as ad-test-low (tree connect)" "authenticated SMB session" "no session" false

    // Cross-implementation key-equality data (overseer step 1) + replay
    // window probes (step 2). Data lines, not gates.
    match adminSmb with
    | Some (AuthSmb s) -> keyDump "admin-kerb" s
    | _ -> printfn "    (KEYDUMP admin-kerb: no session)"
    match lowSmb with
    | Some (AuthSmb s) -> keyDump "low-kerb" s
    | _ -> printfn "    (KEYDUMP low-kerb: no session)"
    match handleSmb dc false (ntlmParams "ad-test-low") with
    | Ok { connection = AuthSmb s } -> keyDump "low-ntlm" s
    | _ -> printfn "    (KEYDUMP low-ntlm: no session)"
    kdfCrossCheck ()
    replayProbes "ad-test-low"
    gateSambaGcm ()
    gateMitsuki ()

    let passed = results |> Seq.filter snd |> Seq.length
    printfn "\n=== summary: %d/%d gates passed in %ds ===" passed results.Count (sw.Elapsed.Seconds)
    results |> Seq.iter (fun (n, ok) -> if not ok then printfn "  FINDING: %s" n)

main ()
