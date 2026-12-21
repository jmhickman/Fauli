module internal Fauli.Smb.Handler


open System
open System.Net.Sockets

open Fauli.Domain
open Fauli.Kerberos.Auth
open Fauli.GssApi
open Fauli.Ntlm.Auth
open Fauli.Ntlm.Encoding
open Fauli.Ntlm.Crypto
open Fauli.Ntlm.Spnego
open Fauli.Smb.Signing
open Fauli.Smb.Encryption
open Fauli.Wire


///
/// State after SMB2 dialect negotiation.
type SmbNegotiateState =
    { client : TcpClient
      stream : NetworkStream
      dialect : uint16
      serverGuid : byte array
      capabilities : uint32
      securityMode : uint16
      cipherId : uint16
      preauthHash : byte array
      negotiateRequestRaw : byte array
      negotiateResponseRaw : byte array
      encryptRequested : bool }


///
/// State after SMB2 session setup.
type SmbSessionState =
    { stream : NetworkStream
      sessionId : uint64
      dialect : uint16
      sessionKey : byte array
      signingKey : byte array option
      encryption : SmbEncryption option
      preauthHash : byte array option }


///
/// Partial fill of a stream read into a fixed buffer.
type private ReadCursor =
    { buffer : byte array
      offset : int
      remaining : int }


///
/// NetBIOS session header: a message we want, or a frame to skip (keep-alive, etc.).
type private NetbiosFrame =
    | SessionMessage of int
    | SkipFrame


///
/// Cursor over SMB2 negotiate contexts while searching for ENCRYPTION_CAPABILITIES.
type private ContextCursor =
    { response : byte array
      remaining : int
      offset : int }


///
/// NTLM Type1 exchange plus identity, threaded through Type2/Type3 SESSION_SETUP.
type private NtlmSetup =
    { state : SmbNegotiateState
      policy : NtlmSpnegoPolicy
      creds : NtlmSpnegoCreds
      type1 : byte array
      sessionId1 : uint64
      req1 : byte array
      resp1 : byte array }


///
/// Concatenate two byte arrays.


///
/// SMB2 protocol identifier: "SMB" + 0xFE.
let private smb2ProtocolId : byte array = Fauli.Constants.smb2ProtocolId  // 0xFE + "SMB"


///
/// SMB2 negotiate request command.
let private smb2Negotiate = 0x0000us


///
/// NT_STATUS_SUCCESS.
let private ntStatusSuccess = 0x00000000u


///
/// NT_STATUS_MORE_PROCESSING_REQUIRED (NTLM second message expected).
let private ntStatusMoreProcessing = 0xC0000016u


///
/// SMB 3.1.1 preauth integrity chain ([MS-SMB2]):
///   H0 = 64 zero bytes
///   H' = SHA-512(H || message) for each negotiate/session-setup message in order.
/// 
let private preauthUpdate (current : byte array) (message : byte array) : byte array =
    use sha512 = Security.Cryptography.SHA512.Create()
    sha512.ComputeHash(Array.append current message)


let internal preauthZero : byte array = Array.zeroCreate<byte> 64


///
/// Fold one message into the preauth chain: hash' = SHA512(hash || message).
/// NOTE: always call this applied — `foldPreauth hash message`. In pipe form
/// `hash |> foldPreauth message` silently reverses the arguments
/// (SHA512(message || hash)), which broke every 3.1.1 signing/encryption
/// key against Windows until caught from tap bytes on 2026-12-21.
///
let internal foldPreauth (hash : byte array) (message : byte array) : byte array =
    preauthUpdate hash message


///
/// SMB 3.1.1 negotiate preauth: SHA512(0^64 || negoReq || negoResp).
let private negotiatePreauthHash (requestRaw : byte array) (response : byte array) : byte array =
    preauthUpdate (preauthUpdate preauthZero requestRaw) response


///
/// Credit request: keep the window healthy (Windows clients routinely request credits).
let private creditRequestFor (creditCharge : uint16) : uint16 =
    match creditCharge with
    | 0us -> 0us
    | c -> max c 1us


///
/// Populate a zeroed 64-byte buffer as an SMB2 header.
let private fillSmb2Header (command : uint16) (messageId : uint64) (sessionId : uint64) (treeId : uint32) (creditCharge : uint16) (h : byte array) : byte array =
    Array.Copy(smb2ProtocolId, 0, h, 0, 4)
    Array.Copy(uint16ToLe 0x40us, 0, h, 4, 2)
    Array.Copy(uint16ToLe creditCharge, 0, h, 6, 2)
    Array.Copy(uint16ToLe command, 0, h, 12, 2)
    Array.Copy(uint16ToLe (creditRequestFor creditCharge), 0, h, 14, 2)
    Array.Copy(uint64ToLe messageId, 0, h, 24, 8)
    Array.Copy(uint32ToLe 0xFEFFu, 0, h, 32, 4)
    Array.Copy(uint32ToLe treeId, 0, h, 36, 4)
    Array.Copy(uint64ToLe sessionId, 0, h, 40, 8)
    
    h


///
/// Build an SMB2 header with Windows-like defaults (not minimal third-party profile).
/// ProcessId 0xFEFF and non-zero CreditRequest match common Windows SMB2 clients.
/// 
let internal buildSmb2Header (command : uint16) (messageId : uint64) (sessionId : uint64) (treeId : uint32) (creditCharge : uint16) : byte array =
    Array.zeroCreate<byte> 64
    |> fillSmb2Header command messageId sessionId treeId creditCharge


///
/// Parse NTSTATUS from an SMB2 response header.
let private parseSmb2Status (header : byte array) : uint32 =
    BitConverter.ToUInt32(header, 8)


///
/// Wrap data in a NetBIOS Session Message header (type=0x00, 3-byte big-endian length).
let internal wrapNetbiosMessage (data : byte array) : byte array =
    let len = data.Length
    [|[| 0x00uy; byte (len >>> 16); byte (len >>> 8 &&& 0xFF); byte (len &&& 0xFF) |]; data|]
    |> Array.concat


///
/// Advance a stream-fill cursor. A zero-byte read stops the fill (partial buffer).
let private advanceCursor (cursor : ReadCursor) (got : int) : ReadCursor =
    match got with
    | 0 -> { cursor with remaining = 0 }
    | n -> { cursor with offset = cursor.offset + n; remaining = cursor.remaining - n }


let rec private fillFromStream (stream : NetworkStream) (cursor : ReadCursor) : byte array =
    match cursor.remaining with
    | 0 -> cursor.buffer
    | left ->
        stream.Read(cursor.buffer, cursor.offset, left)
        |> advanceCursor cursor
        |> fillFromStream stream


let private readExact (stream : NetworkStream) (count : int) : byte array =
    fillFromStream stream
        { buffer = Array.zeroCreate count
          offset = 0
          remaining = count }


let private sessionMessageLength (header : byte array) : int =
    int header.[1] <<< 16 ||| int header.[2] <<< 8 ||| int header.[3]


let private classifyNetbiosHeader (header : byte array) : NetbiosFrame =
    match header.[0] with
    | 0x00uy -> SessionMessage (sessionMessageLength header)
    | _ -> SkipFrame


///
/// Read a NetBIOS Session Message from the stream: 4-byte header, then payload.
/// Strips the NetBIOS framing. Keep-alives and any other non-message type are skipped.
let rec internal readNetbiosMessage (stream : NetworkStream) : byte array =
    match classifyNetbiosHeader (readExact stream 4) with
    | SkipFrame -> readNetbiosMessage stream
    | SessionMessage length -> readExact stream length


///
/// Read a raw SMB response: read the NetBIOS header, then read the SMB body.
let private readRawResponse (stream : NetworkStream) : byte array =
    readNetbiosMessage stream


///
/// Send raw SMB data (NetBIOS-wrapped) on the session NetworkStream and read one response.
/// One NetworkStream per connection — never create a second stream on the same socket.
/// 
let private sendRaw (stream : NetworkStream) (data : byte array) : byte array =
    let wrapped = wrapNetbiosMessage data
    stream.Write(wrapped, 0, wrapped.Length)
    stream.Flush()
    readNetbiosMessage stream

///
/// Build an SMB2 negotiate context (MS-SMB2 2.2.6) with the given Id.
let private negotiationContext (id : uint16) (data : byte array) : byte array =
    // Empirical wire layout from a Windows-accepted negotiate (impacket
    // capture, this DC): Id(2) DataLength(2) Reserved(4) then Data.
    // (An Id|Reserved|DataLength|Reserved variant returns
    // STATUS_INVALID_PARAMETER from this DC — it reads DataLength at +2.)
    Array.append
        (concatMany
            [| uint16ToLe id
               uint16ToLe (uint16 data.Length)
               uint32ToLe 0u |])
        data


let private buildPreauthContext () : byte array =
    let salt = Array.zeroCreate<byte> 32
    Security.Cryptography.RandomNumberGenerator.Fill(salt)
    let data =
        concatMany
            [| uint16ToLe 1us          // HashAlgorithmCount
               uint16ToLe 32us         // SaltLength
               uint16ToLe 0x0001us     // SHA-512
               salt |]
    negotiationContext 0x0001us data


///
/// Build SMB2_ENCRYPTION_CAPABILITIES context (type 2).
/// Offer AES-128-GCM then AES-128-CCM. The first-transform RST fix was
/// NOT the advertisement — it was the client-side GCM re-preference in
/// cipher selection (f839f9f keeps server-first-listed semantics). The
/// full list is restored so GCM-only servers (hardened Windows policy,
/// GCM-restricted Samba/NAS) negotiate GCM instead of getting CCM or
/// nothing (owner ruling 2026-12-21; proven against a GCM-only Samba
/// 4.24 instance in the lab gate).
///
let private buildEncryptionContext () : byte array =
    let data =
        concatMany
            [| uint16ToLe 2us           // CipherCount
               uint16ToLe 0x0002us      // AES-128-GCM
               uint16ToLe 0x0001us |]   // AES-128-CCM
    negotiationContext 0x0002us data


///
/// Pad to 8-byte alignment with zeros.
let private pad8 (offset : int) : byte array =
    match offset % 8 with
    | 0 -> [||]
    | r -> Array.zeroCreate<byte> (8 - r)


///
/// SMB2 client capability bits ([MS-SMB2] §2.2.3).
let private windowsClientCapabilities : uint32 =
    0x00000001u   // DFS
    ||| 0x00000002u   // LEASING
    ||| 0x00000004u   // LARGE_MTU
    ||| 0x00000008u   // MULTI_CHANNEL
    ||| 0x00000010u   // PERSISTENT_HANDLES
    ||| 0x00000020u   // DIRECTORY_LEASING
    ||| 0x00000040u   // ENCRYPTION


///
/// Build negotiate context block for SMB 3.1.1 (preauth + encryption).
let private buildNegotiateContexts () : byte array =
    let c1 = buildPreauthContext ()
    let padC = pad8 c1.Length
    let c2 = buildEncryptionContext ()
    // Each context is padded to an 8-byte boundary (MS-SMB2 2.2.6),
    // including the last — matches the DC-accepted reference request.
    let padT = pad8 c2.Length
    Array.concat [| c1; padC; c2; padT |]


///
/// Build an SMB2 NEGOTIATE body for a preferred dialect.
/// Still offers a single dialect when the caller pins one (needed for dialect matrix tests),
/// but capabilities/contexts follow a Windows-like client profile.
/// 
let private buildSmbNegotiateBody (preferred : SmbDialect) : byte array =
    let clientGuid = Guid.NewGuid().ToByteArray()
    let dialectCode = smbDialectCode preferred
    let needsContexts = preferred = Smb311
    let dialects = uint16ToLe dialectCode
    let dialectsEnd = 36 + dialects.Length
    
    let pad =
        match needsContexts with
        | true -> pad8 dialectsEnd
        | false -> [||]
    let contextOffsetInBody = dialectsEnd + pad.Length
    let contextOffsetInPacket = 64 + contextOffsetInBody
    
    let contexts =
        match needsContexts with
        | true -> buildNegotiateContexts ()
        | false -> [||]
    
    let contextOffsetField =
        match needsContexts with
        | true -> uint32 contextOffsetInPacket
        | false -> 0u
    
    let contextCountField =
        match needsContexts with
        | true -> 2us
        | false -> 0us
    concatMany
        [| uint16ToLe 0x0024us
           uint16ToLe 1us
           uint16ToLe 0x0001us                      // SIGNING_ENABLED
           uint16ToLe 0x0000us
           uint32ToLe windowsClientCapabilities
           clientGuid
           uint32ToLe contextOffsetField
           uint16ToLe contextCountField
           uint16ToLe 0us
           dialects
           pad
           contexts |]


///
/// Cipher fallback when encryption is advertised but no context selected a cipher.
let private cipherFallback (hasEncryption : bool) : uint16 =
    match hasEncryption with
    | true -> cipherAes128Ccm
    | false -> 0us


///
/// Align a context length up to the next 8-byte boundary.
let private alignContextLength (dataLen : int) : int =
    let raw = 8 + dataLen
    match raw % 8 with
    | 0 -> raw
    | r -> raw + (8 - r)


///
/// SMB2_NEGOTIATE_CONTEXT type: ENCRYPTION_CAPABILITIES ([MS-SMB2] §2.2.3.1.2).
let private encryptionCapabilitiesContext = 0x0002us


///
/// Cipher chosen from an ENCRYPTION_CAPABILITIES context list: per
/// MS-SMB2 the server returns the SELECTED cipher(s) and the client uses
/// the first one; no client-side re-preference (a GCM preference could
/// pick a cipher the server did not arm — lab AD-Server-01, 2026-12-21).
///
let internal firstCipherAt (response : byte array) (dataStart : int) : uint16 option =
    let count = int (BitConverter.ToUInt16(response, dataStart))
    let ids =
        [ for i in 0 .. count - 1 ->
            if dataStart + 4 + i * 2 <= response.Length
            then BitConverter.ToUInt16(response, dataStart + 2 + i * 2)
            else 0us ]
        |> List.filter (fun c -> c <> 0us)
    match ids with
    | [] -> None
    | _ -> Some (List.head ids)


///
/// Read the first encryption cipher from a type-2 negotiate context, if present.
let private cipherFromEncryptionContext (response : byte array) (off : int) (dataLen : int) : uint16 option =
    let dataStart = off + 8
    match dataStart + 4 <= response.Length && dataLen >= 4 with
    | false -> None
    | true -> firstCipherAt response dataStart


let private contextDataLen (cursor : ContextCursor) : int =
    // DataLength at +2 — the wire layout Windows actually emits/accepts
    // (verified against a DC-accepted negotiate capture, 2026-12-21).
    int (BitConverter.ToUInt16(cursor.response, cursor.offset + 2))


let private tryEncryptionCipher (cursor : ContextCursor) : uint16 option =
    match BitConverter.ToUInt16(cursor.response, cursor.offset) with
    | t when t = encryptionCapabilitiesContext ->
        cipherFromEncryptionContext cursor.response cursor.offset (contextDataLen cursor)
    | _ -> None


let private stepContext (cursor : ContextCursor) : ContextCursor =
    { cursor with
        remaining = cursor.remaining - 1
        offset = cursor.offset + alignContextLength (contextDataLen cursor) }


let rec private walkEncryptionContexts (cursor : ContextCursor) : uint16 option =
    match cursor.remaining > 0 && cursor.offset + 8 <= cursor.response.Length with
    | false -> None
    | true -> cipherHereOrNext cursor


and private cipherHereOrNext (cursor : ContextCursor) : uint16 option =
    match tryEncryptionCipher cursor with
    | Some cipher -> Some cipher
    | None -> walkEncryptionContexts (stepContext cursor)


///
/// Walk negotiate contexts looking for ENCRYPTION_CAPABILITIES (type 2).
let private findEncryptionCipherInContexts (response : byte array) (contextCount : int) (contextOffsetPkt : int) : uint16 option =
    walkEncryptionContexts
        { response = response
          remaining = contextCount
          offset = contextOffsetPkt }


let private cipherOrFallback (hasEncryption : bool) (found : uint16 option) : uint16 =
    match found with
    | Some cipher -> cipher
    | None -> cipherFallback hasEncryption


///
/// CipherId from an SMB 3.1.1 negotiate body (contexts start at packet offset 64).
let private cipherFrom311Fields (response : byte array) (hasEncryption : bool) : uint16 =
    let body = Array.sub response 64 (response.Length - 64)
    findEncryptionCipherInContexts response (int (BitConverter.ToUInt16(body, 6))) (int (BitConverter.ToUInt32(body, 60)))
    |> cipherOrFallback hasEncryption


let private parseCipherFrom311Body (response : byte array) (hasEncryption : bool) : uint16 =
    match response.Length < 128 with
    | true -> cipherFallback hasEncryption
    | false -> cipherFrom311Fields response hasEncryption


///
/// Parse CipherId from SMB 3.1.1 negotiate response contexts (type 2 = ENCRYPTION_CAPABILITIES).
/// Falls back to AES-128-CCM when the server advertises GLOBAL_CAP_ENCRYPTION but no context.
/// 
let private parseNegotiatedCipherId (response : byte array) (dialect : uint16) (capabilities : uint32) : uint16 =
    let hasEncryption = capabilities &&& globalCapEncryption <> 0u
    match dialect with
    | d when d = Fauli.Constants.smbDialect311 && response.Length >= 64 + 64 ->
        parseCipherFrom311Body response hasEncryption
    | d when d = Fauli.Constants.smbDialect30 || d = Fauli.Constants.smbDialect302 ->
        cipherFallback hasEncryption
    | _ -> 0us


///
/// Preauth hash for negotiate when dialect is 3.1.1; empty otherwise.
let private preauthForNegotiate (dialect : uint16) (requestRaw : byte array) (response : byte array) : byte array =
    match dialect = Fauli.Constants.smbDialect311 with
    | true -> negotiatePreauthHash requestRaw response
    | false -> [||]


///
/// Build negotiate state after a successful status parse.
let private buildNegotiateState (client : TcpClient) (stream : NetworkStream) (requestRaw : byte array) (response : byte array) : SmbNegotiateState =
    let body = Array.sub response 64 (response.Length - 64)
    let dialect = BitConverter.ToUInt16(body, 4)
    let serverGuid = Array.sub body 8 16
    let capabilities = BitConverter.ToUInt32(body, 24)
    let securityMode = BitConverter.ToUInt16(body, 2)
    
    { client = client
      stream = stream
      dialect = dialect
      serverGuid = serverGuid
      capabilities = capabilities
      securityMode = securityMode
      cipherId = parseNegotiatedCipherId response dialect capabilities
      preauthHash = preauthForNegotiate dialect requestRaw response
      negotiateRequestRaw = requestRaw
      negotiateResponseRaw = response
      encryptRequested = false }


///
/// Parse the selected dialect from an SMB2 Negotiate response.
let private parseNegotiateResponse (client : TcpClient) (stream : NetworkStream) (requestRaw : byte array) (response : byte array) : Result<SmbNegotiateState, AuthError> =
    let header = Array.sub response 0 64
    let status = parseSmb2Status header
    
    match status = ntStatusSuccess with
    | false -> ProtocolHandshakeFailed |> Error
    | true -> buildNegotiateState client stream requestRaw response |> Ok


///
/// Build an SMB2 SessionSetup request body with the given security blob.
/// Structure per MS-SMB2 §2.2.5:
///   StructureSize(2) + Flags(1) + SecurityMode(1) + Capabilities(4) + Channel(4) +
///   SecurityBufferOffset(2) + SecurityBufferLength(2) + PreviousSessionId(8) = 24 bytes before Buffer
/// Then Buffer (variable), aligned to the offset specified by SecurityBufferOffset.
/// 
let private buildSessionSetupRequest (securityBlob : byte array) (sessionId : uint64) (securityMode : byte) : byte array =
    let structureSize = uint16ToLe 0x19us // 25 per MS-SMB2
    let securityBufferLength = uint16ToLe (uint16 securityBlob.Length)
    // Byte-exact DC-accepted wire shape (impacket capture 2026-12-21):
    //   @0 StructureSize=25, @2 Flags, @3 SecurityMode, @4 Capabilities(4),
    //   @8 Channel(4), @12 SecurityBufferOffset=88(2), @14 Length(2),
    //   @16 PreviousSessionId(8, zero), blob at body+24 = packet 88.
    //   Hypothesis tested-and-falsified on the wire (2026-12-21): this
    //   layout causing the first-transform RST (DC reading a zero
    //   SecurityBufferLength and never arming session encryption keys) —
    //   the DC returns SUCCESS with SessionFlags=0x0 for this exact body
    //   and the first transform RSTs regardless; do not "fix" the layout.
    let securityBufferOffset = uint16ToLe 88us

    concatMany [|
        structureSize
        [| 0x00uy |] // Flags
        [| securityMode |] // @3 SecurityMode: 0x01 sign-only; 0x03 = SIGNING_ENABLED | SMB2_SESSION_REQ_FLAG_ENCRYPTION (arms session keys)
        uint32ToLe 0x00000000u // Capabilities = 0 (no special)
        uint32ToLe 0x00000000u // Channel (reserved)
        securityBufferOffset // SecurityBufferOffset @12
        securityBufferLength // SecurityBufferLength @14
        uint64ToLe sessionId // @16: 0 on the wire (bind/continuation use)
        securityBlob
    |]


///
/// Parse the session ID, status, security blob, and SessionFlags from SESSION_SETUP response.
let private parseSessionSetupResponse (response : byte array) : uint64 * uint32 * byte array option * uint16 =
    let header = Array.sub response 0 64
    let sessionId = BitConverter.ToUInt64(header, 40)
    let body = Array.sub response 64 (response.Length - 64)
    let status = parseSmb2Status header
    
    let sessionFlags =
        match body.Length >= 4 with
        | true -> BitConverter.ToUInt16(body, 2)
        | false -> 0us
    let securityBufferOffset = int (BitConverter.ToUInt16(body, 4))
    let securityBufferLength = int (BitConverter.ToUInt16(body, 6))
    
    let securityBlob =
        match securityBufferLength > 0 && securityBufferOffset + securityBufferLength <= response.Length with
        | true -> Some (Array.sub response securityBufferOffset securityBufferLength)
        | false -> None
    
    sessionId, status, securityBlob, sessionFlags


///
/// Map wire dialect code to Signing.Dialect.
let private toSigningDialect (dialectCode : uint16) : Dialect =
    match dialectCode with
    | d when d = Fauli.Constants.smbDialect202 -> SMB202
    | d when d = Fauli.Constants.smbDialect21 -> SMB21
    | d when d = Fauli.Constants.smbDialect30 -> SMB30
    | d when d = Fauli.Constants.smbDialect302 -> SMB302
    | d when d = Fauli.Constants.smbDialect311 -> SMB311
    | _ -> SMB21


///
/// Decide whether this session must encrypt post-setup traffic.
/// True when the server set ENCRYPT_DATA, or when an SMB3 cipher was negotiated
/// (RejectUnencryptedAccess-class servers require encrypted SMB3 sessions).
/// Note: some Windows builds advertise the cipher only via NEGOTIATE_CONTEXT and
/// leave GLOBAL_CAP_ENCRYPTION clear on the response Capabilities field.
/// 
let private sessionRequiresEncryption (dialect : uint16) (_capabilities : uint32) (cipherId : uint16) (sessionFlags : uint16) : bool =
    let flagSet = sessionFlags &&& sessionFlagEncryptData <> 0us
    let smb3 =
        dialect = Fauli.Constants.smbDialect30
        || dialect = Fauli.Constants.smbDialect302
        || dialect = Fauli.Constants.smbDialect311
    let cipherNegotiated = smb3 && cipherId <> 0us
    
    flagSet || cipherNegotiated


///
/// Per-call values that vary between the Kerberos and NTLM finalize paths.
/// The remaining finalize inputs (stream, dialect, capabilities, cipherId)
/// come from the SmbNegotiateState already in scope at each call site.
type private SessionFinalizeParams =
    { sessionId : uint64
      sessionKey : byte array
      preauthOpt : byte array option
      sessionFlags : uint16 }


///
/// Finalize session state: signing key + optional encryption keys.
let private finalizeSessionState (state : SmbNegotiateState) (values : SessionFinalizeParams) : Result<SmbSessionState, AuthError> =
    // Arming gate: when SESSION_SETUP requested SMB2_SESSION_REQ_FLAG_ENCRYPTION,
    // the response MAY echo SessionFlags ENCRYPT_DATA — Windows sets it only
    // when it REQUIRES encryption (MS-SMB2 2.2.5.1). Wire-tested on this DC
    // (2026-12-21): SecurityMode 0x03 -> SUCCESS with SessionFlags=0x0 and NO
    // echo, while the DC-accepted reference client requests 0x01 and its
    // transforms are accepted - SecurityMode is NOT the discriminator for
    // first-transform acceptance here (see docs/lab-report.md, open defect).
    // SessionEncryptionNotArmed is reserved for servers that both clear the
    // flag and reject the first transform.
    let dialect = toSigningDialect state.dialect

    match deriveSigningKey dialect values.sessionKey values.preauthOpt with
    | Error e -> e |> Error
    | Ok derivedKey ->
        let encryptData =
            sessionRequiresEncryption state.dialect state.capabilities state.cipherId values.sessionFlags

        match tryBuildEncryption dialect values.sessionKey state.cipherId values.preauthOpt encryptData with
        | Error e -> e |> Error
        | Ok encOpt ->
            { stream = state.stream
              sessionId = values.sessionId
              dialect = state.dialect
              sessionKey = values.sessionKey
              signingKey = derivedKey
              encryption = encOpt
              preauthHash = values.preauthOpt }
            |> Ok


///
/// Open a TCP connection to the SMB server on port 445.
/// Returns a connected TcpClient whose GetStream() is the sole I/O channel for the session.
/// 
let private openSmbConnection (host : Host) : Result<TcpClient, AuthError> =
    let (Host hostStr) = host
    
    try
        let client = new TcpClient()
        client.NoDelay <- true
        client.ReceiveTimeout <- 10000
        client.SendTimeout <- 10000
        client.Connect(hostStr, 445)
        client |> Ok
    with
    | :? SocketException -> ProtocolConnectionFailed |> Error
    | ex -> UnexpectedError $"SMB connection failed: {ex.Message}" |> Error


///
/// Perform SMB 2.x dialect negotiation for a preferred dialect.
/// Direct SMB2 NEGOTIATE on 445; SESSION_SETUP uses MessageId=1.
/// 
let private negotiateDialects (client : TcpClient) (preferred : SmbDialect) : Result<SmbNegotiateState, AuthError> =
    let preferredCode = smbDialectCode preferred
    let stream = client.GetStream()
    let negotiateBody = buildSmbNegotiateBody preferred
    let smb2Header = buildSmb2Header smb2Negotiate 0UL 0UL 0u 0us
    let smb2Request = concat2 smb2Header negotiateBody
    let smb2Response = sendRaw stream smb2Request
    
    match parseNegotiateResponse client stream smb2Request smb2Response with
    | Error e -> e |> Error
    | Ok state ->
        match state.dialect = preferredCode with
        | true -> state |> Ok
        | false -> ProtocolHandshakeFailed |> Error


///
/// Build a SPNEGO-wrapped Kerberos token for SMB session setup.
let private buildSmbKerberosToken (authParams : KerberosTicketParams) : Result<byte array, AuthError> =
    let (ServiceTicket ticketBytes) = authParams.serviceTicket
    match buildApReqFromDomain ticketBytes authParams.sessionKey authParams.clientRealm authParams.clientName with
    | Error e -> e |> Error
    | Ok apReq -> buildSpnegoToken apReq |> Ok


/// SESSION_SETUP SecurityMode byte: 0x01 SIGNING_ENABLED; 0x03 adds
/// SMB2_SESSION_REQ_FLAG_ENCRYPTION (0x02) so the server arms the
/// session's encryption keys (response echoes SessionFlags ENCRYPT_DATA).
/// Sending a TRANSFORM on an un-armed session is the RST trigger
/// (lab AD-Server-01, 2026-12-21).
let internal sessionSecurityMode (encryptRequested : bool) : byte =
    if encryptRequested then 0x03uy else 0x01uy


///
/// Build the SMB2 SESSION_SETUP request carrying a Kerberos (SPNEGO/GSSAPI) token.
let private buildKerberosSessionSetupRequest (securityMode : byte) (authParams : KerberosTicketParams) : Result<byte array, AuthError> =
    match buildSmbKerberosToken authParams with
    | Error e -> e |> Error
    | Ok token ->
        let sessionRequest = buildSessionSetupRequest token 0UL securityMode
        let smb2Header = buildSmb2Header 0x0001us 1UL 0UL 0u 1us
        concat2 smb2Header sessionRequest |> Ok


///
/// Preauth hash after folding a SESSION_SETUP request (3.1.1 only).
let private preauthAfterSessionSetupRequest (state : SmbNegotiateState) (smb2Request : byte array) : byte array =
    match state.dialect = Fauli.Constants.smbDialect311 with
    | true -> preauthUpdate state.preauthHash smb2Request
    | false -> state.preauthHash


///
/// Optional preauth material for signing/encryption KDF after Kerberos SS.
let private kerberosPreauthOpt (state : SmbNegotiateState) (preauthAfterReq : byte array) : byte array option =
    match state.dialect = Fauli.Constants.smbDialect311 && preauthAfterReq.Length = 64 with
    | true -> Some preauthAfterReq
    | false -> None


///
/// Resolve effective session key from AP-REP processing outcome.
let private effectiveKeyFromEstablishment (establishment : SmbGssKeyEstablishment) (fallback : byte array) : byte array =
    match establishment with
    | SessionKeyReady k -> k
    | ContextIncomplete -> fallback
    | KerberosRejected _ -> fallback


///
/// Process optional AP-REP blob into a GSS establishment outcome.
let private establishmentFromBlob (blobOpt : byte array option) (fullKeyBytes : byte array) : SmbGssKeyEstablishment =
    match blobOpt with
    | Some blob when blob.Length > 16 -> processApRepForSmbKey blob fullKeyBytes
    | _ -> ContextIncomplete


///
/// Continue Kerberos session setup after a successful or more-processing status.
let private finalizeKerberosSession (state : SmbNegotiateState) (sessionId : uint64) (status : uint32) (blobOpt : byte array option) (sessionFlags : uint16) (fullKeyBytes : byte array) (fallbackSessionKey : byte array) (preauthAfterReq : byte array) : Result<SmbSessionState, AuthError> =
    let establishment = establishmentFromBlob blobOpt fullKeyBytes
    
    match establishment with
    | KerberosRejected _ ->
        ProtocolAuthenticationRejected |> Error
    | ContextIncomplete when status = ntStatusMoreProcessing && blobOpt.IsNone ->
        ProtocolAuthenticationRejected |> Error
    | ContextIncomplete
    | SessionKeyReady _ ->
        finalizeSessionState state
            { sessionId = sessionId
              sessionKey = effectiveKeyFromEstablishment establishment fallbackSessionKey
              preauthOpt = kerberosPreauthOpt state preauthAfterReq
              sessionFlags = sessionFlags }


let private smbKerberosSessionSetup (state : SmbNegotiateState) (authParams : KerberosTicketParams) (smb2Request : byte array) : Result<SmbSessionState, AuthError> =
    let (ServiceSessionKey (keyBytes, _)) = authParams.sessionKey
    // Kerberos context key = AP-REP subkey when mutual auth delivers one,
    // else the ticket session key TRUNCATED TO 16 BYTES — Windows and the
    // impacket reference (smb3.py:885 `sessionKey.contents[:16]`) both derive
    // signing/cipher keys from the 16-byte base. The full 32-byte AES-256
    // ticket key as base made every transform undecryptable to the DC
    // (RST on encrypted TREE_CONNECT, ACCESS_DENIED on signed ones —
    // A/B on this DC 2026-12-21). NTLM keys are 16 bytes, unaffected.
    let sessionKey = keyBytes |> fun k -> Array.sub k 0 (min 16 k.Length)
    let preauthAfterReq = preauthAfterSessionSetupRequest state smb2Request
    let response = sendRaw state.stream smb2Request
    let sessionId, status, blobOpt, sessionFlags = parseSessionSetupResponse response
    // Key-derivation context = chain through the SESSION_SETUP REQUEST,
    // final response NOT folded (MS-SMB2 3.3.5.3 derives keys on receipt of
    // the request; impacket reference derives identically and Windows
    // accepts its keys — byte-proven against this DC 2026-12-21: folding
    // the response derived different signing/cipher keys and the DC RST
    // every transform).
    let preauthFinal = preauthAfterReq
    
    match status with
    | s when s = ntStatusSuccess || s = ntStatusMoreProcessing ->
        finalizeKerberosSession state sessionId s blobOpt sessionFlags keyBytes sessionKey preauthFinal
    | _ ->
        ProtocolAuthenticationRejected |> Error


///
/// Windows-like NTLMSSP Type1 flags. Public so lab tap gates and
/// downstream consumers assert the Type3 intersection against the exact
/// production DWORD, not a copy.
let smbNtlmType1Flags : uint32 =
    NtlmFlags.NegotiateUnicode
    ||| NtlmFlags.NegotiateOem
    ||| NtlmFlags.TargetTypeServer
    ||| NtlmFlags.RequestTarget
    ||| NtlmFlags.NegotiateSign
    ||| NtlmFlags.NegotiateSeal
    ||| NtlmFlags.NegotiateNtlm
    ||| NtlmFlags.NegotiateAlwaysSign
    ||| NtlmFlags.NegotiateExtendedSessionSecurity
    ||| NtlmFlags.NegotiateTargetInfo
    ||| NtlmFlags.NegotiateVersion
    ||| NtlmFlags.Negotiate128
    ||| NtlmFlags.Negotiate56
    ||| NtlmFlags.NegotiateKeyExch


///
/// SMB transport stance for the shared NTLM-SPNEGO pipeline: Type3 flags
/// are the intersection of the Type2 challenge flags with SMB's own Type1
/// set — UNIFIED ON INTERSECTION by owner ruling 2026-12-21 (was
/// pass-through; docs/spnego-map.md divergence 2 is now adjudicated).
/// Workstation fallback stays SMB's own (divergence 3, kept).
let internal smbNtlmSpnegoPolicy : NtlmSpnegoPolicy =
    { type1Flags = smbNtlmType1Flags
      type3Flags = (fun challengeFlags -> challengeFlags &&& smbNtlmType1Flags)
      workstationFallback = "DESKTOP-HRMDRV" }


///
/// Truncate exported session key to 16 bytes when longer.
let private truncateSessionKey (k : byte array) : byte array =
    match k.Length >= 16 with
    | true -> Array.sub k 0 16
    | false -> k


///
/// Prefer the second session id when the server assigned a non-zero value.
let private preferSessionId (sessionId3 : uint64) (sessionId1 : uint64) : uint64 =
    match sessionId3 <> 0UL with
    | true -> sessionId3
    | false -> sessionId1


///
/// SMB 3.1.1 NTLM preauth for key derivation: nego + Type1 req + Type1 resp
/// + Type3 req. The final (SUCCESS) response is NOT folded — the server
/// derives keys on receipt of the Type3 request (impacket reference derives
/// identically; Windows accepts its keys — proven on this DC 2026-12-21).
let private ntlmPreauthOpt (state : SmbNegotiateState) (req1 : byte array) (resp1 : byte array) (req3 : byte array) (_resp3 : byte array) : byte array option =
    match state.dialect = Fauli.Constants.smbDialect311 with
    | true ->
        preauthUpdate
            (preauthUpdate (preauthUpdate state.preauthHash req1) resp1)
            req3
        |> Some
    | false -> None


///
/// After the shared pipeline produced the wrapped Type3: send the final
/// SESSION_SETUP and finalize the session.
let private continueNtlmAfterType3 (setup : NtlmSetup) (type3 : NtlmType3) : Result<SmbSessionState, AuthError> =
    let req3 =
        concat2
            (buildSmb2Header 0x0001us 2UL setup.sessionId1 0u 1us)
            (buildSessionSetupRequest type3.token 0UL (sessionSecurityMode setup.state.encryptRequested))
    let resp3 = sendRaw setup.state.stream req3
    let sessionId3, status3, _, sessionFlags = parseSessionSetupResponse resp3
    match status3 = ntStatusSuccess || status3 = ntStatusMoreProcessing with
    | false -> ProtocolAuthenticationRejected |> Error
    | true ->
        finalizeSessionState setup.state
            { sessionId = preferSessionId sessionId3 setup.sessionId1
              sessionKey = truncateSessionKey type3.ntlmV2.exportedSessionKey
              preauthOpt = ntlmPreauthOpt setup.state setup.req1 setup.resp1 req3 resp3
              sessionFlags = sessionFlags }


///
/// Continue NTLM after Type2 bytes are extracted: shared challenge-sequence
/// core (validate, decode, compute, wrap), then the SMB leg-2 exchange.
let private continueNtlmAfterType2 (setup : NtlmSetup) (type2Bytes : byte array) : Result<SmbSessionState, AuthError> =
    match completeType3 setup.policy setup.creds setup.type1 (requireValidType2 type2Bytes) with
    | Error e -> e |> Error
    | Ok type3 -> continueNtlmAfterType3 setup type3


///
/// Full NetNTLMv2 over SMB2: Type1 SESSION_SETUP → Type2 challenge → Type3 SESSION_SETUP.
/// MessageIds 1 and 2; caller NextMessageId = 3.
let private smbNtlmSessionSetup (state : SmbNegotiateState) (authParams : NtlmResponseParams) : Result<SmbSessionState, AuthError> =
    let (UserName user) = authParams.userName
    let (DomainName domain) = authParams.domain
    let (Password pwd) = authParams.password
    let policy = smbNtlmSpnegoPolicy
    let workstation = ntlmWorkstationName policy
    let creds = { user = user; domain = domain; password = pwd; workstation = workstation }
    let type1 = buildType1 policy creds
    let token1 = wrapNtlmSpnego type1
    let req1 =
        concat2
            (buildSmb2Header 0x0001us 1UL 0UL 0u 1us)
            (buildSessionSetupRequest token1 0UL (sessionSecurityMode state.encryptRequested))
    let resp1 = sendRaw state.stream req1
    let sessionId1, status1, blob1Opt, _ = parseSessionSetupResponse resp1
    match status1 = ntStatusMoreProcessing, blob1Opt with
    | false, _ | true, None -> ProtocolAuthenticationRejected |> Error
    | true, Some blob1 ->
        extractType2 blob1
        |> continueNtlmAfterType2
            { state = state
              policy = policy
              creds = creds
              type1 = type1
              sessionId1 = sessionId1
              req1 = req1
              resp1 = resp1 }


///
/// Dispatch on ProtocolHandlerParams and perform the appropriate SMB session setup.
let private smbSessionSetup (state : SmbNegotiateState) (authParams : ProtocolHandlerParams) : Result<SmbSessionState, AuthError> =
    match authParams with
    | KerberosTicket krb ->
        match buildKerberosSessionSetupRequest (sessionSecurityMode state.encryptRequested) krb with
        | Error e -> e |> Error
        | Ok req -> smbKerberosSessionSetup state krb req
    | NtlmResponse ntlm -> smbNtlmSessionSetup state ntlm
    | _ -> NoSuitableAuthMethod |> Error


///
/// Derive the authentication method from ProtocolHandlerParams.
let private authMethodFromParams (authParams : ProtocolHandlerParams) : AuthenticationMethod =
    match authParams with
    | KerberosTicket _ -> Kerberos
    | NtlmResponse _ -> NetNTLMv2
    | _ -> Anonymous


///
/// Wrap the authenticated SMB session into an AuthenticatedResponse.
/// At this point no tree has been connected; the caller will perform
/// TREE_CONNECT and all further operations using the SessionId.
/// 
let private wrapSmbResponse (session : SmbSession) (authParams : ProtocolHandlerParams) : AuthenticatedResponse =
    let sid = SessionId (string session.SessionId)
    { connection = AuthSmb session
      authenticationMethod = authMethodFromParams authParams
      sessionInfo =
        { authenticatedAs = None
          expiresAt = None
          sessionId = Some sid
          domain = None } }


///
/// Pre-build Kerberos SESSION_SETUP so NEGOTIATE → SESSION_SETUP is immediate on the wire.
let private prebuiltKerberosSessionSetup (encryptRequested : bool) (authParams : ProtocolHandlerParams) : Result<(KerberosTicketParams * byte array) option, AuthError> =
    match authParams with
    | KerberosTicket krb ->
        match buildKerberosSessionSetupRequest (sessionSecurityMode encryptRequested) krb with
        | Error e -> e |> Error
        | Ok req -> Some (krb, req) |> Ok
    | _ -> None |> Ok


///
/// MessageId the caller should use after session setup (NTLM consumed 1+2).
let private nextMessageIdAfterSetup (authParams : ProtocolHandlerParams) : uint64 =
    match authParams with
    | NtlmResponse _ -> 3UL
    | _ -> 2UL


///
/// Build the public SmbSession handle from negotiate + session state.
let private buildSmbSession (negotiateState : SmbNegotiateState) (sessionState : SmbSessionState) (authParams : ProtocolHandlerParams) : SmbSession =
    { Stream = sessionState.stream
      SessionId = sessionState.sessionId
      Dialect = negotiateState.dialect
      SessionKey = sessionState.sessionKey
      SigningKey = sessionState.signingKey
      Encryption = sessionState.encryption
      PreauthHash = sessionState.preauthHash
      NextMessageId = nextMessageIdAfterSetup authParams }


///
/// Run session setup using a prebuilt Kerberos request when available.
let private runSessionSetup (negotiateState : SmbNegotiateState) (authParams : ProtocolHandlerParams) (prebuilt : (KerberosTicketParams * byte array) option) : Result<SmbSessionState, AuthError> =
    match prebuilt with
    | Some (krb, req) -> smbKerberosSessionSetup negotiateState krb req
    | None -> smbSessionSetup negotiateState authParams


///
/// Dispose the client and surface a negotiate failure.
let private failNegotiate (client : TcpClient) (err : AuthError) : Result<AuthenticatedResponse, AuthError> =
    client.Dispose()
    err |> Error


///
/// Dispose negotiate client and surface a session-setup failure.
let private failSessionSetup (negotiateState : SmbNegotiateState) (err : AuthError) : Result<AuthenticatedResponse, AuthError> =
    negotiateState.client.Dispose()
    err |> Error


///
/// Continue after successful dialect negotiate.
let private continueAfterNegotiate (authParams : ProtocolHandlerParams) (prebuilt : (KerberosTicketParams * byte array) option) (negotiateState : SmbNegotiateState) : Result<AuthenticatedResponse, AuthError> =
    match runSessionSetup negotiateState authParams prebuilt with
    | Error e -> failSessionSetup negotiateState e
    | Ok sessionState ->
        wrapSmbResponse (buildSmbSession negotiateState sessionState authParams) authParams
        |> Ok


///
/// Continue after a live TCP client is open.
let private continueAfterOpen (preferred : SmbDialect) (encryptRequested : bool) (authParams : ProtocolHandlerParams) (prebuilt : (KerberosTicketParams * byte array) option) (clientResult : Result<System.Net.Sockets.TcpClient, AuthError>) : Result<AuthenticatedResponse, AuthError> =
    match clientResult with
    | Error e -> e |> Error
    | Ok client ->
        match negotiateDialects client preferred with
        | Error e -> failNegotiate client e
        | Ok negotiateState ->
            { negotiateState with encryptRequested = encryptRequested }
            |> continueAfterNegotiate authParams prebuilt


///
/// Establish an authenticated SMB session on a preferred SMB 2.x dialect.
/// Negotiates that dialect only, then performs session setup.
/// Returns AuthSmb (SmbSession). No tree connect — Fauli hands off here.
/// When the server requires encryption (RejectUnencryptedAccess / SessionFlags.ENCRYPT_DATA),
/// SmbSession.Encryption is populated on the returned session.
/// 
let internal handleSmbWithDialect (host : Host) (encryptRequested : bool) (authParams : ProtocolHandlerParams) (preferred : SmbDialect) : Result<AuthenticatedResponse, AuthError> =
    match prebuiltKerberosSessionSetup encryptRequested authParams with
    | Error e -> e |> Error
    | Ok prebuilt ->
        openSmbConnection host
        |> continueAfterOpen preferred encryptRequested authParams prebuilt


///
/// Establish an authenticated SMB session.
/// Defaults to SMB 3.1.1 so encryption-capable dialects are preferred when the
/// server has RejectUnencryptedAccess (or otherwise requires SMB3 encryption).
/// 
let internal handleSmb (host : Host) (encryptRequested : bool) (authParams : ProtocolHandlerParams) : Result<AuthenticatedResponse, AuthError> =
    handleSmbWithDialect host encryptRequested authParams Smb311
