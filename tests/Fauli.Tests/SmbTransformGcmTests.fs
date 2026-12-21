module Fauli.Tests.SmbTransformGcmTests

// SMB 3.1.1 TRANSFORM_HEADER framing (MS-SMB2 2.2.41). Offset 42 carries
// FLAGS (SMB2_TF_FLAGS_ENCRYPTED = 1) for every suite - the earlier
// "CipherId at 42" reading was an artifact of CCM's id equalling the
// flag; Samba closes on any frame carrying 2 there (b90f65c, 2026-12-21).

open Xunit

open Fauli.Domain
open Fauli.Smb.Signing
open Fauli.Smb.Encryption
open Fauli.Smb.Handler

let private encryptionFor (cipher : SmbCipher) : SmbEncryption =
    match
        tryBuildEncryption
            SMB311
            (Array.init 32 (fun i -> byte (i + 1)))
            (cipherIdOf cipher)
            (Some (Array.zeroCreate 64))
            true
    with
    | Ok (Some e) -> e
    | Ok None -> failwith "encryption requested but None built"
    | Error e -> failwithf "tryBuildEncryption failed: {e}"

// SMB3 cipher keys are directional (SMBC2SCipherKey / SMBS2CCipherKey); the
// peer holds the mirrored pair, so a round-trip must decrypt as the peer.
let private peerOf (enc : SmbEncryption) : SmbEncryption =
    { Cipher = enc.Cipher
      EncryptionKey = enc.DecryptionKey
      DecryptionKey = enc.EncryptionKey }

[<Fact>]
let ``GCM transform header carries Flags=1 (ENCRYPTED) and a 12-byte nonce`` () =
    let enc = encryptionFor Aes128Gcm
    let msg = Array.init 64 byte
    let pkt = encryptSmbMessage enc 0x1122334455667788UL msg

    Assert.Equal(0xFDuy, pkt.[0])
    Assert.Equal<byte>([| 0uy; 0uy |], pkt.[40 .. 41]) // reserved zeros (impacket-on-the-wire pin)
    // Offset 42 is FLAGS, not a cipher id: SMB2_TF_FLAGS_ENCRYPTED = 1
    // for every suite. The old "2 = AES-128-GCM" reading was an artifact
    // of CCM's cipher id (1) numerically equaling the flag; Samba 4.24
    // closes the connection on any frame carrying 2 there (2026-12-21).
    Assert.Equal<byte>([| 0x01uy; 0x00uy |], pkt.[42 .. 43]) // SMB2_TF_FLAGS_ENCRYPTED
    // Nonce field is 16 bytes; GCM fills exactly the first 12, rest zero.
    Assert.Equal<byte>([| 0uy; 0uy; 0uy; 0uy |], pkt.[32 .. 35])
    Assert.Equal(0x1122334455667788UL, System.BitConverter.ToUInt64(pkt, 44))
    Assert.Equal(64, System.BitConverter.ToUInt32(pkt, 36) |> int) // OriginalMessageSize

    match decryptSmbMessage (peerOf enc) pkt with
    | Ok plain -> Assert.Equal<byte>(msg, plain)
    | Error e -> Assert.Fail($"GCM round-trip failed: {e}")

[<Fact>]
let ``CCM transform header keeps EncryptionAlgorithm=1 with an 11-byte nonce`` () =
    let enc = encryptionFor Aes128Ccm
    let msg = Array.init 80 byte
    let pkt = encryptSmbMessage enc 0xAAUL msg

    Assert.Equal<byte>([| 0uy; 0uy |], pkt.[40 .. 41]) // reserved zeros
    Assert.Equal<byte>([| 0x01uy; 0x00uy |], pkt.[42 .. 43]) // AES-128-CCM
    Assert.Equal<byte>([| 0uy; 0uy; 0uy |], pkt.[33 .. 35]) // CCM nonce is 11 bytes
    match decryptSmbMessage (peerOf enc) pkt with
    | Ok plain -> Assert.Equal<byte>(msg, plain)
    | Error e -> Assert.Fail($"CCM round-trip failed: {e}")

[<Fact>]
let ``cipher selection uses the server's first-listed cipher`` () =
    // MS-SMB2: the server's ENCRYPTION_CAPABILITIES response carries the
    // selected cipher(s); the client takes the first listed. A client-side
    // GCM preference was falsified on the wire (the DC arms what the
    // accepted reference client advertises - CCM - and re-preferencing GCM
    // declares a cipher the server did not arm; lab 2026-12-21).
    let le16 (v : uint16) = System.BitConverter.GetBytes v
    let ctxData = Array.concat [ le16 2us; le16 cipherAes128Ccm; le16 cipherAes128Gcm ]
    Assert.Equal(Some cipherAes128Ccm, firstCipherAt ctxData 0)

    let gcmFirst = Array.concat [ le16 2us; le16 cipherAes128Gcm; le16 cipherAes128Ccm ]
    Assert.Equal(Some cipherAes128Gcm, firstCipherAt gcmFirst 0)

    let onlyCcm = Array.concat [ le16 1us; le16 cipherAes128Ccm ]
    Assert.Equal(Some cipherAes128Ccm, firstCipherAt onlyCcm 0)

    let empty = le16 0us
    Assert.Equal(None, firstCipherAt empty 0)

[<Fact>]
let ``AES-256-GCM suite is KDF- and seal-complete though unadvertised`` () =
    // Audit for the owner ruling 2026-12-21: the AES-256 cipher ids are
    // mapped, the 3.1.1 KDF derives 32-byte keys, and the GCM seal runs
    // a full round-trip with them. What is NOT implemented is the
    // negotiate-context ADVERTISEMENT (only ids 2/1 are offered), so a
    // server can never select 3/4 today - documented gap, not faked.
    let sessionKey = Array.init 16 byte // NTLM-sized session key
    let preauth = Array.init 64 (fun i -> byte i)
    let enc =
        match
            tryBuildEncryption SMB311 sessionKey cipherAes256Gcm (Some preauth) true
        with
        | Ok (Some e) -> e
        | _ -> failwith "AES-256-GCM encryption context failed to build"
    Assert.Equal(32, enc.EncryptionKey.Length)
    Assert.Equal(32, enc.DecryptionKey.Length)

    let msg = Array.init 100 byte
    let pkt = encryptSmbMessage enc 7UL msg
    Assert.Equal<byte>([| 0x01uy; 0x00uy |], pkt.[42 .. 43]) // FLAGS, not id 4
    let peer =
        { Cipher = Aes256Gcm
          EncryptionKey = enc.DecryptionKey
          DecryptionKey = enc.EncryptionKey }
    match decryptSmbMessage peer pkt with
    | Ok plain -> Assert.Equal<byte>(msg, plain)
    | Error e -> Assert.Fail($"AES-256-GCM decrypt failed: {e}")
