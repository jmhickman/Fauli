module internal Fauli.Constants


module Kerberos =
    ///
    /// <summary>
    /// PrincipalName name-type: simple string (e.g. "Administrator").
    /// </summary>
    ///
    let NamePrincipal = 1

    ///
    /// <summary>
    /// PrincipalName name-type: service instance (e.g. "cifs/server.domain.com").
    /// </summary>
    ///
    let NameSrvInst = 2

    ///
    /// <summary>
    /// KDC_ERR_PREAUTH_FAILED (24) — pre-authentication data was invalid.
    /// </summary>
    ///
    let KrbPreauthFailed = 0x18

    ///
    /// <summary>
    /// PA-PAC-REQUEST padata type (128) — request a Privilege Attribute Certificate.
    /// </summary>
    ///
    let PaPacRequest = 128


module Aes =
    ///
    /// <summary>
    /// AES block size in bytes.
    /// </summary>
    ///
    let BlockSize = 16

    ///
    /// <summary>
    /// Truncated HMAC-SHA1 size for the simplified profile (96 bits).
    /// </summary>
    ///
    let MacSize = 12

    ///
    /// <summary>
    /// Usage constant marker byte for the integrity key (Ki) derivation (0x55).
    /// RFC 3961 §5.3: Ki = usage | 0x55.
    /// </summary>
    ///
    let UsageMarkerKi = 0x55uy

    ///
    /// <summary>
    /// Usage constant marker byte for the encryption key (Ke) derivation (0xAA).
    /// RFC 3961 §5.3: Ke = usage | 0xAA.
    /// </summary>
    ///
    let UsageMarkerKe = 0xAAuy


module Rc4 =
    ///
    /// <summary>
    /// Size of the RC4 S-box state array.
    /// </summary>
    ///
    let StateSize = 256

    ///
    /// <summary>
    /// MD5 checksum length in bytes (prepended to ciphertext).
    /// </summary>
    ///
    let Md5ChecksumSize = 16

    ///
    /// <summary>
    /// Confounder length in bytes (random, prepended to plaintext).
    /// </summary>
    ///
    let ConfounderSize = 8

    ///
    /// <summary>
    /// Byte mask for RC4 index arithmetic.
    /// </summary>
    ///
    let Mask = 0xFF


module Md4 =
    ///
    /// <summary>
    /// MD4 block size in bytes.
    /// </summary>
    ///
    let BlockBytes = 64

    ///
    /// <summary>
    /// Round 2 additive constant (0x5A827999).
    /// </summary>
    ///
    let Round2Constant = 0x5A827999u

    ///
    /// <summary>
    /// Round 3 additive constant (0x6ED9EBA1).
    /// </summary>
    ///
    let Round3Constant = 0x6ED9EBA1u


///
/// <summary>
/// Kerberos mechanism OID: 1.2.840.113554.1.2.2
/// </summary>
///
let krb5MechOid = "1.2.840.113554.1.2.2"


///
/// <summary>
/// MS Kerberos 5 OID (SPNEGO mechTypes extension): 1.2.840.113554.1.2.2.1
/// </summary>
///
let msKrb5MechOid = "1.2.840.113554.1.2.2.1"


///
/// <summary>
/// SPNEGO mechanism OID: 1.3.6.1.5.5.2
/// </summary>
///
let snegoMechOid = "1.3.6.1.5.5.2"


///
/// <summary>
/// NTLMSSP mechanism OID: 1.3.6.1.4.1.311.2.2.10
/// </summary>
///
let ntlmsspMechOid = "1.3.6.1.4.1.311.2.2.10"


///
/// <summary>
/// BER SEQUENCE tag (0x30).
/// </summary>
///
let berSequence : byte = 0x30uy


///
/// <summary>
/// BER OCTET STRING tag (0x04).
/// </summary>
///
let berOctetString : byte = 0x04uy


///
/// <summary>
/// BER INTEGER tag (0x02).
/// </summary>
///
let berInteger : byte = 0x02uy


///
/// <summary>
/// NTLMSSP magic bytes: "NTLMSSP\0".
/// </summary>
///
let ntlmsspSignature : byte array = [| 0x4Euy; 0x54uy; 0x4Cuy; 0x4Duy; 0x53uy; 0x53uy; 0x50uy; 0x00uy |]


///
/// <summary>
/// SMB2 dialect code: 2.0.2.
/// </summary>
///
let smbDialect202 : uint16 = 0x0202us


///
/// <summary>
/// SMB2 dialect code: 2.1.
/// </summary>
///
let smbDialect21 : uint16 = 0x0210us


///
/// <summary>
/// SMB2 dialect code: 3.0.
/// </summary>
///
let smbDialect30 : uint16 = 0x0300us


///
/// <summary>
/// SMB2 dialect code: 3.0.2.
/// </summary>
///
let smbDialect302 : uint16 = 0x0302us


///
/// <summary>
/// SMB2 dialect code: 3.1.1.
/// </summary>
///
let smbDialect311 : uint16 = 0x0311us


///
/// <summary>
/// SMB2 protocol identifier: 0xFE + "SMB" (NetBIOS session).
/// </summary>
///
let smb2ProtocolId : byte array = [| 0xFEuy; 0x53uy; 0x4Duy; 0x42uy |]


///
/// <summary>
/// SMB3 transform header magic: 0xFD + "SMB".
/// </summary>
///
let smbTransformHeaderMagic : byte array = [| 0xFDuy; 0x53uy; 0x4Duy; 0x42uy |]
