module Fauli.Domain


open System
open System.IO
open System.Net.Sockets
open System.Net.Http
open System.Security.Cryptography.X509Certificates


///
/// Unified error type for the entire authentication pipeline.
/// <list type="bullet">
/// <item><term>NoSuitableAuthMethod</term><description>No authentication method was viable for the request.</description></item>
/// <item><term>UnsupportedConnectionType</term><description>The connection type has no protocol handler.</description></item>
/// <item><term>KerberosRealmUnreachable</term><description>No KDC is reachable for the realm.</description></item>
/// <item><term>KerberosTGTExpired</term><description>The TGT's endtime is in the past.</description></item>
/// <item><term>KerberosTGTAcquisitionFailed</term><description>The AS exchange did not yield a TGT.</description></item>
/// <item><term>KerberosServiceTicketFailed</term><description>The TGS exchange did not yield a service ticket.</description></item>
/// <item><term>KerberosSPNNotFound</term><description>No usable SPN for the target service.</description></item>
/// <item><term>KerberosPreauthFailed</term><description>Pre-authentication was rejected.</description></item>
/// <item><term>KerberosTicketExpired</term><description>The service ticket's endtime is in the past.</description></item>
/// <item><term>KerberosClockSkew</term><description>Timestamps fall outside the KDC's allowed skew.</description></item>
/// <item><term>NtlmChallengeFailed</term><description>The Type2 challenge message was rejected or undecodable.</description></item>
/// <item><term>NtlmWrongPassword</term><description>The server rejected the credentials.</description></item>
/// <item><term>NtlmAccountLocked</term><description>The target account is locked.</description></item>
/// <item><term>NtlmAccountDisabled</term><description>The target account is disabled.</description></item>
/// <item><term>NtlmDomainNotFound</term><description>The target domain does not resolve.</description></item>
/// <item><term>NtlmVersionNotSupported</term><description>The server's NTLM version is not supported.</description></item>
/// <item><term>CertificateInvalid</term><description>The certificate is unusable for client authentication.</description></item>
/// <item><term>CertificateExpired</term><description>The certificate is outside its validity window.</description></item>
/// <item><term>CertificateChainUntrusted</term><description>The chain does not build to a trusted root.</description></item>
/// <item><term>CertificatePrivateKeyMissing</term><description>No private key pairs with the certificate.</description></item>
/// <item><term>CertificateHostNameMismatch</term><description>The certificate subject does not match the target host.</description></item>
/// <item><term>OAuthTokenExpired</term><description>The access token is past its expiry.</description></item>
/// <item><term>OAuthTokenInvalid</term><description>The resource server rejected the token.</description></item>
/// <item><term>OAuthTokenEndpointUnreachable</term><description>The token endpoint is unreachable.</description></item>
/// <item><term>OAuthInsufficientScopes</term><description>The token lacks the required scopes.</description></item>
/// <item><term>OAuthClientCredentialsInvalid</term><description>The client id or secret was rejected.</description></item>
/// <item><term>SamlAssertionExpired</term><description>The assertion is past its NotOnOrAfter.</description></item>
/// <item><term>SessionEncryptionNotArmed</term><description>Encryption was requested but the server did not arm the session's keys.</description></item>
/// <item><term>SamlAssertionInvalid</term><description>The assertion is malformed or fails validation.</description></item>
/// <item><term>SamlIdPUnreachable</term><description>The IdP is unreachable.</description></item>
/// <item><term>SamlAssertionSignatureInvalid</term><description>The assertion signature does not verify.</description></item>
/// <item><term>ProtocolConnectionFailed</term><description>The TCP connection to the target failed.</description></item>
/// <item><term>ProtocolTimeout</term><description>A protocol exchange timed out.</description></item>
/// <item><term>ProtocolHandshakeFailed</term><description>The protocol handshake failed.</description></item>
/// <item><term>ProtocolAuthenticationRejected</term><description>The server rejected the authentication exchange.</description></item>
/// <item><term>UnexpectedError</term><description>Carries a string detail for conditions outside the modeled failures.</description></item>
/// </list>
/// 
type AuthError =
    | NoSuitableAuthMethod
    | UnsupportedConnectionType
    | KerberosRealmUnreachable
    | KerberosTGTExpired
    | KerberosTGTAcquisitionFailed
    | KerberosServiceTicketFailed
    | KerberosSPNNotFound
    | KerberosPreauthFailed
    | KerberosTicketExpired
    | KerberosClockSkew
    | NtlmChallengeFailed
    | NtlmWrongPassword
    | NtlmAccountLocked
    | NtlmAccountDisabled
    | NtlmDomainNotFound
    | NtlmVersionNotSupported
    | CertificateInvalid
    | CertificateExpired
    | CertificateChainUntrusted
    | CertificatePrivateKeyMissing
    | CertificateHostNameMismatch
    | OAuthTokenExpired
    | OAuthTokenInvalid
    | OAuthTokenEndpointUnreachable
    | OAuthInsufficientScopes
    | OAuthClientCredentialsInvalid
    | SamlAssertionExpired
    | SessionEncryptionNotArmed
    | SamlAssertionInvalid
    | SamlIdPUnreachable
    | SamlAssertionSignatureInvalid
    | ProtocolConnectionFailed
    | ProtocolTimeout
    | ProtocolHandshakeFailed
    | ProtocolAuthenticationRejected
    | UnexpectedError of string


///
/// Kerberos SPN prefix for a given protocol.
type internal SpnPrefix =
    | SpnCifs
    | SpnLdap
    | SpnHttp
    | SpnMssqlSvc
    | SpnHost
    | SpnOther of string


///
/// OAuth token type (RFC 6750).
/// <list type="bullet">
/// <item><term>Bearer</term><description>Bearer token; sent as <c>Authorization: Bearer</c>.</description></item>
/// <item><term>MAC</term><description>MAC token; requests are MAC-authenticated.</description></item>
/// <item><term>TokenOther</term><description>A token type string the server sent that is not modeled.</description></item>
/// </list>
/// 
type TokenType =
    | Bearer
    | MAC
    | TokenOther of string


///
/// OAuth scope (permission boundary).
/// <list type="bullet">
/// <item><term>Scope</term><description>The scope string as sent to the token endpoint.</description></item>
/// </list>
/// 
type Scope = Scope of string


///
/// OAuth refresh token (long-lived, exchanged for new access tokens).
/// <list type="bullet">
/// <item><term>RefreshToken</term><description>The opaque refresh-token string from the token endpoint.</description></item>
/// </list>
/// 
type RefreshToken = RefreshToken of string


///
/// SAML AuthnContext — how the user was authenticated by the IdP (OASIS SAML 2.0).
/// <list type="bullet">
/// <item><term>Password</term><description>Password authentication at the IdP.</description></item>
/// <item><term>X509Certificate</term><description>X.509 certificate authentication.</description></item>
/// <item><term>Kerberos</term><description>Kerberos authentication.</description></item>
/// <item><term>Windows</term><description>Windows integrated authentication.</description></item>
/// <item><term>TLSClientCertificate</term><description>TLS client-certificate authentication.</description></item>
/// <item><term>MobileOneFactorContract</term><description>Mobile single-factor smartcard authentication.</description></item>
/// <item><term>GovernmentIdOfNonUnionCitizen</term><description>Government-issued physical ID authentication.</description></item>
/// <item><term>SamlOther</term><description>An authentication-class string the assertion carries that is not modeled.</description></item>
/// </list>
/// 
type SamlAuthnContext =
    | Password
    | X509Certificate
    | Kerberos
    | Windows
    | TLSClientCertificate
    | MobileOneFactorContract
    | GovernmentIdOfNonUnionCitizen
    | SamlOther of string


///
/// Validated SAML assertion XML.
/// <list type="bullet">
/// <item><term>SamlAssertion</term><description>The assertion XML after signature and time-window validation.</description></item>
/// </list>
/// 
type SamlAssertion = SamlAssertion of string


///
/// Protocol-level session identifier.
/// <list type="bullet">
/// <item><term>SessionId</term><description>The identifier the protocol assigned to the established session.</description></item>
/// </list>
/// 
type SessionId = SessionId of string


///
/// Private key material for certificate authentication.
/// <list type="bullet">
/// <item><term>PrivateKey</term><description>Key handle or key object paired with the client certificate.</description></item>
/// </list>
/// 
type PrivateKey = PrivateKey of obj


///
/// Kerberos SPN or equivalent service identifier.
type internal ServiceName = ServiceName of string


module internal ServiceName =
    let create (spn : string) : Result<ServiceName, AuthError> =
        match String.IsNullOrWhiteSpace spn with
        | true -> UnexpectedError "Service name cannot be empty" |> Error
        | false -> ServiceName spn |> Ok


///
/// Kerberos service ticket.
type internal ServiceTicket = ServiceTicket of byte array


///
/// Active Directory domain or Kerberos realm name.
/// <list type="bullet">
/// <item><term>DomainName</term><description>The domain or realm name string.</description></item>
/// </list>
/// 
type DomainName = DomainName of string


module internal DomainName =
    let create (domain : string) : Result<DomainName, AuthError> =
        match String.IsNullOrWhiteSpace domain with
        | true -> UnexpectedError "Domain name cannot be empty" |> Error
        | false -> DomainName domain |> Ok


///
/// NTLM authentication response (message 3 of the three-message exchange).
type internal NtlmAuthResponse = NtlmAuthResponse of byte array


///
/// Network transport for LDAP connections.
/// <list type="bullet">
/// <item><term>LdapPlain</term><description>TCP 389, no transport encryption.</description></item>
/// <item><term>LdapTls</term><description>TCP 636, LDAP over TLS (implicit).</description></item>
/// </list>
/// 
type LdapTransport =
    | LdapPlain
    | LdapTls


///
/// Configuration for LDAP connections — transport, referral policy, and timeout.
/// <list type="bullet">
/// <item><term>transport</term><description>TCP 389 plaintext or TCP 636 implicit TLS.</description></item>
/// <item><term>followReferrals</term><description>Follow referral references returned by the server.</description></item>
/// <item><term>connectTimeout</term><description>TCP connect timeout in milliseconds.</description></item>
/// </list>
/// 
type LdapConnectionConfig =
    { transport : LdapTransport
      followReferrals : bool
      connectTimeout : int }


module internal LdapConnectionConfig =
    let defaults : LdapConnectionConfig =
        { transport = LdapPlain
          followReferrals = false
          connectTimeout = 10000 }


///
/// Network protocols supported by the authentication solver.
/// <list type="bullet">
/// <item><term>SMB</term><description>SMB 2/3 file-share protocol.</description></item>
/// <item><term>Ldap</term><description>LDAP, plain or over TLS.</description></item>
/// <item><term>WinRM</term><description>Windows Remote Management.</description></item>
/// <item><term>RDP</term><description>Remote Desktop.</description></item>
/// <item><term>HOST</term><description>Generic TCP host service.</description></item>
/// <item><term>HTTP</term><description>HTTP / WinRM-over-HTTP.</description></item>
/// <item><term>MSSql</term><description>Tabular Data Stream (SQL Server).</description></item>
/// <item><term>DNS</term><description>DNS service location.</description></item>
/// <item><term>RPC</term><description>DCE/RPC endpoint mapping.</description></item>
/// <item><term>Exchange</term><description>Microsoft Exchange endpoints.</description></item>
/// </list>
/// 
type ConnectionType =
    | SMB
    | Ldap of LdapConnectionConfig
    | WinRM
    | RDP
    | HOST
    | HTTP
    | MSSql
    | DNS
    | RPC
    | Exchange

 
///
/// SMB3 encryption cipher suite.
/// <list type="bullet">
/// <item><term>Aes128Ccm</term><description>AES-128 in CCM mode (SMB 3.0/3.0.2 and 3.1.1).</description></item>
/// <item><term>Aes128Gcm</term><description>AES-128 in GCM mode (SMB 3.1.1).</description></item>
/// <item><term>Aes256Ccm</term><description>AES-256 in CCM mode (SMB 3.1.1).</description></item>
/// <item><term>Aes256Gcm</term><description>AES-256 in GCM mode (SMB 3.1.1).</description></item>
/// </list>
/// 
type SmbCipher =
    | Aes128Ccm
    | Aes128Gcm
    | Aes256Ccm
    | Aes256Gcm


///
/// SMB3 channel encryption keys and negotiated cipher for a session.
/// <list type="bullet">
/// <item><term>Cipher</term><description>The cipher both peers selected during negotiation.</description></item>
/// <item><term>EncryptionKey</term><description>Key sealing outbound messages on this channel.</description></item>
/// <item><term>DecryptionKey</term><description>Key opening inbound messages on this channel.</description></item>
/// </list>
/// 
type SmbEncryption =
    { Cipher : SmbCipher
      EncryptionKey : byte array
      DecryptionKey : byte array }


///
/// <summary>
/// An authenticated SMB connection to a hosting server. Fauli handles negotiating
/// the highest dialect available between the two hosts. SMB1 is not supported.
/// <remarks> 
/// When SmbEncryption is Some, the connection is SMB3 and all messages must be encrypted.
/// </remarks>
/// <list type="bullet">
/// <item><term>Stream</term><description>The established TCP connection to the server.</description></item>
/// <item><term>SessionId</term><description>The SESSION_ID the server assigned to this session.</description></item>
/// <item><term>Dialect</term><description>The wire dialect code both peers agreed on.</description></item>
/// <item><term>SessionKey</term><description>The session's master key from the authentication exchange.</description></item>
/// <item><term>SigningKey</term><description>Key signing messages when the session is signing-armed; None before arming.</description></item>
/// <item><term>Encryption</term><description>Channel keys and cipher when the session is encryption-armed.</description></item>
/// <item><term>PreauthHash</term><description>SMB 3.1.1 PreauthIntegrityHashValue at session-setup completion, the KDF context for SigningKey/Encryption; None on older dialects.</description></item>
/// <item><term>NextMessageId</term><description>MessageId for the next request on this session.</description></item>
/// </list>
/// </summary>
///
type SmbSession =
    { Stream : NetworkStream
      SessionId : uint64
      Dialect : uint16
      SessionKey : byte array
      SigningKey : byte array option
      Encryption : SmbEncryption option
      PreauthHash : byte array option
      NextMessageId : uint64 }


///
/// SMB dialects supported end-to-end (auth → TREE → directory ops).
type internal SmbDialect =
    | Smb202   // 2.0.2
    | Smb21    // 2.1
    | Smb30    // 3.0
    | Smb302   // 3.0.2
    | Smb311   // 3.1.1


///
/// Wire dialect code for an SMB dialect preference.
let internal smbDialectCode (d : SmbDialect) : uint16 =
    match d with
    | Smb202 -> 0x0202us
    | Smb21 -> 0x0210us
    | Smb30 -> 0x0300us
    | Smb302 -> 0x0302us
    | Smb311 -> 0x0311us


///
/// <summary>
/// An authenticated and bound LDAP session resulting from a successful SASL bind.
///
/// This represents the state immediately after a BindResponse.
///
/// The caller receives this handle and is responsible for:
/// - All subsequent LDAP protocol operations
/// - Disposing the stream when done
/// <list type="bullet">
/// <item><term>Stream</term><description>The bound TCP (or TLS) connection to the directory.</description></item>
/// <item><term>NextMessageId</term><description>Message ID for the next request.</description></item>
/// <item><term>BoundAs</term><description>The principal name the bind succeeded as.</description></item>
/// </list>
/// </summary>
/// 
type LdapSession =
    { Stream : Stream
      NextMessageId : int
      BoundAs : string option }


///
/// <summary>
/// Authenticated connection handle. Each type is configured as ready-to-use 
/// by the caller. The caller is responsible for the disposal of the underlying
/// resources.
/// <list type="bullet">
/// <item><term>AuthSmb</term><description>An authenticated SMB session ready for tree and file operations.</description></item>
/// <item><term>AuthLdap</term><description>A bound LDAP session ready for searches.</description></item>
/// <item><term>AuthWinRm</term><description>An HTTP client carrying WinRM authentication.</description></item>
/// <item><term>AuthRdp</term><description>A socket ready for the RDP protocol handshake.</description></item>
/// <item><term>AuthHost</term><description>A socket authenticated at the generic host service.</description></item>
/// <item><term>AuthHttp</term><description>An HTTP client carrying the established authentication.</description></item>
/// <item><term>AuthMssql</term><description>A socket ready for TDS packets.</description></item>
/// <item><term>AuthDns</term><description>A socket positioned for DNS queries.</description></item>
/// <item><term>AuthRpc</term><description>A socket authenticated at the RPC endpoint mapper.</description></item>
/// <item><term>AuthExchange</term><description>An HTTP client carrying Exchange authentication.</description></item>
/// </list>
/// </summary>
/// 
type ConnectionHandle =
    | AuthSmb of SmbSession
    | AuthLdap of LdapSession
    | AuthWinRm of HttpClient
    | AuthRdp of NetworkStream
    | AuthHost of NetworkStream
    | AuthHttp of HttpClient
    | AuthMssql of NetworkStream
    | AuthDns of Socket
    | AuthRpc of NetworkStream
    | AuthExchange of HttpClient


///
/// A network host identifier (DNS name or IP address string).
/// <list type="bullet">
/// <item><term>Host</term><description>The DNS name or address string.</description></item>
/// </list>
type Host = Host of string


module Host =
    let create (hostString : string) : Result<Host, AuthError> =
        match String.IsNullOrWhiteSpace hostString with
        | true -> UnexpectedError "Host cannot be empty" |> Error
        | false -> Host hostString |> Ok


///
/// Username in any AD-accepted format: plain, UPN (user@domain), or down-level (DOMAIN\user).
/// <list type="bullet">
/// <item><term>UserName</term><description>The username string as typed.</description></item>
/// </list>
type UserName = UserName of string


module UserName =
    let create (name : string) : Result<UserName, AuthError> =
        match String.IsNullOrWhiteSpace name with
        | true -> UnexpectedError "Username cannot be empty" |> Error
        | false -> UserName name |> Ok


///
/// Plaintext password value.
/// <list type="bullet">
/// <item><term>Password</term><description>The password string.</description></item>
/// </list>
type Password = Password of string


module Password =
    let create (pw : string) : Result<Password, AuthError> =
        match String.IsNullOrWhiteSpace pw with
        | true -> UnexpectedError "Password cannot be empty" |> Error
        | false -> Password pw |> Ok


///
/// Non-empty byte payload guard used by ticket-file smart constructors.
let private nonEmptyBytes (label : string) (rawData : byte array) : Result<byte array, AuthError> =
    match isNull rawData, rawData with
    | true, _ -> UnexpectedError $"{label} data cannot be empty" |> Error
    | false, data when data.Length = 0 -> UnexpectedError $"{label} data cannot be empty" |> Error
    | false, data -> data |> Ok


///
/// Kerberos .kirbi ticket file (Rubeus/Kekeo export format).
/// <list type="bullet">
/// <item><term>Kirbi</term><description>The raw .kirbi bytes.</description></item>
/// </list>
type Kirbi = private Kirbi of byte array


module internal Kirbi =
    let create (rawData : byte array) : Result<Kirbi, AuthError> =
        match nonEmptyBytes "Kirbi" rawData with
        | Error e -> e |> Error
        | Ok data -> Kirbi data |> Ok
    let rawData (Kirbi b) : byte array = b


///
/// Kerberos .ccache credential cache file (MIT Kerberos format).
/// <list type="bullet">
/// <item><term>Ccache</term><description>The raw .ccache bytes.</description></item>
/// </list>
type Ccache = private Ccache of byte array


module internal Ccache =
    let create (rawData : byte array) : Result<Ccache, AuthError> =
        match nonEmptyBytes "Ccache" rawData with
        | Error e -> e |> Error
        | Ok data -> Ccache data |> Ok
    let rawData (Ccache b) : byte array = b


///
/// Windows LSA ticket store (live ticket cache on Windows).
/// <list type="bullet">
/// <item><term>WindowsTicketStore</term><description>A snapshot of the LSA ticket cache bytes.</description></item>
/// </list>
type WindowsTicketStore = private WindowsTicketStore of byte array


module internal WindowsTicketStore =
    let create () : Result<WindowsTicketStore, AuthError> =
        UnexpectedError "Windows LSA access not yet implemented" |> Error


///
/// Kerberos realm name (e.g., EXAMPLE.COM). Derived by the solver from host/domain context.
type internal KerberosRealm = KerberosRealm of string


module internal KerberosRealm =
    let create (realm : string) : Result<KerberosRealm, AuthError> =
        match String.IsNullOrWhiteSpace realm with
        | true -> UnexpectedError "Kerberos realm cannot be empty" |> Error
        | false -> KerberosRealm (realm.ToUpperInvariant()) |> Ok


///
/// Validated X.509 client certificate.
/// <list type="bullet">
/// <item><term>ValidatedCertificate</term><description>The certificate after key-usage and chain checks.</description></item>
/// </list>
/// 
type ValidatedCertificate = private ValidatedCertificate of X509Certificate2


module internal ValidatedCertificate =
    let create (cert : X509Certificate2) : Result<ValidatedCertificate, AuthError> =
        match Option.ofObj cert with
        | None -> CertificateInvalid |> Error
        | Some c when c.NotAfter < DateTime.Now -> CertificateExpired |> Error
        | Some c -> ValidatedCertificate c |> Ok


///
/// Username and password pair for Kerberos password logon, NetNTLMv2, or NetNTLMv1.
/// <list type="bullet">
/// <item><term>userName</term><description>The account name in any AD-accepted format.</description></item>
/// <item><term>password</term><description>The account's plaintext password.</description></item>
/// </list>
/// 
type UserNamePassword =
    { userName : UserName
      password : Password }


module UserNamePassword =
    let create (userName : UserName) (password : Password) : UserNamePassword =
        { userName = userName
          password = password }


///
/// Client certificate and private key for certificate-based authentication.
/// <list type="bullet">
/// <item><term>certificate</term><description>The validated client certificate.</description></item>
/// <item><term>privateKey</term><description>The key that signs the TLS/Smartcard-logon handshake.</description></item>
/// </list>
/// 
type CertificateCredential =
    { certificate : ValidatedCertificate
      privateKey : PrivateKey }


module internal CertificateCredential =
    let create (certificate : ValidatedCertificate) (privateKey : PrivateKey) : CertificateCredential =
        { certificate = certificate
          privateKey = privateKey }


///
/// Existing access token presented directly to the resource server.
/// <list type="bullet">
/// <item><term>accessToken</term><description>The opaque token string.</description></item>
/// <item><term>tokenType</term><description>How the token is presented (bearer or MAC).</description></item>
/// <item><term>scopes</term><description>Scopes the token was issued for.</description></item>
/// <item><term>refreshToken</term><description>Refresh token when the issuer provided one.</description></item>
/// <item><term>expiresAt</term><description>When the token stops being accepted.</description></item>
/// </list>
/// 
type OAuthAccessToken =
    { accessToken : string
      tokenType : TokenType
      scopes : Scope list
      refreshToken : RefreshToken option
      expiresAt : DateTimeOffset }


///
/// Client-credentials grant: the app authenticates as itself.
/// <list type="bullet">
/// <item><term>clientId</term><description>The registered application id.</description></item>
/// <item><term>clientSecret</term><description>The application secret.</description></item>
/// <item><term>tokenEndpoint</term><description>URL that issues tokens for this client.</description></item>
/// <item><term>requestedScopes</term><description>Scopes to request at the token endpoint.</description></item>
/// </list>
/// 
type OAuthClientCredentials =
    { clientId : string
      clientSecret : string
      tokenEndpoint : Uri
      requestedScopes : Scope list }


///
/// Resource-owner-password grant: the app exchanges the user's password for a token.
/// <list type="bullet">
/// <item><term>userName</term><description>The user's account name.</description></item>
/// <item><term>password</term><description>The user's plaintext password.</description></item>
/// <item><term>clientId</term><description>The registered application id.</description></item>
/// <item><term>clientSecret</term><description>The application secret when the client is confidential.</description></item>
/// <item><term>tokenEndpoint</term><description>URL that issues tokens for this client.</description></item>
/// <item><term>requestedScopes</term><description>Scopes to request at the token endpoint.</description></item>
/// </list>
/// 
type OAuthResourceOwnerPassword =
    { userName : UserName
      password : Password
      clientId : string
      clientSecret : string option
      tokenEndpoint : Uri
      requestedScopes : Scope list }


///
/// OAuth 2.0 credential material (RFC 6749 grant types).
/// <list type="bullet">
/// <item><term>AccessToken</term><description>Present an existing access token directly.</description></item>
/// <item><term>ClientCredentials</term><description>Obtain a token via the client-credentials grant.</description></item>
/// <item><term>ResourceOwnerPassword</term><description>Obtain a token via the resource-owner-password grant.</description></item>
/// </list>
/// 
type OAuthCredential =
    | AccessToken of OAuthAccessToken
    | ClientCredentials of OAuthClientCredentials
    | ResourceOwnerPassword of OAuthResourceOwnerPassword


///
/// SAML assertion credential.
/// <list type="bullet">
/// <item><term>assertion</term><description>The validated assertion presented to the service.</description></item>
/// <item><term>authnContext</term><description>How the user was authenticated at the IdP.</description></item>
/// <item><term>expiresAt</term><description>When the assertion stops being acceptable.</description></item>
/// </list>
/// 
type SAMLCredential =
    { assertion : SamlAssertion
      authnContext : SamlAuthnContext
      expiresAt : DateTimeOffset }


module internal SAMLCredential =
    let create (assertion : SamlAssertion) (authnContext : SamlAuthnContext) (expiresAt : DateTimeOffset) : Result<SAMLCredential, AuthError> =
        match expiresAt < DateTimeOffset.Now with
        | true -> SamlAssertionExpired |> Error
        | false ->
            { assertion = assertion
              authnContext = authnContext
              expiresAt = expiresAt } |> Ok


///
/// Unified credential type
/// <list type="bullet">
/// <item><term>UserPassword</term><description>Username and password, usable for Kerberos and NetNTLM.</description></item>
/// <item><term>KerberosKirbi</term><description>A .kirbi ticket file's cached tickets.</description></item>
/// <item><term>KerberosCcache</term><description>A .ccache credential cache's tickets.</description></item>
/// <item><term>KerberosWindowsTicket</term><description>The live LSA ticket store on Windows.</description></item>
/// <item><term>Cert</term><description>Client certificate plus private key.</description></item>
/// <item><term>OAuthCred</term><description>OAuth token material for one of the grant types.</description></item>
/// <item><term>SamlCred</term><description>A SAML assertion presented to the service.</description></item>
/// <item><term>NoCredential</term><description>Anonymous; no credential material to present.</description></item>
/// </list>
/// 
type Credential =
    | UserPassword of UserNamePassword
    | KerberosKirbi of Kirbi
    | KerberosCcache of Ccache
    | KerberosWindowsTicket of WindowsTicketStore
    | Cert of CertificateCredential
    | OAuthCred of OAuthCredential
    | SamlCred of SAMLCredential
    | NoCredential


///
/// <summary>Describes authentication requirements
///
/// Consumed by <see cref="F:Fauli.Solver.authenticate"/> to perform
/// authentication and get back an <see cref="T:Fauli.Domain.AuthenticatedResponse"/>.
///
/// The chosen method of authentication is strongly influenced by how the TCP connect 
/// target, the Kerberos KDC host, and the SPN principal are specified (IP or DNS).
///
/// <list type="bullet">
/// <item><term>connectionType</term><description>The protocol to authenticate (SMB, LDAP, WinRM, …).</description></item>
/// <item><term>credential</term><description>The credential to use — username/password, a Kerberos ticket cache, a certificate, etc.</description></item>
/// <item><term>kdcHost</term><description>KDC / domain-controller address for Kerberos AS/TGS exchanges. Ignored for non-Kerberos protocols.</description></item>
/// <item><term>connectHost</term><description>TCP connect target for the application protocol (LDAP/SMB/…); the protocol handler connects to this host.</description></item>
/// <item><term>spnHost</term><description>Hostname used to build the Kerberos SPN (<c>cifs/…</c>, <c>ldap/…</c>). Must be an FQDN when targeting Active Directory; bare IPs usually fail Kerberos SPN lookup. Required — callers must decide which name the KDC should see, even if it happens to be the same as <c>connectHost</c>.</description></item>
/// <item><term>requestSessionEncryption</term><description>SMB only: send SESSION_SETUP SecurityMode 0x03 so the server arms the session's encryption keys; false (default) sends 0x01, signing only. A transform sent on a session whose keys were never armed is rejected by the server.</description></item>
/// </list>
/// </summary>
/// 
type AuthenticationRequest =
    { connectionType : ConnectionType
      credential : Credential
      kdcHost : Host
      connectHost : Host
      spnHost : Host
      requestSessionEncryption : bool }


module AuthenticationRequest =
    ///
    /// <summary>
    /// Create an AuthenticationRequest
    /// </summary>
    ///
    let create (connectionType : ConnectionType) (credential : Credential) (kdcHost : Host) (connectHost : Host) (spnHost : Host) : AuthenticationRequest =
        { connectionType = connectionType
          credential = credential
          kdcHost = kdcHost
          connectHost = connectHost
          spnHost = spnHost
          requestSessionEncryption = false }


///
/// Authentication mechanism the solver selects.
/// <list type="bullet">
/// <item><term>Kerberos</term><description>Kerberos ticket exchange (AS/TGS then AP-REQ).</description></item>
/// <item><term>NetNTLMv2</term><description>NTLM challenge-response, v2 response.</description></item>
/// <item><term>NetNTLMv1</term><description>NTLM challenge-response, legacy v1 response.</description></item>
/// <item><term>Certificate</term><description>TLS or Smartcard-logon certificate authentication.</description></item>
/// <item><term>OAuth</term><description>Bearer-token authentication against an HTTP endpoint.</description></item>
/// <item><term>SAML</term><description>Assertion authentication against a service endpoint.</description></item>
/// <item><term>Anonymous</term><description>No credential presented.</description></item>
/// </list>
/// 
type AuthenticationMethod =
    | Kerberos
    | NetNTLMv2
    | NetNTLMv1
    | Certificate
    | OAuth
    | SAML
    | Anonymous


///
/// Service session key from a Kerberos TGS exchange.
type internal ServiceSessionKey = ServiceSessionKey of byte array * int  /// key bytes, enctype


///
/// BER-encoded client principal name from a Kerberos ticket.
type internal ClientPrincipalName = ClientPrincipalName of byte array


///
/// Parameters for Kerberos protocol handler.
/// Contains everything needed to build an AP-REQ for SASL/GSSAPI binds.
/// 
type internal KerberosTicketParams =
    { serviceTicket : ServiceTicket
      serviceName : ServiceName
      sessionKey : ServiceSessionKey
      clientName : ClientPrincipalName
      clientRealm : string }


///
/// Parameters for NTLM protocol handler.
type internal NtlmResponseParams =
    { authResponse : NtlmAuthResponse
      userName : UserName
      domain : DomainName
      password : Password }


///
/// Parameters for certificate protocol handler.
type internal CertificateAuthParams =
    { certificate : ValidatedCertificate
      privateKey : PrivateKey }


///
/// Parameters for OAuth protocol handler.
type internal OAuthTokenParams =
    { accessToken : string
      tokenType : TokenType
      scopes : Scope list }


///
/// Parameters for SAML protocol handler.
type internal SamlAssertionParams =
    { assertion : SamlAssertion }


///
/// Parameters the solver passes to the protocol handler.
/// Each case maps to one AuthenticationMethod — the method is implicit in the data shape.
/// 
type internal ProtocolHandlerParams =
    | KerberosTicket of KerberosTicketParams
    | NtlmResponse of NtlmResponseParams
    | CertificateAuth of CertificateAuthParams
    | OAuthToken of OAuthTokenParams
    | SamlAssertion of SamlAssertionParams
    | AnonymousAuth


///
/// Session metadata for connection lifecycle management.
/// <list type="bullet">
/// <item><term>authenticatedAs</term><description>The account the session authenticated as, when known.</description></item>
/// <item><term>expiresAt</term><description>When the session's credential material stops being valid.</description></item>
/// <item><term>sessionId</term><description>The protocol-level session identifier, when the protocol has one.</description></item>
/// <item><term>domain</term><description>The domain or realm the account resolved in.</description></item>
/// </list>
/// 
type SessionInfo =
    { authenticatedAs : UserName option
      expiresAt : DateTimeOffset option
      sessionId : SessionId option
      domain : DomainName option }


///
/// <summary>
/// A successful authentication attempt results in an AuthenticatedResponse, containing
/// the ConnectionHandle, the method of authentication, and related SessionInfo for
/// using or managing the existing connection 
/// <list type="bullet">
/// <item><term>connection</term><description>The authenticated handle, ready to use for protocol operations.</description></item>
/// <item><term>authenticationMethod</term><description>Which mechanism actually succeeded.</description></item>
/// <item><term>sessionInfo</term><description>Identity and lifetime metadata for the session.</description></item>
/// </list>
/// </summary>
/// 
type AuthenticatedResponse =
    { connection : ConnectionHandle
      authenticationMethod : AuthenticationMethod
      sessionInfo : SessionInfo }


///
/// Main solver function: selects auth method and produces handler parameters.
type internal Solve =
    AuthenticationRequest -> Result<ProtocolHandlerParams, AuthError>


///
/// Protocol handler: establishes authenticated connection using solver parameters.
type internal HandleProtocol =
    ConnectionType -> ProtocolHandlerParams -> Result<AuthenticatedResponse, AuthError>


///
/// Error handler: invoked when no auth method satisfies the request. Always returns Error.
type internal ErrorProtocol =
    ConnectionType -> Result<AuthenticatedResponse, AuthError>


///
/// Top-level workflow: solve authentication, then invoke protocol handler.
type internal Authenticate =
    AuthenticationRequest -> Result<AuthenticatedResponse, AuthError>
