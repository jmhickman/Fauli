module internal Fauli.Ntlm.Auth


open System

open Fauli.Ntlm.Encoding
open Fauli.Ntlm.Crypto


///
/// Raw NTLMSSP message bytes.
type NtlmMessage = NtlmMessage of byte array


///
/// Parsed CHALLENGE_MESSAGE from the server.
type NtlmChallenge = NtlmChallenge of ChallengeMessage


///
/// Build the AUTHENTICATE_MESSAGE (Type 3) from the computed response.
let internal buildAuthenticateMessage (negotiateFlags : uint32) (ntlmV2Resp : NtlmV2Response) (negotiateMsg : byte array) (challengeMsg : byte array) (domain : string) (username : string) (workstation : string) : byte array =
    let authMsg =
        encodeAuthenticateMessage
            { negotiateFlags = negotiateFlags
              lmResponse = ntlmV2Resp.lmResponse
              ntResponse = ntlmV2Resp.ntResponse
              domain = domain
              username = username
              workstation = workstation
              encryptedRandomSessionKey = ntlmV2Resp.encryptedRandomSessionKey
              mic = Array.zeroCreate<byte> 16 }
    let mic = computeMic ntlmV2Resp.exportedSessionKey negotiateMsg challengeMsg authMsg
    Array.Copy(mic, 0, authMsg, 72, 16)
    
    authMsg
