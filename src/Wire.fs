///
/// Shared wire primitives (refactor-plan §3.1, Stage 3): concatenation,
/// DER definite-length encoding, TLV primitives, and the little-endian
/// integer kit.
///
/// Merge provenance — every collapsed set was diffed for edge-case behavior
/// (long-form boundary at 127, empty buffers, truncation, overflow) first:
///   * concat2 / concatMany — all local copies were byte-identical.
///   * derLength — Kerberos/Encoding.encodeLength and GssApi.derLength were
///     equivalent (minimal long form via leading-zero strip, 1–4 bytes).
///   * LE kit — BitConverter.GetBytes (Smb) and the explicit-shift variants
///     (Ntlm/Encoding, Kerberos/Encryption) produce identical bytes; the
///     explicit-shift implementation is kept so results never depend on
///     target endianness.
/// Deliberately NOT merged (behavioral divergence reported for ruling):
///   * Auth.BerEncode.berLen — truncates lengths >= 65536 to the low 16
///     bits (no 0x83 form), unlike derLength.
///   * The three length DECODERS (Parsing.parseLength, Ldap.decodeLengthAt,
///     TicketIngestion.decodeDefiniteLength) — they disagree on indefinite
///     length 0x80, long-form octet counts >4, and truncated length bytes.
module internal Fauli.Wire

open System


///
/// Concatenate two byte arrays.
let concat2 (a : byte array) (b : byte array) : byte array =
    let result = Array.zeroCreate<byte> (a.Length + b.Length)
    Array.Copy(a, 0, result, 0, a.Length)
    Array.Copy(b, 0, result, a.Length, b.Length)
    result


///
/// Concatenate multiple byte arrays.
let concatMany (arrays : byte array array) : byte array =
    let result = Array.zeroCreate<byte> (arrays |> Array.sumBy Array.length)
    let rec copyLoop idx offset =
        match idx < arrays.Length with
        | false -> ()
        | true ->
            Array.Copy(arrays.[idx], 0, result, offset, arrays.[idx].Length)
            copyLoop (idx + 1) (offset + arrays.[idx].Length)
    copyLoop 0 0
    result


///
/// DER definite-length encoding: short form below 128, minimal long form
/// (leading zeros stripped) above.
let derLength (len : int) : byte array =
    match len < 128 with
    | true -> [| byte len |]
    | false ->
        let lenBytes = BitConverter.GetBytes(uint32 len) |> Array.rev
        let rec findStart (arr : byte array) idx =
            if idx < arr.Length - 1 && arr.[idx] = 0uy then findStart arr (idx + 1)
            else idx
        let actualBytes = Array.sub lenBytes (findStart lenBytes 0) (lenBytes.Length - findStart lenBytes 0)
        concat2 [| byte (0x80 ||| actualBytes.Length) |] actualBytes


///
/// Single-byte DER tag (tag number below 31).
let derTag (tagClass : int) (constructed : bool) (tagNumber : int) : byte array =
    let constructionBit = match constructed with | true -> 0x20 | false -> 0
    [| byte (tagClass <<< 6 ||| constructionBit ||| tagNumber) |]


///
/// Tag-length-value with a pre-encoded tag.
let derTlv (tag : byte array) (value : byte array) : byte array =
    concatMany [| tag; derLength value.Length; value |]


// ---------------------------------------------------------------------------
// Little-endian integer kit
// ---------------------------------------------------------------------------

let uint16ToLe (v : uint16) : byte array =
    [| byte (v &&& 0xFFus); byte (v >>> 8 &&& 0xFFus) |]


let uint32ToLe (v : uint32) : byte array =
    [| byte (v &&& 0xFFu)
       byte (v >>> 8 &&& 0xFFu)
       byte (v >>> 16 &&& 0xFFu)
       byte (v >>> 24 &&& 0xFFu) |]


let uint64ToLe (v : uint64) : byte array =
    [| byte (v &&& 0xFFuL)
       byte (v >>> 8 &&& 0xFFuL)
       byte (v >>> 16 &&& 0xFFuL)
       byte (v >>> 24 &&& 0xFFuL)
       byte (v >>> 32 &&& 0xFFuL)
       byte (v >>> 40 &&& 0xFFuL)
       byte (v >>> 48 &&& 0xFFuL)
       byte (v >>> 56 &&& 0xFFuL) |]


let writeUint16Le (arr : byte array) (offset : int) (value : uint16) : unit =
    arr.[offset] <- byte (value &&& 0xFFus)
    arr.[offset + 1] <- byte (value >>> 8 &&& 0xFFus)


let writeUint32Le (arr : byte array) (offset : int) (value : uint32) : unit =
    arr.[offset] <- byte (value &&& 0xFFu)
    arr.[offset + 1] <- byte (value >>> 8 &&& 0xFFu)
    arr.[offset + 2] <- byte (value >>> 16 &&& 0xFFu)
    arr.[offset + 3] <- byte (value >>> 24 &&& 0xFFu)


let readUint16Le (arr : byte array) (offset : int) : uint16 =
    uint16 arr.[offset] ||| (uint16 arr.[offset + 1] <<< 8)


let readUint32Le (arr : byte array) (offset : int) : uint32 =
    uint32 arr.[offset]
    ||| (uint32 arr.[offset + 1] <<< 8)
    ||| (uint32 arr.[offset + 2] <<< 16)
    ||| (uint32 arr.[offset + 3] <<< 24)
