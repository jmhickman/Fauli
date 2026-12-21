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
/// Fixed after ruling (was a reported divergence):
///   * Auth.BerEncode.berLen truncated lengths >= 65536 to the low 16 bits
///     (no 0x83 form); replaced by derLength in the prioritized hotfix, all
///     call sites migrated, vectors pinned in BerEncodeLengthVectorsTests.
/// Merged as one policy-parameterized mechanism (plan §3.4 rev 4):
///   * The three length DECODERS (Parsing.parseLength, Ldap.decodeLengthAt,
///     TicketIngestion.decodeDefiniteLength) — see decodeLength and the
///     named lenientBer / strictDer policies below.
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


// ---------------------------------------------------------------------------
// Policy-parameterized definite-length decode (refactor-plan §3.4, ruling B
// amendment). One mechanism; the acceptance stances live in named policies,
// the error channel stays boundary-owned via thin per-parser adapters.
// ---------------------------------------------------------------------------

///
/// Stance on the BER indefinite-length marker 0x80.
type IndefiniteStance =
    | Reject
    | AcceptAsZero


///
/// Source of the long-form octet count from the first length byte. X.690
/// §8.1.3.2 reads the count from the low 7 bits; Nibble is a documented
/// legacy leniency of the BER parsers, not the spec rule.
type LengthOctetCountMask =
    | Nibble
    | Low7Bits


///
/// Enumerable leniency axes of a definite-length decoder.
type LengthPolicy =
    { Indefinite: IndefiniteStance
      MaxOctetCount: int option
      AllowZeroOctets: bool
      OctetCountMask: LengthOctetCountMask }


///
/// Shared length-decode failure; each parser maps it into its own channel.
type LengthError =
    | IndefiniteRejected
    | ZeroOctetsRejected
    | OctetCountTooLarge of int
    | TruncatedLengthBytes


///
/// BER-side stance (Kerberos Parsing and ccache/kirbi TicketIngestion):
/// indefinite 0x80 reads as length 0, zero-octet long forms (0x90 range)
/// read as length 0, any octet count up to 15 accepted, truncated length
/// bytes are the only failure. The nibble mask reproduces both parsers
/// exactly; it is legacy leniency, not the X.690 rule.
let lenientBer : LengthPolicy =
    { Indefinite = AcceptAsZero
      MaxOctetCount = None
      AllowZeroOctets = true
      OctetCountMask = Nibble }


///
/// Strict DER stance (Ldap): indefinite 0x80 rejected, zero-octet long forms
/// rejected, long-form octet counts limited to 1..4, truncated length bytes
/// rejected. The count comes from the low 7 bits per X.690, which reproduces
/// the historical Ldap decoder exactly — leading bytes 0x91..0x94 through
/// 0xF1..0xF4 are rejected as oversized counts.
let strictDer : LengthPolicy =
    { Indefinite = Reject
      MaxOctetCount = Some 4
      AllowZeroOctets = false
      OctetCountMask = Low7Bits }


///
/// Long-form octet count declared by the first length byte under the policy's
/// mask.
let lengthOctetCount (policy : LengthPolicy) (lenFirst : int) : int =
    match policy.OctetCountMask with
    | Nibble -> lenFirst &&& 0x0F
    | Low7Bits -> lenFirst &&& 0x7F


///
/// Decode a definite length at pos (the length byte itself), honoring the
/// policy. Returns (contentLength, contentStartPos) or a LengthError.
let decodeLength (policy : LengthPolicy) (data : byte array) (pos : int) : Result<int * int, LengthError> =
    let foldOctets (start : int) (count : int) : int =
        let rec loop p stop acc =
            match p >= stop with
            | true -> acc
            | false -> loop (p + 1) stop (acc <<< 8 ||| int data.[p])
        loop start (start + count) 0
    match pos >= data.Length with
    | true -> TruncatedLengthBytes |> Error
    | false ->
        let lenFirst = int data.[pos]
        match lenFirst < 128 with
        | true -> Ok(lenFirst, pos + 1)
        | false ->
            let count = lengthOctetCount policy lenFirst
            match lenFirst = 0x80, count = 0 with
            | true, _ ->
                match policy.Indefinite with
                | AcceptAsZero -> Ok(0, pos + 1)
                | Reject -> IndefiniteRejected |> Error
            | false, true ->
                match policy.AllowZeroOctets with
                | true -> Ok(0, pos + 1)
                | false -> ZeroOctetsRejected |> Error
            | false, false ->
                match policy.MaxOctetCount with
                | Some maxCount when count > maxCount -> OctetCountTooLarge count |> Error
                | _ ->
                    match pos + 1 + count > data.Length with
                    | true -> TruncatedLengthBytes |> Error
                    | false -> Ok(foldOctets (pos + 1) count, pos + 1 + count)


///
/// Computation expression for sequential fallible operations sharing one
/// error channel inside a step body (refactor-plan §6): defined once here,
/// used only below concept granularity, never at a pipeline call site.
type internal ResultBuilder() =
    member _.Bind(x : Result<'a, 'e>, f : 'a -> Result<'b, 'e>) : Result<'b, 'e> =
        match x with
        | Error e -> e |> Error
        | Ok v -> f v

    member _.Return(x : 'a) : Result<'a, 'e> = x |> Ok

    member _.ReturnFrom(x : Result<'a, 'e>) : Result<'a, 'e> = x


///
/// The single permitted in-body sequencing mechanism (plan §6).
let internal result = ResultBuilder()
