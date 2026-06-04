# Strings — findings

Three populations of strings live in the binary:

1. **Plaintext libcurl / SSL / OpenSSL boilerplate** — most of `__cstring`. Statically linked dependencies (libcurl, libcrypto-style code, NTLM, X.509). Not interesting for protection analysis.
2. **Plaintext protector internals** — Mach-O segment names, JSON template, version strings, alphabets. Useful for reverse engineering.
3. **Encrypted blobs** — small regions in `__data` that contain the detect blacklist + diagnostic messages. **Not yet decrypted**.

---

## 1 · Plaintext protector internals

Found in `__cstring` and the read-only `__const` segment between `0x12CE4EC` and `0x12D03E0`.

### Self-inspection (Mach-O integrity)

| Address | String | Why it's interesting |
|---|---|---|
| `0x12CE4F8` | `__LINKEDIT` | Mach-O segment name — used to walk the LC_SEGMENT_64 table at runtime |
| `0x12CE503` | `__DATA`     | same — checks `__DATA` content didn't get hooked |
| `0x12CE50A` | `__PAGEZERO` | same |
| `0x12CE515` | `__PAGEZERO` | duplicate — likely two different routines reference it |

This is the **integrity-check engine**: the binary reads its own LC_SEGMENT_64 load commands, finds these segments, hashes them with `CC_SHA256`, and compares to embedded reference hashes (the high-entropy 32-byte blobs at `0x12CF958`, `0x12CFBB3`, `0x12CFE0F`, etc.).

### Telemetry / report payload (the SDK's "phone home" schema)

| Address | String |
|---|---|
| `0x12CE52D` | `1.10.3`        — protector or product version |
| `0x12CE534` | `{"a":"`        — JSON start + field `a` |
| `0x12CE53B` | `","b":"`       — field `b` |
| `0x12CE543` | `","c":"`       — field `c` |
| `0x12CE54B` | `","g":"`       — field `g` |
| `0x12CE553` | `","h":"`       — field `h` |
| `0x12CE55B` | `","i":"`       — field `i` |
| `0x12CE566` | `,"f":"`        — field `f` (lives separately, suggesting it's appended only if detect fires) |

The JSON template **7 named fields** (`a`, `b`, `c`, `g`, `h`, `i` + optional `f`). Likely payload:
- `a`: device-uuid / IDFV
- `b`: app bundle ID
- `c`: app version
- `f`: detect bitmap (when a detect triggers)
- `g/h/i`: other device fingerprints (model, OS, locale)

The actual mapping requires decrypting the strings used inside the JSON construction VM handler.

### Crypto / encoding alphabets

| Address | String | Role |
|---|---|---|
| `0x12CE588` | `0123456789abcdefghijklmnopqrstuvwxyz` | base36 (lowercase) |
| `0x12CE5AD` | `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ` | base36 (uppercase) |
| `0x12D0280` | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/0123456789abcdef` | Base64 + hex alphabet (used by NTLM Negotiate) |
| `0x12C2237` | `0123456789ABCDEF` | hex (uppercase) — early in `__cstring` |
| `0x12C2248` | `0123456789abcdef` | hex (lowercase) |

### Source-of-randomness

| Address | String |
|---|---|
| `0x12CE56D` | `/dev/urandom` |

The protector reads `/dev/urandom` for entropy (in addition to `arc4random()` which is imported).

### Mostly libcurl / NTLM / X.509 ("noise" for the protector layer)

Examples that survive plaintext: `KGS!@#$%GMT` (NTLM magic), `EPRT`, `PORT`, `PASV`, `EPSV`, `NT LM 0.12` (SMB1), `2.5.4.3` (X.509 CN OID), `2.5.29.17` (subjectAltName OID), `http/1.1`, `Accept-ranges: bytes`, timezone codes `AHST/IDLW/MEWT/MEST/CEST/MESZ/WAST/WADT/EAST/EADT/NZST/NZDT/IDLE`, …

These do **not** belong to the protector — they ship in via statically linked libcurl & friends.

### Suspicious short strings (potential keys / encoded data)

In the `__const` (RX) region after `0x12CF958`, scattered 4–7 byte sequences look like printable garbage that might be small **encoded data** (per-handler salts? per-string XOR keys?). Examples:

```
0x12CFA73  "A;.O"
0x12CFAEC  "w:=g"
0x12CFB53  "Xv%~"
0x12CFB83  "2cGf"
0x12CFB93  "2rrv"
0x12CFBCB  "EATjz"
0x12CFBFB  "zH"vb"
0x12CFC4B  "P _D"
0x12CFC92  "97>C("
0x12CFCA0  "Xv%~"   (repeats earlier)
0x12CFD12  "A;.O"   (repeats)
…
```
Many of these **repeat** (e.g. `"Xv%~"` × 3, `"A;.O"` × 3). They look like XOR or substitution-permutation outputs.

---

## 2 · Encrypted blobs in `__data`

### Blob A — XOR-looking (272 B)

`0x14773C0..0x14774D0` — 272 bytes of mostly low-value bytes (`0x00..0x70` range, no values > 0x7F). Sample:
```
014773c0  15 1D 15 08 1B 16 07 1D 16 17 06 0B 13 05 0B 10
014773d0  13 13 1B 0C 16 53 04 5B 19 1D 70 19 5A 06 01 5D
014773e0  43 05 0B 4D 5C 0A 0A 07 11 08 05 07 00 04 45 4A
014773f0  1D 15 05 0B 62 09 03 05 19 1E 1E 1E 1E 1F 31 01
01477400  06 04 06 13 02 06 65 05 10 1C 1F 03 73 06 04 06   ← 13-byte pattern
01477410  13 02 06 65 05 10 1C 1F 03 73 0C 00 1B 05 15 15   ← repeats overlapping
01477420  1E 1C 0C 01 1D 07 54 00 00 00 00 00 00 00 00 00
```

The 13-byte pattern `06 04 06 13 02 06 65 05 10 1C 1F 03 73` recurs twice (at `0x1477400` and `0x1477407` — overlapping by 7 bytes). This is consistent with **two distinct shifted reads from the same source** (e.g. two different decryption start-offsets into the same encrypted buffer).

#### Cryptanalysis attempts (in `tools/try_decrypt_blob.py`)

| Method | Result |
|---|---|
| 1-byte XOR brute (k=0..255) | k=0x3D, 0x3B, 0x3E, 0x36, … all give 47/47 printable for the 47-byte sample, but the plaintext isn't English. |
| AES-128 ECB with `1134222A1B335A7B`×2 | non-ASCII output |
| AES-256 ECB with `1134222A1B335A7B`×4 | non-ASCII output |
| DES-ECB with `1134222A1B335A7B` | non-ASCII output |
| Running-XOR (gamma) with the 8-byte key | mostly non-printable |

**Hypothesis under investigation**: the cipher is not classical block — likely **substitution-permutation generated by a VM handler**, where each byte's transform depends on (a) its index, (b) a per-string seed loaded from elsewhere. Cracking it requires identifying the decryption VM handler.

### Blob B — AES-looking (116 B)

`0x14774D0..0x1477544` — 7 × 16-byte high-entropy blocks + 4 trailing bytes (`a7 ab aa 32`):
```
014774d0  4F D6 2C DB C7 CA 3F 58 3A 9F 1D 75 C6 15 BF DB
014774e0  A9 B4 39 0D C6 D4 AE 0D 43 91 68 C6 E2 40 0D 5C
014774f0  22 31 8D 40 81 E1 DA C2 FC 3C 91 F3 8E 26 FE 1E
01477500  19 9F 65 F3 C2 02 3C 62 D7 9A 06 A4 B7 74 D5 BB
01477510  E5 DD 18 A9 89 B4 47 FF 2B 10 9C CF 15 41 41 0C
01477520  35 2F 5B F5 AE 98 3A CE DD A6 30 C3 4F 74 1C DF
01477530  17 04 2A 45 FC 94 0B B7 F5 15 11 48 62 83 4A 67
01477540  A7 AB AA 32 00 00 00 00 00 00 00 00 00 00 00 00
```

Looks like 7 AES-128 blocks. Same brute attempts fail as for Blob A. Trailing 4 bytes (`a7 ab aa 32`) could be a length / CRC / IV — not yet identified.

### Candidate key

`0x12D04D0` = `11 34 22 2A 1B 33 5A 7B` (8 bytes, replicated 4× to fill 32 bytes — total `0x12D04D0..0x12D04F0`).

A 32-byte buffer where the same 8 bytes are repeated 4 times is the canonical layout for **AES-256 with a degenerate 64-bit-entropy key** or **HMAC-SHA256 with a short key padded by repetition**. Or it could just be a DES key + 24-byte padding for a different purpose entirely.

### SHA-256 reference blobs (likely)

32-byte blobs at `0x12CF958`, `0x12CFBB3`, `0x12CFE0F`, `0x12CFF6B` look exactly like SHA-256 outputs. Their purpose: reference hashes used by the integrity-check loop to verify the Mach-O segments listed in §1.

---

## 3 · Status

- ✅ Identified all plaintext strings of interest
- ✅ Located both encrypted blob regions
- ✅ Identified candidate key buffer
- ❌ String decryption algorithm not yet reversed — being chased in [`decrypt_status.md`](./decrypt_status.md)
- ❌ Mapping of opcode → which encrypted string is consumed: TBD

See [`decrypt_status.md`](./decrypt_status.md) for the chase progress.
