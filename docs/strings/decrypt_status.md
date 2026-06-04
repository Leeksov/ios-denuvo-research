# String decryption — chase log

> **★ Resolved.** Static decryption isn't possible — but **Unicorn-based emulation of `sub_4000` recovered the full plaintext blacklist** at runtime.
> See [`../../data/decoded/blacklist.md`](../../data/decoded/blacklist.md) and the JSON dump at [`../../data/decoded/strings.json`](../../data/decoded/strings.json).
> Emulator: [`tools/emu/run.py`](../../tools/emu/run.py).


## What we tried

| # | Approach | Result |
|---|---|---|
| 1 | Look at every xref to `_CCCrypt` | Two callers: `sub_11A09E8` and `sub_11A0D50`. Decompiled — both are **NTLM LM-OWF / NT-OWF** (libcurl proxy auth, DES-ECB with magic `"KGS!@#$%GMT"`). **Not a string decryptor.** |
| 2 | Single-byte XOR brute on encrypted blob (`0x14773C0..0x14774D0`, 47 B sample) | k=0x3D, 0x3B, 0x3E, 0x36 each produce 47/47 printable ASCII but **none look like English / paths / dylib names**. |
| 3 | AES-128/256 ECB & CBC0iv with candidate key `1134222A1B335A7B` × 2 / × 4 | All produce high-entropy non-ASCII output. |
| 4 | DES-ECB / DES-CBC with the 8-byte key | Same — non-ASCII. |
| 5 | Running-XOR (gamma) with KEY8 / KEY16 / KEY32 | The key value `1B 33 5A 7B 11 34 22 2A …` leaks **through** in the output, suggesting the key is *unrelated* to these blobs and the gamma simply XORs key-into-result. |
| 6 | Stack-string sweep (look for `MOVZ Wd, #imm_byte; STRB Wd, [SP, #off]`) across a handful of candidate functions | Zero hits. Strings are **not** built via classical stack-byte construction in these handlers. |

## Where the decryptor likely is

The string decryption is **inside the VM**. Concretely: there exists an opcode whose handler does, conceptually:

```c
char buf[MAXLEN];
for (int i = 0; i < len; ++i) {
    uint8_t enc = encrypted_blob[offset + i];
    buf[i] = some_transform(enc, i, key_state);
}
```

To find this handler:

1. **Static**: find every VM handler with a backward branch over a counter — i.e. handlers that perform a per-byte loop. (Most VM handlers we've seen are straight-line — a branch-backwards is unusual.)
2. **Static**: find handlers that load from `__data` in a loop while incrementing an index (any handler with `LDRB Wt, [Xn, Xidx]; ADD Xidx, Xidx, #1` or similar). The destination must be ctx-local (the scattered byte slots).
3. **Dynamic**: hook all VM-dispatched handlers, wait for the JSON-formatting path to fire, look at which handlers read from `0x14773C0..0x1477544`.

A background agent is currently chasing this.

## Algorithmic guesses (ordered by likelihood)

**G1. RC4-like keystream**: PRGA seeded from the 8-byte key, byte-by-byte XOR with the blob. Brute-forcing 8! = 40 320 permutations of the KSA is feasible.

**G2. Position-dependent XOR**: `plain[i] = enc[i] ^ (KEY8[i % 8] ^ (i & 0xFF))` or similar — the 13-byte repeating pattern at `0x1477400..0x147740C` is symptomatic of a positional cipher.

**G3. AES-CTR with low-entropy IV**: IV is the first 16 bytes of `0x14774D0`; key is `KEY8 × 4`. 116 trailing bytes are then plaintext-XOR'd with AES-CTR keystream. The 4 trailing bytes (`a7 ab aa 32`) could be the IV-counter starting value.

**G4. Custom S-box substitution**: blob bytes index into a permutation table (e.g. the 256-byte `__data` block somewhere we haven't isolated).

**G5. The blob is a serialised VM bytecode chunk**, not strings. Then the "string decoder" is actually one of the 9039 handlers that, when invoked with `op = N`, materialises one specific string into a stack buffer. In that model, **each string corresponds to a unique opcode**, and the "blob" is just the operand stream for those opcodes. — This would explain why classical decryption attempts fail.

If G5 is right: **there is no central decryptor**. Each string is "executed" out of the VM byte-by-byte; recovering them needs an emulator.

## How to confirm

Run the dylib under instrumentation and dump every distinct stack-buffer that becomes a NUL-terminated string. Either:

- **Frida**: replace `_fopen` / `_stat` / `_access` / `_dlopen` with a logger that prints `arg0` (`const char *path`). Combined with backtrace, this directly yields the decoded path strings.
- **Unicorn**: emulate the dispatch from VM bootstrap, snapshot the heap context periodically, diff for newly-formed printable runs.

## Once decoded

Output format target: `data/decoded/strings.json` —

```json
{
  "blob_offset": "0x14773c0",
  "method": "<algorithm name>",
  "key": "<hex>",
  "strings": [
    {"id": 0, "plaintext": "/Applications/Cydia.app/", "category": "jb-file"},
    {"id": 1, "plaintext": "/Library/MobileSubstrate/MobileSubstrate.dylib", "category": "tweak-dylib"},
    ...
  ]
}
```

Each `id` will correspond to one VM-opcode-index, so the catalog in [`../detects/catalog.md`](../detects/catalog.md) can be cross-linked.
