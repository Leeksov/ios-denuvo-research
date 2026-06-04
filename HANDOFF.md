# HANDOFF — resuming work in a fresh session

Read this if you're picking the project up after a context reset.

## Where things stand

| Topic | Status | Notes |
|---|---|---|
| Binary identified | ✅ | iOS arm64 dylib, 22 MB, App-Store-signed, Irdeto-Cloakware-style obfuscation pipeline ("AWSP", "OetkEncryption"). |
| Mach-O layout mapped | ✅ | See `docs/structure/binary_layout.md` and `data/dumps/`. |
| VM dispatch model understood | ✅ | Threaded tail-call; 9039 handlers via `off_12D48B0`. |
| Opcode → handler table dumped | ✅ | `data/dumps/opcode_handler_table.csv` (9039 rows). |
| Handler-side MBA / scattered-reg patterns documented | ✅ | `docs/vm/handler_patterns.md`. |
| Bootstrap chain identified | ✅ | `__mod_init → sub_4000 → sub_44BC → ...`. |
| VM bytecode start address | ✅ | `0x12E8D78` (start of `__data`). IP init: `sub_5440` writes it to `ctx+0x1B8`. Dumped to `data/dumps/vm_bytecode.bin` (1.63 MB). First opcode 6678 → `sub_CF50D0`. |
| String decryption algorithm | ⚠️ | Confirmed: **the decryptor is the VM itself**, not a central native function. Each slot's decryption logic is encoded as a chain of VM ops mixing the 8-byte key + per-slot IV. Static AES/DES/XOR attempts in `tools/try_decrypt_blob.py` all failed. Path forward: VM emulation. |
| AT-resolver table mapped | ✅ | `0x1477438` — 19 libc fn-ptrs (sysctl, task_info, dlopen, …). |
| All AT call-sites enumerated | ⚠️ | We know the API set; specific call-sites inside the 9039 handlers not yet enumerated per-detect. |
| Encrypted blobs located | ✅ | `0x14773C0..0x14774D0` and `0x14774D0..0x1477544`. |
| Candidate keys harvested | ✅ | `1134222A1B335A7B` @ `0x12D04D0` (8 B, repeated 4×). |

## How to resume

1. `cd /Users/leeksov/Desktop/denuvomobile-research`
2. Open IDA database: `bqmhouj.i64`. Comments preserved at: `0x4000`, `0x124B9C0`, `0x12D48B0`, `0x2EE434`, `0x5FBC`, `0x1477438`, `0x1478C00`, `0x12E8D78`.
3. Read `README.md` for the structure, then `docs/vm/architecture.md` for VM internals.
4. Open Python tools — they're stdlib-only and operate on `data/dumps/`.

## Where to dig next (in priority order)

### P0 — VM emulation for string + opcode discovery

The bytecode is extracted. Next milestone: **emulate** to learn opcode semantics and decrypt strings.

Recommended approach — **Unicorn engine**:
1. Map `__text` (0x4000..0x12C0E4C) RX, `__data` (0x12E8D78..0x1478C58) RW, plus a 0x46FB0 scratch region.
2. Pre-populate `__data` from the original `bqmhouj` Mach-O.
3. Stub all libc / Mach imports (`_sysctl`, `_task_info`, `_fopen`, `_dlopen`, `_dyld_*`, `_signal`, `_abort`, `_exit`) — return "clean" status (no debugger, no JB).
4. Start emulation from `sub_4000` with X0=0, X1=0. Resolve `posix_memalign` by allocating a real 290 800-byte buffer in mapped memory.
5. Trace every `BR Xn` to track opcode dispatch sequence → builds the opcode-execution trace.
6. After every handler, scan ctx + scratch for newly-formed printable ASCII runs → captures decrypted strings.

This is the same model that worked on Tencent ACE — see `~/Desktop/anogs-research/` for the established Unicorn workflow.

### P1 — Map each detect to its triggering VM opcode

For every AT primitive (sysctl/task_info/dlopen/…), find the VM opcode that:
1. Loads its slot pointer from `0x1477438+N*8`.
2. Builds the argument list.
3. Performs `BLR Xfn`.

These are well-bounded patterns; static analysis on the dispatch table will find them once the opcode dictionary is built.

### P2 — Detect call-site enumeration

For each fn-ptr in the resolver `0x1477438`, find which VM-handler-opcode invokes it. Strategy:
- Find the VM opcode that performs "EXTCALL via resolver" — it'll be the one with the largest in-degree among AT-related call paths.
- Cross-ref every opcode that loads a value from `0x1477438` (as immediate offset or as deref).
- Build a tree: detect → VM opcode → which string ID it passes.

### P3 — Telemetry decoding

The JSON template fields (`a, b, c, f, g, h, i`) at `0x12CE534..0x12CE56D` are the report payload. Once strings are decryptable we can name them.

## Files NOT to commit publicly

- `bqmhouj` (the actual binary) — distribute by hash only.
- `bqmhouj.i64` — IDA database, contains decompiled IP.
- `_CodeSignature/`, `SC_Info/` — App-Store DRM material.

`data/dumps/` slices are OK for documentation — they're identifiable by their hashes/offsets.

## Background agents in flight (at write time)

- One general-purpose agent searching for string decryptor + VM bytecode + AT detect call-sites (`agentId a2cc328…`). When done, results will arrive automatically.
