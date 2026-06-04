# bqmhouj-research — iOS dylib (Denuvo-style VM + anti-tamper) reverse-engineering

Reverse engineering of `bqmhouj.dylib`, a 22 MB ARM64 iOS dynamic library shipped inside an App-Store-signed bundle (`SC_Info/` present, IPA-derived).
The dylib is a **CFG-flattened, threaded-dispatch VM** with an embedded anti-tamper subsystem, static libcurl + Apple Security.framework, and NTLM auth.
Bundle build path embedded in `LC_ID_DYLIB`:

```
/mnt/OetkEncryption/712532/AWSP00000034/enc/temp/obfuscation/post/bqmhouj
```

> `OetkEncryption / AWSP00000034 / obfuscation / post` reveals a commercial post-link obfuscation pipeline (Irdeto-Cloakware-style — "AWSP" = "Active Whitebox Software Protection" naming family).

## 🎯 Scope

- **Binary**: `bqmhouj` (Mach-O 64-bit dylib, arm64) — 22 131 040 bytes
- **MD5**: `e1397b11875399abe391e6cf2e047abd`
- **SHA-256**: `763aa276c500b56a93e26bb24f392f74ebc5ce6d9b8260d59ae26aff24c3373e`
- **Image size**: `0x147B590` (~21 MB mapped)
- **Functions**: 23 701 (most are VM handlers, ~9 K unique)
- **VM**: threaded-dispatch, 9039-entry table, context-passing via `X0`
- **AT subsystem**: ptrace-detect (`sysctl`), debugger-detect (`task_info`), tweak-detect (`dlopen`+`dyld_*`+`dladdr`), JB-file-detect (`stat`/`access`/`fopen`), signal-detect (`signal`), code-integrity (`CCCrypt`/`CC_SHA256`/`mprotect`)

## Start here

| I want to… | Go to |
|---|---|
| Big-picture summary | [`bqmhouj_analysis.md`](./bqmhouj_analysis.md) — original ~5-page write-up |
| Resume in a fresh session | [`HANDOFF.md`](./HANDOFF.md) |
| VM architecture (dispatch, registers, IP) | [`docs/vm/architecture.md`](./docs/vm/architecture.md) |
| ★ VM bytecode tape (location, format, first opcode) | [`docs/vm/bytecode.md`](./docs/vm/bytecode.md) |
| Handler obfuscation patterns (MBA, scattered regs) | [`docs/vm/handler_patterns.md`](./docs/vm/handler_patterns.md) |
| Opcode → handler table | [`data/dumps/opcode_handler_table.csv`](./data/dumps/opcode_handler_table.csv) (9039 rows) |
| ★ Raw VM bytecode | [`data/dumps/vm_bytecode.bin`](./data/dumps/vm_bytecode.bin) (1.63 MB) |
| ★ Decoded blacklist (decrypted via emulation) | [`data/decoded/blacklist.md`](./data/decoded/blacklist.md) |
| Static & "encrypted" strings catalog | [`docs/strings/findings.md`](./docs/strings/findings.md) |
| Anti-tamper detect catalog | [`docs/detects/catalog.md`](./docs/detects/catalog.md) |
| Chomper emulator (full iOS rootfs) | [`tools/emu/chomper_run.py`](./tools/emu/chomper_run.py) |
| Hand-rolled Unicorn emulator | [`tools/emu/run.py`](./tools/emu/run.py) |
| Mach-O / segment layout | [`docs/structure/binary_layout.md`](./docs/structure/binary_layout.md) |
| **★ Signature catalog (find this protector in new builds)** | [`docs/signatures.md`](./docs/signatures.md) |
| **★ Cross-build signature scanner** | [`tools/sigs/scan.py`](./tools/sigs/scan.py) |
| YARA rules | [`tools/sigs/bqmhouj.yar`](./tools/sigs/bqmhouj.yar) |
| Python tools (stdlib-only) | [`tools/`](./tools/) |
| Raw section dumps | [`data/dumps/`](./data/dumps/) |

## Repository structure

```
.
├── README.md                          # this file
├── HANDOFF.md                         # resume-from-cold-start guide
├── bqmhouj_analysis.md                # original master analysis (Russian)
├── bqmhouj                            # the binary itself (22 MB)
├── bqmhouj.i64                        # IDA database
├── Info.plist · SC_Info/              # App-Store bundle metadata (encryption blobs)
├── docs/
│   ├── vm/
│   │   ├── architecture.md            # CFG-flattened dispatch internals
│   │   ├── bytecode.md                # ★ VM bytecode tape — location, format, first opcode
│   │   └── handler_patterns.md        # MBA, scattered registers, cancel-loads
│   ├── strings/
│   │   ├── findings.md                # what's plaintext, what's encrypted
│   │   └── decrypt_status.md          # decryptor hunt status + candidate keys
│   ├── detects/
│   │   ├── catalog.md                 # every AT primitive + call-site
│   │   └── resolver_table.md          # the 0x1477438 fn-ptr table
│   └── structure/
│       └── binary_layout.md           # segments, sections, key data tables
├── tools/
│   ├── dump_sections.py               # re-extract regions from the Mach-O file
│   ├── parse_dispatch_table.py        # parse opcode_handler_table.csv → stats
│   ├── try_decrypt_blob.py            # brute-force candidates for encrypted blobs
│   ├── strings_extract.py             # ASCII string sweep
│   ├── emu/                           # emulation harness (Unicorn + Chomper)
│   │   ├── chomper_run.py             #   ★ recommended: real iOS rootfs
│   │   ├── run.py                     #   hand-rolled fallback (no rootfs)
│   │   └── macho.py                   #   minimal Mach-O 64 parser
│   └── sigs/                          # cross-build signatures
│       ├── scan.py                    #   ★ scanner: locates every finding by signature
│       └── bqmhouj.yar                #   YARA rules (3 tiers)
├── data/
│   ├── dumps/                         # binary slices (sections, tables, blobs)
│   │   ├── dispatch_table.bin         # 72 312 B, 9039 × 8 B handler pointers
│   │   ├── opcode_handler_table.csv   # opcode,handler_addr (9039 rows)
│   │   ├── opcode_handler_info.json   # +fn_start, +size per opcode
│   │   ├── vm_bytecode.bin            # ★ 1 631 816 B — VM bytecode tape from 0x12E8D78..0x14773C0
│   │   ├── const_rw.bin               # 83 456 B — __const RW section
│   │   ├── data_full.bin              # 1 638 112 B — __data (bytecode tape + AT data)
│   │   ├── at_resolver.bin            # 224 B — fn-ptr table @ 0x1477400
│   │   ├── at_encrypted_blob.bin      # 512 B — blob @ 0x14774D0
│   │   ├── at_struct.bin              # 88 B — struct @ 0x1478C00
│   │   ├── cstring.bin                # 50 012 B — __cstring (libcurl, base64, OIDs, segments)
│   │   ├── header.bin                 # Mach-O header
│   │   ├── entrypoints_pre.bin        # 240 B — handler-pointer pre-table
│   │   └── pointer_tables.bin         # 10 832 B — string-list metadata tables
│   └── decoded/                       # decoded artifacts (work in progress)
└── samples/                           # this baseline; future variants land here
```

## Quick facts (one-liner per finding)

- VM dispatch table at `0x12D48B0`, **9039 entries**, all unique handler addresses (no shared handlers).
- Every handler ends with `LDR X1, [off_12D48B0, opcode, LSL #3]; BR X1` → threaded tail-call.
- VM IP at `ctx+0x1B8`; "registers" are byte-scattered across ctx (offsets 0x4, 0x1B, 0x64, 0xA7, 0xAB, 0xCA, 0xEF, 0x14B, 0x167, 0x185, 0x190, 0x1B8, …).
- MBA constants used to mask `+`/`-`/`xor`: `0xA9FE7949F858063D`, `0x560186B607A7F9C3`, `0x894DD485A2BDBA5`.
- Bootstrap: `__mod_init` (`InitFunc_0` @ `0x124B9C0`) → `sub_4000` → `posix_memalign(&ctx, 0x80, 0x46FB0)` → `BR sub_44BC` (initial handler).
- ★ **VM bytecode tape lives at `0x12E8D78..0x14773C0`** (the entire `__data` segment up to the encrypted strings region), 1 631 816 bytes. **Initial IP set by `sub_5440`**: `STACK[0x350] = &dword_12E8D78`. First opcode `0x1A16 = 6678` → `sub_CF50D0`. Dumped to [`data/dumps/vm_bytecode.bin`](./data/dumps/vm_bytecode.bin).
- The same `__data` bytes serve as both **bytecode** and **cancel-load decoy target** for `qword_XXXXX - 0x12E8D78` references in handlers (dual-purpose anti-analysis).
- Anti-tamper resolver fn-ptr table @ `0x1477438` (19 entries: `_getpid`, `_sysctl`, `_memset`, `_dlopen`, `_dlsym`, `_dlclose`, `_task_info`, `_fopen`, `_fclose`, `_memcpy`, `_stat`, `_access`, `_abort`, `_exit`, `_task_threads`, `_thread_resume`, `_thread_suspend`, `_abort`-dup, sentinel `0x100000001`).
- Anti-tamper struct (used during checks) @ `0x1478C00`.
- Encrypted blob @ `0x14774D0` (≈116 B, AES-shaped). XOR-shaped blob @ `0x14773C0..0x14774D0` (272 B). Slot descriptors @ `0x1477640` / `0x14776E0` / `0x14779F0` / `0x1477860` — VM addresses these blobs as **per-slot keyed strings**, decrypted byte-by-byte inside the VM.
- Candidate key (loaded by VM handler `sub_9FA460`) @ `0x12D04D0` = `11 34 22 2A 1B 33 5A 7B` (8 B, repeated 4× as a SIMD-friendly literal pool).
- libcurl + Apple Security.framework + zlib statically linked → most `__cstring` strings are plaintext libcurl HTTP/FTP/NTLM/X.509 boilerplate.

## ★ Decoded blacklists (via Chomper iOS emulation)

Full [Chomper](https://github.com/sledgeh4w/chomper)-based emulation of `__mod_init` (real iOS 14.4 libc + libc++ + dyld loaded from rootfs) recovers the **entire plaintext blacklist** built dynamically inside the VM:

- **8 JB file paths** — Dopamine markers (`/var/jb/.installed_dopamine`, `/usr/lib/systemhook.dylib`), Frida server, classic Cydia, plus generic system-path probes;
- **24 tweak/hook substring needles** — substrate, frida, ellekit, sslkillswitch, electra, libhooker, shadow, abypass, appsyncunified-frontboard, …;
- **7 env-var probes** — `DYLD_INSERT_LIBRARIES`, `{no,https,all}_proxy` (both cases) — proxy/MitM detection;
- **Mach probes** ptrace via `sysctl(KERN_PROC_PID)` + debugger via `task_info(TASK_DYLD_INFO)`;
- **8 parallel dyld-image walks** — the binary scans the loaded-image list multiple times per init.

Full list with annotations: [`data/decoded/blacklist.md`](./data/decoded/blacklist.md). Raw JSON: [`data/decoded/strings_chomper.json`](./data/decoded/strings_chomper.json). Emulator: [`tools/emu/chomper_run.py`](./tools/emu/chomper_run.py).
Hand-rolled prior emulator (smaller capture, no rootfs needed): [`tools/emu/run.py`](./tools/emu/run.py).

## Known open questions

1. **Per-opcode semantic mapping**: only ~5 of 9 039 handlers manually decoded. Building a full opcode dictionary needs symbolic execution / clustering — see [`docs/vm/architecture.md`](./docs/vm/architecture.md) §8.
2. **Telemetry JSON fields `a/b/c/f/g/h/i`**: template found in `__cstring`. Field semantics partially uncovered by emulator (the `i` field gets the random UUID `dummyBlock000000` placeholder). Full semantics require deeper SDK-API tracing.
3. **Late-stage detects** (signal handlers, dlopen probes, code-integrity SHA-256, thread enumeration) — these don't fire in `__mod_init` alone, only when the host app calls into SDK entry points.

## License & disclaimer

Defensive RE for security research / interoperability. No code from the target is republished — only analysis notes, addresses and small binary slices for documentation. The original binary is **not** redistributed in this repo.
