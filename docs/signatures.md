# Signatures — finding everything in a new build

Field guide for relocating each finding when the binary is recompiled / re-obfuscated.

Three tiers of stability:

- **★ Tier-1 (protector-vendor-stable)** — same obfuscator pipeline ("OetkEncryption / AWSP*") always emits these patterns regardless of customer build.
- **○ Tier-2 (feature-set-stable)** — the AT subsystem's logical structure: same blacklists, same libc fn order in the resolver, same Mach-O segment names.
- **• Tier-3 (this-build-specific)** — exact constants from this particular `bqmhouj` build; useful for clustering identical re-uploads.

> One-shot scanner: [`tools/sigs/scan.py`](../tools/sigs/scan.py) — point it at a Mach-O dylib and it prints the address of every finding it can locate.
> YARA rules: [`tools/sigs/bqmhouj.yar`](../tools/sigs/bqmhouj.yar).

---

## 1 · LC_ID_DYLIB build path  ★ Tier-1

The Mach-O `LC_ID_DYLIB` load command carries the original build path. The same obfuscator pipeline always leaves this signature.

```
/mnt/OetkEncryption/<job-id>/AWSP<NNNNNNNN>/enc/temp/obfuscation/post/<module>
```

YARA-friendly regex anchor:

```
/mnt/OetkEncryption/[0-9]+/AWSP[0-9]+/enc/temp/obfuscation/post/
```

**Why stable**: the obfuscator's build environment is `/mnt/OetkEncryption/...` and emits unconditionally. Every binary produced by this pipeline contains this exact prefix.

---

## 2 · VM dispatch tail  ★ Tier-1

The 9 039 native VM handlers each end with the same 9–10-instruction dispatch tail. The dispatch-table-stride decoy uses the constant `0x11A60` encoded as `MOVZ #0x1A60 + MOVK #1, LSL #16`. Then `LDR X1, [base, X9, LSL #3]; BR X1`.

**Tight bytes** (this build, masked for ADRP page bits):

```
52 83 4C 0A   72 A0 00 2A   9B 0A 7D 0A
?? ?? ?? ??   ?? ?? ?? ??   8B 0A 01 08
F8 69 79 01   ... stack restore ...   D6 1F 00 20
```

Decoded:

```asm
MOVZ W10, #0x1A60
MOVK W10, #1, LSL #16          ;  W10 = 0x11A60 (dispatch-stride decoy)
MUL  X10, X8, X10              ;  X10 = 0 (X8 always 0 at runtime)
ADRP X8,  off_dispatch_table_PAGE
ADD  X8,  X8, dispatch_table_PAGEOFF
ADD  X8,  X8, X10              ;  +0
LDR  X1,  [X8, X9, LSL #3]     ;  X1 = dispatch_table[opcode]
LDP  X29, X30, [SP, ...]       ;  (or similar frame restore)
ADD  SP,  SP, #frame_size
BR   X1                        ;  tail-call into next handler
```

**Loose pattern (wildcards allow any registers)**:

```
?? ?? ?? 52   ?? ?? ?? 72   ?? ?? ?? 9B   ?? ?? ?? 90   ?? ?? ?? 91   ?? ?? ?? 8B   ?? ?? ?? F8   ...   ?? ?? ?? D6
```

with the constraint that the final word's lower bits == `0xD61F0020` (BR X1).

Each match identifies one VM handler; counting matches gives the table size.

---

## 3 · VM bootstrap & dispatch table  ★ Tier-1

### 3.1 `posix_memalign(0x80, 0x46FB0)` call

The VM bootstrap allocates an aligned 290 800-byte ctx. Even if the bytecode size changes, the **0x80-byte alignment + posix_memalign** combo is unique to this protector.

```
MOV W9, #0x80        ; align
...
MOV W9, #0x46FB0     ; size (may differ per build)
...
BLR Xn               ; X8 = &_posix_memalign + addend, unscrambled via ADD X9, X9, X10
```

**Tight signature** (this build's size 0x46FB0):

```
?? ?? 80 52     ; MOVZ W9, #0x80   (alignment)
...
6? ?? 86 52     ; MOVZ W9, #0x6FB0 (size lower 16 bits)
?? ?? a0 72     ; MOVK W9, #0x4 LSL #16
```

### 3.2 Dispatch table boundary scan

Once a single handler's dispatch-tail is found, the `ADRP X8 + ADD X8, X8, #imm12` gives the dispatch-table base. Then walk forward, reading u64 pointers; every entry should point inside the `__text` segment. Stop when an entry falls outside `__text`. That delimits the dispatch table → entry count.

In `bqmhouj` v1.10.3 this counts to **9 039 entries**.

---

## 4 · VM bytecode tape start  ★ Tier-1

The IP-init handler (`sub_5440` in this build) writes the **address of `__data` segment start** into the VM IP slot:

```asm
ADRP X8, __data_PAGE
ADD  X8, X8, __data_PAGEOFF
STR  X8, [Xctx, #0x1B8]        ; ctx + 440 = VM IP
```

**Find via**: any handler that does `STR Xt, [Xn, #0x1B8]` (encoding `?? ?? 00 F9 & 0xFFFFFC00 == 0xF900DC00 with imm12=0x37`) where the value being stored is `__data_start` (not derived from `ctx+0x1B8` itself).

In `bqmhouj` v1.10.3:
- `__data` starts at `0x12E8D78`.
- IP-init: `sub_5440` writes `&dword_12E8D78` into the IP slot.
- Bytecode tape: `0x12E8D78..0x14773C0`, size `0x18E648` (1 631 816 B).

The first u32 of the tape is the entry-point opcode (`0x1A16` = 6678 in this build, dispatch_table[6678] = `sub_CF50D0`).

---

## 5 · Indirection / cancel base  ★ Tier-1

Every handler references `dword_12E8D78` (the `__data` base) via offsets `qword_XXXXX - 0x12E8D78`. The cancel-load idiom is the unique tell:

```asm
MOV  W10, #(qword_XXXX - 0x12E8D78)
LDR  X10, [X9, X10]                      ;  X9 = &dword_12E8D78
SUBS X11, X11, X10
ADD  X11, X11, X10                        ;  X11 unchanged
```

**Byte pattern** (low 32 bits of the cancel-load pair):

```
?? ?? 6A F8     ; LDR Xn, [Xbase, Xn]    where Xbase is dword_12E8D78
?? ?? 0A EB     ; SUBS Xs, Xs, Xn
?? ?? 0A 8B     ; ADD  Xs, Xs, Xn        — restores Xs
```

The pair `SUBS/ADD` with the same Xn between them is the **smoking gun** of this protector's anti-static-analysis. A loose YARA rule with hex jump can find it.

---

## 6 · MBA constants  ○ Tier-2

Magic constants reused across handlers (chosen by the obfuscator's MBA generator). Searching for any of these in `__text` is a strong indicator of this protector family:

```
0x894DD485A2BDBA5    used in: ADD/SUB-via-MBA helper
0x894DD485A2BDBA6    derived (   ″   + 1)
0x894DD485A2BDBA7    derived (   ″   + 2)
0xF76B22B7A5D42459   complement-helper
0xA9FE7949F858063D   IP-delta encoding constant A
0x560186B607A7F9C3   IP-delta encoding constant B
```

YARA hex strings (little-endian as stored in `MOV (immediate)` runs of 4 × MOVZ/MOVK):

```
$mba1 = { A5 DB BD A2 85 D4 4D 08 }   /* 0x894DD485A2BDBA5 */
$mba2 = { 3D 06 58 F8 49 79 FE A9 }   /* 0xA9FE7949F858063D */
$mba3 = { C3 F9 A7 07 B6 86 01 56 }   /* 0x560186B607A7F9C3 */
```

> Note: these constants may rotate per-build. Treat as a probabilistic indicator, not a certainty.

---

## 7 · Anti-tamper resolver fn-ptr table  ○ Tier-2

A 19-slot table of libc/Mach/dyld function pointers in a **fixed order**. The order is hard-coded by the obfuscator's AT generator and stays stable across builds:

```
0: _getpid
1: _sysctl
2: _memset
3: _dlopen
4: _dlsym
5: _dlclose
6: _task_info
7: _fopen
8: _fclose
9: _memcpy
10: _stat
11: _access
12: _abort
13: _exit
14: _task_threads
15: _thread_resume
16: _thread_suspend
17: _abort  (duplicate of slot 12 — used by a different VM opcode-instance)
18: sentinel value 0x100000001
```

(`_mach_task_self_` is bound separately at `0x1477668` in a different small table.)

**Locator** (programmatic — bytes won't match because addresses change):

1. Resolve all dyld_info binds.
2. Find any 8-byte-aligned location in `__data` where 19 consecutive 8-byte words point (after addend-unscramble) to these imports in this exact order.

`tools/sigs/scan.py` implements this scan.

Direct location in `bqmhouj` v1.10.3: `0x1477438`.

---

## 8 · AT secondary context  ○ Tier-2

The "boot context" struct (88 B). Built from a mix of imports + native helpers + CF constants.

Recognition layout (offsets from struct start):

```
+0x00  native_helper_ptr           (sub_124B9DC family — wraps sub_45B0 with `size=8` arg)
+0x08  &_task_info
+0x10  &_abort
+0x18  &_access
+0x20  &_dlopen
+0x28  &_dlsym
+0x30  &_dlclose
+0x38  &_getpid
+0x40  &_sysctl
+0x48  &native_string_append_helper
+0x50  NULL
+0x58  &___CFConstantStringClassReference
+0x60  uint64_t  (small constant — 0x7C8 in v1.10.3 — likely "version")
+0x68  cstring_ptr  (small encoded blob in __cstring)
+0x70  uint64_t  (8 — possibly key length)
+0x78  &InitFunc_0
+0x80  &InitFunc_1
```

Locator: any 88-byte region in `__data` whose 2nd through 9th qwords resolve to the 8-import subset above.

`bqmhouj` v1.10.3: `0x1478C00`.

---

## 9 · Jailbreak/file-path blacklist  ○ Tier-2

The 8 probe paths are **built dynamically by VM ops at runtime** — they're NOT present as plaintext strings in the binary. So byte-string search for `/var/jb/` etc. **will not work**.

To find the paths after a re-build, hook `_access` during emulation (`tools/emu/chomper_run.py`). The full set (for this build) is:

```
/tmp
/usr/libexec
/Applications
/Library/Wallpaper
/var/jb/.installed_dopamine
/usr/sbin/frida-server
/var/jb/Library/LaunchDaemons/re.frida.server.plist
/usr/lib/systemhook.dylib
```

Same goes for the 24 tweak needles passed to `_strcasestr`:

```
sslkillswitch, tweakinject, cydia, cynject, customwidgeticons,
preferenceloader, rocketbootstrap, weeloader, libhooker, abypass,
flyjb, substitute, cephei, electra, appsyncunified-frontboard, shadow,
frida, libcycript, zzzzliberty, libsparkapplist, substrate, unsub.dylib,
ellekit, systemhook
```

And the 7 env vars probed via `_getenv` / `_strstr`:

```
DYLD_INSERT_LIBRARIES,
no_proxy, NO_PROXY, https_proxy, HTTPS_PROXY, all_proxy, ALL_PROXY
```

The expected length-set provides a probabilistic signature on `std::string::__init` call sites — when emulating, look for `std::string::__init(this, ptr, n)` calls with `n ∈ {4, 12, 13, 18, 27, 22, 51, 25}` (the 8 path lengths) in close succession.

---

## 10 · Mach-O self-inspection strings  ○ Tier-2

These 3 Apple-defined segment names appear in `__cstring` because the integrity-check loop iterates Mach-O segments by name:

```
__LINKEDIT     (at offset +0x0..+0xB)
__DATA         (   "       +0xC..+0x14)
__PAGEZERO     (   "       +0x15..+0x21)
__PAGEZERO     (duplicate one)
```

YARA:

```yara
strings:
    $segs = "__LINKEDIT\x00__DATA\x00__PAGEZERO\x00"
```

If those 3 segment names appear together at contiguous offsets, the binary is self-inspecting.

---

## 11 · Telemetry JSON template  ○ Tier-2

The JSON payload schema lives plaintext in `__cstring`. The exact field set tells you the SDK family.

```
"{"a":" "."b":" "."c":" "."g":" "."h":" "."i":"     (consecutive)
",\"f\":\""                                         (separate — only used when something is set)
```

YARA:

```yara
strings:
    $tmpl = /\{\"a\":\".+\",\"b\":\"/   // looks for the template prefix
```

Direct address in `bqmhouj` v1.10.3: `0x12CE534..0x12CE56D`.

---

## 12 · Build constants  • Tier-3

| Address | Bytes | Meaning |
|---|---|---|
| `0x12D04D0` | `11 34 22 2A 1B 33 5A 7B` × 4 | 8-byte SIMD literal pool (referenced by `sub_9FA460`; loaded into VM scratch — not actually used as crypto key) |
| `0x1477400` | `06 04 06 13 02 06 65 05 10 1C 1F 03 73` | 13-byte mini-header at start of AT resolver region (twice with 7-byte overlap) |
| `0x1477438` | (sequence of fn-ptrs) | AT resolver table base |
| `0x1478C00` | (struct) | AT boot context |
| `0x12D48B0` | (qword pointers) | VM dispatch table base |
| `0x12E8D78` | (mix u32+u64) | VM bytecode tape start |
| `__mod_init_func[0]` = `0x124B9C0` | (no signature) | InitFunc_0 → bootstrap |

YARA hex:

```yara
strings:
    $key8 = { 11 34 22 2A 1B 33 5A 7B 11 34 22 2A 1B 33 5A 7B
              11 34 22 2A 1B 33 5A 7B 11 34 22 2A 1B 33 5A 7B }
    $miniheader = { 06 04 06 13 02 06 65 05 10 1C 1F 03 73 }
```

Both will likely change per build — these are the **per-build randomly-chosen constants** the obfuscator emits.

---

## 13 · Sub-VM init handlers  • Tier-3

| Handler | Role | Address (v1.10.3) |
|---|---|---|
| `sub_4000` | Bootstrap (calls posix_memalign) | `0x4000` |
| `sub_44BC` | First dispatched handler | `0x44BC` |
| `sub_5440` | IP-init: writes &__data to ctx+0x1B8 | `0x5440` |
| `sub_2EE434` | MOV-immediate-style VM handler | `0x2EE434` |
| `sub_5FBC` | Conditional-branch-style VM handler | `0x5FBC` |
| `sub_CF50D0` | First VM opcode handler (entry-point opcode 6678) | `0xCF50D0` |
| `sub_9FA460` | "Load 8-byte key" handler | `0x9FA460` |
| `sub_2578E0` | "Load key duplicate" handler | `0x2578E0` |
| `sub_70ABC` | "Load slot-table base" | `0x70ABC` |
| `sub_762004` | "Load blob A slot ptr" | `0x762004` |
| `sub_A3F418` | "Load resolver region slot ptr" | `0xA3F418` |
| `sub_D63680` | "Load blob B slot ptr" | `0xD63680` |
| `InitFunc_0` (`sub_124B9C0`) | `__mod_init_func[0]` — calls `sub_4000(0,0)` | `0x124B9C0` |
| `InitFunc_1` (`sub_1261138`) | `__mod_init_func[1]` — registers `~std::mutex` via `__cxa_atexit` | `0x1261138` |

Addresses will all change per-build. Use these as starting points after running `scan.py` to relocate by structure.

---

## 14 · Imports used by AT  ○ Tier-2

This **exact set** of imports is the strongest fingerprint of the AT subsystem (even though their addresses change). Presence of all of these together = this AT family:

```
_sysctl              (ptrace check)
_task_info           (debugger check)
_task_threads        (thread enum)
_thread_resume, _thread_suspend
_mach_task_self_     (mach port)
_getpid, _getppid    (process introspect)
_signal              (signal trap)
_isatty              (terminal detect)
_mprotect            (self-mod / decrypt-then-RX)
_dlopen, _dlsym, _dlclose
_dladdr              (image-of-pointer)
__dyld_image_count, __dyld_get_image_name, __dyld_get_image_header
_stat, _access, _fopen, _open
_CCCrypt, _CC_SHA256, _CC_MD5_*, _CC_MD4_*    (NTLM + integrity)
_arc4random
_environ, _getenv    (env-var detect)
___stack_chk_guard, ___stack_chk_fail
___assert_rtn, _abort, _exit  (kill paths)
posix_memalign       (VM ctx alloc)
```

If all 30+ of those imports are present in a Mach-O dylib, it's overwhelmingly likely this same protector.

---

## How to use this doc

1. **First time analysing a new build**: run `tools/sigs/scan.py /path/to/new.dylib` — it tries every signature here and reports addresses.
2. **YARA-rule integration**: copy `tools/sigs/bqmhouj.yar` into your YARA ruleset. The rules are written to match across builds (Tier-1 + Tier-2) and to fingerprint this specific build (Tier-3).
3. **IDA Pro integration**: `scan.py --format=idc` emits an `.idc` script that can be loaded to apply names + comments to a fresh IDB.
