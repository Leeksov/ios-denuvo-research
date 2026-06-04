# AT resolver table — bytes & layout

The "anti-tamper resolver" is the central indirection point through which every detect-related libc/Mach/dyld call is dispatched. It lives in `__data` and is loaded into the VM register file by handler `sub_2EE434` at the start of every AT check.

## Bytes at `0x1477400`

```
01477400  06 04 06 13 02 06 65 05 10 1c 1f 03 73 06 04 06   ......e.....s...   ← 13-byte mini-header (×2 overlapping)
01477410  13 02 06 65 05 10 1c 1f 03 73 0c 00 1b 05 15 15   ...e.....s......
01477420  1e 1c 0c 01 1d 07 54 00 00 00 00 00 00 00 00 00   ......T.........
01477430  00 00 00 00 00 00 00 00 90 b1 47 01 00 00 00 00   ──────── pad ──── _getpid
01477440  98 b1 47 01 00 00 00 00 a0 b1 47 01 00 00 00 00   _sysctl    _memset
01477450  a8 b1 47 01 00 00 00 00 b0 b1 47 01 00 00 00 00   _dlopen    _dlsym
01477460  b8 b1 47 01 00 00 00 00 c0 b1 47 01 00 00 00 00   _dlclose   _task_info
01477470  c8 b1 47 01 00 00 00 00 d0 b1 47 01 00 00 00 00   _fopen     _fclose
01477480  d8 b1 47 01 00 00 00 00 e0 b1 47 01 00 00 00 00   _memcpy    _stat
01477490  e8 b1 47 01 00 00 00 00 88 b1 47 01 00 00 00 00   _access    _abort
014774a0  f0 b1 47 01 00 00 00 00 f8 b1 47 01 00 00 00 00   _exit      _task_threads
014774b0  00 b2 47 01 00 00 00 00 08 b2 47 01 00 00 00 00   _thread_resume / _thread_suspend
014774c0  88 b1 47 01 00 00 00 00 01 00 00 00 01 00 00 00   _abort     flags={1,1}
014774d0  4f d6 2c db c7 ca 3f 58 3a 9f 1d 75 c6 15 bf db   ── encrypted blob B begins ──
```

### Layout (annotated)

```c
struct AT_Resolver {
    uint8_t  header_pat[26];      // 0x1477400..0x147741A: 13-byte pattern repeated overlapping
    uint8_t  trailer_pat[13];     // 0x147741A..0x1477427: a second variation ending in 0x54
    uint8_t  zero_pad[17];        // 0x1477427..0x1477438: zero padding
    void *   primitives[19];      // 0x1477438..0x14774D0: 19 fn-ptrs (see below)
    uint32_t flags[2];            // 0x14774D0..0x14774C8: {1, 1}    -- actually flags live at 0x14774C8
    uint8_t  enc_blob_B[116];     // 0x14774D0..0x1477544: encrypted (AES-shaped)
    uint8_t  enc_trailer[4];      // 0x1477544..0x1477548: {a7, ab, aa, 32} — IV/length/CRC?
    uint8_t  zero[0x38];          // 0x1477548..0x1477580: padding
    void *   string_list[~720];   // 0x1477580..0x1478C00: duplicated pointer entries
};
```

### Header pattern decoded

`06 04 06 13 02 06 65 05 10 1c 1f 03 73 0c 00 1b 05 15 15 1e 1c 0c 01 1d 07 54` is consistent with **two interleaved sequences** — at offset 0 you read the first 13 bytes, at offset 7 you read the second 13 bytes, sharing 6 bytes. If each byte is an index/length for a small string-table:
- `0x06 0x04 0x06 0x13 0x02 0x06 0x65 0x05 0x10 0x1c 0x1f 0x03 0x73` ⇒ lengths 6, 4, 6, 19, 2, 6, 101, 5, 16, 28, 31, 3, 115 → sum 332 → suspiciously close to 272 (Blob A) + ~60. Not a perfect match but the right order of magnitude.

Alternative: it's a **diff-encoded sequence** where successive bytes are deltas. Unconfirmed.

## Bytes at `0x1478C00` — AT secondary context (88 B)

```
01478c00  dc b9 24 01 00 00 00 00     → 0x0124B9DC (native helper sub_124B9DC, "thunk to sub_45B0(*,8,a1,a2)")
01478c08  c0 b1 47 01 00 00 00 00     → _task_info import
01478c10  88 b1 47 01 00 00 00 00     → _abort
01478c18  e8 b1 47 01 00 00 00 00     → _access
01478c20  a8 b1 47 01 00 00 00 00     → _dlopen
01478c28  b0 b1 47 01 00 00 00 00     → _dlsym
01478c30  b8 b1 47 01 00 00 00 00     → _dlclose
01478c38  90 b1 47 01 00 00 00 00     → _getpid
01478c40  98 b1 47 01 00 00 00 00     → _sysctl
01478c48  d0 1b 25 01 00 00 00 00     → 0x01251BD0 (native helper sub_1251BD0, "thunk to std::string::append")
01478c50  00 00 00 00 00 00 00 00     → NULL
01478c58  08 ae 47 01 00 00 00 00     → ___CFConstantStringClassReference
01478c60  c8 07 00 00 00 00 00 00     → 0x7C8       — small numeric constant
01478c68  72 dd 2c 01 00 00 00 00     → 0x012CDD72  — pointer to cstring (currently shown as random — likely encoded)
01478c70  08 00 00 00 00 00 00 00     → 8
01478c78  c0 b9 24 01 00 00 00 00     → InitFunc_0 (sub_124B9C0)
01478c80  38 11 26 01 00 00 00 00     → InitFunc_1 (sub_1261138)
01478c88  …                                    → __bss begins
```

### Interpretation

This is a "boot context" for the VM — it gives early AT handlers access to **everything they need without going through the resolver table**:

```c
struct VM_BootContext {
    void *helper_size_copy;   // sub_124B9DC: copies a 64-bit value (used as a sentinel pass-through)
    void *fn_task_info;
    void *fn_abort;
    void *fn_access;
    void *fn_dlopen;
    void *fn_dlsym;
    void *fn_dlclose;
    void *fn_getpid;
    void *fn_sysctl;
    void *helper_append;      // sub_1251BD0: std::string::append wrapper
    void *unused_zero;
    void *cf_const_string_class;
    uint64_t k7C8;            // probably "string length" or "version code"
    void *enc_blob_pointer;   // 0x012CDD72 — points into __cstring at offset 0xCDD72 (TBD what's there)
    uint64_t k8;              // 8 — size of a key?
    void *init_func_0;        // re-entry into the VM
    void *init_func_1;        // atexit hook
};
```

The `enc_blob_pointer` at offset +0x68 (`0x12CDD72`) points into a **gap inside `__cstring`** — let's pull that.

## Confirming the resolver's role

The xref to `0x1477438` ("the canonical resolver entry") fans out to many VM handlers — see `data/dumps/resolver_table_xrefs.txt` (to be generated).

Any VM handler that performs an external call follows the pattern:
```
LDR  X9, [Xctx, #SLOT_OFFSET]   ; load fn-ptr from at_resolver
... build args ...
BLR  X9                          ; invoke
```
Where `SLOT_OFFSET` is computed from `(0x1477438 + N*8) - 0x12E8D78`, i.e. the offset of slot N relative to the indirection base.
