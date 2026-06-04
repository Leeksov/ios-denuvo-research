# Binary layout — segments, sections, key tables

## Mach-O header

```
magic       : MH_MAGIC_64 (0xFEEDFACF)
cputype     : ARM64
filetype    : MH_DYLIB
ncmds       : (many — Load Commands occupy 0..0x4000)
sizeofcmds  : 0x4000 (16 KB header)
LC_ID_DYLIB : /mnt/OetkEncryption/712532/AWSP00000034/enc/temp/obfuscation/post/bqmhouj
flags       : DYLD_BIND_AT_LOAD, ...
```

## Segments / sections

| Segment | Section | Start | End | Size | Perm | Role |
|---|---|---|---|---|---|---|
| `__TEXT` | header     | `0x0000000` | `0x0004000` | 0x4000   | rx | Mach-O LC table |
| `__TEXT` | `__text`           | `0x0004000` | `0x12C0E4C` | **0x12BCE4C (19.6 MB)** | rx | All 9039 VM handlers + bootstrap + libcurl + native helpers |
| `__TEXT` | `__stubs`          | `0x12C0E4C` | `0x12C1830` | 0x09E4   | rx | PLT stubs |
| `__TEXT` | `__stub_helper`    | `0x12C1830` | `0x12C222C` | 0x09FC   | rx | PLT helper |
| `__TEXT` | `__cstring`        | `0x12C222C` | `0x12CE588` | 0xC35C   | rx | Plaintext C strings (libcurl, segment names, JSON template, alphabets) |
| `__TEXT` | `__const`          | `0x12CE588` | `0x12D03E0` | 0x1E58   | rx | Read-only constants (alphabets, OIDs, HTTP method strings) |
| `__TEXT` | `__literal16`      | `0x12D03E0` | `0x12D0420` | 0x0040   | rx | 16-byte literals |
| `__TEXT` | `__literal8`       | `0x12D0420` | `0x12D04F0` | 0x00D0   | rx | 8-byte literals — **includes the candidate AES-key `1134222A1B335A7B` @ `0x12D04D0`** |
| `__TEXT` | `__unwind_info`    | `0x12D04F0` | `0x12D4000` | 0x3B10   | rx | DWARF unwind info |
| `__DATA` | `__got`            | `0x12D4000` | `0x12D40E0` | 0x00E0   | rw | Global Offset Table (28 entries) |
| `__DATA` | `__la_symbol_ptr`  | `0x12D40E0` | `0x12D4778` | 0x0698   | rw | Lazy symbol pointers (210 entries) |
| `__DATA` | `__const`          | `0x12D4778` | `0x12E8D78` | **0x14600 (82 KB)** | rw | **VM dispatch table + entry-points + string metadata tables** |
| `__DATA` | `__data`           | `0x12E8D78` | `0x1478C58` | **0x18FEE0 (1.5 MB)** | rw | **VM "globals" / cancel-load decoy table + AT resolver + encrypted blobs** |
| `__DATA` | `__cfstring`       | `0x1478C58` | `0x1478C78` | 0x0020   | rw | 1 CFString descriptor |
| `__DATA` | `__mod_init_func`  | `0x1478C78` | `0x1478C88` | 0x0010   | rw | 2 init functions — `InitFunc_0` (`sub_4000` wrapper), `InitFunc_1` (atexit) |
| `__DATA` | `__bss`            | `0x1478C88` | `0x1478DE0` | 0x0158   | rw | Zero-initialised |
| `__DATA` | `__common`         | `0x1478DE0` | `0x147ADD8` | 0x1FF8   | rw | Common-symbol BSS |
| UNDEF    |                    | `0x147ADE0` | `0x147B590` | 0x07B0   | -- | Undef symbol table |

Image size: `0x147B590` ≈ 21 MB mapped.

## Key data structures inside `__DATA, __const` (RW)

```
0x12D4778..0x12D47C0   9 bootstrap-handler pointers (off_12D4778..off_12D47B8)
0x12D47C0..0x12D48B0   30 entry-point pointers (pre-table; first 13 are __text, rest are 0x735XXX)
0x12D48B0..0x12E6328   ★ VM dispatch table (9039 × 8 B)
0x12E6328..0x12E8D78   String-list metadata (length+ptr pairs to __cstring strings)
```

## Key data structures inside `__DATA, __data`

```
0x12E8D78..(end)       VM globals / cancel-load decoy table (1.5 MB, dword/qword-keyed indirection)
0x1477400..0x14774D0   Anti-tamper resolver scaffolding:
                         0x1477400  : 13-byte mini-header (repeated twice for shifted reads)
                         0x1477438  : 19-slot libc/Mach fn-ptr table (★ at_resolver)
                         0x14774C8  : 2-byte flag {01, 01}
0x14773C0..0x14774D0   Encrypted blob A (272 B, XOR-shaped, byte range 0x00–0x70)
0x14774D0..0x1477544   Encrypted blob B (116 B, AES-shaped, high entropy)
0x1477580..0x1478C00   ~720 pointer entries (★ string-list duplicated pointer table)
0x1478C00..0x1478C58   ★ AT secondary context (88 B, written by VM handler sub_2EE434)
0x1478C58..0x1478C78   1 CFString descriptor
0x1478C78..0x1478C88   ★ __mod_init_func (2 entries)
```

## Imports (libc/dyld/Mach surface relevant to AT)

```
_sysctl, _task_info, _task_threads, _thread_resume, _thread_suspend,
_mach_task_self_, _getpid, _getppid, _signal, _isatty, _exit, _abort,
_mprotect, _dlopen, _dlsym, _dlclose, _dladdr,
_dyld_image_count, _dyld_get_image_name, _dyld_get_image_header,
_stat, _access, _fopen, _fclose, _open, _read, _write,
_CC_MD5_*, _CC_SHA256_*, _CC_SHA256, _CCCrypt,
_arc4random, _gettimeofday, _clock_gettime, _time, _gmtime_r, _strftime
```

## Imports (CoreFoundation / Security.framework)

```
CFArray*, CFDictionary*, CFString*, CFRetain/CFRelease, CFGetTypeID, CFCopyDescription,
SSL*, SecCertificate*, SecKey*, SecTrust*, SecIdentity*, SecItem*, SecPolicy*, SecPKCS12Import,
kCFAllocatorDefault, kCFType*, kSec*
```

## Imports (zlib / C++)

```
_inflateInit2_, _inflate, _inflateEnd, _inflateInit_, _zlibVersion
std::mutex::lock/unlock/~mutex, std::basic_string::*, std::random_device::*, std::to_string,
new/delete, new[]/delete[]
```

The presence of `_inflate*` strongly suggests **VM bytecode is zlib-decompressed at startup** from one of the `__data` regions (most likely the indirection table contains compressed bytecode interleaved with cancel-decoys).
