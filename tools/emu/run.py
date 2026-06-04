#!/usr/bin/env python3
"""
Unicorn-based emulator for bqmhouj.dylib.

Goal: run the VM bootstrap (`sub_4000`) far enough to exercise the
anti-tamper string-decryption path, capturing every plaintext path/dylib
name that gets passed to stat/access/fopen/dlopen/dyld_get_image_name.

Strategy
---------
1. Load Mach-O segments into a flat Unicorn memory map (binary is "page-zero+"
   so vmaddr 0..0x147B590 is mapped directly with file contents).
2. Allocate:
   - 16 MB stack at HIGH addresses;
   - 64 MB heap at HIGHER addresses (returned by `posix_memalign`, `malloc`, `calloc`);
   - 256 B per imported symbol → "stub area" containing a single `RET` (0xD65F03C0)
     plus an attached Python hook that intercepts the call.
3. Re-bind every LC_DYLD_INFO_ONLY bind entry to point its GOT slot at the
   appropriate stub address.
4. Install a UC_HOOK_CODE callback that fires on `BL`/`BLR` into a stub —
   the callback impersonates the libc routine (sysctl returns clean, dlopen
   returns NULL, stat/access return -1, dyld_image_count returns 1, etc.).
5. Hook every call into the resolver-table-dispatch path (`BLR` after
   `LDR Xn, [Xbase, #0x1477438+...]`) to capture arguments — these are the
   real "what string was checked" events we want.

Output → `data/decoded/strings.json` + `data/decoded/trace.log`.
"""
import os, sys, struct, json, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

from macho import MachO
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError
from unicorn.unicorn_const import (
    UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_INVALID,
    UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_PROT_ALL,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
    UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X16,
    UC_ARM64_REG_TPIDRRO_EL0,
)

BINARY        = os.path.join(ROOT, 'bqmhouj')
OUT_TRACE_LOG = os.path.join(ROOT, 'data', 'decoded', 'trace.log')
OUT_STRINGS   = os.path.join(ROOT, 'data', 'decoded', 'strings.json')
os.makedirs(os.path.dirname(OUT_TRACE_LOG), exist_ok=True)

# ───────────── address layout ─────────────
PAGE          = 0x1000
ALIGN         = lambda v, a=PAGE: (v + a - 1) & ~(a - 1)
STACK_TOP     = 0x800000000           # 32 GB mark
STACK_SIZE    = 16 * 1024 * 1024      # 16 MB
HEAP_BASE     = 0x900000000           # 36 GB mark
HEAP_SIZE     = 64 * 1024 * 1024      # 64 MB
STUB_BASE     = 0xA00000000           # 40 GB mark — one stub per import
STUB_STRIDE   = 0x40

# ───────────── arm64 helper ─────────────
RET = struct.pack('<I', 0xD65F03C0)   # `ret`
NOP = struct.pack('<I', 0xD503201F)

# ───────────── globals (per-run state) ─────────────
heap_brk = HEAP_BASE
stub_map = {}            # symbol → stub_addr
stub_rev = {}            # stub_addr → symbol
fake_pid = 1234
fake_ppid = 1            # launchd
opened_strings = []
trace = open(OUT_TRACE_LOG, 'w')
instr_count = 0
hard_stop = False

def tlog(msg):
    trace.write(msg + '\n'); trace.flush()

def alloc(size, align=16):
    global heap_brk
    # sanity cap
    if size > 16 * 1024 * 1024:
        size = 16 * 1024 * 1024
    if align > 1:
        heap_brk = (heap_brk + align - 1) & ~(align - 1)
    ret = heap_brk
    heap_brk += size
    if heap_brk - HEAP_BASE > HEAP_SIZE:
        raise RuntimeError(f'heap exhausted at brk={heap_brk:#x}')
    return ret

def read_cstr(uc, addr, max_len=512):
    if addr == 0: return None
    try:
        data = uc.mem_read(addr, max_len)
    except UcError:
        return None
    out = bytearray()
    for b in data:
        if b == 0: break
        out.append(b)
    return bytes(out).decode('latin-1', errors='replace')

def reg_x(uc, n):
    return uc.reg_read(getattr(__import__('unicorn.arm64_const', fromlist=['x']), f'UC_ARM64_REG_X{n}'))

def reg_set_x(uc, n, val):
    uc.reg_write(getattr(__import__('unicorn.arm64_const', fromlist=['x']), f'UC_ARM64_REG_X{n}'), val & 0xFFFFFFFFFFFFFFFF)

# ───────────── per-import stubs ─────────────
def stub_posix_memalign(uc):
    out_ptr_addr = reg_x(uc, 0)
    align        = reg_x(uc, 1)
    size         = reg_x(uc, 2)
    p = alloc(size, max(align, 16))
    uc.mem_write(out_ptr_addr, struct.pack('<Q', p))
    tlog(f'posix_memalign(out={out_ptr_addr:#x}, align={align}, size={size:#x}) -> p={p:#x}')
    reg_set_x(uc, 0, 0)   # success

def stub_malloc(uc):
    size = reg_x(uc, 0)
    p = alloc(size if size else 16)
    reg_set_x(uc, 0, p)
    tlog(f'malloc({size}) -> {p:#x}')

def stub_calloc(uc):
    n = reg_x(uc, 0); sz = reg_x(uc, 1)
    p = alloc(n * sz if n * sz else 16)
    # zero
    uc.mem_write(p, b'\0' * (n * sz))
    reg_set_x(uc, 0, p)

def stub_realloc(uc):
    p_old = reg_x(uc, 0); sz = reg_x(uc, 1)
    p_new = alloc(sz if sz else 16)
    if p_old:
        try:
            data = uc.mem_read(p_old, min(sz, 0x1000))
            uc.mem_write(p_new, bytes(data))
        except: pass
    reg_set_x(uc, 0, p_new)

def stub_free(uc):
    # no-op; we never reclaim
    pass

def stub_memset(uc):
    dst = reg_x(uc, 0); c = reg_x(uc, 1) & 0xFF; n = reg_x(uc, 2)
    uc.mem_write(dst, bytes([c]) * n)
    reg_set_x(uc, 0, dst)

def stub_memcpy(uc):
    dst = reg_x(uc, 0); src = reg_x(uc, 1); n = reg_x(uc, 2)
    if n > 0 and src:
        uc.mem_write(dst, bytes(uc.mem_read(src, n)))
    reg_set_x(uc, 0, dst)

def stub_memcpy_chk(uc):
    # __memcpy_chk(dst, src, n, dstsize)
    dst = reg_x(uc, 0); src = reg_x(uc, 1); n = reg_x(uc, 2)
    if n > 0 and src:
        uc.mem_write(dst, bytes(uc.mem_read(src, n)))
    reg_set_x(uc, 0, dst)

def stub_memmove(uc):
    return stub_memcpy(uc)

def stub_bzero(uc):
    dst = reg_x(uc, 0); n = reg_x(uc, 1)
    uc.mem_write(dst, b'\0' * n)

def stub_strlen(uc):
    p = reg_x(uc, 0)
    s = read_cstr(uc, p, 1<<16)
    reg_set_x(uc, 0, len(s) if s else 0)

def stub_strcpy(uc):
    d = reg_x(uc, 0); s = read_cstr(uc, reg_x(uc, 1), 1<<16) or ''
    uc.mem_write(d, s.encode('latin-1') + b'\0')
    reg_set_x(uc, 0, d)

def stub_strncpy(uc):
    d = reg_x(uc, 0); src = reg_x(uc, 1); n = reg_x(uc, 2)
    s = (read_cstr(uc, src, n) or '')[:n]
    uc.mem_write(d, s.encode('latin-1').ljust(n, b'\0'))
    reg_set_x(uc, 0, d)

def stub_strcmp(uc):
    a = read_cstr(uc, reg_x(uc, 0)) or ''
    b = read_cstr(uc, reg_x(uc, 1)) or ''
    reg_set_x(uc, 0, (a > b) - (a < b))

def stub_strncmp(uc):
    n = reg_x(uc, 2)
    a = (read_cstr(uc, reg_x(uc, 0), n) or '')[:n]
    b = (read_cstr(uc, reg_x(uc, 1), n) or '')[:n]
    reg_set_x(uc, 0, (a > b) - (a < b))

def stub_strchr(uc):
    p = reg_x(uc, 0); c = reg_x(uc, 1) & 0xFF
    s = read_cstr(uc, p)
    if s is None: reg_set_x(uc, 0, 0); return
    i = s.find(chr(c))
    reg_set_x(uc, 0, p + i if i >= 0 else 0)

def stub_strrchr(uc):
    p = reg_x(uc, 0); c = reg_x(uc, 1) & 0xFF
    s = read_cstr(uc, p)
    if s is None: reg_set_x(uc, 0, 0); return
    i = s.rfind(chr(c))
    reg_set_x(uc, 0, p + i if i >= 0 else 0)

def stub_strstr(uc):
    h = read_cstr(uc, reg_x(uc, 0))
    n = read_cstr(uc, reg_x(uc, 1))
    if h is None or n is None or not n: reg_set_x(uc, 0, 0); return
    i = h.find(n)
    reg_set_x(uc, 0, reg_x(uc, 0) + i if i >= 0 else 0)

def stub_strcasestr(uc):
    h_addr = reg_x(uc, 0); n_addr_or_str = reg_x(uc, 1)
    h = read_cstr(uc, h_addr) or ''
    # second arg may be a std::string OR a c-string. Try std::string first.
    n_bytes = b''
    try:
        raw = bytes(uc.mem_read(n_addr_or_str, 24))
        if raw and (raw[0] & 1) == 0 and 0 < (raw[0] >> 1) <= 22:
            n_bytes = raw[1 : 1 + (raw[0] >> 1)]
    except UcError:
        pass
    if not n_bytes:
        n_bytes = (read_cstr(uc, n_addr_or_str) or '').encode('latin-1')
    n = n_bytes.decode('latin-1', errors='replace')
    if not n:
        reg_set_x(uc, 0, 0); return
    # log every needle (these are the blacklist substrings)
    opened_strings.append(('strcasestr', n, h[:64]))
    tlog(f'strcasestr({h!r}, needle={n!r})')
    i = h.lower().find(n.lower())
    reg_set_x(uc, 0, (h_addr + i) if i >= 0 else 0)

def stub_getenv(uc):
    """getenv() — may be passed either c-string or std::string."""
    name = _read_path_any(uc, reg_x(uc, 0))
    opened_strings.append(('getenv', name, None))
    tlog(f'getenv({name!r}) -> NULL')
    reg_set_x(uc, 0, 0)

def stub_strerror_r(uc):
    buf = reg_x(uc, 1); n = reg_x(uc, 2)
    msg = b'Unknown error\0'[:max(1, n-1)] + b'\0'
    if buf: uc.mem_write(buf, msg[:n])
    reg_set_x(uc, 0, 0)

def stub_sysconf(uc): reg_set_x(uc, 0, 4096)

def stub_basename(uc):
    # in-place modification version
    p = reg_x(uc, 0)
    s = read_cstr(uc, p) or ''
    i = s.rfind('/')
    base = s[i+1:] if i >= 0 else s
    # allocate a new buffer (basename's libc semantics vary)
    if p:
        # write base back over p (followed by NUL)
        try:
            uc.mem_write(p, base.encode('latin-1') + b'\0')
        except UcError: pass
    reg_set_x(uc, 0, p)

def stub_memcmp(uc):
    a_addr = reg_x(uc, 0); b_addr = reg_x(uc, 1); n = reg_x(uc, 2)
    if n == 0: reg_set_x(uc, 0, 0); return
    a = bytes(uc.mem_read(a_addr, n))
    b = bytes(uc.mem_read(b_addr, n))
    reg_set_x(uc, 0, 0 if a == b else (1 if a > b else (1 << 64) - 1))

def stub_strdup(uc):
    s = read_cstr(uc, reg_x(uc, 0)) or ''
    p = alloc(len(s) + 1)
    uc.mem_write(p, s.encode('latin-1') + b'\0')
    reg_set_x(uc, 0, p)

# ─── AT / detect stubs ────────────────────
def stub_getpid(uc):  reg_set_x(uc, 0, fake_pid)
def stub_getppid(uc): reg_set_x(uc, 0, fake_ppid)

def stub_sysctl(uc):
    mib    = reg_x(uc, 0); namelen = reg_x(uc, 1)
    oldp   = reg_x(uc, 2); oldlenp = reg_x(uc, 3)
    # read mib
    mib_v = []
    if namelen and mib:
        try:
            data = uc.mem_read(mib, namelen * 4)
            for i in range(namelen):
                mib_v.append(struct.unpack_from('<I', data, i*4)[0])
        except: pass
    tlog(f'sysctl(mib={mib_v}, oldp={oldp:#x}, oldlenp={oldlenp:#x})')
    # KERN_PROC + KERN_PROC_PID: return zero'd kinfo_proc (P_TRACED=0)
    if mib_v[:3] == [1, 14, 1]:    # CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1
        if oldp and oldlenp:
            try:
                ln = struct.unpack('<Q', bytes(uc.mem_read(oldlenp, 8)))[0]
            except: ln = 0
            ln = min(ln, 0x1000)
            uc.mem_write(oldp, b'\0' * ln)
            opened_strings.append(('sysctl', 'KERN_PROC_PID_query', None))
    reg_set_x(uc, 0, 0)

def stub_task_info(uc):
    target = reg_x(uc, 0); flavor = reg_x(uc, 1); info = reg_x(uc, 2); cnt_p = reg_x(uc, 3)
    tlog(f'task_info(target={target:#x}, flavor={flavor}, info={info:#x})')
    # zero out the buffer
    if info and cnt_p:
        try:
            n_words = struct.unpack('<I', bytes(uc.mem_read(cnt_p, 4)))[0]
            uc.mem_write(info, b'\0' * (n_words * 4))
        except: pass
    opened_strings.append(('task_info', f'flavor={flavor}', None))
    reg_set_x(uc, 0, 0)

def stub_task_threads(uc):
    target = reg_x(uc, 0); list_p = reg_x(uc, 1); cnt_p = reg_x(uc, 2)
    # return 1 thread
    fake_thread = alloc(4); uc.mem_write(fake_thread, b'\x01\x00\x00\x00')
    list_arr = alloc(8); uc.mem_write(list_arr, struct.pack('<Q', fake_thread))
    uc.mem_write(list_p, struct.pack('<Q', list_arr))
    uc.mem_write(cnt_p,  struct.pack('<I', 1))
    opened_strings.append(('task_threads', '1 thread', None))
    reg_set_x(uc, 0, 0)

def stub_thread_resume(uc):  reg_set_x(uc, 0, 0)
def stub_thread_suspend(uc): reg_set_x(uc, 0, 0)
def stub_mach_task_self_(uc): reg_set_x(uc, 0, 1)   # any valid mach_port_t

def stub_dlopen(uc):
    path = read_cstr(uc, reg_x(uc, 0))
    flags = reg_x(uc, 1)
    tlog(f'dlopen({path!r}, flags={flags:#x})')
    opened_strings.append(('dlopen', path, None))
    reg_set_x(uc, 0, 0)  # NULL — not loaded

def stub_dlsym(uc):
    h = reg_x(uc, 0); s = read_cstr(uc, reg_x(uc, 1))
    tlog(f'dlsym({h:#x}, {s!r})')
    opened_strings.append(('dlsym', s, None))
    reg_set_x(uc, 0, 0)

def stub_dlclose(uc): reg_set_x(uc, 0, 0)

def stub_dladdr(uc):
    p = reg_x(uc, 0); info_p = reg_x(uc, 1)
    # return 0 (not found) — info struct cleared
    if info_p:
        try: uc.mem_write(info_p, b'\0' * 32)
        except: pass
    reg_set_x(uc, 0, 0)

def stub_dyld_image_count(uc): reg_set_x(uc, 0, 1)   # just ourselves

# Provide a fake image name for index 0
fake_image_name = None
def stub_dyld_get_image_name(uc):
    global fake_image_name
    idx = reg_x(uc, 0)
    if fake_image_name is None:
        # allocate on the heap
        path = b'/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000000/myapp.app/Frameworks/bqmhouj.framework/bqmhouj\0'
        fake_image_name = alloc(len(path))
        uc.mem_write(fake_image_name, path)
    reg_set_x(uc, 0, fake_image_name)

def stub_dyld_get_image_vmaddr_slide(uc): reg_set_x(uc, 0, 0)

# Provide a fake mach_header for image 0
fake_image_header = None
def stub_dyld_get_image_header(uc):
    global fake_image_header
    if fake_image_header is None:
        # 32-byte minimal mach_header_64
        hdr = struct.pack('<IiiIIII', 0xFEEDFACF, 0x100000C, 0, 6, 0, 0, 0)
        fake_image_header = alloc(32)
        uc.mem_write(fake_image_header, hdr.ljust(32, b'\0'))
    reg_set_x(uc, 0, fake_image_header)

def _read_path_any(uc, addr):
    """Read a path from either a (char*) or a std::string object at addr.

    libc++ SSO: byte0 = (len << 1) with len ≤ 22 means it's a std::string —
    in that case byte0 is *not* a real character. We try std::string first
    and only fall back to c-string if that yields nothing meaningful."""
    if addr == 0:
        return ''
    try:
        raw = bytes(uc.mem_read(addr, 24))
    except UcError:
        raw = b''
    if raw:
        b0 = raw[0]
        # Short std::string heuristic
        if (b0 & 1) == 0 and 0 < (b0 >> 1) <= 22:
            sz = b0 >> 1
            data = raw[1:1+sz]
            # only accept if it looks like a path-ish printable byte run
            if data and all(0x20 <= c < 0x7F for c in data):
                return data.decode('latin-1')
        # Long std::string heuristic: capacity high-bit set
        if len(raw) >= 24 and (raw[23] & 0x80):
            ptr, size, _cap = struct.unpack('<QQQ', raw)
            if 0 < size <= 1024:
                try:
                    data = bytes(uc.mem_read(ptr, size))
                    if all(0x20 <= c < 0x7F for c in data):
                        return data.decode('latin-1')
                except UcError:
                    pass
    # Plain c-string fallback
    s = read_cstr(uc, addr, 512)
    return s or ''

def stub_stat(uc):
    path = _read_path_any(uc, reg_x(uc, 0))
    tlog(f'stat({path!r}) -> -1 ENOENT')
    opened_strings.append(('stat', path, None))
    reg_set_x(uc, 0, (1 << 64) - 1)   # -1

def stub_access(uc):
    path = _read_path_any(uc, reg_x(uc, 0))
    mode = reg_x(uc, 1)
    tlog(f'access({path!r}, mode={mode}) -> -1')
    opened_strings.append(('access', path, mode))
    reg_set_x(uc, 0, (1 << 64) - 1)

def stub_fopen(uc):
    path = _read_path_any(uc, reg_x(uc, 0))
    mode = read_cstr(uc, reg_x(uc, 1))
    tlog(f'fopen({path!r}, {mode!r}) -> NULL')
    opened_strings.append(('fopen', path, mode))
    reg_set_x(uc, 0, 0)

def stub_open(uc):
    path = _read_path_any(uc, reg_x(uc, 0))
    flags = reg_x(uc, 1)
    tlog(f'open({path!r}, flags={flags:#x}) -> -1')
    opened_strings.append(('open', path, flags))
    reg_set_x(uc, 0, (1 << 64) - 1)

def stub_fclose(uc): reg_set_x(uc, 0, 0)
def stub_close(uc): reg_set_x(uc, 0, 0)

def stub_signal(uc):
    sig = reg_x(uc, 0)
    handler = reg_x(uc, 1)
    tlog(f'signal({sig}, handler={handler:#x})')
    reg_set_x(uc, 0, 0)  # SIG_DFL

def stub_mprotect(uc): reg_set_x(uc, 0, 0)
def stub_isatty(uc): reg_set_x(uc, 0, 0)
def stub_exit(uc):
    code = reg_x(uc, 0)
    tlog(f'exit({code}) — STOPPING EMU'); uc.emu_stop()
def stub_abort(uc):
    tlog('abort() — STOPPING EMU'); uc.emu_stop()
def stub___assert_rtn(uc):
    tlog('__assert_rtn — STOPPING'); uc.emu_stop()
def stub___stack_chk_fail(uc):
    tlog('__stack_chk_fail — STOPPING'); uc.emu_stop()

def stub_time(uc): reg_set_x(uc, 0, 1700000000)
def stub_gettimeofday(uc):
    tp = reg_x(uc, 0)
    if tp: uc.mem_write(tp, struct.pack('<qq', 1700000000, 0))
    reg_set_x(uc, 0, 0)
def stub_clock_gettime(uc):
    _clk = reg_x(uc, 0); ts = reg_x(uc, 1)
    if ts: uc.mem_write(ts, struct.pack('<qq', 1700000000, 0))
    reg_set_x(uc, 0, 0)
def stub_arc4random(uc):
    import random
    reg_set_x(uc, 0, random.randint(0, 0xFFFFFFFF))

# CC_* — keep stubs since some integrity routines might trigger.
def _cc_hash_init(uc): reg_set_x(uc, 0, 1)
def _cc_hash_update(uc): reg_set_x(uc, 0, 1)
def _cc_hash_final(uc): reg_set_x(uc, 0, 1)
def _cc_crypt(uc): reg_set_x(uc, 0, 0)  # kCCSuccess

# Anything not explicitly stubbed → log and return 0
def stub_default(uc):
    pc = uc.reg_read(UC_ARM64_REG_PC)
    sym = stub_rev.get(pc, f'unknown@{pc:#x}')
    a0 = reg_x(uc, 0); a1 = reg_x(uc, 1); a2 = reg_x(uc, 2)
    tlog(f'  (default) {sym}(X0={a0:#x}, X1={a1:#x}, X2={a2:#x})')
    reg_set_x(uc, 0, 0)

# ── std::string ABI helpers (libc++ default ABI, arm64) ──
# sizeof(std::string) = 24 bytes
# SSO: byte0 = (size << 1), bytes1..23 = data (size ≤ 22)
# Long: ptr(8) + size(8) + (capacity|0x8000000000000000)(8)
def stdstring_set(uc, this_addr, data):
    if len(data) > 4096:
        data = data[:4096]   # safety cap
    if len(data) <= 22:
        # SSO
        hdr = bytes([len(data) << 1])
        payload = hdr + data + b'\0' * (23 - len(data))
        assert len(payload) == 24
        uc.mem_write(this_addr, payload)
    else:
        # Long
        buf = alloc(len(data) + 1)
        uc.mem_write(buf, data + b'\0')
        cap = (len(data) + 1) | (1 << 63)
        uc.mem_write(this_addr, struct.pack('<QQQ', buf, len(data), cap))

def stdstring_cstr(uc, this_addr):
    """Read c_str of std::string at this_addr."""
    try:
        raw = bytes(uc.mem_read(this_addr, 24))
    except UcError:
        return b''
    if raw[0] & 1 == 0:
        sz = raw[0] >> 1
        return raw[1:1+sz]
    ptr, size, _cap = struct.unpack('<QQQ', raw)
    if size > 0x10000:           # > 64 KB looks broken
        return b''
    try:
        return bytes(uc.mem_read(ptr, size))
    except UcError:
        return b''

def stub_stdstr_init_ptr_len(uc):
    """std::string::__init(this, const char* p, size_t n)"""
    this_ = reg_x(uc, 0); p = reg_x(uc, 1); n = reg_x(uc, 2)
    if n > 1024: n = 1024
    try:
        data = bytes(uc.mem_read(p, n)) if (p and n) else b''
    except UcError:
        data = b''
    stdstring_set(uc, this_, data)
    tlog(f'std::string::__init(this={this_:#x}, p={p:#x}, n={n}) -> {data!r}')
    reg_set_x(uc, 0, this_)

def stub_stdstr_init_n_c(uc):
    """std::string::__init(this, size_t n, char c)"""
    this_ = reg_x(uc, 0); n = reg_x(uc, 1); c = reg_x(uc, 2) & 0xFF
    if n > 1024: n = 1024
    data = bytes([c]) * n
    stdstring_set(uc, this_, data)
    reg_set_x(uc, 0, this_)

def stub_stdstr_dtor(uc):
    """std::string::~string — free long heap if any (we leak; doesn't matter)."""
    this_ = reg_x(uc, 0)
    # zero out
    try: uc.mem_write(this_, b'\0' * 24)
    except: pass

def stub_stdstr_copyctor(uc):
    """std::string(const std::string&)"""
    this_ = reg_x(uc, 0); other = reg_x(uc, 1)
    data = stdstring_cstr(uc, other)
    stdstring_set(uc, this_, data)
    reg_set_x(uc, 0, this_)

def stub_stdstr_copyctor_sub(uc):
    """std::string(const std::string&, size_t pos, size_t n, alloc)"""
    this_ = reg_x(uc, 0); other = reg_x(uc, 1)
    pos = reg_x(uc, 2); n = reg_x(uc, 3)
    data = stdstring_cstr(uc, other)
    if pos > len(data): pos = len(data)
    end = min(pos + n, len(data))
    stdstring_set(uc, this_, data[pos:end])
    reg_set_x(uc, 0, this_)

def stub_stdstr_append_pc_n(uc):
    """std::string::append(const char*, size_t)"""
    this_ = reg_x(uc, 0); p = reg_x(uc, 1); n = reg_x(uc, 2)
    if n > 1024: n = 1024
    cur = stdstring_cstr(uc, this_)
    try: add = bytes(uc.mem_read(p, n)) if (p and n) else b''
    except UcError: add = b''
    stdstring_set(uc, this_, cur + add)
    reg_set_x(uc, 0, this_)

def stub_stdstr_append_pc(uc):
    """std::string::append(const char*)"""
    this_ = reg_x(uc, 0); p = reg_x(uc, 1)
    s = read_cstr(uc, p, 1<<14) or ''
    cur = stdstring_cstr(uc, this_)
    stdstring_set(uc, this_, cur + s.encode('latin-1'))
    reg_set_x(uc, 0, this_)

def stub_stdstr_pushback(uc):
    """std::string::push_back(char)"""
    this_ = reg_x(uc, 0); c = reg_x(uc, 1) & 0xFF
    cur = stdstring_cstr(uc, this_)
    stdstring_set(uc, this_, cur + bytes([c]))
    reg_set_x(uc, 0, this_)

def stub_stdstr_insert_m_pc(uc):
    """std::string::insert(size_t pos, const char*)"""
    this_ = reg_x(uc, 0); pos = reg_x(uc, 1); p = reg_x(uc, 2)
    s = read_cstr(uc, p, 1<<14) or ''
    cur = stdstring_cstr(uc, this_)
    if pos > len(cur): pos = len(cur)
    new = cur[:pos] + s.encode('latin-1') + cur[pos:]
    stdstring_set(uc, this_, new)
    reg_set_x(uc, 0, this_)

def stub_stdstr_concat(uc):
    """operator+ — usually 3-arg: (return, lhs, rhs)"""
    ret = reg_x(uc, 0); lhs = reg_x(uc, 1); rhs = reg_x(uc, 2)
    a = stdstring_cstr(uc, lhs); b = stdstring_cstr(uc, rhs) if rhs else b''
    # rhs might be const char*
    if not b:
        try: b = read_cstr(uc, rhs).encode('latin-1') if rhs else b''
        except: b = b''
    stdstring_set(uc, ret, a + b)
    reg_set_x(uc, 0, ret)

def stub_stdstr_rfind_c(uc):
    """std::string::rfind(char, pos)"""
    this_ = reg_x(uc, 0); c = reg_x(uc, 1) & 0xFF; pos = reg_x(uc, 2)
    s = stdstring_cstr(uc, this_)
    if pos == 0xFFFFFFFFFFFFFFFF or pos > len(s): pos = len(s)
    idx = s.rfind(bytes([c]), 0, pos + 1)
    reg_set_x(uc, 0, idx if idx >= 0 else (1 << 64) - 1)

def stub_stdstr_compare(uc):
    """std::string::compare(pos, n, const char*, n2)"""
    this_ = reg_x(uc, 0); pos = reg_x(uc, 1); n = reg_x(uc, 2)
    p   = reg_x(uc, 3); n2  = reg_x(uc, 4)
    s = stdstring_cstr(uc, this_)
    if pos > len(s): pos = len(s)
    sub = s[pos:pos+n]
    try: other = bytes(uc.mem_read(p, n2)) if (p and n2) else b''
    except UcError: other = b''
    if sub == other: reg_set_x(uc, 0, 0)
    elif sub < other: reg_set_x(uc, 0, (1 << 64) - 1)
    else:             reg_set_x(uc, 0, 1)

def stub_stdstr_to_string(uc):
    """std::to_string(int / unsigned / unsigned long long)"""
    this_ = reg_x(uc, 0); v = reg_x(uc, 1)
    # arg is signed for `int`; handle both
    s = str(v if v < (1 << 63) else v - (1 << 64))
    stdstring_set(uc, this_, s.encode('ascii'))
    reg_set_x(uc, 0, this_)

def stub_random_device_ctor(uc):  # nop
    reg_set_x(uc, 0, reg_x(uc, 0))

def stub_random_device_call(uc):
    import random
    reg_set_x(uc, 0, random.randint(0, 0xFFFFFFFF))

def stub_random_device_dtor(uc): pass

def stub_mutex_op(uc): reg_set_x(uc, 0, 0)
def stub_cxa_atexit(uc): reg_set_x(uc, 0, 0)
def stub_new(uc):
    sz = reg_x(uc, 0)
    p = alloc(sz if sz else 16)
    reg_set_x(uc, 0, p)
def stub_delete(uc): pass  # leak

STUBS = {
    '_posix_memalign': stub_posix_memalign,
    '_malloc': stub_malloc, '_calloc': stub_calloc, '_realloc': stub_realloc, '_free': stub_free,
    '_memset': stub_memset, '_bzero': stub_bzero,
    '_memcpy': stub_memcpy, '_memmove': stub_memmove, '___memcpy_chk': stub_memcpy_chk,
    '_memcmp': stub_memcmp,
    '_strlen': stub_strlen, '_strcpy': stub_strcpy, '_strncpy': stub_strncpy,
    '___strcpy_chk': stub_strcpy, '___strncpy_chk': stub_strncpy,
    '_strcmp': stub_strcmp, '_strncmp': stub_strncmp,
    '_strchr': stub_strchr, '_strrchr': stub_strrchr, '_strstr': stub_strstr,
    '_strdup': stub_strdup, '_memchr': stub_strchr,
    '_getpid': stub_getpid, '_getppid': stub_getppid,
    '_sysctl': stub_sysctl,
    '_task_info': stub_task_info, '_task_threads': stub_task_threads,
    '_thread_resume': stub_thread_resume, '_thread_suspend': stub_thread_suspend,
    '_mach_task_self_': stub_mach_task_self_,
    '_dlopen': stub_dlopen, '_dlsym': stub_dlsym, '_dlclose': stub_dlclose,
    '_dladdr': stub_dladdr,
    '__dyld_image_count': stub_dyld_image_count,
    '__dyld_get_image_name': stub_dyld_get_image_name,
    '__dyld_get_image_header': stub_dyld_get_image_header,
    '__dyld_get_image_vmaddr_slide': stub_dyld_get_image_vmaddr_slide,
    '_stat': stub_stat, '_access': stub_access,
    '_fopen': stub_fopen, '_open': stub_open,
    '_fclose': stub_fclose, '_close': stub_close,
    '_signal': stub_signal, '_mprotect': stub_mprotect, '_isatty': stub_isatty,
    '_exit': stub_exit, '_abort': stub_abort,
    '___assert_rtn': stub___assert_rtn, '___stack_chk_fail': stub___stack_chk_fail,
    '_time': stub_time, '_gettimeofday': stub_gettimeofday, '_clock_gettime': stub_clock_gettime,
    '_arc4random': stub_arc4random,
    '_CC_MD5_Init': _cc_hash_init, '_CC_MD5_Update': _cc_hash_update, '_CC_MD5_Final': _cc_hash_final,
    '_CC_MD4_Init': _cc_hash_init, '_CC_MD4_Update': _cc_hash_update, '_CC_MD4_Final': _cc_hash_final,
    '_CC_SHA256_Init': _cc_hash_init, '_CC_SHA256_Update': _cc_hash_update, '_CC_SHA256_Final': _cc_hash_final,
    '_CC_SHA256': _cc_hash_init,
    '_CCCrypt': _cc_crypt,

    # C++ runtime
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm':
        stub_stdstr_init_ptr_len,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEmc':
        stub_stdstr_init_n_c,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev':
        stub_stdstr_dtor,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_':
        stub_stdstr_copyctor,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_mmRKS4_':
        stub_stdstr_copyctor_sub,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm':
        stub_stdstr_append_pc_n,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc':
        stub_stdstr_append_pc,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc':
        stub_stdstr_pushback,
    '__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKc':
        stub_stdstr_insert_m_pc,
    '__ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEPKS6_RKS9_':
        stub_stdstr_concat,
    '__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5rfindEcm':
        stub_stdstr_rfind_c,
    '__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKcm':
        stub_stdstr_compare,
    '__ZNSt3__19to_stringEi': stub_stdstr_to_string,
    '__ZNSt3__19to_stringEj': stub_stdstr_to_string,
    '__ZNSt3__19to_stringEy': stub_stdstr_to_string,
    '__ZNSt3__113random_deviceC1ERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE':
        stub_random_device_ctor,
    '__ZNSt3__113random_deviceclEv': stub_random_device_call,
    '__ZNSt3__113random_deviceD1Ev': stub_random_device_dtor,
    '__ZNSt3__15mutex4lockEv': stub_mutex_op,
    '__ZNSt3__15mutex6unlockEv': stub_mutex_op,
    '__ZNSt3__15mutexD1Ev': stub_mutex_op,
    '___cxa_atexit': stub_cxa_atexit,
    '__Znwm': stub_new, '__Znam': stub_new,
    '__ZdlPv': stub_delete, '__ZdaPv': stub_delete,

    '_strcasestr': stub_strcasestr, '_getenv': stub_getenv,
    '_strerror_r': stub_strerror_r, '_sysconf': stub_sysconf,
    '_basename': stub_basename,
}

# Data imports — should be addresses of memory cells, not function stubs.
DATA_IMPORTS = {
    '_mach_task_self_': 4,          # uint32_t mach_port_t
    '___stack_chk_guard': 8,        # uint64_t guard
    '___stderrp': 8, '___stdinp': 8, '___stdoutp': 8,
    '_environ': 8,
    '___CFConstantStringClassReference': 8,
    '_kCFAllocatorDefault': 8, '_kCFTypeArrayCallBacks': 8,
    '_kCFTypeDictionaryValueCallBacks': 8, '_kCFCopyStringDictionaryKeyCallBacks': 8,
    '_kCFBooleanTrue': 8,
    '_kSecAttrLabel': 8, '_kSecMatchPolicy': 8, '_kSecMatchLimit': 8,
    '_kSecMatchLimitAll': 8, '_kSecReturnRef': 8,
    '_kSecClass': 8, '_kSecClassIdentity': 8, '_kSecImportItemIdentity': 8,
    '_kSecImportExportPassphrase': 8,
}

def hook_code(uc, addr, size, _ud):
    global instr_count
    instr_count += 1
    if addr in stub_rev:
        sym = stub_rev[addr]
        stub_fn = STUBS.get(sym, stub_default)
        try:
            stub_fn(uc)
        except (MemoryError, OverflowError, RuntimeError) as e:
            tlog(f'!! stub {sym} crashed with {e!r}; returning 0')
            try: reg_set_x(uc, 0, 0)
            except: pass
        # ret
        lr = uc.reg_read(UC_ARM64_REG_LR)
        uc.reg_write(UC_ARM64_REG_PC, lr)
    elif instr_count % 200000 == 0:
        pc = addr; lr = uc.reg_read(UC_ARM64_REG_LR)
        tlog(f'  [tick] insn={instr_count} pc={pc:#x} lr={lr:#x}')

_lazy_maps = {}     # va_page -> True
def hook_invalid(uc, atype, addr, size, value, _ud):
    """Lazily map a page of zero-RW memory on any unmapped access, so the VM
    can keep crunching through scratch areas without us pre-mapping everything.
    Bail only if the access is into an obviously bogus high address."""
    pc = uc.reg_read(UC_ARM64_REG_PC)
    if addr > 0x100000000000:  # over 16 TB — likely a runaway pointer
        tlog(f'!! INVALID(type={atype}) high addr={addr:#x} size={size} pc={pc:#x} — STOP')
        return False
    page = addr & ~(PAGE - 1)
    if page in _lazy_maps:
        return False
    try:
        uc.mem_map(page, PAGE, UC_PROT_READ | UC_PROT_WRITE)
        _lazy_maps[page] = True
        tlog(f'   lazy-mapped page {page:#x} (faulted at {addr:#x} pc={pc:#x})')
        return True
    except UcError as e:
        tlog(f'!! lazy_map failed {e} at addr={addr:#x} pc={pc:#x}')
        return False

def main():
    print(f'Loading {BINARY} ...')
    m = MachO(BINARY)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # ── map all segments ──
    # We map __TEXT as RWX to tolerate any self-modifying-code / mprotect tricks.
    for seg in m.segments:
        if seg.vmsize == 0: continue
        vmaddr = seg.vmaddr & ~(PAGE - 1)
        vmend  = ALIGN(seg.vmaddr + seg.vmsize)
        size   = vmend - vmaddr
        # liberal protections to ease emulation
        prot = UC_PROT_ALL if seg.name == '__TEXT' else (
            UC_PROT_READ | UC_PROT_WRITE | (UC_PROT_EXEC if seg.initprot & 4 else 0)
        )
        uc.mem_map(vmaddr, size, prot)
        data = m.buf[seg.fileoff : seg.fileoff + seg.filesize]
        uc.mem_write(seg.vmaddr, data)
        print(f'  mapped {seg.name:<16} {vmaddr:#012x}..{vmend:#012x} ({size:#x}) prot={prot:#x}')

    # ── stack ──
    stk_base = STACK_TOP - STACK_SIZE
    uc.mem_map(stk_base, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    sp_init = STACK_TOP - 0x1000
    uc.reg_write(UC_ARM64_REG_SP, sp_init)

    # ── heap ──
    uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
    print(f'  heap @ {HEAP_BASE:#x}  size {HEAP_SIZE:#x}')

    # ── stub area (RX) ──
    # one page of stubs is enough for ~64 imports (we have ~110)
    # Use 2 pages.
    stub_area_size = ALIGN(len(m.binds) * STUB_STRIDE + len(m.lazy_binds) * STUB_STRIDE + PAGE)
    uc.mem_map(STUB_BASE, stub_area_size, UC_PROT_READ | UC_PROT_EXEC)
    # populate with RET
    blob = (RET + (b'\0' * (STUB_STRIDE - 4))) * (stub_area_size // STUB_STRIDE)
    uc.mem_write(STUB_BASE, blob[:stub_area_size])

    # ── re-bind dyld_info binds + lazy ──
    # NB: addend handling is critical — the binary stores
    # `stub_addr + addend` and unscrambles by subtracting addend at call time.
    all_binds = m.binds + m.lazy_binds
    seen = {}
    addend_hits = 0
    data_cells = {}    # sym → cell addr
    for b in all_binds:
        sym = b.symbol
        if sym not in seen:
            if sym in DATA_IMPORTS:
                cell_size = DATA_IMPORTS[sym]
                cell = alloc(cell_size)
                # sensible defaults
                if sym == '_mach_task_self_':
                    uc.mem_write(cell, struct.pack('<I', 0x303))
                elif sym == '___stack_chk_guard':
                    uc.mem_write(cell, b'\xde\xad\xbe\xef\xca\xfe\xba\xbe')
                else:
                    uc.mem_write(cell, b'\0' * cell_size)
                seen[sym] = cell
                data_cells[sym] = cell
            else:
                sa = STUB_BASE + (len(seen) - len(data_cells)) * STUB_STRIDE
                seen[sym] = sa
                stub_map[sym] = sa
                stub_rev[sa] = sym
        val = (seen[sym] + b.addend) & 0xFFFFFFFFFFFFFFFF
        uc.mem_write(b.seg_off, struct.pack('<Q', val))
        if b.addend != 0:
            addend_hits += 1
    print(f'  bound {len(all_binds)} entries: {len(stub_map)} fn stubs + {len(data_cells)} data cells ({addend_hits} with non-zero addend)')
    # (data cells handled above)

    # ── hooks ──
    uc.hook_add(UC_HOOK_CODE, hook_code, begin=STUB_BASE, end=STUB_BASE+stub_area_size)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED | UC_HOOK_MEM_INVALID, hook_invalid)

    # ── initial registers ──
    uc.reg_write(UC_ARM64_REG_X0, 0)
    uc.reg_write(UC_ARM64_REG_X1, 0)
    # Provide a fake return address so emulator stops cleanly
    fake_ret = STUB_BASE + stub_area_size - 0x40   # last RET-only slot
    uc.reg_write(UC_ARM64_REG_LR, fake_ret)

    # ── go ──
    entry = 0x4000   # sub_4000
    print(f'\n  starting at {entry:#x} (sub_4000 — VM bootstrap)')
    t0 = time.time()
    try:
        uc.emu_start(entry, fake_ret, timeout=0, count=50_000_000)
    except UcError as e:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        tlog(f'!! UcError {e} at pc={pc:#x}')
        print(f'!! UcError: {e}  pc={pc:#x}  instr={instr_count}')
    except Exception as e:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        tlog(f'!! Exception {e!r} at pc={pc:#x}')
        print(f'!! {type(e).__name__}: {e}  pc={pc:#x}  instr={instr_count}')
    dt = time.time() - t0
    print(f'\n  done. instructions = {instr_count}, elapsed = {dt:.1f}s')

    # ── dump strings ──
    by_api = {}
    for api, arg, extra in opened_strings:
        by_api.setdefault(api, []).append({'arg': arg, 'extra': extra})
    print('\n  ── captured arguments by API ──')
    for api, items in by_api.items():
        print(f'    {api}: {len(items)} items')
        for it in items[:5]:
            print(f'      {it["arg"]!r}  extra={it["extra"]!r}')
    with open(OUT_STRINGS, 'w') as f:
        json.dump(by_api, f, indent=2, default=str)
    print(f'\n  wrote {OUT_STRINGS}')
    trace.close()

if __name__ == '__main__':
    main()
