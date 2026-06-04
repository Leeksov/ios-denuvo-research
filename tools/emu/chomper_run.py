#!/usr/bin/env python3
"""
Chomper-based emulator for bqmhouj.dylib.

Re-implements the previous hand-rolled Unicorn harness on top of
`sledgeh4w/chomper`, which gives us the real iOS 14.4 system libraries
loaded from `rootfs/ios/`. That eliminates the need to stub libc/libc++,
std::string, std::random_device, sysctl, task_info, dlopen, dyld_*, etc.

We hook only the AT-detect-relevant calls (stat/access/fopen/dlopen/
strcasestr/getenv/sysctl/task_info) to log arguments, while letting
everything else run on real libc.

Output:
  data/decoded/strings_chomper.json   — captured arguments
  data/decoded/trace_chomper.log      — execution trace
"""
import os, sys, json, struct, logging

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS

BINARY      = os.path.join(ROOT, 'bqmhouj')
ROOTFS      = os.path.join(ROOT, 'rootfs', 'ios')
OUT_JSON    = os.path.join(ROOT, 'data', 'decoded', 'strings_chomper.json')
OUT_TRACE   = os.path.join(ROOT, 'data', 'decoded', 'trace_chomper.log')
os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(message)s', filename=OUT_TRACE, filemode='w')
log = logging.getLogger('chomper-bqmhouj')

captured = {'stat': [], 'access': [], 'fopen': [], 'open': [],
            'dlopen': [], 'dlsym': [], 'strcasestr': [], 'strstr': [],
            'getenv': [], 'sysctl': [], 'task_info': [],
            'dyld_image_count': [], 'dyld_get_image_name': [],
            'signal': []}

def read_path_any(emu, addr):
    """Read either a C-string or a libc++ std::string at addr."""
    if not addr:
        return ''
    try:
        raw = emu.read_bytes(addr, 24)
    except Exception:
        raw = b''
    if raw:
        b0 = raw[0]
        # SSO: byte0 = (len << 1), len ≤ 22
        if (b0 & 1) == 0 and 0 < (b0 >> 1) <= 22:
            sz = b0 >> 1
            data = raw[1:1+sz]
            if all(0x20 <= c < 0x7F for c in data):
                return data.decode('latin-1')
        # Long: capacity high-bit set
        if len(raw) >= 24 and (raw[23] & 0x80):
            try:
                ptr, size, _ = struct.unpack('<QQQ', raw)
                if 0 < size <= 1024:
                    data = emu.read_bytes(ptr, size)
                    if all(0x20 <= c < 0x7F for c in data):
                        return data.decode('latin-1')
            except Exception:
                pass
    try:
        return emu.read_string(addr)
    except Exception:
        return ''

def _wrap(fn):
    """Adapt simple `(emu)` hook to Chomper interceptor signature."""
    def hook(uc, address, size, user_data):
        emu = user_data['emu']
        try:
            return fn(emu)
        except Exception as e:
            log.info(f'  hook {fn.__name__} raised {e!r}')
            return 0
    hook.__name__ = fn.__name__
    return hook

# ── per-API hooks ──
def h_stat(emu):
    a0 = emu.get_arg(0)
    p = read_path_any(emu, a0)
    log.info(f'stat({p!r}) -> -1')
    captured['stat'].append({'path': p})
    emu.set_retval((1 << 64) - 1)

def h_access(emu):
    a0 = emu.get_arg(0); mode = emu.get_arg(1)
    p = read_path_any(emu, a0)
    log.info(f'access({p!r}, mode={mode}) -> -1')
    captured['access'].append({'path': p, 'mode': mode})
    emu.set_retval((1 << 64) - 1)

def h_fopen(emu):
    a0 = emu.get_arg(0); a1 = emu.get_arg(1)
    p = read_path_any(emu, a0)
    m = emu.read_string(a1) if a1 else ''
    log.info(f'fopen({p!r}, {m!r}) -> NULL')
    captured['fopen'].append({'path': p, 'mode': m})
    emu.set_retval(0)

def h_open(emu):
    a0 = emu.get_arg(0); flags = emu.get_arg(1)
    p = read_path_any(emu, a0)
    log.info(f'open({p!r}, flags={flags:#x})')
    captured['open'].append({'path': p, 'flags': flags})
    # /dev/urandom is used by std::random_device — let it appear to succeed
    if '/dev/urandom' in p or '/dev/random' in p:
        emu.set_retval(3)   # fake fd
        return
    # JB-probe paths return -1
    emu.set_retval((1 << 64) - 1)

def h_read(emu):
    fd = emu.get_arg(0); buf = emu.get_arg(1); n = emu.get_arg(2)
    if fd == 3:   # our fake urandom
        import os as _os
        data = _os.urandom(n) if n < 4096 else b'\x00' * n
        try: emu.write_bytes(buf, data); emu.set_retval(len(data))
        except: emu.set_retval((1 << 64) - 1)
        return
    emu.set_retval((1 << 64) - 1)

def h_close(emu): emu.set_retval(0)

def h_dlopen(emu):
    name = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else ''
    flags = emu.get_arg(1)
    log.info(f'dlopen({name!r}, flags={flags:#x}) -> NULL')
    captured['dlopen'].append({'name': name, 'flags': flags})
    emu.set_retval(0)

def h_dlsym(emu):
    h = emu.get_arg(0); sym = emu.read_string(emu.get_arg(1)) if emu.get_arg(1) else ''
    log.info(f'dlsym({h:#x}, {sym!r}) -> NULL')
    captured['dlsym'].append({'symbol': sym})
    emu.set_retval(0)

def h_strcasestr(emu):
    h = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else ''
    n_addr = emu.get_arg(1)
    n = read_path_any(emu, n_addr) or (emu.read_string(n_addr) if n_addr else '')
    log.info(f'strcasestr({h!r}, needle={n!r})')
    captured['strcasestr'].append({'haystack': h[:64], 'needle': n})
    # let real libc do it — DON'T set_retval, just return None? Actually:
    # We should still call the real func so processing continues. But interceptors usually replace.
    # Let it do the search by hand:
    if n and h:
        i = h.lower().find(n.lower())
        emu.set_retval(emu.get_arg(0) + i if i >= 0 else 0)
    else:
        emu.set_retval(0)

def h_strstr(emu):
    h = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else ''
    n = emu.read_string(emu.get_arg(1)) if emu.get_arg(1) else ''
    captured['strstr'].append({'haystack': h[:64], 'needle': n})
    if n and h:
        i = h.find(n)
        emu.set_retval(emu.get_arg(0) + i if i >= 0 else 0)
    else:
        emu.set_retval(0)

def h_getenv(emu):
    name_addr = emu.get_arg(0)
    name = read_path_any(emu, name_addr)
    log.info(f'getenv({name!r}) -> NULL')
    captured['getenv'].append({'name': name})
    emu.set_retval(0)

def h_sysctl(emu):
    mib = emu.get_arg(0); namelen = emu.get_arg(1)
    oldp = emu.get_arg(2); oldlenp = emu.get_arg(3)
    mib_v = []
    try:
        for i in range(namelen):
            mib_v.append(emu.read_u32(mib + i*4))
    except Exception:
        pass
    log.info(f'sysctl(mib={mib_v}, oldp={oldp:#x}, oldlenp={oldlenp:#x})')
    captured['sysctl'].append({'mib': mib_v})
    # zero the result buffer
    if oldp and oldlenp:
        try:
            ln = emu.read_u64(oldlenp)
            if 0 < ln <= 0x1000:
                emu.write_bytes(oldp, b'\0' * ln)
        except Exception:
            pass
    emu.set_retval(0)

def h_task_info(emu):
    target = emu.get_arg(0); flavor = emu.get_arg(1); info = emu.get_arg(2); cnt_p = emu.get_arg(3)
    log.info(f'task_info(target={target:#x}, flavor={flavor}, info={info:#x})')
    captured['task_info'].append({'flavor': flavor})
    if info and cnt_p:
        try:
            n = emu.read_u32(cnt_p)
            if 0 < n <= 0x100:
                emu.write_bytes(info, b'\0' * (n * 4))
        except Exception:
            pass
    emu.set_retval(0)

def h_dyld_image_count(emu):
    captured['dyld_image_count'].append({})
    emu.set_retval(1)

def h_dyld_get_image_name(emu):
    idx = emu.get_arg(0)
    # provide a path that won't match any blacklist
    fake = '/var/containers/Bundle/Application/00000000/myapp.app/myapp'
    p = emu.create_string(fake)
    captured['dyld_get_image_name'].append({'idx': idx, 'path': fake})
    emu.set_retval(p)

def h_signal(emu):
    sig = emu.get_arg(0); handler = emu.get_arg(1)
    log.info(f'signal({sig}, handler={handler:#x})')
    captured['signal'].append({'sig': sig, 'handler': handler})
    emu.set_retval(0)

def h_abort(emu):
    log.info('!! abort() called — STOPPING')
    emu.crash('abort detected')

def h_exit(emu):
    code = emu.get_arg(0)
    log.info(f'!! exit({code}) called — STOPPING')
    emu.crash(f'exit({code})')

# ── main ──
def main():
    if not os.path.isdir(ROOTFS):
        print(f'rootfs missing: {ROOTFS}', file=sys.stderr); sys.exit(2)

    print('Initializing Chomper (iOS arm64) ...')
    emu = Chomper(
        arch=ARCH_ARM64,
        os_type=OS_IOS,
        rootfs_path=ROOTFS,
        logger=log,
    )

    print(f'Loading {BINARY} ...')
    mod = emu.load_module(BINARY)
    print(f'  loaded, base={mod.base:#x}')

    # Install interceptors
    hooks = [
        ('_stat', h_stat),
        ('_access', h_access),
        ('_fopen', h_fopen),
        ('_open', h_open),
        ('_dlopen', h_dlopen),
        ('_dlsym', h_dlsym),
        ('_strcasestr', h_strcasestr),
        ('_strstr', h_strstr),
        ('_getenv', h_getenv),
        ('_sysctl', h_sysctl),
        ('_task_info', h_task_info),
        ('__dyld_image_count', h_dyld_image_count),
        ('__dyld_get_image_name', h_dyld_get_image_name),
        ('_signal', h_signal),
        ('_abort', h_abort),
        ('_exit', h_exit),
        ('_read', h_read),
        ('_close', h_close),
    ]
    installed = 0
    for sym, fn in hooks:
        try:
            emu.add_interceptor(sym, _wrap(fn))
            installed += 1
        except Exception as e:
            log.info(f'  hook FAILED for {sym}: {e!r}')
            print(f'  hook FAILED for {sym}: {e!r}')
    print(f'  installed {installed}/{len(hooks)} interceptors')

    # Run the __mod_init bootstrap
    print(f'  init_array entries: {len(mod.init_array)}')
    for ia in mod.init_array:
        print(f'    {ia:#x}')
    print('  running __mod_init (exec_init_array) ...')
    try:
        emu.exec_init_array(mod.init_array)
        print('  __mod_init returned cleanly')
    except Exception as e:
        log.info(f'!! exec_init_array crashed: {e!r}')
        print(f'  __mod_init crashed: {type(e).__name__}: {e}')

    # ── output ──
    counts = {k: len(v) for k, v in captured.items() if v}
    print('\n  captured:')
    for k, n in counts.items():
        print(f'    {k:>20}: {n} items')

    with open(OUT_JSON, 'w') as f:
        json.dump(captured, f, indent=2, default=str)
    print(f'\n  wrote {OUT_JSON}')
    print(f'  trace: {OUT_TRACE}')

if __name__ == '__main__':
    main()
