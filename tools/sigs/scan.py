#!/usr/bin/env python3
"""
scan.py — relocate every bqmhouj finding inside a fresh Mach-O dylib.

Locates by signature (not by fixed address), so this works on new builds.
Stdlib-only.

Usage:
    python3 tools/sigs/scan.py /path/to/new.dylib
    python3 tools/sigs/scan.py /path/to/new.dylib --format=json
    python3 tools/sigs/scan.py /path/to/new.dylib --format=idc > apply.idc
"""
import os, sys, struct, re, json, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'tools', 'emu'))
from macho import MachO

# ─────────────────── helpers ───────────────────

def make_mask_re(pattern_hex):
    """Convert a hex pattern with '??' wildcards into a regex bytes pattern."""
    pat = b''
    for tok in pattern_hex.split():
        if tok == '??' or tok == '?' or tok == 'XX':
            pat += b'.'
        else:
            b = int(tok, 16)
            pat += re.escape(bytes([b]))
    return re.compile(pat, re.DOTALL)


def in_segment(segs, va, want_name=None):
    for s in segs:
        for sect in s.sects:
            if sect.addr <= va < sect.addr + sect.size:
                if want_name is None or sect.sectname == want_name:
                    return sect.segname, sect.sectname
    return None


def find_segment(macho, name):
    for s in macho.segments:
        if s.name == name: return s
    return None


def find_section(macho, segname, sectname):
    return macho.sections.get((segname, sectname))


# ─────────────────── scanners ───────────────────

def scan_buildpath(macho):
    """Tier-1: LC_ID_DYLIB / build-path artefact."""
    pat = re.compile(rb'/mnt/OetkEncryption/\d+/AWSP\d+/enc/temp/obfuscation/post/[^\x00]+')
    m = pat.search(macho.buf[:0x4000])
    return m.group().decode('latin-1') if m else None


def scan_dispatch_tails(macho):
    """Tier-1: count VM dispatch tails — gives an estimate of the dispatch-table size."""
    txt = macho.get_section('__TEXT', '__text')
    if not txt: return None
    body = macho.buf[txt.offset : txt.offset + txt.size]
    # MOVZ W10, #0x1A60 ; MOVK W10, #1, LSL #16 ; MUL X10, X8, X10
    pat = re.compile(rb'\x0A\x4C\x83\x52\x2A\x00\xA0\x72\x0A\x7D\x0A\x9B', re.DOTALL)
    hits = list(pat.finditer(body))
    addrs = [txt.addr + m.start() for m in hits]
    return addrs


def scan_dispatch_table(macho, tail_addrs):
    """Tier-1: locate dispatch table base via ADRP+ADD in any tail."""
    if not tail_addrs: return None
    # In each tail at offset +12: ADRP X8, table_PAGE ; ADD X8, X8, table_PAGEOFF
    # tail bytes: [MOVZ:4][MOVK:4][MUL:4][ADRP:4][ADD:4][ADD:4][LDR:4][...]
    for ta in tail_addrs[:50]:
        adrp_addr = ta + 12
        adrp = struct.unpack_from('<I', macho.buf, _vmaddr_to_file(macho, adrp_addr))[0]
        add  = struct.unpack_from('<I', macho.buf, _vmaddr_to_file(macho, adrp_addr+4))[0]
        if (adrp & 0x9F000000) != 0x90000000:   # not ADRP
            continue
        if (add  & 0xFFC00000) != 0x91000000:   # not ADD (immediate, unsigned)
            continue
        # decode ADRP
        immlo = (adrp >> 29) & 0x3
        immhi = (adrp >> 5) & 0x7FFFF
        imm  = ((immhi << 2) | immlo) << 12
        if imm & (1 << 32):
            imm -= (1 << 33)
        page = (adrp_addr & ~0xFFF) + imm
        imm12 = (add >> 10) & 0xFFF
        table_addr = page + imm12
        # heuristic: table addr should be in __DATA __const RW
        if 0x12D0000 <= table_addr <= 0x16000000:
            # count valid entries
            cnt = 0
            txt = macho.get_section('__TEXT', '__text')
            if not txt: return None
            try:
                addr = table_addr
                while True:
                    qw = struct.unpack_from('<Q', macho.buf, _vmaddr_to_file(macho, addr))[0]
                    if not (txt.addr <= qw < txt.addr + txt.size):
                        break
                    cnt += 1
                    addr += 8
                    if cnt > 50000: break
                return {'addr': table_addr, 'entries': cnt}
            except Exception:
                return {'addr': table_addr, 'entries': '?'}
    return None


def scan_bytecode_tape(macho):
    """Tier-1: VM bytecode tape lives at the start of __data."""
    data = macho.get_section('__DATA', '__data')
    if not data:
        return None
    # The first u32 should be a valid opcode (small, < ~10K)
    fo = data.offset
    first_op = struct.unpack_from('<I', macho.buf, fo)[0]
    return {'start': data.addr, 'size_estimate': data.size, 'first_opcode': first_op}


def scan_at_resolver_table(macho):
    """Tier-2: find the AT-resolver 19-slot fn-ptr table.

    The table consists of 19 contiguous 8-byte slots. Some slots have
    file-resolved __stubs pointers; others are zero in the file and get
    filled by dyld lazy/normal binds at load time. So we look for any
    8-aligned base addr where the slot-N → symbol mapping (determined by
    binds + file content) matches the canonical order.
    """
    NEEDED = [
        '_getpid', '_sysctl', '_memset', '_dlopen', '_dlsym', '_dlclose',
        '_task_info', '_fopen', '_fclose', '_memcpy', '_stat', '_access',
        '_abort', '_exit', '_task_threads', '_thread_resume',
        '_thread_suspend', '_abort',   # slot 17 is _abort (duplicate, not _mach_task_self_)
    ]
    # Map bind target addr → symbol
    bind_at = {}
    for b in macho.binds + macho.lazy_binds:
        bind_at[b.seg_off] = b.symbol

    # Pre-compute file-stored stub→symbol map via __la_symbol_ptr.
    stubs = macho.get_section('__TEXT', '__stubs')
    la = macho.get_section('__DATA', '__la_symbol_ptr')
    stub_to_sym = {}
    if stubs and la:
        for i in range(la.size // 8):
            slot_va = la.addr + i * 8
            sym = bind_at.get(slot_va)
            if sym:
                stub_va = stubs.addr + i * 12
                stub_to_sym[stub_va] = sym

    def slot_symbol(base, n):
        addr = base + n * 8
        # is this a bind target?
        if addr in bind_at:
            return bind_at[addr]
        # try file content → stub
        fo = _vmaddr_to_file(macho, addr)
        if fo < 0 or fo + 8 > len(macho.buf): return None
        val = struct.unpack_from('<Q', macho.buf, fo)[0]
        return stub_to_sym.get(val)

    # Brute over __DATA, 8-aligned offsets
    data = find_segment(macho, '__DATA')
    if not data: return None
    base = data.vmaddr
    end  = data.vmaddr + data.vmsize
    candidates = []
    for off in range(0, data.vmsize - 19*8, 8):
        addr = base + off
        # require slot 0 and slot 1 to match — fast prefilter
        if slot_symbol(addr, 0) != '_getpid': continue
        if slot_symbol(addr, 1) != '_sysctl': continue
        # verify full order
        ok = True
        for i, sym in enumerate(NEEDED):
            if slot_symbol(addr, i) != sym:
                ok = False; break
        if ok:
            candidates.append(addr)

    if not candidates:
        return None
    return {'addr': candidates[0], 'entries': len(NEEDED), 'symbol_order': NEEDED,
            'all_candidates': [hex(c) for c in candidates]}


def scan_macho_segnames(macho):
    """Tier-2: __LINKEDIT + __DATA + __PAGEZERO segment-name strings."""
    cstr = macho.get_section('__TEXT', '__cstring')
    if not cstr: return None
    blob = macho.buf[cstr.offset : cstr.offset + cstr.size]
    a = blob.find(b'__LINKEDIT\x00')
    b = blob.find(b'__DATA\x00')
    c = blob.find(b'__PAGEZERO\x00')
    if a < 0 or b < 0 or c < 0: return None
    return {
        'linkedit_addr': cstr.addr + a,
        'data_addr':     cstr.addr + b,
        'pagezero_addr': cstr.addr + c,
    }


def scan_telemetry_template(macho):
    """Tier-2: JSON template fields."""
    cstr = macho.get_section('__TEXT', '__cstring')
    if not cstr: return None
    blob = macho.buf[cstr.offset : cstr.offset + cstr.size]
    a = blob.find(b'{"a":"')
    if a < 0: return None
    # collect ~64 bytes of context to confirm
    chunk = blob[a : a + 96]
    fields = []
    for f in ['"a":', '"b":', '"c":', '"f":', '"g":', '"h":', '"i":']:
        if f.encode() in chunk:
            fields.append(f.strip(':"'))
    return {'addr': cstr.addr + a, 'fields': fields}


def scan_mba_constants(macho):
    """Tier-2: search __text for the three MBA magic constants."""
    txt = macho.get_section('__TEXT', '__text')
    if not txt: return None
    body = macho.buf[txt.offset : txt.offset + txt.size]
    consts = {
        'mba_iv_a (0xA9FE7949F858063D)':  struct.pack('<Q', 0xA9FE7949F858063D),
        'mba_iv_b (0x560186B607A7F9C3)':  struct.pack('<Q', 0x560186B607A7F9C3),
        'mba_c (0x894DD485A2BDBA5)':      struct.pack('<Q', 0x0894DD485A2BDBA5),
        'mba_c+1 (0x894DD485A2BDBA6)':    struct.pack('<Q', 0x0894DD485A2BDBA6),
        'mba_c+2 (0x894DD485A2BDBA7)':    struct.pack('<Q', 0x0894DD485A2BDBA7),
        'mba_comp (0xF76B22B7A5D42459)':  struct.pack('<Q', 0xF76B22B7A5D42459),
    }
    out = {}
    for name, p in consts.items():
        first = body.find(p)
        if first >= 0:
            out[name] = txt.addr + first
    return out or None


def scan_build_specific(macho):
    """Tier-3: this-build-specific bytes (key, mini-header, version)."""
    findings = {}
    # 32-byte SIMD pool
    key = bytes.fromhex('1134222A1B335A7B' * 4)
    idx = macho.buf.find(key)
    if idx >= 0:
        findings['simd_literal_pool_addr'] = _file_to_vmaddr(macho, idx)
    # 13-byte mini-header pattern
    mh = bytes([0x06,0x04,0x06,0x13,0x02,0x06,0x65,0x05,0x10,0x1C,0x1F,0x03,0x73])
    # repeated form (twice w/ overlap = 26 bytes total)
    mh_dup = mh + mh
    idx = macho.buf.find(mh_dup)
    if idx >= 0:
        findings['miniheader_addr'] = _file_to_vmaddr(macho, idx)
    # version string
    idx = macho.buf.find(b'1.10.3\x00')
    if idx >= 0:
        findings['version_string_addr'] = _file_to_vmaddr(macho, idx)
    return findings or None


def scan_init_funcs(macho):
    """Read __mod_init_func entries."""
    s = macho.get_section('__DATA', '__mod_init_func')
    if not s: return None
    out = []
    for i in range(s.size // 8):
        va = struct.unpack_from('<Q', macho.buf, s.offset + i*8)[0]
        out.append(va)
    return out


# ─────────────────── vmaddr ↔ fileoff helpers ───────────────────

def _vmaddr_to_file(macho, va):
    for s in macho.segments:
        if s.vmaddr <= va < s.vmaddr + s.vmsize:
            return s.fileoff + (va - s.vmaddr)
    return -1

def _file_to_vmaddr(macho, fo):
    for s in macho.segments:
        if s.fileoff <= fo < s.fileoff + s.filesize:
            return s.vmaddr + (fo - s.fileoff)
    return 0


# ─────────────────── main ───────────────────

def run_all(macho):
    out = {}
    out['build_path']         = scan_buildpath(macho)
    tails                     = scan_dispatch_tails(macho)
    out['dispatch_tails']     = {'count': len(tails) if tails else 0,
                                 'first_match_addr': tails[0] if tails else None}
    out['dispatch_table']     = scan_dispatch_table(macho, tails or [])
    out['vm_bytecode_tape']   = scan_bytecode_tape(macho)
    out['at_resolver_table']  = scan_at_resolver_table(macho)
    out['macho_segnames']     = scan_macho_segnames(macho)
    out['telemetry_template'] = scan_telemetry_template(macho)
    out['mba_constants']      = scan_mba_constants(macho)
    out['build_specific']     = scan_build_specific(macho)
    out['mod_init_funcs']     = scan_init_funcs(macho)
    return out


def format_human(results):
    L = []
    def line(s): L.append(s)
    line('=' * 72)
    line('bqmhouj signature scan')
    line('=' * 72)

    bp = results.get('build_path')
    if bp:
        line(f'  ★ Tier-1  build path     : {bp}')
    else:
        line('  ★ Tier-1  build path     : NOT FOUND')

    dt = results.get('dispatch_tails') or {}
    line(f'  ★ Tier-1  dispatch tails : {dt.get("count", 0)} matches '
         f'(first @ {dt.get("first_match_addr") and hex(dt["first_match_addr"])})')

    dtab = results.get('dispatch_table')
    if dtab:
        line(f'  ★ Tier-1  dispatch table : @ {dtab["addr"]:#x}  with {dtab["entries"]} entries')
    else:
        line('  ★ Tier-1  dispatch table : NOT FOUND')

    tape = results.get('vm_bytecode_tape')
    if tape:
        line(f'  ★ Tier-1  bytecode tape  : @ {tape["start"]:#x}  size={tape["size_estimate"]:#x}  '
             f'first-opcode=0x{tape["first_opcode"]:x} ({tape["first_opcode"]})')
    rt = results.get('at_resolver_table')
    if rt:
        line(f'  ○ Tier-2  AT resolver    : @ {rt["addr"]:#x}  ({rt["entries"]} entries)')
    else:
        line('  ○ Tier-2  AT resolver    : NOT FOUND (sequence not present)')

    segs = results.get('macho_segnames')
    if segs:
        line(f'  ○ Tier-2  segnames       : __LINKEDIT @ {segs["linkedit_addr"]:#x}, '
             f'__DATA @ {segs["data_addr"]:#x}, __PAGEZERO @ {segs["pagezero_addr"]:#x}')
    tmpl = results.get('telemetry_template')
    if tmpl:
        line(f'  ○ Tier-2  JSON template  : @ {tmpl["addr"]:#x}  fields={tmpl["fields"]}')

    mba = results.get('mba_constants') or {}
    if mba:
        line(f'  ○ Tier-2  MBA constants  : {len(mba)} found')
        for n, a in mba.items():
            line(f'                              {n:<40} @ {a:#x}')
    bs = results.get('build_specific') or {}
    if bs:
        line(f'  • Tier-3  build-specific :')
        for n, a in bs.items():
            line(f'                              {n:<32} @ {a:#x}')
    inits = results.get('mod_init_funcs') or []
    if inits:
        line(f'           __mod_init_func :')
        for i, a in enumerate(inits):
            line(f'                              [{i}] @ {a:#x}')
    line('=' * 72)
    return '\n'.join(L)


def format_idc(results):
    """Emit an IDA .idc script that names+comments the addresses found."""
    L = ['#include <idc.idc>', 'static main() {']
    def cmd(addr, name, kind='function'):
        L.append(f'    set_name(0x{addr:x}, "{name}", SN_NOCHECK | SN_FORCE);')
    def cmt(addr, text):
        text = text.replace('"', '\\"').replace('\n', ' ')
        L.append(f'    set_cmt(0x{addr:x}, "{text}", 0);')

    bp = results.get('build_path')
    if bp:
        cmt(0x0, f'BUILD PATH: {bp}')
    dt = (results.get('dispatch_table') or {}).get('addr')
    if dt:
        cmd(dt, 'off_VM_DISPATCH_TABLE', 'data')
        cmt(dt, f'VM dispatch table ({results["dispatch_table"]["entries"]} entries) — threaded-tail-call indexed by u32 opcode')
    tape = results.get('vm_bytecode_tape')
    if tape:
        cmd(tape['start'], 'VM_BYTECODE_TAPE', 'data')
        cmt(tape['start'], f'VM bytecode tape start — first opcode {tape["first_opcode"]}')
    rt = (results.get('at_resolver_table') or {}).get('addr')
    if rt:
        cmd(rt, 'AT_RESOLVER_TABLE', 'data')
        cmt(rt, 'Anti-tamper fn-ptr table: getpid,sysctl,memset,dlopen,dlsym,dlclose,task_info,fopen,fclose,memcpy,stat,access,abort,exit,task_threads,thread_resume,thread_suspend,abort(dup)')
    inits = results.get('mod_init_funcs') or []
    for i, a in enumerate(inits):
        cmd(a, f'InitFunc_{i}', 'function')

    L.append('}')
    return '\n'.join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('binary')
    ap.add_argument('--format', choices=['human', 'json', 'idc'], default='human')
    args = ap.parse_args()
    if not os.path.isfile(args.binary):
        print(f'error: {args.binary} not found', file=sys.stderr); sys.exit(2)
    m = MachO(args.binary)
    res = run_all(m)
    if args.format == 'json':
        print(json.dumps(res, indent=2, default=str))
    elif args.format == 'idc':
        print(format_idc(res))
    else:
        print(format_human(res))


if __name__ == '__main__':
    main()
