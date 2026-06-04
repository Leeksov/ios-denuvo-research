#!/usr/bin/env python3
"""
Re-extract section dumps from the bqmhouj Mach-O binary without IDA.

Reproduces (subset of) data/dumps/*.bin from the original binary, so the
research artefacts can be regenerated on a clean checkout.

Usage:
    python3 tools/dump_sections.py [bqmhouj] [data/dumps]

Stdlib-only.
"""
import os, sys, struct

DEFAULT_BINARY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bqmhouj')
DEFAULT_OUT    = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'dumps')

# (name, vmaddr_start, vmaddr_end)
REGIONS = [
    ('header.bin',            0x0000000, 0x0004000),
    ('const_rw.bin',          0x12D4778, 0x12E8D78),
    ('dispatch_table.bin',    0x12D48B0, 0x12E6328),
    ('entrypoints_pre.bin',   0x12D47C0, 0x12D48B0),
    ('pointer_tables.bin',    0x12E6328, 0x12E8D78),
    ('data_full.bin',         0x12E8D78, 0x1478C58),
    ('cancel_table_head.bin', 0x12E8D78, 0x12ECD78),
    ('at_resolver.bin',       0x1477400, 0x14774E0),
    ('at_encrypted_blob.bin', 0x14774E0, 0x14776E0),
    ('at_struct.bin',         0x1478C00, 0x1478C58),
    ('cstring.bin',           0x12C222C, 0x12CE588),
]

def parse_macho(path):
    """Return list of (segname, vmaddr, vmsize, fileoff, filesize)."""
    with open(path, 'rb') as f:
        data = f.read()
    magic, = struct.unpack_from('<I', data, 0)
    assert magic == 0xFEEDFACF, f'expected MH_MAGIC_64, got {magic:08x}'
    ncmds, sizeofcmds = struct.unpack_from('<II', data, 16)
    off = 32  # 64-bit header
    segs = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off+8:off+8+16].rstrip(b'\x00').decode('latin-1')
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
            segs.append((segname, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return data, segs

def vmaddr_to_file(segs, va):
    for sn, vma, vms, fo, fs in segs:
        if vma <= va < vma + vms:
            return fo + (va - vma)
    return None

def main(argv):
    binary = argv[1] if len(argv) > 1 else DEFAULT_BINARY
    out    = argv[2] if len(argv) > 2 else DEFAULT_OUT
    if not os.path.isfile(binary):
        print(f'Binary not found: {binary}', file=sys.stderr); sys.exit(2)
    os.makedirs(out, exist_ok=True)
    data, segs = parse_macho(binary)
    print(f'Mach-O segments ({len(segs)}):')
    for sn, vma, vms, fo, fs in segs:
        print(f'  {sn:<16} vmaddr={vma:#010x} vmsize={vms:#010x} fileoff={fo:#010x} filesize={fs:#010x}')
    print()
    for name, va_start, va_end in REGIONS:
        sz = va_end - va_start
        f0 = vmaddr_to_file(segs, va_start)
        if f0 is None:
            print(f'  [skip] {name}: vmaddr {va_start:#x} not in any segment'); continue
        chunk = data[f0:f0+sz]
        path = os.path.join(out, name)
        with open(path, 'wb') as f: f.write(chunk)
        print(f'  wrote {path} ({sz} B from file off {f0:#x})')

if __name__ == '__main__':
    main(sys.argv)
