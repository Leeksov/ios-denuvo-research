#!/usr/bin/env python3
"""
Extract plaintext ASCII strings from any of the dumped sections, with
context. Mirrors the strings sweep used during the research.

Usage:
    python3 tools/strings_extract.py [path/to/file.bin] [--min N] [--base 0xVADDR]
"""
import sys, os

def extract(buf, min_len=4, base=0):
    """Yield (offset, string) for ASCII printable runs >= min_len."""
    out = []
    a = 0
    n = len(buf)
    while a < n:
        if 0x20 <= buf[a] <= 0x7E:
            sa = a
            while a < n and 0x20 <= buf[a] <= 0x7E:
                a += 1
            if a - sa >= min_len:
                out.append((sa + base, buf[sa:a].decode('latin-1')))
        else:
            a += 1
    return out

def main():
    args = sys.argv[1:]
    if not args or args[0] in ('-h', '--help'):
        print(__doc__); sys.exit(0)
    path = args[0]
    min_len = 4
    base = 0
    for i, a in enumerate(args):
        if a == '--min' and i+1 < len(args): min_len = int(args[i+1])
        if a == '--base' and i+1 < len(args): base = int(args[i+1], 0)
    with open(path, 'rb') as f:
        buf = f.read()
    for off, s in extract(buf, min_len=min_len, base=base):
        print(f'{off:08x}: {s!r}')

if __name__ == '__main__':
    main()
