#!/usr/bin/env python3
"""
Read data/dumps/opcode_handler_table.csv and emit statistics about the VM
dispatch table: handler size histogram, address range, gap analysis, etc.

Stdlib-only.
"""
import os, sys, csv, json
from collections import Counter

ROOT  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_F = os.path.join(ROOT, 'data', 'dumps', 'opcode_handler_table.csv')
INFO  = os.path.join(ROOT, 'data', 'dumps', 'opcode_handler_info.json')

def main():
    if not os.path.isfile(CSV_F):
        print('Missing', CSV_F); sys.exit(2)
    with open(CSV_F) as f:
        rows = list(csv.DictReader(f))
    print(f'Total opcodes: {len(rows)}')

    addrs = [int(r['handler_addr'], 16) for r in rows]
    print(f'Handler address range: {min(addrs):#x} .. {max(addrs):#x}')
    uniq = set(addrs)
    print(f'Unique handlers: {len(uniq)}  (dupes: {len(addrs)-len(uniq)})')

    if not os.path.isfile(INFO):
        print('(No info.json — skipping size analysis. Regenerate via IDA scripting.)')
        return

    with open(INFO) as f:
        info = json.load(f)
    sizes = []
    for k, v in info.items():
        s = v.get('size')
        if isinstance(s, str):
            try: s = int(s, 16) if s.startswith('0x') else int(s)
            except: s = None
        if s: sizes.append(s)
    print(f'\\nHandler size: n={len(sizes)}  min={min(sizes)}  max={max(sizes)}  mean={sum(sizes)//len(sizes)}')

    # Histogram
    bins = [0, 64, 128, 256, 512, 1024, 2048, 4096, 8192]
    hist = Counter()
    for s in sizes:
        for i, b in enumerate(bins):
            if s <= b:
                hist[b] += 1; break
        else:
            hist[bins[-1]+1] += 1
    print('\\nSize histogram:')
    for b in sorted(hist):
        bar = '#' * (hist[b] * 60 // max(hist.values()))
        print(f'  <={b:>6}  {hist[b]:>5}  {bar}')

if __name__ == '__main__':
    main()
