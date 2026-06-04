#!/usr/bin/env python3
"""
Brute-force candidate decryptions of the high-entropy blob @ 0x14774D0 (116 bytes)
and the smaller xor-looking blob @ 0x14773C0..0x14774D0.

Candidate keys harvested from data dumps:
- KEY8  = 11 34 22 2A 1B 33 5A 7B  (literal8 @ 0x12D04D0, repeats 4x => 32 bytes)
- KEY16 = above repeated to 16 bytes
- KEY32 = above repeated to 32 bytes
- XOR1  = single-byte XOR brute force
"""
import struct, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUMPS = os.path.join(ROOT, 'data', 'dumps')

# Load blobs
blob_big   = open(os.path.join(DUMPS, 'at_encrypted_blob.bin'), 'rb').read()
# Region 0x14773C0..0x14774D0 (XOR-looking) wasn't dumped — embed directly:
BLOB_SMALL = bytes.fromhex(
    "151D15081B16071D1617060B13050B1013131B0C1653045B191D70195A06015D"
    "43050B4D5C0A0A0711080507000445"  # rest before 0x14773F5 used elsewhere
)

KEY8 = bytes.fromhex("1134222A1B335A7B")
KEY16 = KEY8 * 2
KEY32 = KEY8 * 4

def xor_brute(data, label):
    print(f'\n== {label} 1-byte XOR brute (top candidates) ==')
    best = []
    for k in range(256):
        out = bytes(b ^ k for b in data)
        score = sum(1 for b in out if 0x20 <= b < 0x7F)
        best.append((score, k, out))
    best.sort(reverse=True)
    for score, k, out in best[:4]:
        try:
            print(f'  k=0x{k:02x}  score={score}/{len(data)}: {out.decode("ascii","replace")[:80]}')
        except: pass

def aes_try(data, key, label):
    try:
        from Crypto.Cipher import AES
    except ImportError:
        return
    for mode_name, mode in [('ECB', AES.MODE_ECB), ('CBC0iv', AES.MODE_CBC)]:
        try:
            if mode == AES.MODE_CBC:
                c = AES.new(key, mode, iv=b'\x00'*16)
            else:
                c = AES.new(key, mode)
            n = (len(data) // 16) * 16
            pt = c.decrypt(data[:n])
            printable = sum(1 for b in pt if 0x20 <= b < 0x7F)
            print(f'  {label} key{len(key)*8} {mode_name}: ascii={printable}/{n}: {pt[:64]!r}')
        except Exception as e:
            print(f'  {label} key{len(key)*8} {mode_name}: ERR {e}')

def des_try(data, key, label):
    try:
        from Crypto.Cipher import DES
    except ImportError:
        return
    if len(key) != 8:
        return
    for mode_name, mode in [('ECB', DES.MODE_ECB), ('CBC0iv', DES.MODE_CBC)]:
        try:
            if mode == DES.MODE_CBC:
                c = DES.new(key, mode, iv=b'\x00'*8)
            else:
                c = DES.new(key, mode)
            n = (len(data) // 8) * 8
            pt = c.decrypt(data[:n])
            printable = sum(1 for b in pt if 0x20 <= b < 0x7F)
            print(f'  {label} DES {mode_name}: ascii={printable}/{n}: {pt[:64]!r}')
        except Exception as e:
            print(f'  {label} DES {mode_name}: ERR {e}')

print('=== BIG BLOB (0x14774D0, %d bytes) ===' % len(blob_big))
xor_brute(blob_big, 'big')
aes_try(blob_big, KEY16, 'big')
aes_try(blob_big, KEY32, 'big')
des_try(blob_big, KEY8, 'big')

print('\n=== SMALL BLOB (0x14773C0, %d bytes) ===' % len(BLOB_SMALL))
xor_brute(BLOB_SMALL, 'small')
aes_try(BLOB_SMALL, KEY16, 'small')
des_try(BLOB_SMALL, KEY8, 'small')

print('\n=== Try running-XOR with KEY8 (gamma cipher) ===')
def gamma(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

for src in (blob_big, BLOB_SMALL):
    for k in (KEY8, KEY16, KEY32):
        out = gamma(src, k)
        printable = sum(1 for b in out if 0x20 <= b < 0x7F)
        if printable > len(src) * 0.5:
            print(f'  gamma(key{len(k)*8}, blob{len(src)}): ascii={printable}/{len(src)}')
            print(f'    {out!r}')
