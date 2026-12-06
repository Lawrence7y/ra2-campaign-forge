#!/usr/bin/env python3
import hashlib
import os
import struct
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TEXT_SHA = 'c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738'
PATHS = [
    (os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'), 1081, 'R14_COMMON'),
    (os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'), 337, 'LEDGER'),
    (os.path.join(ROOT, 'lead/LEAD_LOCK'), 137, 'LEAD_LOCK'),
    (os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md'), 0, 'STATUS_BOARD'),
    (os.path.join(ROOT, 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'), 2952, 'BOARD_ARCHIVE'),
]

results = []
def chk(name, ok, detail=''):
    results.append((name, bool(ok), str(detail)))

b = open(EXE, 'rb').read()
chk('exe_sha', hashlib.sha256(b).hexdigest() == EXE_SHA, hashlib.sha256(b).hexdigest())
peoff = struct.unpack_from('<I', b, 0x3c)[0]
chk('pe_signature', b[peoff:peoff+4] == b'PE\0\0')
imagebase = struct.unpack_from('<I', b, peoff + 24 + 28)[0]
nsec = struct.unpack_from('<H', b, peoff + 6)[0]
optsz = struct.unpack_from('<H', b, peoff + 20)[0]
secs = {}
for i in range(nsec):
    o = peoff + 24 + optsz + 40*i
    name = b[o:o+8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, va, rsize, roff = struct.unpack_from('<IIII', b, o+8)
    secs[name] = (va, vsize, roff, rsize)
chk('imagebase', imagebase == 0x400000, hex(imagebase))
chk('text_section_present', '.text' in secs, repr(sorted(secs)))
if '.text' not in secs:
    for n, ok, d in results:
        print('PASS' if ok else 'FAIL', n, d)
    print('TOTAL 0 PASS 0 FAIL 1')
    sys.exit(1)
tva, tvsize, troff, trsize = secs['.text']
text = b[troff:troff+trsize]
chk('text_va', imagebase + tva == 0x401000, hex(imagebase + tva))
chk('text_rva', tva == 0x1000, hex(tva))
chk('text_raw_size', trsize == 0x3e0000, hex(trsize))
chk('text_virtual_size', tvsize == 0x3df38d, hex(tvsize))
chk('text_sha', hashlib.sha256(text).hexdigest() == TEXT_SHA, hashlib.sha256(text).hexdigest())

def rd(va, n):
    off = va - (imagebase + tva)
    if off < 0 or off + n > len(text):
        return None
    return text[off:off+n]

def find_all(pat):
    out = []
    st = 0
    while True:
        k = text.find(pat, st)
        if k < 0:
            break
        out.append(imagebase + tva + k)
        st = k + 1
    return out

def call_sites(target):
    out = []
    st = 0
    while True:
        k = text.find(b'\xe8', st)
        if k < 0:
            break
        if k + 5 <= len(text):
            rel = struct.unpack_from('<i', text, k+1)[0]
            if (imagebase + tva + k + 5 + rel) & 0xffffffff == target:
                out.append(imagebase + tva + k)
        st = k + 1
    return out

wins = {
    'ctor_thunk': (0x4e7e30, bytes.fromhex('b9103da800e8268b2300')),
    'dtor_vptr': (0x4e7e58, bytes.fromhex('c705243da80084a57e00')),
    'init_write_18': (0x72097f, bytes.fromhex('894818')),
    'init_write_24': (0x72099a, bytes.fromhex('894824')),
    'call_7c9380': (0x7208dc, bytes.fromhex('e8')),
    'fld_284': (0x720e61, bytes.fromhex('d98284020000')),
    'call_7c5f00': (0x720e67, bytes.fromhex('e8')),
}
for name, (va, expect) in wins.items():
    got = rd(va, len(expect))
    chk('byte_window_' + name, got is not None and got[:len(expect)] == expect,
        got.hex() if got else 'UNREADABLE')

c720960 = call_sites(0x720960)
c7c5f00 = call_sites(0x7c5f00)
c7c9380 = call_sites(0x7c9380)
c7c5f01 = call_sites(0x7c5f01)
c408560 = call_sites(0x408560)
chk('call_720960_count', len(c720960) == 1, c720960)
chk('call_720960_site', c720960 == [0x4e7e35], c720960)
chk('call_7c5f00_count', len(c7c5f00) == 2029, len(c7c5f00))
chk('call_7c9380_count', len(c7c9380) == 6, c7c9380)
chk('call_7c5f01_negative', len(c7c5f01) == 0, c7c5f01)
chk('call_408560_count', len(c408560) == 1, c408560)
chk('call_408560_site', c408560 == [0x7208ce], c408560)
chk('call_7c9380_at_7208dc', 0x7208dc in c7c9380)
chk('call_7c5f00_at_720e67', 0x720e67 in c7c5f00)

vptr_writes = find_all(bytes.fromhex('c705243da80084a57e00'))
chk('vptr_write_count', len(vptr_writes) == 1, vptr_writes)
chk('vptr_write_site', vptr_writes == [0x4e7e58], vptr_writes)
movs = find_all(bytes.fromhex('b9103da800'))
chk('mov_ecx_a83d10_count', len(movs) == 114, len(movs))
chk('negative_a83d29', len(find_all(bytes.fromhex('b9293da800'))) == 0)
chk('negative_random_imm', len(find_all(bytes.fromhex('b9a7d86e00'))) == 0)

for path, want_cr, label in PATHS:
    if not os.path.exists(path):
        chk(label + '_exists', False, path)
        continue
    bb = open(path, 'rb').read()
    chk(label + '_cr', bb.count(b'\r') == want_cr, bb.count(b'\r'))
board = open(PATHS[3][0], 'rb').read()
chk('board_lines_le300', board.count(b'\n') + 1 <= 300, board.count(b'\n') + 1)

for name, ok, detail in results:
    print(('PASS' if ok else 'FAIL'), name, detail)
np = sum(1 for _, ok, _ in results if ok)
nf = len(results) - np
print('TOTAL', len(results), 'PASS', np, 'FAIL', nf)
print('EXE_SHA', hashlib.sha256(b).hexdigest())
print('TEXT_SHA', hashlib.sha256(text).hexdigest())
print('CALL_COUNTS', {'0x720960': len(c720960), '0x7c5f00': len(c7c5f00),
                     '0x7c9380': len(c7c9380), '0x7c5f01': len(c7c5f01),
                     '0x408560': len(c408560)})
sys.exit(0 if nf == 0 else 1)
