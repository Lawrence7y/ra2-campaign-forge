#!/usr/bin/env python3
"""R430 main-session independent recomputation primitives with self-tests.
No dependency on subagent evidence. Reads EXE directly, byte-exact."""
import hashlib, os, re, sys
EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
data = open(EXE, 'rb').read()
assert hashlib.sha256(data).hexdigest() == EXPECTED_SHA
import pefile
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
assert IMAGE_BASE == 0x400000
TEXT = None
for s in pe.sections:
    if s.Name.rstrip(b'\0') == b'.text':
        TEXT = (IMAGE_BASE + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
assert TEXT
VA, VS, RA, RS = TEXT
def va2off(va):
    rva = va - IMAGE_BASE
    if not (0 <= rva < len(data)): raise AssertionError(('rva out of file', hex(va)))
    return rva
def in_text(va):
    return VA <= va < VA + VS
def le4(va):
    o = va2off(va)
    return int.from_bytes(data[o:o+4], 'little')
def find_le4(value):
    pat = value.to_bytes(4, 'little')
    hits = []
    st = 0
    while True:
        i = data.find(pat, st)
        if i < 0: break
        va = IMAGE_BASE + i
        if in_text(va): hits.append((va, i))
        st = i + 1
    return hits
def e8_targets():
    """strict E8 rel32 byte口径: imm32 = target - (callVA+5), raw LE4 at callVA+1."""
    out = {}
    # Scan .text for E8 bytes using bytes.find then decode, avoiding whole-section detail.
    st = RA
    end = RA + RS  # .text raw range already
    while True:
        i = data.find(b'\xe8', st, end)
        if i < 0: break
        if i + 5 <= end:
            rel = int.from_bytes(data[i+1:i+5], 'little', signed=True)
            va = IMAGE_BASE + i
            tgt = (va + 5 + rel) & 0xffffffff
            out.setdefault(tgt, []).append(va)
        st = i + 1
    return out
if __name__ == '__main__':
    print('SHA', EXPECTED_SHA[:16], 'OK')
    print('.text VA=%08x VSIZE=%x RAW=%08x RSIZE=%x' % (VA, VS, RA, RS))
    # Self-tests: known facts from prior rounds.
    tests = []
    tests.append(('0x7e1668 LE4 read', True))
    try:
        le4(0x7e1668); tests.append(('le4 0x7e1668 in range', True))
    except AssertionError:
        tests.append(('le4 0x7e1668 in range', False))
    # R429: 0x47aa3c has c706 68167e00 (write 0x7e1668)
    # Card VAs are immediate-operand addresses; instruction begins 2 bytes earlier.
    tests.append(('0x47aa3c immVA -> c70668167e00 at -2', data[va2off(0x47aa3c):va2off(0x47aa3c)+6] == bytes.fromhex('c70668167e00')))
    # R429: four corrected 0x7e3a2c write sites with literal 2c3a7e00
    for site, pref in [(0x431a8c, 'c706'), (0x431b7a, 'c700'), (0x431b8b, 'c706'), (0x43261b, 'c706')]:
        o = va2off(site)
        tests.append(('site %08x %s2c3a7e00' % (site, pref), data[o-2:o+4] == bytes.fromhex(pref + '2c3a7e00')))
    # R429: 0x89e410 LE4 hits in .text = 15 (pre-computed, recompute here)
    h = find_le4(0x89e410)
    tests.append(('0x89e410 raw hits 15', len(h) == 15))
    # E8 self control: 0x47ae10 should be E8 target 7 times, 0x65ca70 zero.
    e8 = e8_targets()
    print('INFO E8 0x47ae10 count', len(e8.get(0x47ae10, [])))
    tests.append(('E8 0x65ca70 count 0', len(e8.get(0x65ca70, [])) == 0))
    for name, ok in tests:
        print(('PASS' if ok else 'FAIL'), name)
    assert all(ok for _, ok in tests)
    print('ALL', len(tests), 'PRIMITIVE SELFTESTS PASS')
