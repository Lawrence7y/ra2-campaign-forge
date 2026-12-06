#!/usr/bin/env python3
# R469 main-session independent recomputation (rule D) for card A + baselines.
import os
import sys
import re
import struct
import hashlib

BASE = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(BASE, 'ra2bench/gamemd.exe')
GATE = os.path.join(BASE, 'lead/next_re_20261117_r14')
D = open(EXE, 'rb').read()
checks = []


def ck(name, ok, detail=''):
    checks.append((name, bool(ok), detail))
    print(('PASS' if ok else 'FAIL'), name, detail)


ck('EXE sha', hashlib.sha256(D).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
   hashlib.sha256(D).hexdigest())
ck('EXE size', len(D) == 4825360, str(len(D)))

# PE section table from raw headers.
pe_off = struct.unpack_from('<I', D, 0x3C)[0]
coff = pe_off + 4
opt_size = struct.unpack_from('<H', D, coff + 16)[0]
opt = coff + 20
nsec = struct.unpack_from('<H', D, coff + 2)[0]
secs = []
for i in range(nsec):
    so = opt + opt_size + i * 40
    nm = D[so:so + 8].rstrip(b'\x00').decode('latin-1')
    vsz, va, rsz, raw = struct.unpack_from('<IIII', D, so + 8)
    secs.append((nm, va, raw, vsz, rsz))


def rva2off(rva):
    for nm, va, raw, vsz, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            return raw + rva - va
    return None


def cstr(off):
    end = D.find(b'\x00', off)
    return D[off:end].decode('latin-1')


# Import descriptor + INT strict proof for IAT 0x7E1298.
imp_rva, imp_sz = struct.unpack_from('<II', D, opt + 96 + 8)
found = None
di = 0
while True:
    do = rva2off(imp_rva + di * 20)
    if do is None:
        break
    oft, tds, fc, nr, ft = struct.unpack_from('<IIIII', D, do)
    if not oft and not tds and not fc and not nr and not ft:
        break
    dll = cstr(rva2off(nr))
    idx = 0
    while True:
        eo = rva2off(oft + idx * 4)
        val = struct.unpack_from('<I', D, eo)[0]
        if not val:
            break
        if val & 0x80000000:
            hno = None
            hint = None
            nm = 'ordinal#%d' % (val & 0xFFFF)
        else:
            hno = rva2off(val)
            hint = struct.unpack_from('<H', D, hno)[0]
            nm = cstr(hno + 2)
        iava = 0x400000 + ft + idx * 4
        if iava == 0x7E1298:
            found = (dll, nm, hint, idx, ft, val)
        idx += 1
    di += 1
ck('IAT HeapCreate', found is not None and found[:4] == ('KERNEL32.dll', 'HeapCreate', 411, 114), repr(found))


def positions(pat):
    return [m.start() for m in re.finditer(re.escape(pat), D)]


# Raw call anchors and controls.
main = positions(bytes.fromhex('ff1598127e00'))
ck('main anchor count 1', len(main) == 1, str([hex(0x400000 + p) for p in main]))
ck('main operand', len(main) == 1 and struct.unpack_from('<I', D, main[0] + 2)[0] == 0x7E1298)
pos = positions(bytes.fromhex('ff1578127e00'))
ck('positive control 5', len(pos) == 5 and 0x7C94B3 - 0x400000 in pos, str([hex(0x400000 + p) for p in pos]))
for hx in ('ff1598127e01', 'ff1597127e00', 'ff1599127e00', 'ff159a127e00', 'deadbeef'):
    n = len(positions(bytes.fromhex(hx)))
    ck('negative control ' + hx, n == 0, str(n))

# Bounded detail disassembly only, never whole .text with detail=True.
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
hit = main[0]
w0 = hit - 0xC0
win = list(md.disasm(D[w0:hit + 0xC0], 0x400000 + w0))
by = {i.address: i for i in win}
ck('push 0 at 7CF6B3', by.get(0x7CF6B3) is not None and by[0x7CF6B3].mnemonic == 'push' and by[0x7CF6B3].op_str in ('0', '0x0'))
ck('push 0x1000 at 7CF6B9', by.get(0x7CF6B9) is not None and by[0x7CF6B9].mnemonic == 'push' and by[0x7CF6B9].op_str == '0x1000')
ck('push eax at 7CF6C1', by.get(0x7CF6C1) is not None and by[0x7CF6C1].mnemonic == 'push' and by[0x7CF6C1].op_str == 'eax')
ck('xor eax at 7CF6B1', by.get(0x7CF6B1) is not None and by[0x7CF6B1].mnemonic == 'xor' and by[0x7CF6B1].op_str == 'eax, eax')
ck('sete al at 7CF6BE', by.get(0x7CF6BE) is not None and by[0x7CF6BE].mnemonic == 'sete' and by[0x7CF6BE].op_str == 'al')
ck('call at 7CF6C2', by.get(0x7CF6C2) is not None and by[0x7CF6C2].bytes.hex() == 'ff1598127e00')
ck('EAX writeback to B78B9C', by.get(0x7CF6CA) is not None and by[0x7CF6CA].bytes.hex() == 'a39c8bb700'
   and by[0x7CF6CA].op_str == 'dword ptr [0xb78b9c], eax')
ck('prologue at 7CF64C', D[0x7CF64C - 0x400000:0x7CF64C - 0x400000 + 3].hex() == '558bec')
ck('ret at 7CF6E8', by.get(0x7CF6E8) is not None and by[0x7CF6E8].mnemonic == 'ret')
fn = list(md.disasm(D[0x7CF64C - 0x400000:0x7CF6E9 - 0x400000], 0x7CF64C))
e8 = [hex(i.address) for i in fn if i.mnemonic == 'call' and i.bytes[:1] == b'\xe8']
ff = [hex(i.address) for i in fn if i.mnemonic == 'call' and i.bytes[:1] == b'\xff']
ck('E8 calls in function = 4', len(e8) == 4, str(e8))
ck('FF calls in function = 2', len(ff) == 2, str(ff))
xref = 0
e8_total = 0
for m in re.finditer(b'\xe8', D):
    p = m.start()
    if p + 5 > len(D):
        continue
    rel = struct.unpack_from('<i', D, p + 1)[0]
    tgt = (0x400000 + p + 5 + rel) & 0xFFFFFFFF
    e8_total += 1
    if tgt == 0x7CF64C:
        xref += 1
ck('E8 raw scan total 82661', e8_total == 82661, str(e8_total))
ck('E8 xref to entry 1', xref == 1, str(xref))

# Artifacts and five CR baselines.
for name in ('cardA_summary.md', 'cardA_evidence.txt', 'cardB_summary.md', 'cardB_evidence.txt', 'cardA_forensic.py'):
    p = os.path.join(BASE, '_r469', name)
    ck('artifact ' + name, os.path.isfile(p) and os.path.getsize(p) > 0, str(os.path.getsize(p)) if os.path.isfile(p) else 'missing')
for name, p, cr in (
    ('R14', os.path.join(GATE, 'R14_COMMON.md'), 1081),
    ('LEDGER', os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md'), 337),
    ('LOCK', os.path.join(BASE, 'lead/LEAD_LOCK'), 137),
    ('BOARD', os.path.join(GATE, 'STATUS_BOARD.md'), 0),
    ('ARCHIVE', os.path.join(GATE, 'BOARD_ARCHIVE.md'), 2952),
):
    cr_now = open(p, 'rb').read().count(b'\r')
    ck('baseline ' + name, cr_now == cr, 'CR=' + str(cr_now))

ok = sum(1 for _, good, _ in checks if good)
print('RESULT %d/%d' % (ok, len(checks)))
print('FAILURES', [n for n, good, _ in checks if not good])
sys.exit(0 if ok == len(checks) else 1)
