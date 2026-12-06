#!/usr/bin/env python3
"""R463 main-session rule-D independent recompute. No reliance on subagent output."""
import hashlib, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r463/main_recompute.txt'
d = EXE.read_bytes()
pe = pefile.PE(str(EXE))
IB = pe.OPTIONAL_HEADER.ImageBase
SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
lines = []
def p(s=''):
    lines.append(str(s)); print(s)

p('=== R463 main rule-D recompute ===')
p('len=%d' % len(d))
p('sha256=%s' % hashlib.sha256(d).hexdigest())
p('sha_expected_match=%s' % (hashlib.sha256(d).hexdigest() == SHA_EXP))
p('ImageBase=0x%x' % IB)
for s in pe.sections:
    nm = s.Name.decode('utf8', 'replace').rstrip('\x00')
    if nm in ('.text', '.rdata'):
        p('section %s VA=0x%x raw=0x%x vsize=0x%x rsize=0x%x' % (
            nm, IB + s.VirtualAddress, s.PointerToRawData, s.Misc_VirtualSize, s.SizeOfRawData))

def off2va(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return IB + s.VirtualAddress + (off - s.PointerToRawData)
    return None

def va2off(va):
    rva = va - IB
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

T = 0x7D0A20
# bare rel32 scan of whole image, computing target from E8's own VA
sites = {}
for i in range(len(d) - 5):
    if d[i] != 0xE8:
        continue
    va = off2va(i)
    if va is None:
        continue
    rel = struct.unpack_from('<i', d, i + 1)[0]
    tgt = va + 5 + rel
    if tgt == T:
        sites[va] = (d[i:i + 5].hex(), rel)
p('direct_E8_to_0x7D0A20_count=%d' % len(sites))
for va in sorted(sites):
    p('  site=0x%x bytes=%s rel=0x%x' % (va, sites[va][0], sites[va][1] & 0xffffffff))

EXP_SITES = [0x7c9549, 0x7c9660, 0x7cc8da, 0x7cdddb, 0x7cde0c,
             0x7ce014, 0x7ce02c, 0x7d0fcf, 0x7d1013, 0x7d48b1, 0x7d5edc]
p('sites_match_R460_set=%s' % (sorted(sites) == EXP_SITES))

# three target points of R463, verify own bytes and rel32
for va in (0x7D0FCF, 0x7D1013, 0x7CE02C, 0x7CDDDB, 0x7CDE0C):
    off = va2off(va)
    e8 = d[off:off + 5]
    rel = struct.unpack_from('<i', d, off + 1)[0]
    tgt = va + 5 + rel
    p('target 0x%x: bytes=%s rel=%d own_target=0x%x in_set=%s' % (
        va, e8.hex(), rel, tgt, va in sites))

# consecutive-call prefix identity 0x7D0FCF vs 0x7D1013: bytes before E8 are identical
o1, o2 = va2off(0x7D0FCF), va2off(0x7D1013)
p('prefix_8B_before_FCF=%s' % d[o1 - 5:o1].hex())
p('prefix_8B_before_1013=%s' % d[o2 - 5:o2].hex())
p('prefix_identical=%s' % (d[o1 - 5:o1] == d[o2 - 5:o2]))
# rel32 delta equals VA delta for same target
p('rel_delta=%d va_delta=%d consistent=%s' % (
    struct.unpack_from('<i', d, o2 + 1)[0] - struct.unpack_from('<i', d, o1 + 1)[0],
    0x7D1013 - 0x7D0FCF,
    (struct.unpack_from('<i', d, o2 + 1)[0] - struct.unpack_from('<i', d, o1 + 1)[0]) == -(0x7D1013 - 0x7D0FCF)))

# counter-controls: wrong anchor, random anchor, deadbeef, function entry
for anchor, label in ((0x7D0A21, 'wrong'), (0x7D0A22, 'random')):
    cnt = 0
    for i in range(len(d) - 5):
        if d[i] != 0xE8:
            continue
        va = off2va(i)
        if va is None:
            continue
        if va + 5 + struct.unpack_from('<i', d, i + 1)[0] == anchor:
            cnt += 1
    p('anchor_%s_0x%x_hits=%d' % (label, anchor, cnt))
p('deadbeef_hits=%d' % d.count(bytes.fromhex('deadbeef')))
p('func_entry_hits=%d' % d.count(bytes.fromhex('558bec57568b750c8b4d108b7d088bc1')))
for hx in ('e84cfaffff', 'e808faffff', 'e8ef290000', 'e8402c0000', 'e80f2c0000'):
    p('raw_%s_hits=%d' % (hx, d.count(bytes.fromhex(hx))))

# local post-call writeback scan at the three target points: local detail decode only
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
for va in (0x7D0FCF, 0x7D1013, 0x7CE02C):
    off = va2off(va)
    start = max(0, off - 0x60)
    buf = d[start:off + 0x60]
    insns = list(md.disasm(buf, off2va(start)))
    p('--- local decode around 0x%x insn_count=%d ---' % (va, len(insns)))
    for ins in insns:
        if ins.address < va - 0x30 or ins.address > va + 0x40:
            continue
        if any(tok in ins.op_str for tok in ('[esi]', '[esi + 4]', '[ebp + 8]', 'edi')) or ins.mnemonic in ('call', 'add', 'sub'):
            p('  0x%x: %-28s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

p('=== END ===')
OUT.write_text('\n'.join(lines) + '\n', encoding='utf8')
print('WROTE', OUT)
