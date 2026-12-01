#!/usr/bin/env python3
# R284-C-AUDIT round 3: settle P9 second-exit question with corrected (rel8+rel32) xref scan,
# P11 tail, P1 entry bytes, atexit callee evidence.
import struct
import pefile
import capstone as cs

IMG = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data = open(IMG, 'rb').read()
pe = pefile.PE(IMG, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode('latin1'), BASE + s.VirtualAddress,
         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in SECS if s[0] == '.text'][0]

def va2off(va):
    for n, sv, vs, pr, sr in SECS:
        if sv <= va < sv + vs and (va - sv) < sr:
            return pr + (va - sv)
    return None

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32); md.detail = True

def dis(a, b):
    o = va2off(a)
    out = []
    for i in md.disasm(data[o:o + (b - a)], a):
        out.append(i)
        if i.address + i.size > b:
            break
    return out

# single brute-force pass over .text: bucket every rel8 cond/unjump + rel32 branch by target
INDEX = {}
_, _sv, _vs, _pr, _sr = TEXT
_blob = data[_pr:_pr + min(_vs, _sr)]
for p in range(len(_blob) - 6):
    b = _blob[p]
    if 0x70 <= b <= 0x7f or b == 0xeb:
        t = _sv + p + 2 + struct.unpack_from('<b', _blob, p + 1)[0]
        INDEX.setdefault((t, 'rel8_' + hex(b)), []).append(_sv + p)
    elif b in (0xe8, 0xe9):
        t = _sv + p + 5 + struct.unpack_from('<i', _blob, p + 1)[0]
        INDEX.setdefault((t, 'e8' if b == 0xe8 else 'e9'), []).append(_sv + p)
    elif b == 0x0f and 0x80 <= _blob[p + 1] <= 0x8f:
        t = _sv + p + 6 + struct.unpack_from('<i', _blob, p + 2)[0]
        INDEX.setdefault((t, 'rel32_0f' + hex(_blob[p + 1])), []).append(_sv + p)

def xrefs(lo, hi):
    hits = []
    for (t, kind), lst in INDEX.items():
        if lo <= t <= hi:
            hits.extend((hex(a), kind, hex(t)) for a in lst)
    hits.sort(key=lambda x: int(x[0], 16))
    return hits

print('== P9: corrected xref scan (rel8 + rel32) ==')
for lo, hi, label in ((0x538780, 0x538780, 'entry_538780'),
                      (0x5387b5, 0x5387cd, 'inside_5387b5..5387cd'),
                      (0x5387d0, 0x5387d0, 'entry_5387d0'),
                      (0x5388a0, 0x5388a0, 'entry_5388a0')):
    h = xrefs(lo, hi)
    print(' target_range', label, 'hits', len(h))
    for x in h[:8 if label != 'entry_538780' else 60]:
        print('   ', x)
    if label == 'entry_538780':
        print('   call_vs_jmp', {k: sum(1 for x in h if x[1] == k) for k in set(x[1] for x in h)})

print('\n== P9: full listing 0x538780..0x5387d0 with sizes ==')
t = 0
for i in dis(0x538780, 0x5387d0):
    t += 1
    print('  %08x sz%d %-8s %s' % (i.address, i.size, i.mnemonic, i.op_str))
print('total_instrs', t, 'bytes', 0x5387d0 - 0x538780)

print('\n== P11: tail 0x538900..0x538940 ==')
for i in dis(0x538900, 0x538940):
    print('  %08x %-8s %s' % (i.address, i.mnemonic, i.op_str))

print('\n== P1: first 10 instructions at 0x532150 ==')
for i in dis(0x532150, 0x532180):
    print('  %08x %-8s %s' % (i.address, i.mnemonic, i.op_str))
print('xrefs to 0x532150 (e8 only):', [x for x in xrefs(0x532150, 0x532150) if x[1] == 'e8'][:6])
print('n_text_e8_callers_532150', sum(1 for x in xrefs(0x532150, 0x532150) if x[1] == 'e8'))

print('\n== P12: 0x7c978a caller evidence (atexit-like) ==')
h = [x for x in xrefs(0x7c978a, 0x7c978a) if x[1] == 'e8']
print('n_callers_of_7c978a', len(h))
for x in h[:12]:
    va = int(x[0], 16)
    ctx = dis(va - 6, va + 5)
    print('  caller', x[0], [('%08x' % i.address, i.mnemonic, i.op_str) for i in ctx])
