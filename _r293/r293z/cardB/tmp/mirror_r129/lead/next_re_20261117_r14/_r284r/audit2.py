#!/usr/bin/env python3
# R284-C-AUDIT supplementary: nail P10/P11 internals, P3 ctor shape, vtable stride.
import struct
import pefile
import capstone as cs

IMG = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data = open(IMG, 'rb').read()
pe = pefile.PE(IMG, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode('latin1'), BASE + s.VirtualAddress,
         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def va2off(va):
    for n, sv, vs, pr, sr in SECS:
        if sv <= va < sv + vs and (va - sv) < sr:
            return pr + (va - sv)
    return None

def rd(va):
    o = va2off(va)
    return None if o is None else struct.unpack_from('<I', data, o)[0]

def rtti(vt):
    c = rd(vt - 4)
    if not c:
        return None, None
    td = rd(c + 0xc)
    o = va2off(td + 8)
    return (data[o:data.find(b'\0', o)].decode('latin1'), hex(c)) if td and o else (None, hex(c))

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32); md.detail = True

def dis(a, b):
    o = va2off(a)
    out = []
    for i in md.disasm(data[o:o + (b - a)], a):
        out.append(i)
        if i.address + i.size > b:
            break
    return out

print('== P10 full window 0x5387d0..0x5388a0 ==')
for i in dis(0x5387d0, 0x5388a0):
    print('   %08x %-8s %s' % (i.address, i.mnemonic, i.op_str))

print('\n== P11 full window 0x5388a0..0x538928 ==')
for i in dis(0x5388a0, 0x538928):
    print('   %08x %-8s %s' % (i.address, i.mnemonic, i.op_str))

print('\n== vtable stride / count across all 47 CommandClass vtables ==')
vts = []
for k in range(60):
    vt = 0x7eb84c + 0x28 * k
    nm, col = rtti(vt)
    if nm and 'CommandClass' in nm:
        vts.append((vt, col, nm))
print('contiguous_command_vtables', len(vts), hex(vts[0][0]), '..', hex(vts[-1][0]),
      'stride_ok', all(vts[i + 1][0] - vts[i][0] == 0x28 for i in range(len(vts) - 1)))
print('each_block_0x28_eq_4bpl_col_plus_9slots',
      all(rd(v[0] - 4) == int(v[1], 16) for v in vts))
first30 = [v[2] for v in vts[:38]]
rest = [v[2] for v in vts[38:]]
print('first38_rtti', first30)
print('last9_rtti', rest)
print('dup0x7eb84c_slots', [hex(rd(0x7eb84c + 4 * k)) for k in range(9)])
print('dword_after_9slots_7eb870', hex(rd(0x7eb870)), 'is_colptr_of_7eb874',
      rd(0x7eb870) == rd(0x7eb874 - 4))
