#!/usr/bin/env python3
# R284-C-AUDIT round 2: xref recheck, 4 ctor sites shape, vtable stride, P1 entry.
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
        return None
    td = rd(c + 0xc)
    if not td:
        return None
    o = va2off(td + 8)
    if o is None:
        return None
    return data[o:data.find(b'\0', o)].decode('latin1')

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32); md.detail = True

def dis(a, b):
    o = va2off(a)
    out = []
    for i in md.disasm(data[o:o + (b - a)], a):
        out.append(i)
        if i.address + i.size > b:
            break
    return out

print('== xref recheck: raw bytes + direct branch search to 0x5387b5 / 0x538780 ==')
print('bytes@53878b', data[va2off(0x53878b):va2off(0x53878b) + 6].hex())
for target in (0x538780, 0x5387b5, 0x5387d0, 0x5388a0):
    hits = []
    for n, sv, vs, pr, sr in SECS:
        if n != '.text':
            continue
        blob = data[pr:pr + sr]
        for op, oplen in ((b'\xe9', 0), (b'\xe8', 0), (b'\xeb', 0),
                          (b'\x0f\x8c', 1), (b'\x0f\x8e', 1), (b'\x0f\x84', 1), (b'\x0f\x85', 1),
                          (b'\x0f\x8f', 1), (b'\x0f\x8d', 1), (b'\x0f\x82', 1), (b'\x0f\x83', 1),
                          (b'\x0f\x86', 1), (b'\x0f\x87', 1)):
            p = blob.find(op, 0)
            while p >= 0:
                if oplen == 0:
                    rel = struct.unpack_from('<i', blob, p + 1)[0]
                    end = sv + p + 5
                else:
                    rel = struct.unpack_from('<i', blob, p + 2)[0]
                    end = sv + p + 6
                if end + rel == target:
                    hits.append(hex(sv + p))
                p = blob.find(op, p + 1)
    print(' direct_branch_xrefs_to', hex(target), len(hits), hits[:12])

for n, sv, vs, pr, sr in SECS:
    if n in ('.rdata', '.data'):
        pat = struct.pack('<I', 0x5387b5)
        blob = data[pr:pr + sr]
        hits = []
        p = blob.find(pat, 0)
        while p >= 0:
            hits.append(hex(sv + p))
            p = blob.find(pat, p + 1)
        print(' dword_0x5387b5_in', n, len(hits), hits[:8])

print('\n== P1 entry sanity ==')
print('bytes@532140..532150', data[va2off(0x532140):va2off(0x532150) + 8].hex())
print('bytes_after_533d1e', data[va2off(0x533d1e):va2off(0x533d1e) + 16].hex())

print('\n== P7: full site context for the 4 ctors with no nearby push imm ==')
BODY = dis(0x532150, 0x533d1e)
sites = []
for i, ins in enumerate(BODY):
    if ins.mnemonic == 'call' and ins.op_str == '0x7c8e17':
        sites.append(i)
print('n_sites', len(sites))
for tgt in (0x537b40, 0x537dd0, 0x537e70, 0x537f10):
    for i in sites:
        w = BODY[i + 1:i + 7]
        ca = [k for k, ins in enumerate(w) if ins.mnemonic == 'call' and ins.op_str == hex(tgt)]
        if ca:
            k = ca[0]
            print('--- site alloc_call', hex(BODY[i].address), '-> ctor', hex(tgt), 'lag', k + 1)
            for ins in BODY[i:i + k + 2]:
                print('    %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))

print('\n== P3 ctor shape: mov ecx,eax before call? push imm distance distribution ==')
from collections import Counter
shapes = Counter()
lagdist = Counter()
for i in sites:
    w = BODY[i + 1:i + 7]
    if any(ins.mnemonic == 'mov' and ins.operands[0].type == cs.x86.X86_OP_MEM
           and ins.operands[0].size == 4 and ins.operands[1].type == cs.x86.X86_OP_IMM
           and 0x7e0000 <= ins.operands[1].imm < 0x880000 and ins.op_str.startswith('dword ptr [eax],')
           for ins in w):
        shapes['inline_vt'] += 1
        continue
    k = next((k for k, ins in enumerate(w) if ins.mnemonic == 'call'), None)
    if k is None:
        shapes['no_call_in_6'] += 1
        continue
    has_ecx_eax = any(ins.mnemonic == 'mov' and ins.op_str == 'ecx, eax' for ins in w[:k])
    j = next((m for m in range(i + k, i, -1) if BODY[m].mnemonic == 'push'
              and BODY[m].operands[0].type == cs.x86.X86_OP_IMM), None)
    dist = (i + k) - j if j else None
    shapes[('ctor', 'mov_ecx_eax' if has_ecx_eax else 'no_mov_ecx_eax', dist)] += 1
    lagdist[dist] += 1
for k, v in shapes.items():
    print(' ', k, v)
print(' push_imm_distance_to_call_hist', sorted(lagdist.items(), key=lambda x: str(x[0])))

print('\n== vtable block stride ==')
vts = []
for k in range(60):
    vt = 0x7eb84c + 0x28 * k
    nm = rtti(vt)
    if nm and 'CommandClass' in nm:
        vts.append((vt, rd(vt - 4), nm))
print('n_contiguous', len(vts), 'range', hex(vts[0][0]), hex(vts[-1][0]),
      'stride_ok', all(vts[i + 1][0] - vts[i][0] == 0x28 for i in range(len(vts) - 1)))
print('colptr_is_vt_minus4', all(rd(v[0] - 4) == v[1] for v in vts))
print('dword_at_vt+0x24_equals_next_colptr', all(rd(v[0] + 0x24) == rd(v[0] + 0x28 - 4) for v in vts[:-1]))
print('names')
for vt, col, nm in vts:
    print('  %08x %-42s slots9=%s' % (vt, nm, [hex(rd(vt + 4 * j)) for j in range(3)]))
