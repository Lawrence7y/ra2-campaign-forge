#!/usr/bin/env python3
# R275-D A3 final: bias-resolved displacement table for 3 classes + aggregate + .data emptiness - read only
import struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
M32 = 0xffffffff
cols = scan_col(0x7f9594)
vt2col = {vt: v[0] for vt, v in scan_vt(cols).items()}
fam = collections.defaultdict(list)
for vt, c in vt2col.items():
    fam[cols[c][1]].append(vt)
for k in fam: fam[k].sort()

def prov(sv, base):
    """find last def of base reg in prior 48 bytes: returns (bias, defining insn addr, text)"""
    for st in range(sv - 48, sv, 1):
        if st < 0x401000: continue
        o = foff(st)
        ok = False
        last = None
        for ins in md.disasm(data[o:o + 48], st):
            if ins.address >= sv:
                ok = (ins.address == sv); break
            ops = ins.op_str
            if ins.mnemonic == 'lea' and ops.split(', ')[0] == base and '+ 0x' in ops:
                last = ('lea', ins.address, ops, int(ops.rsplit('+ 0x', 1)[1], 16))
            elif ins.mnemonic == 'mov' and ops.split(', ')[0] == base and ' ptr ' not in ops and '0x' not in ops:
                last = ('mov', ins.address, ops, 0)
        if ok and last:
            return last
    return None

def sites_for(vt):
    pat = struct.pack('<I', vt)
    res = []
    i = data.find(pat, 0x1000, 0x1000 + 0x3df38d)
    while i >= 0:
        for back in range(2, 12):
            st = i - back
            if st < 0x1000: continue
            sv = 0x401000 + (st - 0x1000)
            for ins in md.disasm(data[st:st + back + 4], sv):
                if ins.address == sv and ins.address + ins.size == sv + back + 4:
                    o0 = ins.operands[0]
                    if o0.type == 3:
                        res.append((sv, ins.bytes.hex(), ins.mnemonic, ins.op_str,
                                    ins.reg_name(o0.mem.base), o0.mem.disp & M32, ins.reg_name(o0.mem.base) or 'ABS'))
                break
        i = data.find(pat, i + 1)
    return res

print('==== A3 per-class table (bias resolved) ====')
for cls in ('.?AVAbstractClass@@', '.?AVBuildingClass@@', '.?AVInfantryClass@@'):
    print('\n-- %s  n_vt=%d' % (cls, len(fam[cls])))
    rows = []
    for vt in fam[cls]:
        c = vt2col[vt]; mdisp = cols[c][2]
        ss = sites_for(vt)
        sv, b, mn, ops, base, disp, _ = ss[0]
        p = prov(sv, base) if base else None
        bias = 0; pinfo = 'no-def(fresh this/base)'
        if p:
            bias = p[3]; pinfo = '%s 0x%x: %s' % (p[0], p[1], p[2])
        eff = disp + bias if base and base != 'ABS' else disp
        rows.append((sv, b, ops, base, disp, bias, eff, vt, c, mdisp, pinfo, len(ss)))
    for r in sorted(rows):
        sv, b, ops, base, disp, bias, eff, vt, c, mdisp, pinfo, n = r
        verdict = 'OK' if eff == mdisp else 'MISMATCH'
        print('  0x%08x %-22s %-40s base=%-3s disp=%-4d bias=%-4d eff=%-4d | vt=0x%06x COL=0x%06x COL+4=%-4d %s  sites=%d  [%s]'
              % (sv, b, ops, base, disp, bias, eff, vt, c, mdisp, verdict, n, pinfo))

print('\n==== A3 aggregate over ALL multi-COL families, bias-resolved ====')
st = collections.Counter(); bad = []
for cls in list(fam):
    if len(fam[cls]) < 2: continue
    for vt in fam[cls]:
        c = vt2col[vt]; mdisp = cols[c][2]
        for sv, b, mn, ops, base, disp, _ in sites_for(vt):
            if not base:
                st[('absolute-store(static init, not object slot)', 'ABS')] += 1
                continue
            p = prov(sv, base); bias = p[3] if p else 0
            eff = disp + bias
            k = 'eff==COL+4' if eff == mdisp else 'eff!=COL+4'
            st[(k, base)] += 1
            if k != 'eff==COL+4': bad.append((cls, hex(vt), mdisp, hex(sv), base, disp, bias, eff, ops))
tot = sum(v for k, v in st.items())
for k, v in st.most_common(20):
    print('  %-46s base=%-4s count=%d' % (k[0], k[1], v))
print('  total store sites:', tot, ' violations:', len(bad))
for r in bad[:10]: print('   VIOLATION', r)

print('\n==== .data raw window emptiness check (VA 0x812000..0x81e000) ====')
n_textptr = 0; n_zero_td = 0
for i in range(0, 0x6c000, 4):
    d = struct.unpack_from('<I', data, 0x412000 + i)[0]
    if TEXT_LO <= d < TEXT_HI: n_textptr += 1
    if d == 0:
        td = struct.unpack_from('<I', data, 0x412000 + i + 0xc)[0]
        if foff(td) is not None and rd32(td) == 0x7f9594: n_zero_td += 1
print('  dwords pointing into .text:', n_textptr)
print('  sites with dword==0 & dword[c+0xc]->td where td[0]==0x7f9594:', n_zero_td)
