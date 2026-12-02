#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293 main-session recalc of audit(1118) key corrections C4/C5/F6/F5.
Own parsing; does not import any subagent script.
"""
import sys, struct, re
import pefile

TSV='_r281_lead/insn.tsv'; EXE='ra2bench/gamemd.exe'; IB=0x400000
fails=[]
def ck(l,g,e):
    ok=(g==e); print(('PASS' if ok else 'FAIL')+' | %s | got=%r exp=%r'%(l,g,e))
    if not ok: fails.append(l)

rows=[]
for ln,line in enumerate(open(TSV,encoding='utf-8',errors='replace'),1):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4: rows.append((int(p[0],16),p[1],p[2],p[3],ln))

# C5: decode .rdata doubles from PE (own reader)
pe=pefile.PE(EXE)
def rd(va,n): return pe.get_data(va-IB,n)
def dbl(va): return struct.unpack('<d',rd(va,8))[0]
ck('const_0x7eed08', dbl(0x7eed08), 60.0)
ck('const_0x7eed10_is_pi180', round(dbl(0x7eed10),12), round(0.017453292519943295,12))
ck('const_0x7e1718', dbl(0x7e1718), 1.0)

# C4: mov reg, 0xabfda0 literal then [reg+0x28] store within 40 insns
base_loads=[]
for i,r in enumerate(rows):
    if r[2]=='mov' and '0xabfda0' in r[3].replace(' ','') and re.match(r'^\w+,', r[3].replace(' ','')) and 'ptr [' not in r[3]:
        reg=r[3].replace(' ','').split(',')[0]
        base_loads.append((i,r[0],reg))
print('C4 base_loads=%d'%len(base_loads))
ck('C4_base_loads_count', len(base_loads), 10)
# after each base load, look for a store to [reg+0x28] within 40 rows
hits=[]
for i,a,reg in base_loads:
    pat=re.compile(r'\['+re.escape(reg)+r'\s*\+\s*0x28\]')
    for r in rows[i+1:i+41]:
        if pat.search(r[3]) and r[2] in ('mov','movd','movq','fstp','fst','stosd'):
            hits.append((hex(a),hex(r[0]),r[2],r[3])); break
ck('C4_reg28_stores_within40', hits, [])

# F6: byte-level access to +0xc and +0xd across slot3/slot5
def body(start):
    idx=next((i for i,r in enumerate(rows) if r[0]==start),None)
    if idx is None:return []
    seq=[]
    for r in rows[idx:]:
        if r[2] in ('nop','int3'):break
        seq.append(r)
        if len(seq)>512:break
    last=max((i for i,r in enumerate(seq) if r[2]=='ret'),default=-1)
    return seq[:last+1]
def acc_width(a,off):
    w=[]
    for r in body(a):
        m=re.search(r'\[(?:esi|ecx|edi)\s*\+\s*(?:0x)?'+format(off,'x')+r'\]',r[3])
        if m:
            op=r[3]
            w.append(('byte' if op.startswith('byte ptr') or 'byte ptr' in op.split(',')[-1] else
                      'dword' if 'dword ptr' in op else '?',r[2],hex(r[0])))
    return w
s3_0c=acc_width(0x5d8110,0xc)
s5_0c=acc_width(0x5d8140,0xc)
s3_0d=acc_width(0x5d8110,0xd)
ck('F6_slot3_no_0xc_access', s3_0c, [])
ck('F6_slot5_0xc_is_byte', [x[0] for x in s5_0c], ['byte'])
ck('F6_slot3_0xd_all_byte', [x[0] for x in s3_0d], ['byte','byte'])

# F9: branch targets inside bodies (confirm audit's list is real)
def inside_targets(start):
    b=body(start); addrs=[r[0] for r in b]
    lo,hi=addrs[0],addrs[-1]
    out=set()
    for r in rows:
        if r[2] in ('je','jne','jle','jl','jg','jge','ja','jb','jmp','jz','jnz'):
            m=re.search(r'0x([0-9a-f]+)',r[3])
            if m:
                t=int(m.group(1),16)
                if t in addrs and t!=lo: out.add(t)
    return sorted(hex(x) for x in out)
ck('F9_slot3_inner_targets', inside_targets(0x5d8110), ['0x5d8131'])
ck('F9_slot5_inner_targets', inside_targets(0x5d8140), ['0x5d814c'])

# A4: confirm slot index assumption caveat: vtable order already recalc'd; just echo
vt=rd(0x7eed1c,32)
dws=[hex(int.from_bytes(vt[i*4:i*4+4],'little')) for i in range(8)]
ck('A4_vtable_order', dws, ['0x806f28','0x5d8900','0x5d8550','0x5d8730','0x5d8110','0x5d87e0','0x5d8140','0x5d8160'])

print('\nAUDIT_RECALC fails=%d'%(len(fails)))
if fails: print('FAILED:',fails); sys.exit(1)
print('ALL_AUDIT_RECALC_PASS')
