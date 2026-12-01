#!/usr/bin/env python3
# R285 m6: byte-level census of the 5 BSS globals of the hotkey map, plus the 7 container helper addresses.
import capstone,pefile,struct,hashlib
BIN='ra2bench/gamemd.exe'; b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
print('sha16',hashlib.sha256(b).hexdigest()[:16])
text=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
tva=IB+text.VirtualAddress; tsz=text.SizeOfRawData
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
G=[0x87f680,0x87f684,0x87f688,0x87f68c,0x87f690]
names={0x87f680:'base',0x87f684:'count',0x87f688:'cap',0x87f68c:'sortedflag',0x87f690:'step'}
# linear decode in <=64KB chunks, detail only to read operand info of matches: do lite first pass then detail on match
rows=[]
data=b[off(tva):off(tva)+tsz]
CH=0x10000
for base in range(0,len(data),CH):
    for a,sz,m,op in md.disasm_lite(data[base:base+CH], tva+base):
        for g in G:
            if ('0x%x'%g) in op:
                rows.append((a,m,op,g))
print('total insn-level refs to the 5 globals:', len(rows))
for a,m,op,g in rows:
    print('%08x  %-8s %-34s %s'%(a,m,op,names[g]))
# classify write/read heuristically
import collections
c=collections.Counter()
for a,m,op,g in rows:
    if m.startswith('cmp') or m=='test': k='read'
    elif m.startswith('mov') and op.strip().startswith('dword ptr ['): k='write'
    elif m.startswith('mov') and op.strip().startswith('byte ptr ['): k='write'
    else: k='other'
    c[(names[g],k)]+=1
print('--- classify'); [print(k,v) for k,v in sorted(c.items())]
