#!/usr/bin/env python3
# R285 m10: function entry recovery (ret/jmp+padding | SEH triple push) + callers of 0x48bb60 / 0x48bb40 / 0x55dd80-region.
import capstone,pefile,struct,hashlib
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
txt=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
tva=IB+txt.VirtualAddress; tsz=txt.SizeOfRawData
data=b[off(tva):off(tva)+tsz]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
ins=[]
for base in range(0,len(data),0x10000):
    for a,s,m,o in md.disasm_lite(data[base:base+0x10000],tva+base):
        ins.append((a,s,m,o))
print('insn total',len(ins))
byaddr={i[0]:k for k,i in enumerate(ins)}
def entry_of(va):
    # walk backwards for a ret/jmp followed by >=4 padding bytes of 0x90/0xcc, or a 0xcc-aligned start
    k=byaddr.get(va)
    if k is None: return None
    for j in range(k,-1,-1):
        a,s,m,o=ins[j]
        if m.startswith('ret') or (m=='jmp' and o.startswith('0x')):
            nxt=a+s
            pad=0; p=nxt
            while pad<16 and b[off(p)] in (0x90,0xcc): pad+=1
            if pad>=4:
                # entry is first instruction after padding run
                q=nxt
                while b[off(q)] in (0x90,0xcc): q+=1
                return q
    return None
for tgt in (0x48bb60,0x48bb40,0x5fbbac,0x55ddc5,0x5fb360,0x5fbb60):
    print('entry_of',hex(tgt),'->',hex(entry_of(tgt)) if entry_of(tgt) else None)
# callers
def callers(t):
    return [i[0] for i in ins if i[2]=='call' and i[3]=='0x%x'%t]
for t in (0x48bb60,0x48bb40,0x5fc120,0x5fbb60):
    c=callers(t); print('callers of %s: n=%d %s'%(hex(t),len(c),[hex(x) for x in c][:40]))
