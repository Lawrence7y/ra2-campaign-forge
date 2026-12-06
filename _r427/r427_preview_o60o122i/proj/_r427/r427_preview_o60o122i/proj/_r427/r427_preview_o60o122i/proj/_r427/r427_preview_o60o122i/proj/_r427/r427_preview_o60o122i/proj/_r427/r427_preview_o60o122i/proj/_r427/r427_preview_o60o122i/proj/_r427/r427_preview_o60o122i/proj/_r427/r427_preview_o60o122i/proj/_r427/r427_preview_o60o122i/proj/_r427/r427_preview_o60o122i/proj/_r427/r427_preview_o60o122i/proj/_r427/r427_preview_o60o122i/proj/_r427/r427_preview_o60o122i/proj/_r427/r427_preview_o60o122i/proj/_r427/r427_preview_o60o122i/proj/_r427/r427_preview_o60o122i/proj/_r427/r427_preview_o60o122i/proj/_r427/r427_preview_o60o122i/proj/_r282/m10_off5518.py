#!/usr/bin/env python3
# R282 main: independent census of code sites that use displacement 0x5518 (little-endian 18 55 00 00
# inside an instruction). Decode-back approach: find byte pattern, then try decoding at offsets -1..-12
# with capstone and accept only if decoded insn length covers the pattern AND its memory operand disp==0x5518.
# POS control: 0x6a5 (Aircraft override). NEG control: 0x5f5f5f (must be 0).
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
tb=sec_of(0x401000)[1]; TSZ=0x3df38d; text=B[tb:tb+TSZ]

def census(disp, limit=400):
    pat=struct.pack('<I',disp)
    hits=[]; i=0
    while True:
        i=text.find(pat,i)
        if i<0: break
        va=0x401000+i
        found=None
        for back in range(1,13):
            st=i-back
            if st<0: continue
            try:
                ins=next(md.disasm(bytes(text[st:st+16]),0x401000+st))
            except StopIteration:
                continue
            except Exception:
                continue
            if ins.address<=va and ins.address+ins.size>=va+4:
                ops=ins.operands
                mems=[o.mem for o in ops if o.type==X86_OP_MEM]
                if any(m.disp==disp for m in mems):
                    found=(ins.address,ins.mnemonic+' '+ins.op_str,ins.bytes.hex(' '),ins.size,va-ins.address)
                    break
        if found: hits.append(found)
        i+=1
    return hits

for d,label in ((0x5518,'MAIN'),(0x6a5,'POS-CTRL 0x6a5'),(0x5f5f5f,'NEG-CTRL')):
    h=census(d)
    print('=== disp 0x%x (%s): %d instruction sites ==='%(d,label,len(h)))
    mn=collections.Counter(x[1].split()[0] for x in h)
    print('   mnemonic histo:', dict(mn))
    for a,txt,by,sz,dd in h[:20]:
        print('    0x%x  %-34s (%s)'%(a,txt,by))
