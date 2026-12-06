#!/usr/bin/env python3
"""R224 v2: independent recompute of E2 (heap trio) numbers."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L
from collections import Counter
FUNCS=[0x7cf7e8,0x7cfb13,0x7cffc8]
print("sha256",L.SHA)
tot=0
for f in FUNCS:
    ins=L.cfg(f)
    ind=[];dirct=[];book=[]
    for i in ins:
        if i.mnemonic=='call':
            if 'dword ptr [0x' in i.op_str:
                slot=int(i.op_str.split('[')[1].split(']')[0],16); ind.append((i.address,slot))
            elif i.op_str.startswith('0x'):
                dirct.append((i.address,int(i.op_str,16)))
        for op in i.op_str.replace(',',' ').split():
            pass
        # bookkeeping dword accesses: any operand containing 0xb78b8 or 0xb78b9 disp
        for tok in i.op_str.replace('[',' [ ').replace(']',' ] ').split():
            pass
        import re
        for m in re.finditer(r'0x(b78b[0-9a-f]{2})', i.op_str):
            book.append((i.address,'0x'+m.group(1),i.mnemonic,i.op_str))
    st=L.stats(f)
    print("\n%s insns=%d bytes=%d ret=%s"%(hex(f),st['insns'],st['bytes'],st['rets']))
    print("  indirect calls: %d %s"%(len(ind),[("%08x"%a,"%08x"%s) for a,s in ind]))
    print("  direct calls  : %d %s"%(len(dirct),[("%08x"%a,"%08x"%t) for a,t in dirct]))
    print("  book sites    : %d"%len(book))
    for b in book[:40]: print("    %08x %s %s %s"%b)
    tot+=len(ind)
print("\ntotal indirect calls across trio =",tot)
