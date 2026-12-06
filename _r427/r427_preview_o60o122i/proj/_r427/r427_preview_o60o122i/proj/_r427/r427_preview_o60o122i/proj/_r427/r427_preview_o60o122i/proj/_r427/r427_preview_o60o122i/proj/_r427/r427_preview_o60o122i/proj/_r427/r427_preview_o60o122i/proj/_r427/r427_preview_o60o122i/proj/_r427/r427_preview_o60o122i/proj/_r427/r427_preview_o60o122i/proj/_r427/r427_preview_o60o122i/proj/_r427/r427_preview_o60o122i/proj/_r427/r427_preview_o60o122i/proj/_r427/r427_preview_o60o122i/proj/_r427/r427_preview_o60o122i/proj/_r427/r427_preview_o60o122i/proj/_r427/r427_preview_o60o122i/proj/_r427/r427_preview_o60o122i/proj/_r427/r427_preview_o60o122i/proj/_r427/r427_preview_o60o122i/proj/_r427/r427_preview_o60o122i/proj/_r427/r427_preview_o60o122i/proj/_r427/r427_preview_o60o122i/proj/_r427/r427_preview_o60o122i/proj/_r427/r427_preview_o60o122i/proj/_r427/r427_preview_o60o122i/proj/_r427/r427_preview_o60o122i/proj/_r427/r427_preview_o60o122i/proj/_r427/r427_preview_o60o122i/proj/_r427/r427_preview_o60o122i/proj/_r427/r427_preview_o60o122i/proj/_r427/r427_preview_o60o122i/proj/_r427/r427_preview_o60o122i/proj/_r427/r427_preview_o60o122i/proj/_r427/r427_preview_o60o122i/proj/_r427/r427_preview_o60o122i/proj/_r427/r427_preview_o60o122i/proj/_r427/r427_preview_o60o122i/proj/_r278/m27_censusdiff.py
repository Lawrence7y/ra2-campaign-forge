# R278: adjudicate census 1214 (main session) vs 886/1209 (auditor). Which construction matches
# R275 MAIN.py exactly, and how does the vtable set change the store count?
import json,re,sys,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
# auditor variant: only 16-byte aligned scan start
def build(align16, require_td, sig_zero):
    COLS={}
    nr=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
    def tdname(td):
        nm,o=sec_of(td)
        if o is None or o+0xd0>len(B): return None
        if int.from_bytes(B[o:o+4],'little')!=TIVFT or not nr.match(B[o+8:o+8+200]): return None
        return B[o+8:B.find(b'\0',o+8)].decode('ascii')
    for sn in ('.rdata','.data'):
        base,span=raw_span(sn)
        step=16 if align16 else 4
        for c in range(base,base+span-0x1c,step):
            if sig_zero and dw(c)!=0: continue
            td=dw(c+0xc)
            if td is None: continue
            if require_td:
                n=tdname(td)
                if not n: continue
            COLS[c]=td
    VTS={}
    for sn in ('.rdata','.data'):
        base,span=raw_span(sn)
        for va in range(base,base+span-4,4):
            v0=dw(va)
            if v0 is None or sec_of(v0)[0]!='.text': continue
            if dw(va-4) in COLS: VTS[va]=dw(va-4)
    return COLS,VTS
for label,args in (('R275 MAIN.py 口径 (align4, sig0, td)',(False,True,True)),
                   ('auditor 变体 (align16, sig0, td)',(True,True,True)),
                   ('align16, no-td-check',(True,False,True)),
                   ('align16, td-check, sig ignored',(True,True,False))):
    C,V=build(*args)
    print('%-38s COLs=%-5d vtables=%-5d'%(label,len(C),len(V)))
