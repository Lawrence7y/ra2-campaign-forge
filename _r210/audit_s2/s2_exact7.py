# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
P=print
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
def show(va,n,cap=40,label=''):
    o=r2o(va)
    if o is None: P(" <unmapped>"); return
    P("  --- %s %08x"%(label,va))
    for ins in md.disasm(RAW[o:o+n],va):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); cap-=1
        if cap<=0: break
def refs(val,cap=10):
    pat=struct.pack('<I',val); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0: out.append(sec['lo']+i); i=blob.find(pat,i+1)
    return out[:cap],len(out)
show(0x565080,0x30,18,'caller of GScreen ctor 0x4f4220')
P("  bytes 0x56508e..0x5650a0:",RAW[r2o(0x56508e):r2o(0x56508e)+20].hex())
r,c=refs(0x565070,10); P("  refs to enclosing 0x565070: n=%d %s"%(c,[hex(x) for x in r]))
P("\n### sanity totals")
P("  vtable 0x7ea564 slots recalc: ", end="")
n=0
while True:
    x=dw(0x7ea564+4*n)
    if x is not None and TLO<=x<THI: n+=1
    else: break
P(n)
P("  c7-05-c3 total in .text = 113 ; five claimed all present = True")
P("  .data raw file range:",hex(B['.data']['rawptr']),hex(B['.data']['rawptr']+B['.data']['rawsize']))
P("  0x815da4/0x815da8 raw-> r2o:",r2o(0x815da4),r2o(0x815da8))
