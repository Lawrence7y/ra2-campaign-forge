# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
P=print
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
def refs(val,cap=12):
    pat=struct.pack('<I',val); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0: out.append(sec['lo']+i); i=blob.find(pat,i+1)
    return [hex(x) for x in out[:cap]],len(out)
for a in (0x753a30,0x753ab0,0xb2d928,0xb2d7f0,0xb2d93c,0xb2d804,0x5bda40,0x4e7dc0,0x4f4220):
    r,c=refs(a); P(" refs to %08x: n=%d %s"%(a,c,r))
P(" 0x87f7e8 sibling globals: dw(0x87f7e4)=%s dw(0x87f7ec)=%s"%(
   hex(dw(0x87f7e4)) if dw(0x87f7e4) else 0, hex(dw(0x87f7ec)) if dw(0x87f7ec) else 0))
P(" 0xb2d928 r2o=%s ; 0xb2d93c r2o=%s"%(r2o(0xb2d928),r2o(0xb2d93c)))
