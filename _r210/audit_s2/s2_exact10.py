# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
P=print
blob=RAW[T['rawptr']:T['rawptr']+T['rawsize']]
def cls(v):
    s=sec_of(v)
    return s if s else ('BSS' if v is not None else 'None')
hits=[];i=blob.find(b'\xc7\x05')
while i>=0:
    if i+11<=len(blob) and blob[i+10]==0xc3:
        hits.append((TLO+i,struct.unpack_from('<I',blob,i+2)[0],struct.unpack_from('<I',blob,i+6)[0]))
    i=blob.find(b'\xc7\x05',i+1)
hist={}
for a,t,im in hits:
    c=cls(im) if im else 'zero'
    hist[c]=hist.get(c,0)+1
P("C4 histogram of 113 (imm class):",hist)
P("  .rdata-imm sites:",[(hex(a),hex(t),hex(im)) for a,t,im in hits if sec_of(im)=='.rdata'])
P("  .text-imm sites:",[(hex(a),hex(t),hex(im)) for a,t,im in hits if sec_of(im)=='.text'])
P("  nonzero non-ptr imm:",[(hex(a),hex(im)) for a,t,im in hits if im and not sec_of(im) and im>0x1000][:12])
P("\n 0x7539d0 region:")
for ins in md.disasm(RAW[r2o(0x7539d0):r2o(0x7539d0)+0x60],0x7539d0):
    P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str))
P(" refs to 0x753a30:",[hex(x) for x in []] )
def refs(val,cap=8):
    pat=struct.pack('<I',val);out=[]
    for sec in SECS:
        b2=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']];i=b2.find(pat)
        while i>=0: out.append(sec['lo']+i);i=b2.find(pat,i+1)
    return [hex(x) for x in out[:cap]],len(out)
for a in (0x753a30,0x753ab0):
    P("  refs %08x %s ; in table idx=%s"%(a,refs(a),[k for k in range(3944) if dw(0x812004+4*k)==a] or 'no'))
P("  0x4e7dc0 in table idx=",[k for k in range(3944) if dw(0x812004+4*k)==0x4e7dc0] or 'no')
