# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
P=print
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
def byt(va,n):
    o=r2o(va); return None if o is None else RAW[o:o+n]
def cls(va):
    s=sec_of(va)
    if s: return s
    return 'BSS' if any(x['lo']<=va<x['hi_virt'] for x in SECS) else 'other'
def show(va,n,cap=40,label=''):
    o=r2o(va)
    if o is None: P("   <unmapped>"); return
    P("  --- %s %08x"% (label,va))
    for ins in md.disasm(RAW[o:o+n],va):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); cap-=1
        if cap<=0: break
def refs(val,cap=60):
    pat=struct.pack('<I',val); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0:
            out.append(sec['lo']+i); i=blob.find(pat,i+1)
    return out[:cap],len(out)
def slots(vt,lim=400):
    n=0
    for i in range(lim):
        x=dw(vt+4*i)
        if x is not None and TLO<=x<THI: n+=1
        else: break
    return n,[dw(vt+4*i) for i in range(n+1)]

P("### C8 decisive: ctor called on 0x87f7e8 (0x5bda40)")
show(0x5bda40,0x60,26,'0x5bda40')
r,c=refs(0x5bda40,10); P("  refs to 0x5bda40: n=%d %s"%(c,[hex(x) for x in r]))
P("  does 0x5bda40 write any vtable imm? c7-05 scan inside 0x5bda40..0x5bdaa0:")
o=r2o(0x5bda40); blob=RAW[o:o+0x60]
i=blob.find(b'\xc7\x05')
while i>=0:
    P("    %08x: [%08x]<-%08x"%(0x5bda40+i, struct.unpack_from('<I',blob,i+2)[0], struct.unpack_from('<I',blob,i+6)[0]))
    i=blob.find(b'\xc7\x05',i+1)
P("  imm 0x7ea6fc / 0x7e1964 / 0x7ea564 present in 0x5bda40 body?",
  [hex(x) for x in (0x7ea6fc,0x7e1964,0x7ea564) if struct.pack('<I',x) in blob])

P("\n### C8: thunk registered by initializer 0x40d190 (atexit? 0x7c978a)")
show(0x40d1b0,0x30,16,'0x40d1b0')
r,c=refs(0x40d1b0,10); P("  refs to 0x40d1b0: n=%d %s"%(c,[hex(x) for x in r]))
r,c=refs(0x7c978a,12); P("  refs to 0x7c978a: n=%d %s"%(c,[hex(x) for x in r]))
P("  is 0x40d190 in ctor table (already idx 90)? neighbors idx 88..92:",
  [(k,hex(dw(0x812004+4*k))) for k in range(88,93)])
P("  0x4f4220 (GScreen ctor) in ctor table? ", [k for k in range(3944) if dw(0x812004+4*k)==0x4f4220] or "no")
P("  refs to 0x4f4220 n:", refs(0x4f4220,5)[1])

P("\n### C6: how 0x815da8 is used (ref at 0x7cbdc0)")
show(0x7cbda0,0x50,22,'0x7cbda0')
P("  refs to 0x815da8: %s"%[hex(x) for x in refs(0x815da8,5)[0]])
P("  refs to 0x815da4 / 0x815da0: %s / %s"%(refs(0x815da4,3)[0],refs(0x815da0,3)[0]))
P("  refs to table start 0x812004: %s"%[hex(x) for x in refs(0x812004,5)[0]])
P("  refs to 0x812000: %s"%[hex(x) for x in refs(0x812000,5)[0]])

P("\n### C4: reachability of 0x4e7de0 / 0x753a3a / 0x753aba")
for a in (0x429200,0x4e7ce0,0x4e7de0,0x753a3a,0x753aba):
    r,c=refs(a,8); P("  %08x refs n=%d %s"%(a,c,[hex(x) for x in r]))
P("  is 0x753a30 a func entry (bytes)?",byt(0x753a2e,20).hex())
show(0x753a2b,0x18,10,'0x753a2b')
P("  dword 0xb2d928 / 0xb2d7f0 in BSS?",r2o(0xb2d928),r2o(0xb2d7f0))
P("  vtable 0x7e2198 slots=%d (referenced twice by the 0x75xxxx sites)"%slots(0x7e2198)[0])

P("\n### C9 extra: 0x429380/0x42940a/0x42948a (GUID 0x7e36c0 users) = ApplicationClass slots")
show(0x429360,0x40,16,'slot0 of 0x7e36d4')
P("  also check 0x4f6937 site:")
show(0x4f6920,0x2c,14,'0x4f6920')
P("\n### C2: name strings exact bytes")
P("  .?AUIClassFactory@@ TD bytes:",byt(0x823ed8,40))
P("  .?AUIUnknown@@ TD bytes:",byt(0x816b70,40))
P("  .?AVTiberianSunClassFactory@@ TD:",byt(0x823ef8,48))
