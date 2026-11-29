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
def slots(vt,lim=400):
    n=0
    for i in range(lim):
        x=dw(vt+4*i)
        if x is not None and TLO<=x<THI: n+=1
        else: break
    return n,[dw(vt+4*i) for i in range(n+1)]
def td_at(va):
    b=byt(va,140)
    if not b: return None
    e=b.find(b'\0',8); return b[8:e].decode('latin1','replace')
def show(va,n,cap=40):
    o=r2o(va)
    if o is None: P("   <unmapped %08x>"%va); return
    for ins in md.disasm(RAW[o:o+n],va):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); cap-=1
        if cap<=0: break
def refs(val,cap=400):
    pat=struct.pack('<I',val); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0:
            out.append(sec['lo']+i); i=blob.find(pat,i+1)
    return out[:cap],len(out)

P("### C1 follow-up: 0x802400 as COL of vtable 0x7ea57c")
d=[dw(0x802400+4*i) for i in range(5)]
P("  COL? sig=%d off=%#x cd=%#x pTD=%08x(%s) pCHD=%08x"%(d[0],d[1],d[2],d[3],cls(d[3]),d[4]))
P("  TD name @0x823f20:",td_at(0x823f20))
chd=d[4]
if chd: 
    P("  CHD sig=%d attr=%#x nBase=%d arr=%08x"%(dw(chd),dw(chd+4),dw(chd+8),dw(chd+12)))
    ba=dw(chd+12)
    for k in range(dw(chd+8) if isinstance(dw(chd+8),int) and dw(chd+8)<10 else 0):
        bcd=dw(ba+4*k); pt=dw(bcd) if bcd else None
        P("    [%d] %s nCont=%s"%(k,td_at(pt) if pt else None, dw(bcd+4) if bcd else None))
n,v=slots(0x7ea57c); P("  vt 0x7ea57c slots=%d first=%s"%(n,[hex(x) for x in v[:5]]))
n9,v9=slots(0x7e2198); P("  vt 0x7e2198 slots=%d first=%s"%(n9,[hex(x) for x in v9[:3]]))
pv=dw(0x7e2198-4)
if pv:
    p2=dw(pv+12); P("   COL=%08x TD=%s"%(pv,td_at(p2) if p2 else None))

P("\n### C3 alternative-store forms for 0xa8e8c8")
for op,name in ((b'\xa3','mov [imm32],eax'),(b'\x89\x05','mov [imm32],eax(89 05)'),(b'\x89\x0d','mov [imm32],ecx'),(b'\x89\x15','mov [imm32],edx'),(b'\x89\x1d','mov [imm32],ebx'),(b'\x89\x35','mov [imm32],esi'),(b'\x89\x3d','mov [imm32],edi')):
    pat=op+struct.pack('<I',0xa8e8c8); hits=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0:
            hits.append(sec['lo']+i+len(op)-1); i=blob.find(pat,i+1)
    P("  %-22s hits=%d %s"%(name,len(hits),[hex(x) for x in hits]))
pat=struct.pack('<I',0xa8e8c8)
whole=[]; i=RAW.find(pat)
while i>=0: whole.append(i); i=RAW.find(pat,i+1)
P("  RAW-wide occurrences of 0xa8e8c8 = %d at file offsets %s (all inside section raw ranges? %s)"%(len(whole),[hex(x) for x in whole],[r2o(r)is not None for r in []] ))
for off in whole:
    invirt=[(s['name'],hex(s['lo']+off-s['rawptr'])) for s in SECS if s['rawptr']<=off<s['rawptr']+s['rawsize']]
    P("    off %#x -> %s"%(off,invirt))

P("\n### C7/C8 alt stores to singletons 0x89a29c / 0x87f7e8")
for tgt in (0x89a29c,0x87f7e8):
    P("  target %08x:"%tgt)
    for op,name in ((b'\xc7\x05','c7 05 (imm)'),(b'\xa3','a3 (eax)'),(b'\x89\x05','89 05'),(b'\x89\x0d','89 0d'),(b'\x89\x15','89 15'),(b'\x89\x1d','89 1d'),(b'\x89\x35','89 35'),(b'\x89\x3d','89 3d')):
        pat=op+struct.pack('<I',tgt); hits=[]
        for sec in SECS:
            blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
            i=blob.find(pat)
            while i>=0:
                hits.append(sec['lo']+i); i=blob.find(pat,i+1)
        if hits: P("    %-14s n=%d %s"%(name,len(hits),[hex(x) for x in hits]))

P("\n### C8 enclosing funcs")
P(" -- 0x4f4220 full:")
show(0x4f4220,0x20,12)
r,c=refs(0x4f4220,20); P("   refs to 0x4f4220: n=%d %s"%(c,[hex(x) for x in r]))
P(" -- 0x4f4c00 full:")
show(0x4f4c00,0x24,12)
r,c=refs(0x4f4c00,20); P("   refs to 0x4f4c00: n=%d %s"%(c,[hex(x) for x in r]))
P(" -- 0x40d190 region (static installer):")
show(0x40d190,0x2c,14)
P("   installer 0x40d190 in ctor table? idx=%s"%([k for k in range(3944) if dw(0x812004+4*k)==0x40d190] or "no"))
P("   is 0x40d190/0x4f4220/0x4f4c00 a vtbl slot? scan 0x7e1964 / 0x7ea6fc / 0x7ea564:")
for vt in (0x7e1964,0x7ea6fc):
    n2,v2=slots(vt)
    for t in (0x40d190,0x4f4220,0x4f4c00,0x4f4231):
        if t in v2[:n2]: P("     %08x found in vt %08x at slot %d"%(t,vt,v2.index(t)))

P("\n### C6 0x815da8 region characterization")
r,c=refs(0x815da8,20); P("  refs to 0x815da8: n=%d %s"%(c,[hex(x) for x in r][:10]))
r,c=refs(0x815dac,20); P("  refs to 0x815dac: n=%d %s"%(c,[hex(x) for x in r][:10]))
r,c=refs(0x81632c,20); P("  refs to 0x81632c: n=%d %s"%(c,[hex(x) for x in r][:10]))
P("  dwords 0x81630c..0x816340:", " ".join("%08x:%s"%(v,"%08x"%dw(v) if dw(v) else '0') for v in range(0x81630c,0x816344,4)))
P("  any 0xffffffff terminator in 0x815da0..0x816400? ->",
  [hex(v) for v in range(0x815da0,0x816400,4) if dw(v)==0xffffffff])
P("  density: .text-dword count in [0x812004,0x815da4)=%d/%d ; in [0x815da8,0x816400)="%
  (sum(1 for k in range(3944) if TLO<=dw(0x812004+4*k)<THI),3944), end="")
xs=[dw(v) for v in range(0x815da8,0x816400,4)]
P("%d/%d"%(sum(1 for x in xs if x and TLO<=x<THI),len(xs)))

P("\n### C9/C10 GUID ref sites")
for g in (0x7e36c0,0x7f7c90,0x7f7ca0,0x7ea6e8):
    r,c=refs(g,20); P("  refs to %08x: n=%d %s"%(g,c,[hex(x) for x in r][:8]))
