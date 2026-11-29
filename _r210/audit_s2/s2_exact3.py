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
def show(va,n,cap=60):
    o=r2o(va)
    for ins in md.disasm(RAW[o:o+n],va):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); cap-=1
        if cap<=0: break
def refs(val,cap=200):
    pat=struct.pack('<I',val); out=[]
    for sec in SECS:
        blob=RAW[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        i=blob.find(pat)
        while i>=0:
            out.append(sec['lo']+i); i=blob.find(pat,i+1)
    return out
def classify(va,val):
    """decode the instruction whose bytes cover va..va+4 and print mnemonic"""
    for st in range(va-12,va+1):
        o=r2o(st)
        if o is None: continue
        for ins in md.disasm(RAW[o:o+20],st):
            if ins.address>va: break
            if ins.address<=va<ins.address+ins.size:
                return "%08x %s %s"%(ins.address,ins.mnemonic,ins.op_str)
    return "?"

P("### C3 site 0x6bc436 context")
show(0x6bc42a,0x18,10)
P("  classify: "+classify(0x6bc436,0xa8e8c8))
P("  raw bytes 0x6bc42a..0x6bc448:",byt(0x6bc42a,0x1e).hex())

P("\n### C1 dword 0x802400 meaning")
P("  dw(0x802400)=%08x cls=%s"%(dw(0x802400),cls(dw(0x802400))))
P("  bytes@0x802400:",byt(0x802400,32).hex())
P("  dwords 0x8023f0..0x802420:", " ".join("%08x:%s"%(v,"%08x"%dw(v) if dw(v) else '0') for v in range(0x8023f0,0x802424,4)))
P("  refs to 0x802400: %s"%[hex(x) for x in refs(0x802400)])
P("  end-of-vtable sanity: is 0x802400 a COL? (sig,off,cd,pTD,pCHD)=", [dw(0x802400+4*i) for i in range(5)])

P("\n### C8 targeted stores: enclosing funcs + callers")
for site,fr in ((0x4f4231,0xa0),(0x4f4c09,0x80)):
    P(" -- func containing %08x (dump from %08x)"%(site,site-0x40))
    show(site-0x40,0x70,30)
P("  refs to 0x87f7e8 n=%d"%len(refs(0x87f7e8)))
cls_cnt={}
for va in refs(0x87f7e8):
    c=classify(va,0x87f7e8).split(' ',1)[1]
    key=c.split()[0] if c else '?'
    cls_cnt[key]=cls_cnt.get(key,0)+1
P("  ref-kind histogram:",cls_cnt)
for va in refs(0x87f7e8):
    s=classify(va,0x87f7e8)
    if 'mov' in s and ('c7' in s or 'dword ptr [0x87f7e8]' in s or ', 0x87f7e8' in s):
        P("   %s"%s)
P("  push/mov-ecx style refs (candidates that pass &obj to ctor):")
for va in refs(0x87f7e8)[:40]:
    s=classify(va,0x87f7e8)
    if 'push 0x87f7e8' in s or 'mov ecx, 0x87f7e8' in s or 'mov eax, 0x87f7e8' in s:
        P("   %s | next:"%s); show(va+ (0 if 'push' in s else 5),12,3)

P("\n### C4 no-arg-prefix check: which of the 5 are callable standalone entries")
for fn in (0x429200,0x4e7ce0,0x4e7de0,0x753a3a,0x753aba,0x753a30):
    o=r2o(fn)-20
    P("  %08x prev24=%s"%(fn,RAW[o:o+20].hex()))
    r=refs(fn); P("     refs=%s  (call-site count=%d)"%([hex(x) for x in r][:6],len(r)))
