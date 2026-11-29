# -*- coding: utf-8 -*-
import sys, struct, json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of, cstr
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
P=lambda *a: print(*a)

P("== SECTIONS ==")
for s in SECS:
    P("  %-8s lo=%08x vsize=%08x rawptr=%08x rawsize=%08x hi_file=%08x" % (s['name'],s['lo'],s['vsize'],s['rawptr'],s['rawsize'],s['hi_file']))
TEXT=B['.text']; TLO=TEXT['lo']; THI=TEXT['hi_file']
P("  .text range = %08x .. %08x (end-excl), size=%d" % (TLO,THI,THI-TLO))

def dws(va,n):
    return [dw(va+4*i) for i in range(n)]
def show(va,n):
    v=dws(va,n)
    return " ".join("%08x:%s(%s)"%(va+4*i,("%08x"%x if x is not None else "None"),sec_of(x) if x is not None else '-') for i,x in enumerate(v))

def find_refs(val, secs=None):
    pat=struct.pack('<I',val); hits=[]
    for s in (secs or SECS):
        base=s['rawptr']; n=s['rawsize']
        blob=RAW[base:base+n]; i=blob.find(pat)
        while i>=0:
            hits.append(s['lo']+i); i=blob.find(pat,i+1)
    return hits

def find_bytes(pat, s):
    blob=RAW[s['rawptr']:s['rawptr']+s['rawsize']]; out=[]; i=blob.find(pat)
    while i>=0:
        out.append(s['lo']+i); i=blob.find(pat,i+1)
    return out

def td_of(va):
    """va assumed TypeDescriptor: {vfptr, spare, name[]}"""
    o=r2o(va)
    if o is None: return None
    return RAW[o+8:RAW.find(b'\0',o+8,o+8+200)].decode('latin1','replace')

def dis(va,size,cap=600):
    o=r2o(va)
    if o is None: return [(va,'<unmapped>','')]
    out=[]
    for ins in md.disasm(RAW[o:o+size], va):
        out.append((ins.address, ins.mnemonic, ins.op_str))
        if len(out)>=cap: break
    return out
def dump_dis(va,size,title=''):
    P("-- dis %s %08x..%08x"%(title,va,va+size))
    for a,m,o in dis(va,size):
        P("   %08x  %-7s %s"%(a,m,o))

def func_end(va,maxsz=0x400):
    """linear disasm, return (list, end_va) stopping after ret followed by pad byte"""
    o=r2o(va); out=[]
    for ins in md.disasm(RAW[o:o+maxsz], va):
        out.append((ins.address,ins.mnemonic,ins.op_str))
        if ins.mnemonic.startswith('ret'):
            nxt=ins.address+ins.size
            b=RAW[r2o(nxt):r2o(nxt)+1]
            if b in (b'\xcc',b'\x90',b'\x00',b'\xc3'):
                return out,nxt
        if len(out)>500: break
    return out,None

def vtable_slots(vt,limit=64):
    v=dws(vt,limit)
    n=0
    for x in v:
        if x is not None and TLO<=x<THI: n+=1
        else: break
    return n,v[:n+1]

# ---------- C1 ----------
P("\n== C1 vtable 0x7ea564 ==")
P("  dwords:", show(0x7ea564,7))
c1_secs=[sec_of(dw(0x7ea564+4*i)) for i in range(6)]
P("  sec_of slots 0..5:", c1_secs)
n6=0
for i in range(64):
    x=dw(0x7ea564+4*i)
    if x is not None and TLO<=x<THI: n6+=1
    else: break
P("  consecutive .text slots =", n6, " next dword =", hex(dw(0x7ea564+4*n6)), "sec=",sec_of(dw(0x7ea564+4*n6)))

# ---------- C2 ----------
P("\n== C2 RTTI of 0x7ea564 ==")
pre=dw(0x7ea560); P("  dw(0x7ea560)=%s sec=%s"%(hex(pre) if pre else None, sec_of(pre)))
P("  bytes@0x8023b8:", RAW[r2o(0x8023b8):r2o(0x8023b8)+64])
P("  td name =", td_of(0x8023b8))
refs_td=find_refs(0x8023b8); P("  refs to 0x8023b8:", [hex(x) for x in refs_td][:20], "count=",len(refs_td))
# COL scan: look for structure whose +12 == 0x8023b8
for r in refs_td[:20]:
    if r>=TLO and r<THI: 
        P("   ref %08x in .text (code)"%r); continue
    sig=dw(r-12)
    if sig in (0,1):
        col=r-12; ptd=dw(col+12); pchd=dw(col+16)
        P("   COL@%08x sig=%d off=%08x cd=%08x pTD=%08x pCHD=%08x"%(col,sig,dw(col+4),dw(col+8),ptd,pchd))
        if pchd:
            chd=pchd
            P("     CHD@%08x sig=%d attr=%08x nBase=%d pBaseArray=%08x"%(chd,dw(chd),dw(chd+4),dw(chd+8),dw(chd+12)))
            ba=dw(chd+12)
            if ba:
                for k in range(dw(chd+8)):
                    bcd=dw(ba+4*k)
                    ptd2=dw(bcd) if bcd else None
                    P("      base[%d] BCD=%08x pTD=%08x name=%s nContained=%s"%(k,bcd,ptd2,td_of(ptd2) if ptd2 else None, dw(bcd+4) if bcd else None))
    else:
        P("   ref %08x not COL-shaped (dword before dword12 = %08x)"%(r,sig))

# ---------- C3 ----------
P("\n== C3 refs to 0xa8e8c8 ==")
h=find_refs(0xa8e8c8)
P("  hits=%d ->"%len(h), [hex(x) for x in h])
P("  r2o(0xa8e8c8)=", r2o(0xa8e8c8), " sec_of=", sec_of(0xa8e8c8))
for va in h:
    dump_dis(va-8,0x14,'ctx %08x'%va)
    P("    vtable ptr from imm=%s ; dw(0xa8e8c8)="%hex(dw(va+4)), dw(0xa8e8c8))

# ---------- C4 ----------
P("\n== C4 minimal initializers (c7 05 <bss/imm?> imm32 c3) ==")
found=[]
blob=RAW[TEXT['rawptr']:TEXT['rawptr']+TEXT['rawsize']]
i=blob.find(b'\xc7\x05')
while i>=0:
    if i+11<=len(blob) and blob[i+10]==0xc3:
        tgt=struct.unpack_from('<I',blob,i+2)[0]; imm=struct.unpack_from('<I',blob,i+6)[0]
        found.append((TLO+i,tgt,imm))
    i=blob.find(b'\xc7\x05',i+1)
P("  count=%d"%len(found))
for a,t,im in found:
    P("   %08x  mov dword ptr [%08x], %08x   (tgt_sec=%s imm_sec=%s)"%(a,t,im,sec_of(t) or ('virt-only' if r2o(t) is None else '?'),sec_of(im)))
claimed=[0x429200,0x4e7ce0,0x4e7de0,0x753a3a,0x753aba]
P("  claimed in scan:", {hex(c):(c in [x[0] for x in found]) for c in claimed})

# ---------- C5 ----------
P("\n== C5 static ctor table ==")
ts,te=0x812004,0x815da4
cnt=(te-ts)//4
P("  size=%d bytes -> count=%d"%(te-ts,cnt))
bad=[]; outside=0
vals=[]
for k in range(cnt):
    x=dw(ts+4*k); vals.append(x)
    if x is None or not(TLO<=x<THI): bad.append((k,x)); outside+=1
P("  entries outside .text = %d ; first 10 bad=%s"%(outside,[(k,hex(v) if v else v) for k,v in bad[:10]]))
for pos in (372,1197):
    P("  idx %d @%08x = %s"%(pos,ts+4*pos,hex(dw(ts+4*pos))))
P("  check 0x429200@idx372? ", dw(ts+4*372)==0x429200, " 0x4e7ce0@idx1197? ", dw(ts+4*1197)==0x4e7ce0)
for q in (0x4e7de0,0x753a3a,0x753aba):
    idxs=[k for k,v in enumerate(vals) if v==q]
    P("  %08x in table: %s"%(q, idxs if idxs else "NOT PRESENT"))

# ---------- C6 ----------
P("\n== C6 0x812000 head + 0x815da8 table? ==")
P("  bytes@0x812000:", RAW[r2o(0x812000):r2o(0x812000)+16].hex())
P("  dw 0x812000..0x812010:", show(0x812000,5))
P("  dw 0x815da0..0x815dc0:", show(0x815da0,9))
x=dw(0x815da8); P("  first dword @0x815da8 = %s sec=%s"%(hex(x) if x else None, sec_of(x)))
n615=0
for i in range(64):
    y=dw(0x815da8+4*i)
    if y is not None and TLO<=y<THI: n615+=1
    else: break
P("  consecutive .text count from 0x815da8 =", n615)
P("  scan forward for next run of >=4 consecutive .text dwords after 0x815da8:")
run=0; startvl=None
for i in range(0, 512):
    y=dw(0x815da8+4*i)
    ok = (y is not None and TLO<=y<THI)
    if ok:
        if run==0: startvl=0x815da8+4*i
        run+=1
        if run==4: P("    run start %08x"%startvl)
    else: run=0

# ---------- C7 ----------
P("\n== C7 object 0x89a29c ==")
P("  sec_of(0x89a29c)=",sec_of(0x89a29c)," dw=",hex(dw(0x89a29c)) if dw(0x89a29c) else None)
P("  dw 0x89a29c..0x89a2ac:", show(0x89a29c,5))
vt7=dw(0x89a29c)
if vt7:
    n7,vals7=vtable_slots(vt7); P("  slots=%d vals=%s"%(n7,[hex(v) for v in vals7]))
    pre=dw(vt7-4); P("  dw(vt-4)=%s"%(hex(pre) if pre else None))
    # COL
    for r in find_refs(pre)[:8]:
        P("   ref to %s at %s sec=%s"%(hex(pre),hex(r),sec_of(r)))
    P("  GVID bytes@0x7e36c0:", RAW[r2o(0x7e36c0):r2o(0x7e36c0)+16].hex())
    g=struct.unpack_from('<IHH8s',RAW,r2o(0x7e36c0))
    P("  guid = {%08X-%04X-%04X-%s-%s}"%(g[0],g[1],g[2],g[3][:2].hex().upper(),g[3][2:].hex().upper()))
    P("  ctx vtable 0x7e36d4 dwords 0..13:", show(vt7,13))
    tdn=None
    # resolve COL at pre
    if pre and sec_of(pre)=='.rdata':
        sig=dw(pre)
        P("  pre-sig=%d off=%08x cd=%08x pTD=%08x pCHD=%08x"%(sig,dw(pre+4),dw(pre+8),dw(pre+12),dw(pre+16)))
        ptd=dw(pre+12); pchd=dw(pre+16)
        P("  TD name:", td_of(ptd) if ptd else None)
        if pchd:
            P("  CHD nBase=%d basearray=%08x"%(dw(pchd+8),dw(pchd+12)))
            ba=dw(pchd+12)
            for k in range(dw(pchd+8)):
                bcd=dw(ba+4*k); ptd2=dw(bcd)
                P("   base[%d]=%s"%(k,td_of(ptd2) if ptd2 else None))
P("  refs to 0x89a29c:", [hex(x) for x in find_refs(0x89a29c)])
for va in find_refs(0x89a29c)[:6]:
    dump_dis(va-10,0x18,'store? %08x'%va)

# ---------- C8 ----------
P("\n== C8 object 0x87f7e8 ==")
P("  dw(0x87f7e8)=",hex(dw(0x87f7e8)) if dw(0x87f7e8) else None," sec=",sec_of(0x87f7e8))
P("  refs to 0x87f7e8:", [hex(x) for x in find_refs(0x87f7e8)])
for va in (0x40d1b2,0x4f4233,0x4f4c0b):
    dump_dis(va-14,0x1e,'site %08x'%va)
for vt in (0x7e1964,0x7ea6fc):
    n,vv=vtable_slots(vt); P("  vt %08x slots=%d"%(vt,n))
    pre=dw(vt-4)
    if pre:
        ptd=dw(pre+12)
        P("     COL=%s TD=%s name=%s"%(hex(pre),hex(ptd) if ptd else None, td_of(ptd) if ptd else None))
