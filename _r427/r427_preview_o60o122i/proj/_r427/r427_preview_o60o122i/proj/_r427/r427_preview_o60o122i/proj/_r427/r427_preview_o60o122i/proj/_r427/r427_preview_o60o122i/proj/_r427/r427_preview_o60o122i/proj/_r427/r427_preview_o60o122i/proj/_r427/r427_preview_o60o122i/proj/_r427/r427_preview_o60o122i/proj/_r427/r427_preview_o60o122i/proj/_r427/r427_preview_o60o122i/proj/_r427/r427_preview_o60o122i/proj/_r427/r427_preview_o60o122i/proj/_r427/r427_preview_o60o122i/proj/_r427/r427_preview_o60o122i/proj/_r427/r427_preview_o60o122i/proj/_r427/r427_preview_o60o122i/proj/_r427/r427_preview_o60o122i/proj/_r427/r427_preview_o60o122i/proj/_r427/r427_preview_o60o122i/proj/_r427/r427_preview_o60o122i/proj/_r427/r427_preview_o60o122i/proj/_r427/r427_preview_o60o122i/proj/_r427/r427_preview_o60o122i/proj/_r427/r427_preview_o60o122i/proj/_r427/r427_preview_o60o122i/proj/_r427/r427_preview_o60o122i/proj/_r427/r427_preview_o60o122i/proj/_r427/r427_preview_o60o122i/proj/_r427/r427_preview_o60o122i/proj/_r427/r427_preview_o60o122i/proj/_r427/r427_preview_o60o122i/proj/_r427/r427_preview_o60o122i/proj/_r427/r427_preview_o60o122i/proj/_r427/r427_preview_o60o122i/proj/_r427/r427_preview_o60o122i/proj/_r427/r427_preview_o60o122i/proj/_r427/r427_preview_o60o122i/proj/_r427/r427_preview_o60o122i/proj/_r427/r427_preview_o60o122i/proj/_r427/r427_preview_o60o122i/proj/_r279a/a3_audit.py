#!/usr/bin/env python3
# R279-H-AUDIT : independent recomputation. Function extent = linear sweep from start,
# terminated by the first `ret`/`ret imm` followed by intra-padding (0x90/0xcc) or section end.
import sys, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, SECS, EXE, in_text
import capstone
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=False
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d

def fn_ins(fn,cap=0x800):
    """linear sweep, stop at ret+pad. returns (insns, end, stopped_by)"""
    b=rd(fn,min(cap,TEXT_HI-fn))
    if b is None: return [],fn,'no-read'
    out=[];end=fn
    for i in MD.disasm(b,fn):
        out.append(i); end=i.address+i.size
        if i.mnemonic.startswith('ret'):
            nx=rd(end,4)
            if nx is None or nx[:1] in (b'\x90',b'\xcc',b''): return out,end,'ret+pad'
    return out,end,'cap/no-ret'
def calltg(fn):
    return [(i.address,int(i.op_str,16)) for i in fn_ins(fn)[0]
            if i.mnemonic=='call' and i.op_str.startswith('0x')]
def ncall(fn,t): return sum(1 for a,x in calltg(fn) if x==t)
def immret(fn):
    for i in fn_ins(fn,0x40)[0]:
        if i.mnemonic=='mov' and i.op_str.startswith('eax, 0x'): return int(i.op_str.split('0x')[1],16),'mov'
        if i.mnemonic=='xor' and i.op_str=='eax, eax': return 0,'xor'
        if i.mnemonic.startswith('ret'): break
    return None,'none'
def d(fn,cap=0x800,note=""):
    I,end,how=fn_ins(fn,cap)
    L="\n   ".join("%x: %-24s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str) for i in I)
    return "   [%s] 0x%x..0x%x  n=%d  term=%s\n   %s"%(note,fn,end,len(I),how,L)

print("=== ENV exe=%s"%EXE)
print("\n##### P1  0x410a60 (0x7e2000 +0x64, slot25) ##########")
print(d(0x410a60))
c=calltg(0x410a60)
print("   call order: %s"%[o for a,o in c])
print("   ReadString(0x528a10)=%d  WriteString(0x528660)=%d  0x526b00=%d  0x526810=%d"
      %(ncall(0x410a60,0x528a10),ncall(0x410a60,0x528660),ncall(0x410a60,0x526b00),ncall(0x410a60,0x526810)))

print("\n##### P2  0x410b90 (0x7e2000 +0x68, slot26) ##########")
print(d(0x410b90))
print("   call order: %s"%[o for a,o in calltg(0x410b90)])
print("   WriteString(0x528660)=%d  ReadString(0x528a10)=%d  0x5257c0=%d"
      %(ncall(0x410b90,0x528660),ncall(0x410b90,0x528a10),ncall(0x410b90,0x5257c0)))

CLS=[("AbstractTypeClass",0x7e2000),("AITriggerTypeClass",0x7e2a50),("CampaignClass",0x7e4a28),
     ("HouseTypeClass",0x7eab58),("ScriptTypeClass",0x7f1008),("SideClass",0x7f2ec0),
     ("TagTypeClass",0x7f45c4),("TaskForceClass",0x7f4680),("TeamTypeClass",0x7f47d0),
     ("TiberiumClass",0x7f5728),("TriggerTypeClass",0x7f5904),("WarheadTypeClass",0x7f6b30),
     ("WeaponTypeClass",0x7f73b8)]
def coderun(A,maxn=64):
    n=0
    for s in range(maxn):
        v=u32(A+s*4)
        if v is None or not in_text(v): break
        n+=1
    return n

print("\n##### P3  13 classes: slot25/26 call profile ##########")
print("  %-18s %-9s %-5s %-9s %-9s  %-30s %-30s %s"%("class","vtbl","run","u32(A-4)","u32(A+4)","slot25(+0x64)","slot26(+0x68)","verdict"))
p3=[]
for nm,A in CLS:
    s25,s26=u32(A+0x64),u32(A+0x68)
    p25=(ncall(s25,0x528a10),ncall(s25,0x528660))
    p26=(ncall(s26,0x528a10),ncall(s26,0x528660))
    ok=(p25==(2,0) and p26==(0,2))
    p3.append((nm,ok,p25,p26,s25,s26))
    print("  %-18s 0x%06x %-5d 0x%06x 0x%06x  0x%06x R%d W%d              0x%06x R%d W%d              %s"
          %(nm,A,coderun(A),u32(A-4),u32(A+4),s25,p25[0],p25[1],s26,p26[0],p26[1],"OK" if ok else "MISMATCH"))
print("  -> rule holds on %d/%d classes"%(sum(1 for x in p3 if x[1]),len(p3)))

P4={"WarheadTypeClass":0x32,"WeaponTypeClass":0x31,"TeamTypeClass":0x23,"TaskForceClass":0x21,
    "TagTypeClass":0x2d,"TiberiumClass":0x2e,"ScriptTypeClass":0x1b,"SideClass":0x1c,
    "AITriggerTypeClass":0x3b,"CampaignClass":0x0a,"HouseTypeClass":0x0e,"TriggerTypeClass":0x27}
P5={"WarheadTypeClass":0x1d0,"WeaponTypeClass":0x160,"TeamTypeClass":0xf8,"TaskForceClass":0xd4,
    "TagTypeClass":0xa4,"TiberiumClass":0x128,"ScriptTypeClass":0x234,"SideClass":0xb4,
    "AITriggerTypeClass":0x110,"CampaignClass":0x3a0,"HouseTypeClass":0x1b0,"TriggerTypeClass":0xb4}
print("\n##### P4 slot11(+0x2c) GetTypeID / P5 slot12(+0x30) GetObjectSize ##########")
print("  %-18s %-9s %-18s %-8s %-6s | %-18s %-8s %s"%("class","s11","s11 stmt","meas","claim","s12 stmt","meas","claim"))
b4=b5=0
for nm,A in CLS:
    s11=u32(A+0x2c); i11,w11=immret(s11)
    s12=u32(A+0x30); i12,w12=immret(s12)
    e4=P4.get(nm); e5=P5.get(nm)
    v4="-" if e4 is None else ("OK" if i11==e4 else "MISMATCH")
    v5="-" if e5 is None else ("OK" if i12==e5 else "MISMATCH")
    if e4 is not None and i11!=e4: b4+=1
    if e5 is not None and i12!=e5: b5+=1
    print("  %-18s 0x%06x %-18s %-8s %-6s | 0x%06x %-8s %s   %s | %s"
          %(nm,s11,"%s %s"%(w11,hex(i11) if i11 is not None else '-'),hex(i11) if i11 is not None else None,
            hex(e4) if e4 is not None else '-',s12,hex(i12) if i12 is not None else None,
            hex(e5) if e5 is not None else '-',v4,v5))
print("  -> P4 mismatch %d/12 ; P5 mismatch %d/12"%(b4,b5))
print("  AbstractTypeClass s11=0x%x s12=0x%x"%(u32(0x7e2000+0x2c),u32(0x7e2000+0x30)))

print("\n##### P6 0x7e2000 vs 0x7e1f50 ##########")
dd=[(s,u32(0x7e2000+s*4),u32(0x7e1f50+s*4)) for s in range(23) if u32(0x7e2000+s*4)!=u32(0x7e1f50+s*4)]
print("  slots0..22 diffs = %d : %s"%(len(dd),[("slot%d"%s,hex(a),hex(b)) for s,a,b in dd]))
print("  (all slots 0..27) %s"%[("slot%d"%s,hex(a),hex(b)) for s,a,b in
      [(s,u32(0x7e2000+s*4),u32(0x7e1f50+s*4)) for s in range(28) if u32(0x7e2000+s*4)!=u32(0x7e1f50+s*4)]])

print("\n##### P7 globals 0x887680/4/8 xref (full insn.tsv) ##########")
hits=[];nrow=0
with open(TSV,'r',errors='replace') as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t'); nrow+=1
        if len(p)<4: continue
        if '887680' in p[3] or '887684' in p[3] or '887688' in p[3]: hits.append(p)
print("  rows=%d  xref lines=%d"%(nrow,len(hits)))
for p in hits: print("   0x%s  %s %s"%(p[0],p[2],p[3]))
print(d(0x410110,0x40,"writer fn 0x410110"))
print(d(0x4104c0,0x120,"slot18 fn 0x4104c0"))

print("\n##### P8 0x410c30 scalar deleting dtor ##########")
print(d(0x410c30))
print("  immediate vptr stores present: %s"%
      [hex(i.address)+":"+i.op_str for i in fn_ins(0x410c30)[0] if i.mnemonic=='mov' and 'ptr [' in i.op_str and ', 0x' in i.op_str])
print(d(0x4101f0,0x40,"base ctor 0x4101f0"))
print(d(0x7c8b3d,0x20,"free 0x7c8b3d"))

print("\n##### P9 0x410800 ctor ##########")
I,end,how=fn_ins(0x410800,0x300)
print("   extent 0x410800..0x%x n=%d end=%s"%(end,len(I),how))
print("   tail 0x4108f0..0x%x:"%end)
for i in I:
    if i.address>=0x4108f0: print("    %x: %-24s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("   bytes 0x410938..0x410960: %s"%rd(0x410938,0x28).hex())
print("   insn starting at 0x410945? %s"%[ "%x"%i.address for i in I if i.address==0x410945])
print("\n##### extra: 0x410c20 (slot24) & 0x4105a0 & 0x410410 ##########")
print(d(0x410c20,0x60,"slot24 s=0x410c20"))
print("=== DONE")
