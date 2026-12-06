#!/usr/bin/env python3
# R279-H-AUDIT  cross-family read-only recomputation.  Writes nothing but stdout.
# Method: linear-sweep disasm per function, extent = first ret/ret imm followed by 0x90/0xcc pad.
#         Global xrefs = single streaming pass over insn.tsv (operand substring match).
#         NO detail=True anywhere (no OOM risk).
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd,u32,u8,sec_of,SECS,EXE,in_text
import capstone, hashlib, os
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=False
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
TEXT_HI=0x401000+0x3df38d
def fn(f,cap=0x1000):
    b=rd(f,min(cap,TEXT_HI-f))
    if b is None: return [],f
    out=[];e=f
    for i in MD.disasm(b,f):
        out.append(i); e=i.address+i.size
        if i.mnemonic.startswith('ret'):
            n=rd(e,4)
            if n is None or n[:1] in (b'\x90',b'\xcc',b''): return out,e
    return out,e
def ncall(f,t): return sum(1 for i in fn(f)[0] if i.mnemonic=='call' and i.op_str=='0x%x'%t)
def cseq(f): return [i.op_str for i in fn(f)[0] if i.mnemonic=='call' and i.op_str.startswith('0x')]
def immret(f):
    for i in fn(f,0x40)[0]:
        if i.mnemonic=='mov' and i.op_str.startswith('eax, 0x'): return int(i.op_str.split('0x')[1],16)
        if i.mnemonic=='xor' and i.op_str=='eax, eax': return 0
        if i.mnemonic.startswith('ret'): break
    return None
def dump(f,cap=0x1000):
    return "\n".join("    %x: %-24s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str) for i in fn(f,cap)[0])
def cf(f):
    I,e=fn(f); return "%x..%x n=%d last='%s %s'"%(f,e,len(I),I[-1].mnemonic,I[-1].op_str)

CLS=[("AbstractTypeClass",0x7e2000),("AITriggerTypeClass",0x7e2a50),("CampaignClass",0x7e4a28),
     ("HouseTypeClass",0x7eab58),("ScriptTypeClass",0x7f1008),("SideClass",0x7f2ec0),
     ("TagTypeClass",0x7f45c4),("TaskForceClass",0x7f4680),("TeamTypeClass",0x7f47d0),
     ("TiberiumClass",0x7f5728),("TriggerTypeClass",0x7f5904),("WarheadTypeClass",0x7f6b30),
     ("WeaponTypeClass",0x7f73b8)]

print("=== ENV")
print("  exe=%s size=%d sha256=%s"%(EXE,os.path.getsize(EXE),hashlib.sha256(open(EXE,'rb').read()).hexdigest()))
for nm,va0,vs,raw,rawsz in SECS: print("  %-8s VA=0x%x vsize=0x%x raw=0x%x rawsz=0x%x"%(nm,va0,vs,raw,rawsz))

B=0x7e2000
print("\n########## P1  0x7e2000 slot25 (+0x64) = 0x%x ##########"%u32(B+0x64))
f=u32(B+0x64); print("  extent %s"%cf(f)); print(dump(f))
print("  call order: %s"%cseq(f))
print("  ReadString 0x528a10=%d  WriteString 0x528660=%d  0x526b00=%d  0x526810=%d"
      %(ncall(f,0x528a10),ncall(f,0x528660),ncall(f,0x526b00),ncall(f,0x526810)))
print("  -- first callee 0x526b00 :\n"+dump(0x526b00,0x40))

print("\n########## P2  0x7e2000 slot26 (+0x68) = 0x%x ##########"%u32(B+0x68))
f=u32(B+0x68); print("  extent %s"%cf(f)); print(dump(f))
print("  call order: %s"%cseq(f))
print("  WriteString 0x528660=%d  ReadString 0x528a10=%d  0x5257c0=%d"
      %(ncall(f,0x528660),ncall(f,0x528a10),ncall(f,0x5257c0)))

print("\n########## P3  13 vtables: slot25/26 profile ##########")
bad=0
print("  %-18s %-9s %-4s %-6s | %-9s %-5s %-13s | %-9s %-5s %-13s | %s"
      %("class","vtbl","run","T=u32+4","s25","n","R/W","s26","n","R/W","rule(2,0)/(0,2)"))
for nm,A in CLS:
    run=0
    for s in range(64):
        v=u32(A+s*4)
        if v is None or not in_text(v): break
        run+=1
    T=u32(A+4); s25=u32(A+0x64); s26=u32(A+0x68)
    r25,w25=ncall(s25,0x528a10),ncall(s25,0x528660)
    r26,w26=ncall(s26,0x528a10),ncall(s26,0x528660)
    ok=(r25,w25,r26,w26)==(2,0,0,2)
    if not ok: bad+=1
    print("  %-18s 0x%06x %-4d 0x%06x | 0x%06x %-5d R%d/W%d    | 0x%06x %-5d R%d/W%d    | %s"
          %(nm,A,run,T or 0,s25,len(fn(s25)[0]),r25,w25,s26,len(fn(s26)[0]),r26,w26,"OK" if ok else "MISMATCH"))
print("  -> exact (2,0)/(0,2) rule: %d/%d  VIOLATIONS=%d"%(13-bad,13,bad))
d1=sum(1 for nm,A in CLS if ncall(u32(A+0x64),0x528660)==0)
d2=sum(1 for nm,A in CLS if ncall(u32(A+0x68),0x528a10)==0)
print("  -> weaker DIRECTION rule: slot25 has 0 WriteString on %d/13 ; slot26 has 0 ReadString on %d/13"%(d1,d2))

P4={"WarheadTypeClass":0x32,"WeaponTypeClass":0x31,"TeamTypeClass":0x23,"TaskForceClass":0x21,
    "TagTypeClass":0x2d,"TiberiumClass":0x2e,"ScriptTypeClass":0x1b,"SideClass":0x1c,
    "AITriggerTypeClass":0x3b,"CampaignClass":0x0a,"HouseTypeClass":0x0e,"TriggerTypeClass":0x27}
P5={"WarheadTypeClass":0x1d0,"WeaponTypeClass":0x160,"TeamTypeClass":0xf8,"TaskForceClass":0xd4,
    "TagTypeClass":0xa4,"TiberiumClass":0x128,"ScriptTypeClass":0x234,"SideClass":0xb4,
    "AITriggerTypeClass":0x110,"CampaignClass":0x3a0,"HouseTypeClass":0x1b0,"TriggerTypeClass":0xb4}
print("\n########## P4 slot11(+0x2c) / P5 slot12(+0x30) ##########")
b4=b5=0
print("  %-18s %-9s %-8s %-6s %-4s | %-9s %-8s %-6s %s"%("class","s11","meas","claim","v","s12","meas","claim","v"))
for nm,A in CLS:
    s11,s12=u32(A+0x2c),u32(A+0x30); i11,i12=immret(s11),immret(s12)
    e4,e5=P4.get(nm),P5.get(nm)
    v4="-" if e4 is None else ("OK" if i11==e4 else "BAD")
    v5="-" if e5 is None else ("OK" if i12==e5 else "BAD")
    if e4 is not None and i11!=e4: b4+=1
    if e5 is not None and i12!=e5: b5+=1
    print("  %-18s 0x%06x %-8s %-6s %-4s | 0x%06x %-8s %-6s %s"
          %(nm,s11,hex(i11) if i11 is not None else "None",hex(e4) if e4 is not None else "-",v4,
            s12,hex(i12) if i12 is not None else "None",hex(e5) if e5 is not None else "-",v5))
print("  -> P4 mismatches=%d/12 ; P5 mismatches=%d/12"%(b4,b5))
print("  AbstractTypeClass s11=0x%x s12=0x%x (both == 0x4c9150)"%(u32(B+0x2c),u32(B+0x30)))
print("  0x4c9150 = %s"%(" ".join("%s %s"%(i.mnemonic,i.op_str) for i in fn(0x4c9150,0x10)[0])))

print("\n########## P6 0x7e2000 vs 0x7e1f50 ##########")
dd=[(s,u32(0x7e2000+s*4),u32(0x7e1f50+s*4)) for s in range(23) if u32(0x7e2000+s*4)!=u32(0x7e1f50+s*4)]
print("  slots 0..22 : %d diff(s) -> %s"%(len(dd),[("slot%d"%s,hex(a),hex(b)) for s,a,b in dd]))
alle=[(s,u32(0x7e2000+s*4),u32(0x7e1f50+s*4)) for s in range(28) if u32(0x7e2000+s*4)!=u32(0x7e1f50+s*4)]
print("  [context] slots 0..27 : %d diff(s) -> %s"%(len(alle),[("slot%d"%s,hex(a),hex(b)) for s,a,b in alle]))

print("\n########## P7 globals 0x887680/4/8 ##########")
hits=[];nrow=0
with open(TSV,'r',errors='replace') as fh:
    for ln in fh:
        p=ln.rstrip('\n').split('\t'); nrow+=1
        if len(p)<4: continue
        o=p[3]
        if '887680' in o or '887684' in o or '887688' in o: hits.append(p)
print("  insn.tsv rows=%d  xref lines=%d"%(nrow,len(hits)))
for p in hits: print("   0x%s  %s %s"%(p[0],p[2],p[3]))
print("  writers=%d readers=%d"%(sum(1 for p in hits if p[2]=='mov' and p[3].startswith('dword ptr [0x8876')),
                                  sum(1 for p in hits if p[2]=='mov' and p[3].startswith('edx'))))
print("  -- writer 0x410110 (%s):\n%s"%(cf(0x410110),dump(0x410110,0x40)))
print("  -- slot18 reader 0x4104c0 (%s):\n%s"%(cf(0x4104c0),dump(0x4104c0,0x60)))
print("  -- storage: .data raw ends VA 0x%x ; rd(0x887680,4)=%s -> %s"
      %(0x812000+0x6c000,rd(0x887680,4),"BSS (zero-init, no raw bytes)" if rd(0x887680,4) is None else "in raw"))
print("  0x887680 in section %s (vsize extends past raw)"%(sec_of(0x887680)[0]))

print("\n########## P8 0x410c30 scalar deleting dtor ##########")
print("  extent %s"%cf(0x410c30)); print(dump(0x410c30))
print("  immediate vptr stores: %s"%[i.op_str for i in fn(0x410c30)[0] if i.mnemonic=='mov' and 'ptr [esi' in i.op_str and ', 0x7e' in i.op_str])
print("  -- base ctor 0x4101f0 (%s):\n%s"%(cf(0x4101f0),dump(0x4101f0,0x40)))
print("  -- free 0x7c8b3d first insns: %s"%(" | ".join("%s %s"%(i.mnemonic,i.op_str) for i in fn(0x7c8b3d,0x20)[0][:4])))
print("  -- 0x410c20 (slot24 of 0x7e2000): %s"%(" | ".join("%s %s"%(i.mnemonic,i.op_str) for i in fn(0x410c20,0x10)[0])))

print("\n########## P9 0x410800 ctor tail ##########")
I,e=fn(0x410800,0x400)
print("  extent 0x410800..0x%x n=%d last='%s %s'"%(e,len(I),I[-1].mnemonic,I[-1].op_str))
print("  insns 0x4108f0..0x%x:"%e)
for i in I:
    if i.address>=0x4108f0: print("    %x: %-24s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("  bytes 0x410938..0x410960: %s"%rd(0x410938,0x28).hex())
print("  insn at exactly 0x410945: %s"%[ "%x: %s %s"%(i.address,i.mnemonic,i.op_str) for i in I if i.address==0x410945])
print("=== DONE")
