#!/usr/bin/env python3
"""R428 main-session independent verification of cards A/B/C.
All numbers recomputed from EXE bytes via capstone; worker scripts not imported.
Writes _r428/lead/verify_cards.json. No business-file writes."""
import os,sys,json,struct,hashlib
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_OP_MEM,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_REG_EBX,X86_REG_ECX,X86_REG_EAX,X86_INS_JMP
BASE='/home/t628/projects/ra2-campaign-forge'; EXE=os.path.join(BASE,'ra2bench/gamemd.exe')
ex=open(EXE,'rb').read(); pe=pefile.PE(data=ex); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def off(va):
    for nm,v,vs,p,rs in secs:
        if v<=va<v+vs: return p+(va-v)
    return None
def sec_of(va):
    for nm,v,vs,p,rs in secs:
        if v<=va<v+vs: return nm
    return None
def decode(va,n,detail=True):
    o=off(va)
    if o is None:return []
    return list(md.disasm(ex[o:o+n],va))
P=[];F=[]
def ok(name,cond,detail=''):
    (P if cond else F).append((name,detail));print(('PASS' if cond else 'FAIL'),name,detail)

# ---------- shared: E8 direct-call sites ----------
def e8_sites(target):
    raw=ex[0x1000:0x1000+0x3e0000]; out=[];i=0
    while True:
        i=raw.find(b'\xe8',i)
        if i<0:break
        if i+5<=len(raw):
            rel=struct.unpack_from('<i',raw,i+1)[0]
            va=0x401000+i
            if va+5+rel==target: out.append(va)
        i+=1
    return out
sites_a=e8_sites(0x47a9d0)
EXPECT_SITES=[0x764a33,0x764daa,0x778756,0x778a3d,0x779740,0x779843,0x779950,0x779a53,0x779b63,0x779ca3,0x779de3,0x779f23,0x77a0f7]
ok('A 13 call sites',sites_a==EXPECT_SITES,'n=%d'%len(sites_a))
for va in sites_a:
    d=decode(va,5)
    ok('A call %x single insn'%va,len(d)==1 and d[0].mnemonic=='call' and d[0].op_str==hex(0x47a9d0),d[0].op_str if d else 'none')

# ---------- A: [ebx+disp] read set in 0x47ae10 ----------
body=[]
for _ins in decode(0x47ae10,0x200):
    body.append(_ins)
    if _ins.mnemonic.startswith('ret'):break
read=set();writes=set()
for ins in body:
    for op in ins.operands:
        if op.type==CS_OP_MEM and op.mem.base==X86_REG_EBX:
            if op.access&CS_AC_READ:read.add(op.mem.disp)
            if op.access&CS_AC_WRITE:writes.add(op.mem.disp)
ok('A body ends at ret 0x47aeed',body[-1].address==0x47aeed and body[-1].mnemonic=='ret','%x %s'%(body[-1].address,body[-1].mnemonic))
ok('A ebx read disp set',read=={0,0x54},str(sorted(hex(x) for x in read)))

TAB_LO,TAB_HI=0x7e1668,0x7e16b8
def aligned_windows(va_before,va_after):
    """Union of instruction starts from multiple alignment hypotheses (small windows only)."""
    starts=set()
    base=va_before
    for shift in range(-6,1):
        st=base+shift
        o=off(st)
        if o is None:continue
        for ins in md.disasm(ex[o:o+0x310],st): starts.add(ins.address)
    return starts
no_anchor=0;anchor_sites=[];disp54=[]
for va in sites_a:
    starts=aligned_windows(va-0x200,va+0x100)
    anch=[]
    for st in sorted(starts):
        if not (va-0x200<=st<va):continue
        d=decode(st,16)
        if not d:continue
        ins=d[0]
        if ins.mnemonic not in ('mov','lea'):continue
        ops=ins.operands
        if len(ops)!=2 or ops[0].type!=1 or ops[0].reg!=X86_REG_ECX:continue
        src=ops[1]
        if ins.mnemonic=='mov' and src.type==2 and (TAB_LO<=src.imm<TAB_HI): anch.append((st,ins.op_str))
        if ins.mnemonic=='mov' and src.type==CS_OP_MEM and src.mem.base==0 and src.mem.disp!=0:
            addr=src.mem.disp&0xffffffff
            if TAB_LO<=addr<TAB_HI: anch.append((st,ins.op_str))
    if anch:anchor_sites.append((va,anch))
    else:no_anchor+=1
    # post-call 0x100 disp write set
    post=decode(va,0x100);ds=set()
    for ins in post:
        for op in ins.operands:
            if op.type==CS_OP_MEM and (op.access&CS_AC_WRITE): ds.add(op.mem.disp)
    if 0x54 in ds:disp54.append(va)
ok('A no table-range ecx anchor in 13/13',no_anchor==13,'anchor_sites=%s'%anchor_sites)
ok('A disp 0x54 hits = 4',len(disp54)==4,'%s'%[hex(x) for x in disp54])

# ---------- B: jcc bytes, targets, merge points ----------
BJ=[(0x764daa,0x764dbd,0x764f0a),(0x778756,0x778767,0x77878b),(0x778a3d,0x778a53,0x778a80),
    (0x779b63,0x779b76,0x779b85),(0x779ca3,0x779cb6,0x779cda),(0x779de3,0x779df6,0x779e05),
    (0x779f23,0x779f36,0x779f5a),(0x77a0f7,0x77a108,0x77a12c)]
MERGE={0x778a53:0x778abb,0x779cb6:0x779daa,0x779f36:0x77a02a}
for call,jcc,taken in BJ:
    d=decode(jcc,8);ok('B jcc %x'%jcc,bool(d) and d[0].mnemonic.startswith('j') and int(d[0].op_str,16)==taken,
        '%s %s'%(d[0].bytes.hex() if d else '',d[0].op_str if d else ''))
    fall=jcc+d[0].size
    tgt=set()
    for arm in (fall,taken):
        o=off(arm)
        for ins in md.disasm(ex[o:o+0x100],arm):
            if ins.mnemonic.startswith('j') and ins.op_str.startswith('0x'):
                t=int(ins.op_str,16)
                if jcc<t<=jcc+0x200:tgt.add((arm,t))
    fall_t={t for a,t in tgt if a==fall};take_t={t for a,t in tgt if a==taken}
    inter=fall_t&take_t
    want=MERGE.get(jcc)
    ok('B merge %x'%jcc,(want in inter) if want else (len(inter)==0),
       'inter=%s want=%s'%([hex(x) for x in inter],hex(want) if want else 'none'))
    if want:
        last=[]
        for arm in (fall,taken):
            o=off(arm);lw=None
            for ins in md.disasm(ex[o:o+0x100],arm):
                if ins.address>=want:break
                if ins.mnemonic=='mov' and ins.op_str.startswith('eax, '):lw=(ins.address,ins.op_str)
                if ins.mnemonic=='lea' and ins.op_str.startswith('eax, '):lw=(ins.address,ins.op_str)
            last.append(lw)
        ok('B last eax write %x'%jcc,last[0]==last[1] and last[0] is not None,'%s | %s'%(last[0],last[1]))

# ---------- C: E8 / LE4 census ----------
for tgt,want in ((0x65ca70,0),(0x47ae10,7)):
    s=e8_sites(tgt);ok('C E8 %x count'%tgt,len(s)==want,'n=%d %s'%(len(s),[hex(x) for x in s]))
    if tgt==0x47ae10:ok('C E8 0x47ae10 sites',sorted(s)==sorted([0x473a1f,0x473a6b,0x473eb9,0x473f71,0x473fcc,0x47a9e9,0x47aa1e]),'')
pat=struct.pack('<I',0x65ca70);hits=[];i=0
while True:
    i=ex.find(pat,i)
    if i<0:break
    va=next((v+(i-p) for nm,v,vs,p,rs in secs if p<=i<p+rs),None)
    hits.append((i,va,sec_of(va) if va else None));i+=1
ok('C LE4 0x65ca70 = 3 all .rdata',len(hits)==3 and all(s=='.rdata' for _,_,s in hits),'%s'%hits)
ok('C LE4 addresses',sorted(va for _,va,_ in hits)==[0x7e16a8,0x7e3a6c,0x7f0944],'%s'%[hex(x) for _,x,_ in hits])
pat2=struct.pack('<I',0x47ae10);h2=[];i=0
while True:
    i=ex.find(pat2,i)
    if i<0:break
    va=next((v+(i-p) for nm,v,vs,p,rs in secs if p<=i<p+rs),None)
    h2.append((va,sec_of(va) if va else None));i+=1
ok('C LE4 0x47ae10 = 1 at 0x7e1670',len(h2)==1 and h2[0]==(0x7e1670,'.rdata'),'%s'%h2)
for tgt in (0x65ca71,0x47ae11):
    ok('C wrong-anchor E8 %x = 0'%tgt,len(e8_sites(tgt))==0)
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'pass':len(P),'fail':len(F),'failures':F,'disp54':disp54},open(os.path.join(BASE,'_r428/lead/verify_cards.json'),'w'),indent=2)
sys.exit(1 if F else 0)
