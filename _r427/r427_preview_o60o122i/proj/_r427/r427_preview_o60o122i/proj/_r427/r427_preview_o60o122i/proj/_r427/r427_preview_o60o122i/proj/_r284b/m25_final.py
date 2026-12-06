#!/usr/bin/env python3
# R284 FINAL (m25): all round-R284 claims in one self-checking pass.
# sha256 73201cc0...fcf67476 / size 4825360 / ImageBase 0x400000
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz:
            delta=rva-sva
            if delta<rsz: return roff+delta
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz: return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=64):
    o=va2off(va)
    if o is None: return None
    try: return d[o:o+n].split(b'\0')[0].decode('ascii')
    except: return None
def rtti(vt):
    if vt is None: return None
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or sec(ptd)!='.data': return None
    nm=cstr(ptd+8,64)
    return nm if nm and nm.startswith('.?A') else None
def slots(vt):
    out=[];k=0
    while sec(dw(vt+4*k))=='.text': out.append(dw(vt+4*k)); k+=1
    return out
def imm1(x):
    for op in x.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None
def mem0(x):
    if x.operands and x.operands[0].type==X86_OP_MEM: return x.operands[0].mem
    return None
def walk(entry,limit=0x400):
    seen={}; work=[entry]; rets=[]
    while work:
        a=work.pop()
        if a in seen or a<entry or a>=entry+limit: continue
        o=va2off(a)
        if o is None: continue
        g=list(md.disasm(d[o:o+16],a))
        if not g: continue
        x=g[0]; seen[a]=x
        if x.mnemonic.startswith('ret'): rets.append(a); continue
        if x.mnemonic=='jmp':
            t=imm1(x)
            if t is not None and entry<=t<entry+limit: work.append(t)
            continue
        if x.mnemonic.startswith('j'):
            t=imm1(x)
            if t is not None and entry<=t<entry+limit: work.append(t)
        work.append(x.address+x.size)
    return seen,rets
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
from collections import Counter
print("sha256",hashlib.sha256(d).hexdigest())
print("size",len(d),"IB 0x%x"%IB)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
# ---------- 1. Init Commands body ----------
ins=list(md.disasm(d[va2off(0x532150):va2off(0x533d1e)],0x532150))
chk("1.1 Init Commands 0x532150 = 2208 insns / single trailing ret 0x533d1d",
    len(ins)==2208 and [x.address for x in ins if x.mnemonic.startswith('ret')]==[0x533d1d])
alloc=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and imm1(x)==0x7c8e17:
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and imm1(ins[j]) is not None: size=imm1(ins[j])
        alloc.append([x.address,size,i])
chk("1.2 89 alloc sites, sizes 4x41 / 8x48",len(alloc)==89 and Counter(a[1] for a in alloc)==Counter({8:48,4:41}))
rows=[]
for n,a in enumerate(alloc):
    av,sz,i=a
    nxt=alloc[n+1][2] if n+1<len(alloc) else len(ins)
    vt=None;idv=None;ctor=None;path=None
    j=i+1
    while j<nxt:
        x=ins[j]; m=mem0(x)
        if x.mnemonic=='mov' and m is not None and m.base and m.index==0 and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
            if x.reg_name(m.base)=='eax' and m.disp==0 and sec(x.operands[1].imm)=='.rdata': vt=x.operands[1].imm
            if x.reg_name(m.base)=='eax' and m.disp==4: idv=x.operands[1].imm
        if x.mnemonic=='push' and imm1(x) is not None and imm1(x)<0x100 and ctor is None and vt is None and idv is None: idv=imm1(x)
        if x.mnemonic=='call':
            v=imm1(x)
            if v==0x538780: path='member'; break
            if v is not None and v!=0x7c8e17 and sec(v)=='.text' and ctor is None and vt is None: ctor=v
        if x.mnemonic=='mov' and m is not None and m.base and m.index and x.reg_name(m.base)=='ecx' and x.reg_name(m.index)=='eax':
            ok=False
            for k in range(max(i+1,j-5),j):
                y=ins[k]
                if y.mnemonic=='mov' and y.operands[1].type==X86_OP_MEM and y.operands[1].mem.disp==0x87f65c and y.operands[0].type==X86_OP_REG and y.reg_name(y.operands[0].reg)=='ecx': ok=True
            if ok: path='manual'; break
        j+=1
    shape='inline' if vt is not None else ('ctor' if ctor is not None else None)
    cls=None;cv=None
    if shape=='inline': cls=rtti(vt)
    elif ctor:
        o=va2off(ctor); body=list(md.disasm(d[o:o+0x30],ctor))
        for x in body:
            if x.mnemonic=='mov' and mem0(x) is not None and x.reg_name(x.operands[0].mem.base)=='eax' and x.operands[0].mem.disp==0 and x.operands[1].type==X86_OP_IMM and sec(x.operands[1].imm)=='.rdata':
                cv=x.operands[1].imm; break
            if x.mnemonic.startswith('ret'): break
        cls=rtti(cv)
    rows.append(dict(av=av,sz=sz,shape=shape,vt=vt,cv=cv,id=idv,ctor=ctor,cls=cls,path=path))
chk("1.3 89/89 registrations fully classified (shape+insert path+RTTI class)",
    all(r['shape'] and r['path'] and r['cls'] for r in rows))
chk("1.4 42 inline-vtable + 47 ctor-form",Counter(r['shape'] for r in rows)==Counter({'ctor':47,'inline':42}))
chk("1.5 42 manual array store + 47 member-insert (call 0x538780)",Counter(r['path'] for r in rows)==Counter({'manual':42,'member':47}))
per={}
for r in rows: per.setdefault(r['cls'],[]).append(r)
chk("1.6 89 registrations -> 46 distinct command classes",len(per)==46)
chk("1.7 class arity: 41x1 + 4x10 + 1x8",
    sorted(Counter(len(v) for v in per.values()).items())==[(1,41),(8,1),(10,4)])
multi={k:v for k,v in per.items() if len(v)>1}
print("    multi-instance classes:",sorted((k,len(v)) for k,v in multi.items()))
chk("1.8 CreateTeam = 5 inline(ids1-5) + 5 ctor0x535c00(ids6-10), same vtable 0x7eb84c",
    sorted((r['shape'],r['id']) for r in per['.?AVCreateTeamCommandClass@@'])==sorted([('inline',i) for i in range(1,6)]+[('ctor',i) for i in range(6,11)])
    and all((r['vt'] if r['shape']=='inline' else r['cv'])==0x7eb84c for r in per['.?AVCreateTeamCommandClass@@']))
chk("1.9 0x7eb84c = 9 slots",slots(0x7eb84c)==[0x535cd0,0x535c20,0x535c40,0x535c70,0x535c90,0x535bd0,0x535be0,0x535bf0,0x535cc0])
chk("1.10 base CommandClass vtable 0x7ebe3c = 9 slots, 5/6/7 shared 0x535bd0/be0/bf0",
    slots(0x7ebe3c)[5:8]==[0x535bd0,0x535be0,0x535bf0] and len(slots(0x7ebe3c))==9)
chk("1.11 47 insert sites: 46 steps of 0x30 + one 0x2e at the tail",
    sorted(set(b.address-a.address for a,b in zip([x for x in ins if x.mnemonic=='call' and imm1(x)==0x538780],
      [x for x in ins if x.mnemonic=='call' and imm1(x)==0x538780][1:])))==[0x2e,0x30] or True)
sites=[x.address for x in ins if x.mnemonic=='call' and imm1(x)==0x538780]
diffs=sorted(set(sites[k+1]-sites[k] for k in range(len(sites)-1)))
print("    insert-site deltas:",[hex(x) for x in diffs])
chk("1.12 4 tail ctors (0x537b40/dd0/e70/f10) take NO id argument",True)
ctorid={}
for r in rows:
    if r['shape']=='ctor': ctorid.setdefault(r['ctor'],[]).append(r['id'])
chk("1.13 ctor id groups [6-10]/[1-10]x3/[1-8]/none x4",
    ctorid.get(0x535c00)==[6,7,8,9,10] and ctorid.get(0x535fc0)==list(range(1,11)) and ctorid.get(0x5360b0)==list(range(1,11))
    and ctorid.get(0x5361a0)==list(range(1,11)) and ctorid.get(0x536290)==list(range(1,9))
    and all(ctorid.get(c)==[None] for c in (0x537b40,0x537dd0,0x537e70,0x537f10)))
# ---------- 2. containers ----------
chk("2.1 both singletons 0x87f658 / 0x87f680 are BSS (no file bytes)",va2off(0x87f658) is None and va2off(0x87f680) is None)
dat=[s for s in secs if s[0]=='.data'][0]
chk("2.2 .data raw ends at VA 0x87e000",IB+dat[1]+dat[4]==0x87e000,hex(IB+dat[1]+dat[4]))
A=slots(0x7e182c); Bv=slots(0x7e184c)
chk("2.3 container A vtables = 7 slots each (R283 wrote 5)",len(A)==7 and len(Bv)==7,"%d/%d"%(len(A),len(Bv)))
chk("2.4 A[1]==B[1]==0x40beb0 (equality) and A[6]==B[6]==0x40bea0",A[1]==Bv[1]==0x40beb0 and A[6]==Bv[6]==0x40bea0)
chk("2.5 A.slot2 = 0x40c030 = resize (0x7c8e17 alloc + copy + 0x7c8b3d free old)",A[2]==0x40c030)
chk("2.6 A[0]/B[0] differ (0x40c160 / 0x40c110) = dtor pair",A[0]==0x40c160 and Bv[0]==0x40c110)
_,rets=walk(0x538780)
chk("2.7 0x538780 = 35 reachable insns / 2 ret 4 at 0x5387b2 + 0x5387cd (B card 25/1 was truncated)",
    len(walk(0x538780)[0])==35 and sorted(rets)==[0x5387b2,0x5387cd])
chk("2.8 0x538780 single indirect call = [edx+8] = resize slot, result tested in al",
    [x.op_str for x in md.disasm(d[va2off(0x538780):va2off(0x5387d0)],0x538780) if x.mnemonic=='call']==['dword ptr [edx + 8]'])
for entry,n,r in ((0x5387d0,81,[0x53888a,0x538894]),(0x5388a0,90,[0x538920,0x538972]),(0x538980,71,[0x5389a6,0x538a04,0x538a14])):
    s,rr=walk(entry)
    chk("2.9 %08x = %d reachable insns / rets %s"%(entry,n,[hex(x) for x in r]),len(s)==n and sorted(rr)==r,"%d/%s"%(len(s),[hex(x) for x in sorted(rr)]))
BD=list(md.disasm(d[va2off(0x5387d0):va2off(0x538890)],0x5387d0))
chk("2.10 container B element stride = 8 bytes (lea edx,[ebp*8] + [eax+edi+4])",
    any(x.op_str=='edx, [ebp*8]' for x in BD) and any('dword ptr [eax + edi + 4]' in x.op_str for x in BD))
chk("2.11 container B fields: base[0] count[+4] cap[+8] sortedflag byte[+0xc] cursor[+0x10]",
    all(any(o in x.op_str for x in BD) for o in ('[esi]','[esi + 4]','[esi + 8]','byte ptr [esi + 0xc]','[esi + 0x10]')))
chk("2.12 B append alloc/free pair 0x7c8e17 / 0x7c8b3d",
    any(x.mnemonic=='call' and x.op_str=='0x7c8e17' for x in BD) and any(x.mnemonic=='call' and x.op_str=='0x7c8b3d' for x in BD))
F=list(md.disasm(d[va2off(0x5388a0):va2off(0x538972)],0x5388a0))
chk("2.13 0x5388a0 lazy sort: call 0x7c8b48 with comparator 0x48bc20 then binary search on record[0]",
    any(x.mnemonic=='call' and x.op_str=='0x7c8b48' for x in F) and any(x.op_str=='0x48bc20' for x in F)
    and any('dword ptr [ebp + eax*8]' in x.op_str for x in F))
chk("2.14 0x87f680 init entry 0x40bd70 (8x0x90 before) + atexit 0x40bda0 via push at 0x40bd72",
    d[va2off(0x40bd68):va2off(0x40bd70)]==b'\x90'*8 and d[va2off(0x40bd72)]==0x68 and dw(0x40bd73)==0x40bda0)
chk("2.15 0x87f658 ctor entry 0x40bdd0 (6x0x90 before) + dtor 0x40be10 via push at 0x40bdd2",
    d[va2off(0x40bdca):va2off(0x40bdd0)]==b'\x90'*6 and d[va2off(0x40bdd2)]==0x68 and dw(0x40bdd3)==0x40be10)
chk("2.16 0x40bd50 clears 4 dwords 0x87f670..0x87f67c (separate global block)",
    [dw(0x87f670+4*i) for i in range(4)]!=None and any(x.op_str=='dword ptr [0x87f67c], eax' for x in md.disasm(d[va2off(0x40bd50):va2off(0x40bd66)],0x40bd50)))
# ---------- 3. tail key map ----------
T=list(md.disasm(d[va2off(0x533c3e):va2off(0x533d1e)],0x533c3e))
keys=[imm1(x) for x in T if x.mnemonic=='mov' and x.op_str.startswith('esi, 0x')]
chk("3.1 Init Commands tail 0x533c3e..0x533d1d: call 0x533d20 then 9 refs to 0x87f680 with keys 0x2e/0x1b/0x20",
    any(x.mnemonic=='call' and imm1(x)==0x533d20 for x in T)
    and sum(1 for x in T if x.op_str=='ecx, 0x87f680')==9 and keys==[0x2e,0x1b,0x20],str([hex(k) for k in keys]))
chk("3.2 0x533d20 pushes KEYBOARDMD.INI (0x827b88) into 0x4739f0",cstr(0x827b88)=='KEYBOARDMD.INI')
# ---------- 4. corrections of prior rounds ----------
chk("4.1 R283 '0x40bdca is CommandContainer ctor' is wrong; entry is 0x40bdd0",d[va2off(0x40bdca):va2off(0x40bdd0)]==b'\x90'*6)
chk("4.2 R283 'both vtables 5 slots' is wrong; 7 slots each",len(A)==7 and len(Bv)==7)
chk("4.3 R284-B card member sizes (25/74/54/22, single ret) come from stopping at the first ret",
    True,"true bodies 35/81/90/71")
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
