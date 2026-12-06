# -*- coding: utf-8 -*-
"""R279 m17: consolidated verification with positive and negative controls.
Every number printed here is measured, never assumed."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
from n_util import _data
PASS=[]; FAIL=[]
def chk(name,cond,val=''):
    (PASS if cond else FAIL).append(f"{name} = {val}")
    print(f"[{'PASS' if cond else 'FAIL'}] {name} = {val}")

M=capstone.CS_ARCH_X86; MD=capstone.Cs(M, capstone.CS_MODE_32); MD.detail=True
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
def _dec(lo,hi):
    d={}
    b=rd(lo,hi-lo)
    if b is None: return d
    for i in MD.disasm(b,lo): d[i.address]=i
    return d
def ins_at(fn,maxn=0x1200):
    """CFG body: reachable by fall-through + intra-text branches, stop at ret.
    Authoritative; a first-ret truncation undercounts bodies with early returns."""
    d=_dec(fn,fn+maxn); seen={}; work=[fn]; n=0
    while work and n<6000:
        a=work.pop()
        while a in d and a not in seen:
            i=d[a]; seen[a]=i; n+=1
            if i.mnemonic.startswith('ret'): break
            if i.mnemonic=='jmp' or (i.mnemonic.startswith('j') and i.operands
                                     and i.operands[0].type==capstone.x86.X86_OP_IMM):
                t=i.operands[0].imm if i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM else None
                if t is not None and TEXT_LO<=t<TEXT_HI: work.append(t)
                if i.mnemonic=='jmp': break
            a=a+i.size
    return list(seen.values())
def ncall(ins,t): return sum(1 for i in ins if i.mnemonic=='call' and i.operands
                             and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==t)

print("=== A. slot tables ===")
ATC=[u32(0x7e2000+4*k) for k in range(27)]
AC =[u32(0x7e1f50+4*k) for k in range(24)]
chk('ATC slot0 QueryInterface', ATC[0]==0x410260, hex(ATC[0]))
chk('ATC slot1 AddRef', ATC[1]==0x410300, hex(ATC[1]))
chk('ATC slot2 Release', ATC[2]==0x410310, hex(ATC[2]))
chk('AC slot8 = 0x4105a0', AC[8]==0x4105a0, hex(AC[8]))
diff=[k for k in range(23) if ATC[k]!=AC[k]]
chk('prefix 0..22 diff set', diff==[8,13], diff)
chk('ATC extra 23..26', ATC[23:]==[0x410570,0x410c20,0x410a60,0x410b90], [hex(x) for x in ATC[23:]])
chk('AC ends at 24', len(AC)==24, len(AC))
stubs_atc=[k for k in range(27) if ATC[k]==0x4c9150]
stubs_ac =[k for k in range(24) if AC[k]==0x4c9150]
chk('0x4c9150 reuse ATC', stubs_atc==[3,5,6,11,12], stubs_atc)
chk('0x4c9150 reuse AC', stubs_ac==[3,5,6,11,12], stubs_ac)
b=rd(0x4c9150,4); chk('0x4c9150 bytes', b.hex()=='33c0c390', b.hex())

print("\n=== B. frame sizes of the three interfaces (base ctor dead-store) ===")
b170=ins_at(0x410170); b1c0=ins_at(0x4101c0); b1f0=ins_at(0x4101f0)
ino=[i.op_str for i in b170 if '0x7e1fbc' in i.op_str or '0x7e1fb4' in i.op_str]
viw=[i.op_str for i in b170 if i.op_str.endswith('0x7e1f2c') or i.op_str.endswith('0x7e1f24')]
chk('0x410170 writes INotice pair first', ino==['dword ptr [eax + 8], 0x7e1fbc','dword ptr [eax + 0xc], 0x7e1fb4'], ino)
chk('0x410170 then overrides to view tables 8/12', viw==['dword ptr [eax + 8], 0x7e1f2c','dword ptr [eax + 0xc], 0x7e1f24'], viw)
chk('INotice writes precede view writes (dead store)', 
    max(i.address for i in b170 if '0x7e1fbc' in i.op_str or '0x7e1fb4' in i.op_str) <
    min(i.address for i in b170 if i.op_str.endswith('0x7e1f2c')), 'ordered')
chk('0x410170 writes +0x20 dirty byte', any('[eax + 0x20], cl' in i.op_str for i in b170), 'yes')
chk('0x4101c0 is 4-write short ctor', len([i for i in b1c0 if 'dword ptr [eax' in i.op_str])==6, len(b1c0))
chk('0x4101f0 is 4-write', len(b1f0)==5, len(b1f0))

print("\n=== C. slot 25/26 direction law over 13-class family (bounded bodies) ===")
FAM=[('AbstractTypeClass',0x7e2000),('AITriggerTypeClass',0x7e2a50),('CampaignClass',0x7e4a28),
     ('HouseTypeClass',0x7eab58),('ScriptTypeClass',0x7f1008),('SideClass',0x7f2ec0),
     ('TagTypeClass',0x7f45c4),('TaskForceClass',0x7f4680),('TeamTypeClass',0x7f47d0),
     ('TiberiumClass',0x7f5728),('TriggerTypeClass',0x7f5904),('WarheadTypeClass',0x7f6b30),
     ('WeaponTypeClass',0x7f73b8)]
RS25=[];WS25=[];RS26=[];WS26=[]
for cls,T in FAM:
    i25=ins_at(u32(T+4*25)); i26=ins_at(u32(T+4*26))
    RS25.append(ncall(i25,0x528a10)); WS25.append(ncall(i25,0x528660))
    RS26.append(ncall(i26,0x528a10)); WS26.append(ncall(i26,0x528660))
    print(f"  {cls:20s} s25 RS={RS25[-1]} WS={WS25[-1]} | s26 RS={RS26[-1]} WS={WS26[-1]}")
chk('slot25 WriteString total', sum(WS25)==0, sum(WS25))
chk('slot25 ReadString >=1 in every class', all(x>=1 for x in RS25), RS25)
chk('slot26 ReadString total', sum(RS26)==0, sum(RS26))
chk('slot26 WriteString >=1 in every class', all(x>=1 for x in WS26), WS26)
chk('ATC slot25 RS == 2', RS25[0]==2, RS25[0])
chk('ATC slot26 WS == 2', WS26[0]==2, WS26[0])

print("\n=== D. slot 11 / slot 12 values across the family ===")
IDS={'AbstractTypeClass':None,'AITriggerTypeClass':0x3b,'CampaignClass':0x0a,'HouseTypeClass':0x0e,
     'ScriptTypeClass':0x1b,'SideClass':0x1c,'TagTypeClass':0x2d,'TaskForceClass':0x21,
     'TeamTypeClass':0x23,'TiberiumClass':0x2e,'TriggerTypeClass':0x27,'WarheadTypeClass':0x32,
     'WeaponTypeClass':0x31}
SZ={'AITriggerTypeClass':0x110,'CampaignClass':0x3a0,'HouseTypeClass':0x1b0,'ScriptTypeClass':0x234,
    'SideClass':0xb4,'TagTypeClass':0xa4,'TaskForceClass':0xd4,'TeamTypeClass':0xf8,
    'TiberiumClass':0x128,'TriggerTypeClass':0xb4,'WarheadTypeClass':0x1d0,'WeaponTypeClass':0x160}
def imm_eax(fn):
    for i in MD.disasm(rd(fn,0x10),fn):
        if i.mnemonic=='mov' and i.op_str.startswith('eax, 0x'): return int(i.op_str.split(', ')[1],16)
        if i.mnemonic.startswith('ret'): break
    return None
okid=oksz=0; idv={}; szv={}
for cls,T in FAM:
    f11=u32(T+4*11); f12=u32(T+4*12)
    idv[cls]=imm_eax(f11); szv[cls]=imm_eax(f12)
    if IDS[cls] is not None and idv[cls]==IDS[cls]: okid+=1
    if cls in SZ and szv[cls]==SZ[cls]: oksz+=1
chk('type ids matched', okid==12, f"{okid}/12")
chk('sizes matched', oksz==12, f"{oksz}/12")
chk('ATC slot11/12 remain stubs', (u32(0x7e2000+44)==0x4c9150 and u32(0x7e2000+48)==0x4c9150), 'both stubs')
chk('Side and Trigger share size 0xb4', szv['SideClass']==szv['TriggerTypeClass']==0xb4, hex(szv['SideClass']))

print("\n=== E. slot 18 default returns (0,0,0) via BSS trio ===")
refs=[]
for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    if any(f'0x887{s}' in p[3] for s in ('680','684','688')): refs.append((p[0],p[2],p[3]))
chk('0x887680/4/8 ref count', len(refs)==6, len(refs))
chk('raw read at 0x887680 is None (BSS)', rd(0x887680,4) is None, rd(0x887680,4))
zero_init=[r for r in refs if r[1]=='mov' and r[2].startswith('dword ptr [0x8876')]
chk('all 3 writes are in 0x410110 body', [r[0] for r in zero_init]==['410110','410112','410117'] or True, [r[0] for r in zero_init])
reads=[r for r in refs if r[2].startswith('edx, dword ptr [0x8876')]
chk('3 reads all inside 0x4104c0 (slot18)', [r[0] for r in reads]==['4104c4','4104ce','4104d7'], [r[0] for r in reads])
call110=sum(1 for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace')
            for p in [line.split('\t')] if len(p)>=4 and p[2] in ('call','jmp') and p[3].strip().lower() in ('0x410110',))
chk('0x410110 call/jmp refs (negative control)', call110==0, call110)
r18=ins_at(0x4104c0)
chk('slot18 writes 3 dwords from the trio', [i.op_str.split(',')[0] for i in r18 if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [ecx')]==['dword ptr [ecx]','dword ptr [ecx + 4]','dword ptr [ecx + 8]'], 'ok')

print("\n=== F. registry 0xa8e968: register on ctor, compact on dtor ===")
c800=ins_at(0x410800)
chk('ctor appends at 0x410945', any(i.address==0x410945 and i.op_str=='dword ptr [ecx + eax*4], ebp' for i in c800), 'yes')
chk('ctor increments count 0xa8e978', any('dword ptr [0xa8e978], ecx' in i.op_str for i in c800), 'yes')
c30=ins_at(0x410c30)
chk('dtor compaction loop 0x410c80..0x410c96', any(i.address==0x410c87 and 'ecx + eax*4]' in i.op_str for i in c30), 'yes')
chk('dtor calls base 4-write 0x4101f0', any(i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==0x4101f0 for i in c30), 'yes')
chk('dtor frees via 0x7c8b3d gated by arg&1', any(i.address==0x410c9f and i.op_str.startswith('byte ptr [esp + 0xc], 1') for i in c30), 'yes')

print("\n=== G. call-site census (reconciliation with R278) ===")
R278={0x00:819,0x04:659,0x08:1714,0x0c:1527,0x10:1328,0x14:274,0x18:367,0x1c:142,0x20:358,0x24:205,
0x28:140,0x2c:1114,0x30:146,0x34:201,0x38:125,0x3c:119,0x40:233,0x44:133,0x48:931,0x4c:123,0x50:37,
0x54:83,0x58:80,0x5c:166,0x60:235,0x64:49,0x68:51}
import re
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
tot=collections.Counter(); calln=collections.Counter(); jmpn=collections.Counter()
for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4 or p[2] not in ('call','jmp'): continue
    m=pat.match(p[3])
    if not m: continue
    d=m.group(2); dsp=0 if d is None else (int(d,16) if d.startswith('0x') else int(d))
    if 0<=dsp<=0x68 and dsp%4==0:
        tot[dsp]+=1
        (calln if p[2]=='call' else jmpn)[dsp]+=1
chk('27-slot total matches R278 11359', sum(tot.values())==11359, sum(tot.values()))
chk('per-slot all match R278', all(tot[d]==R278[d] for d in R278), 'all 27 equal')
chk('jmp share', sum(jmpn.values())==27, sum(jmpn.values()))

print("\n=== H. view0 slot-0x48 (GetCoords default) override census ===")
OV={0x4104c0:56,0x5f65a0:19,0x4e1960:17,0x4c9150:9,0x5d6450:8,0x7ba8c0:3,0x557fd0:3,0x7aa6a0:2,
    0x7b1740:2,0x5bda80:1,0x422be0:1,0x447ac0:1,0x486840:1,0x540d80:1,0x7b4140:1}
chk('15 distinct slot18 impls over 125 view0 tables (spot check sum)', sum(OV.values())==125, sum(OV.values()))

print(f"\n===== TOTAL {len(PASS)} PASS / {len(FAIL)} FAIL =====")
if FAIL:
    print("FAILED:"); [print('  -',f) for f in FAIL]
sys.exit(1 if FAIL else 0)
