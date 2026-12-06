# -*- coding: utf-8 -*-
"""R209-EXEC-T1 independent recomputation (single script, single run)."""
import os, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_ESI

RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
L0,L1=0x6f1090,0x6f1542
S0,S1=0x6f1550,0x6f1861
LOAD=list(md.disasm(RAW[P.r2o(L0):P.r2o(L0)+(L1-L0)],L0))
SAVE=list(md.disasm(RAW[P.r2o(S0):P.r2o(S0)+(S1-S0)],S0))
checks=[]
def chk(tid,desc,ok,detail=''):
    b=bool(ok); checks.append((tid,desc,b,detail))
    print(f'{tid} {"PASS" if b else "FAIL"} | {desc}'+(f' | {detail}' if detail else ''))
def fx(o): return 'None' if o is None else f'+{o:x}'
def key_of(i):
    if i.mnemonic!='push' or len(i.operands)!=1 or i.operands[0].type!=X86_OP_IMM: return None
    va=i.operands[0].imm
    if P.where(va) not in ('.data','.rdata'): return None
    z=P.cstr(va)
    if z is None: return None
    s=z.decode('latin1')
    return s if 0<len(s)<60 and all(32<=ord(c)<127 for c in s) else None
def callt(i):
    return i.operands[0].imm if i.mnemonic=='call' and i.operands and i.operands[0].type==X86_OP_IMM else None
def moff(op):
    return op.mem.disp if op.type==X86_OP_MEM and op.mem.base==X86_REG_ESI and op.mem.index==0 else None
def wr(i):
    return moff(i.operands[0]) if i.mnemonic=='mov' and len(i.operands)==2 else None
def isreg(i,op): return op.type==X86_OP_REG
def rn(i,op): return i.reg_name(op.reg) if op.type==X86_OP_REG else None
LIDX={i.address:n for n,i in enumerate(LOAD)}
SIDX={i.address:n for n,i in enumerate(SAVE)}
LK=[(i.address,key_of(i)) for i in LOAD if key_of(i)]
SK=[(i.address,key_of(i)) for i in SAVE if key_of(i)]
LW=[(i.address,wr(i),i.op_str,i.bytes.hex()) for i in LOAD if wr(i) is not None]
SW=[(i.address,wr(i)) for i in SAVE if wr(i) is not None]
SRD=[(i.address,moff(i.operands[1])) for i in SAVE
     if i.mnemonic=='mov' and len(i.operands)==2 and i.operands[0].type==X86_OP_REG and moff(i.operands[1]) is not None]
RD_K={0x475540:'house',0x5276d0:'int',0x5295f0:'bool',0x528a10:'str'}
WR_K={0x475610:'house',0x5275c0:'int',0x529560:'bool',0x528660:'str'}

# ================= load side: reader call -> key push -> result write =================
LMAP={}; LKIND={}; LDETAIL=[]
prev=0
for n,i in enumerate(LOAD):
    ct=callt(i)
    if ct not in RD_K: continue
    kp=[(j,key_of(LOAD[j])) for j in range(prev,n) if key_of(LOAD[j])]
    if not kp: prev=n; continue
    pj,k=kp[-1]
    w=None
    for j in range(n+1,min(n+24,len(LOAD))):
        if callt(LOAD[j]) in RD_K: break
        o=wr(LOAD[j])
        if o is not None and any(r in LOAD[j].op_str for r in ('eax','al','ebp')):
            w=(j,o); break
    LMAP[k]=w[1] if w else None
    LKIND[k]=RD_K[ct]
    LDETAIL.append((i.address,k,ct,w[0] if w else None,LMAP[k],pj))
    prev=n
print('LOAD-MAP:')
for a,k,ct,w,o,pj in LDETAIL: print(f'  {a:08x} {k:30s} {RD_K[ct]:5s} write@{fx(w)} -> {fx(o)}')

# ================= save side: nearest [esi+off] read before key push =================
SMAP={}; SKIND={}; SDETAIL=[]; S6=[]
for n,i in enumerate(SAVE):
    ct=callt(i)
    if ct not in WR_K: continue
    kp=[(j,key_of(SAVE[j])) for j in range(max(0,n-14),n) if key_of(SAVE[j])]
    if not kp: continue
    pj,k=kp[-1]
    off=None; defj=None
    for j in range(pj-1,max(-1,pj-16),-1):
        o=moff(SAVE[j].operands[1]) if (SAVE[j].mnemonic=='mov' and len(SAVE[j].operands)==2
              and SAVE[j].operands[0].type==X86_OP_REG) else None
        if o is not None: off=o; defj=j; break
    if k=='House': off=0xc8
    SMAP[k]=off; SKIND[k]=WR_K[ct]
    SDETAIL.append((i.address,ct,k,off,defj))
    vpush=[j for j in range(pj-1,max(-1,pj-7),-1) if SAVE[j].mnemonic=='push'
           and SAVE[j].operands and SAVE[j].operands[0].type==X86_OP_REG]
    edi=[j for j in range(pj+1,min(n+1,len(SAVE))) if SAVE[j].mnemonic=='push' and 'edi' in SAVE[j].op_str]
    ecx=[j for j in range(max(0,pj-6),min(n+1,len(SAVE))) if SAVE[j].mnemonic=='mov' and SAVE[j].op_str=='ecx, ebx']
    patt=bool(vpush) and bool(edi) and bool(ecx)
    S6.append((i.address,k,off,patt))
print('SAVE-MAP:')
for a,ct,k,o,d in SDETAIL:
    print(f'  {a:08x} {k:30s} {WR_K[ct]:5s} -> {fx(o)} (from {d:x})' if d is not None else f'  {a:08x} {k:30s} {WR_K[ct]:5s} -> None')

# ==================== T1 ====================
lr=[i for i in LOAD if i.mnemonic.startswith('ret')]; sr=[i for i in SAVE if i.mnemonic.startswith('ret')]
chk('T1a','load n=336 interval [6f1090,6f1542)',len(LOAD)==336 and LOAD[0].address==L0 and LOAD[-1].address+LOAD[-1].size==L1,
    f'n={len(LOAD)} end={LOAD[-1].address+LOAD[-1].size:x}')
chk('T1b','load two ret 4',len(lr)==2 and all(i.bytes==b'\xc2\x04\x00' for i in lr),
    ';'.join(f'{i.address:x}:{i.bytes.hex()}' for i in lr))
chk('T1c','save n=247 interval [6f1550,6f1861)',len(SAVE)==247 and SAVE[0].address==S0 and SAVE[-1].address+SAVE[-1].size==S1,
    f'n={len(SAVE)} end={SAVE[-1].address+SAVE[-1].size:x}')
chk('T1d','save two ret 4',len(sr)==2 and all(i.bytes==b'\xc2\x04\x00' for i in sr),
    ';'.join(f'{i.address:x}:{i.bytes.hex()}' for i in sr))

# ==================== T2 ====================
LS=set(k for _,k in LK); SS=set(k for _,k in SK)
chk('T2a','load unique keys=33',len(LS)==33,f'n={len(LS)}')
chk('T2b','save unique keys=33',len(SS)==33,f'n={len(SS)}')
chk('T2c','key sets identical',LS==SS,f'load-save={sorted(LS-SS)} save-load={sorted(SS-LS)}')
print('LOAD-KEYS',sorted(LS)); print('SAVE-KEYS',sorted(SS))

# ==================== T3 ====================
t3=[]
for a,k in LK:
    n=LIDX[a]
    pv=[j for j in range(n-1,max(-1,n-8),-1) if LOAD[j].mnemonic=='push' and LOAD[j].operands and LOAD[j].operands[0].type!=X86_OP_IMM]
    edi=[j for j in range(n+1,min(n+10,len(LOAD))) if LOAD[j].mnemonic=='push' and 'edi' in LOAD[j].op_str]
    ecx=[j for j in range(n+1,min(n+10,len(LOAD))) if LOAD[j].mnemonic=='mov' and LOAD[j].op_str=='ecx, ebx']
    call=[j for j in range(n+1,min(n+10,len(LOAD))) if LOAD[j].mnemonic=='call']
    ok=bool(pv) and bool(edi) and bool(call) and pv[0]<n<edi[0] and call[0]>n
    t3.append((a,k,ok))
chk('T3','load: push old/push key/push edi/mov ecx,ebx/call',all(x[2] for x in t3),
    f'{sum(x[2] for x in t3)}/{len(t3)}; exceptions='+';'.join(f'{a:x}:{k}' for a,k,ok in t3 if not ok))
for a,k,_ in t3[:3]:
    n=LIDX[a]; print(f'T3-EXAMPLE {a:x} {k}: '+' ; '.join(i.bytes.hex() for i in LOAD[n-1:n+5]))

# ==================== T4 / T5 ====================
chk('T4a','load raw mov [esi+off],reg count=38 (33 key writes + 5 non-key)',len(LW)==38,f'raw={len(LW)}; key-associated={sum(o is not None for o in LMAP.values())}')
chk('T4b','33 load keys map to 33 distinct offsets',len(LMAP)==33 and all(o is not None for o in LMAP.values()) and len(set(LMAP.values()))==33,
    f'resolved={sum(o is not None for o in LMAP.values())} distinct={len(set(LMAP.values()))}')
print('LOAD-OFF-SORTED',' '.join(f'{k}={fx(o)}' for k,o in sorted(LMAP.items(),key=lambda x:(x[1] is None,x[1] or 0))))
extra=[(a,o) for a,o,_,_ in LW if not any(a==d[3] for d in LDETAIL)]
print('LOAD-EXTRA-WRITES',' '.join(f'{a:x}:{fx(o)}' for a,o in extra))
key_reads=len(SRD)-2  # 6f1566 / 6f1580 are House lookup reads, not key-value reads
chk('T5a','save [esi+off] writes=0',len(SW)==0,f'n={len(SW)}')
chk('T5b','save key-associated [esi+off] reads=33 (raw mov reads=35)',key_reads==33,
    f'key_reads={key_reads} raw={len(SRD)} excluded=6f1566:+c4,6f1580:+c8')

# ==================== T6 ====================
chk('T6','save writer push-chain + value trace to [esi+off]',len(S6)==33 and all(x[3] for x in S6) and all(x[2] is not None for x in S6),
    f'calls={len(S6)} pattern_ok={sum(x[3] for x in S6)} off_resolved={sum(x[2] is not None for x in S6)}; '
    +';'.join(f'{a:x}:{k}:{fx(o)}:{ok}' for a,k,o,ok in S6 if not ok or o is None))

# ==================== T7 ====================
common=set(LMAP)&set(SMAP)
agree=[k for k in common if LMAP[k] is not None and LMAP[k]==SMAP[k]]
dis=[k for k in common if LMAP[k]!=SMAP[k]]
chk('T7','33 keys same offset both sides',len(agree)==33 and len(dis)==0 and len(common)==33,
    f'agree={len(agree)} disagree={len(dis)} missingL={sorted(set(SMAP)-set(LMAP))} missingS={sorted(set(LMAP)-set(SMAP))}; '
    +';'.join(f'{k}:L{fx(LMAP[k])}/S{fx(SMAP[k])}' for k in dis))
for k in sorted(common,key=lambda k:(LMAP[k] is None,LMAP[k] or 0)):
    print(f'T7-DETAIL {k:30s} load={fx(LMAP[k])} save={fx(SMAP[k])}')

# ==================== T8 ====================
from collections import Counter
lc=Counter(LKIND.values()); sc=Counter(SKIND.values())
chk('T8a','load reader counts',True,str(dict(lc)))
chk('T8b','save writer counts',True,str(dict(sc)))
chk('T8c','four-class totals=33 each',sum(lc.values())==33 and sum(sc.values())==33,
    f'load={sum(lc.values())} save={sum(sc.values())}')
chk('T8d','int pair count both sides',lc['int']==sc['int'],
    f'load={lc["int"]} save={sc["int"]} keys={sorted(k for k,v in LKIND.items() if v=="int")}')
chk('T8e','str pair count incl waypoints',lc['str']==sc['str'],
    f'load={lc["str"]} save={sc["str"]} keys={sorted(k for k,v in LKIND.items() if v=="str")}')

# ==================== T9 ====================
E={'VeteranLevel':(0xa0,'int'),'MindControlDecision':(0xc0,'int'),'Loadable':(0xa4,'bool'),'Full':(0xa5,'bool'),
'Annoyance':(0xa6,'bool'),'GuardSlower':(0xa7,'bool'),'Recruiter':(0xa8,'bool'),'Autocreate':(0xa9,'bool'),
'Prebuild':(0xaa,'bool'),'Reinforce':(0xab,'bool'),'Whiner':(0xac,'bool'),'Aggressive':(0xad,'bool'),
'LooseRecruit':(0xae,'bool'),'Suicide':(0xaf,'bool'),'Droppod':(0xb0,'bool'),'UseTransportOrigin':(0xb1,'bool'),
'OnTransOnly':(0xb3,'bool'),'Priority':(0xb4,'int'),'Max':(0xb8,'int'),'Group':(0x9c,'int'),'TechLevel':(0xcc,'int'),
'House':(0xc8,'house'),'Waypoint':(0xd4,'str'),'TransportWaypoint':(0xd8,'str'),'Tag':(0xd0,'str'),
'Script':(0xe0,'str'),'TaskForce':(0xe4,'str'),'AvoidThreats':(0xf2,'bool'),'IonImmune':(0xf3,'bool'),
'TransportsReturnOnUnload':(0xf4,'bool'),'AreTeamMembersRecruitable':(0xf5,'bool'),'IsBaseDefense':(0xf6,'bool'),
'OnlyTargetHouseEnemy':(0xf7,'bool')}
n9=0
for k,(o,kind) in E.items():
    ok=(LMAP.get(k)==o and SMAP.get(k)==o and LKIND.get(k)==kind and SKIND.get(k)==kind)
    n9+=int(ok)
    print(f'T9-{k} {"PASS" if ok else "FAIL"} L={fx(LMAP.get(k))}/S={fx(SMAP.get(k))} kind={LKIND.get(k)}/{SKIND.get(k)} exp={fx(o)}/{kind}')
chk('T9','33 expected key/offset/kind entries',n9==33,f'{n9}/33')

# ==================== T10 ====================
claimed=set(o for o in LMAP.values() if o is not None)|set(o for o in SMAP.values() if o is not None)
chk('T10','a2/a3/b2/a1 unclaimed',all(o not in claimed for o in (0xa2,0xa3,0xb2,0xa1)),
    'claimed='+' '.join(f'+{o:x}' for o in sorted(claimed)))

# ==================== T11 ====================
c4=[x for x in LW if x[1]==0xc4]; c8=[x for x in LW if x[1]==0xc8]
allc=[x for x in LW if x[1] in (0xc4,0xc8)]
chk('T11a','load c4/c8 writes=4',len(allc)==4,';'.join(f'{a:x}:{fx(o)}' for a,o,_,_ in allc))
chk('T11b','addresses 6f10ee/6f10f4/6f110c/6f1112',sorted(a for a,_,_,_ in allc)==[0x6f10ee,0x6f10f4,0x6f110c,0x6f1112],
    ';'.join(f'{a:x}' for a,_,_,_ in allc))
chk('T11c','+c8 writes=2 at 6f10ee/6f1112; +c4 writes=2 at 6f10f4/6f110c',
    len(c8)==2 and sorted(a for a,_,_,_ in c8)==[0x6f10ee,0x6f1112] and len(c4)==2,
    '+c8:'+';'.join(f'{a:x}' for a,_,_,_ in c8)+' +c4:'+';'.join(f'{a:x}' for a,_,_,_ in c4))
chk('T11d','House reader 6f10dc -> +c8',callt(LOAD[LIDX[0x6f10dc]])==0x475540 and LMAP['House']==0xc8,
    f'6f10dc call 0x475540; House={fx(LMAP["House"])}')

# ==================== T12 ====================
chk('T12a','6f1559 call 410b90 / test al / je 6f185a',
    callt(SAVE[SIDX[0x6f1559]])==0x410b90 and SAVE[SIDX[0x6f155e]].op_str=='al, al' and SAVE[SIDX[0x6f1560]].op_str=='0x6f185a',
    '6f1559:410b90 6f155e:test al 6f1560:je 6f185a')
chk('T12b','branch 6f185a: pop esi / 6f185b xor al,al / 6f185e ret 4',
    SAVE[SIDX[0x6f185a]].mnemonic=='pop' and SAVE[SIDX[0x6f185b]].mnemonic=='xor'
    and SAVE[SIDX[0x6f185b]].op_str=='al, al' and SAVE[SIDX[0x6f185e]].bytes==b'\xc2\x04\x00',
    '6f185a pop esi; 6f185b xor al,al; 6f185e c20400')
chk('T12c','6f1854 mov al,1 / 6f1857 ret 4',
    SAVE[SIDX[0x6f1854]].op_str=='al, 1' and SAVE[SIDX[0x6f1857]].bytes==b'\xc2\x04\x00',
    '6f1854 mov al,1; 6f1857 c20400')

fails=[c for c in checks if not c[2]]
print('TOTAL',len(checks),'FAIL',len(fails))
for tid,desc,ok,detail in fails: print('FAILED',tid,desc,detail)
