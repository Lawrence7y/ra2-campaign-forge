#!/usr/bin/env python3
# R295 round6 lead recalc v2: rigorous ESP-relative slot tracking.
import hashlib, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE, CS_AC_READ
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_ESP, X86_REG_ESI
blob=open('ra2bench/gamemd.exe','rb').read(); BASE=0x400000
def read(va,n): return blob[va-BASE:va-BASE+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32); lite.detail=False
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond))); print(('PASS' if cond else 'FAIL'),name,detail)
ck('PE sha',hashlib.sha256(blob).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
# disasm from true entry, track esp delta relative to entry esp E (0)
ins=[]
for i in md.disasm(read(0x5d7590,0x300),0x5d7590):
    if i.address>0x5d76c0: break
    ins.append(i)
depth=0
trace=[]
for i in ins:
    before=depth
    m=i.mnemonic; o=i.op_str
    if m=='push': depth-=4
    elif m=='pop': depth+=4
    elif m in ('add','sub') and o.startswith('esp,'):
        val=o.split(',',1)[1].strip()
        try: n=int(val,0)
        except: n=int(val,16)
        if m=='add': depth+=n
        else: depth-=n
    disp=None
    for op in i.operands:
        if op.type==3 and op.mem.base==5: disp=op.mem.disp  # X86_OP_MEM=3, X86_REG_ESP=5
    trace.append((i.address,i.bytes.hex(),m,o,before,depth,disp))
for a,b,m,o,d0,d1,disp in trace:
    if a in (0x5d7590,0x5d7594,0x5d7595,0x5d7596,0x5d7598,0x5d759a,0x5d75aa,0x5d764c,0x5d764d,0x5d7653,0x5d7655,0x5d7662,0x5d76a1,0x5d76b2):
        slot='' if disp is None else hex(d1+disp)
        print(f'{a:x} {b:<18} {m:<6} {o:<28} esp={d1:+d} slot={slot}')
D={a:d1 for a,b,m,o,d0,d1,disp in trace}
dbg={a:(b,m,o,d0,d1,disp) for a,b,m,o,d0,d1,disp in trace}
# absolute slots relative to entry esp
w6c=D[0x5d759a]+0x6c   # write [esp+0x6c],edx
r6c=D[0x5d7655]+0x6c   # read [esp+0x6c] into esi
w68=D[0x5d75aa]+0x68   # write [esp+0x68],esi
print('abs write 6c',hex(w6c),'read 6c',hex(r6c),'write 68',hex(w68))
print('INFO linear-trace slots (jmp-entry block makes linear esp invalid at 0x5d7655): write6c',hex(w6c),'read6c_linear',hex(r6c),'write68',hex(w68))
ck('pre-jmp write slots differ',w6c!=w68,f'edx slot {hex(w6c)} != esi slot {hex(w68)}')
print('INFO linear esp delta write->read',D[0x5d7655]-D[0x5d759a],'(NOT path-valid: 0x5d7655 entered via jcc, not fallthrough)')
# esi source at 0x5d7596/0x5d7598
for a in (0x5d7596,0x5d7598):
    b,m,o,d0,d1,disp=dbg[a]
    print(f'{a:x} {b} {m} {o}')
ck('esi set from ecx (this) before 0x5d75aa', any(dbg[a][1]=='mov' and dbg[a][2]=='esi, ecx' for a in (0x5d7596,0x5d7598)))
# 0x5d7653 two-byte jmp, no fallthrough to 0x5d7655
i53=next(i for i in ins if i.address==0x5d7653)
ck('0x5d7653 jmp 2 bytes',i53.mnemonic=='jmp' and len(i53.bytes)==2,f'{i53.bytes.hex()}')
# esi def-use
writes=[i.address for i in ins if 0x5d7655<=i.address<=0x5d76b2 and any(op.type==X86_OP_REG and op.reg==X86_REG_ESI and op.access&CS_AC_WRITE for op in i.operands)]
pushes=[i.address for i in ins if 0x5d7655<=i.address<=0x5d76b2 and i.mnemonic=='push' and i.op_str=='esi']
ck('esi writes 5d7655/5d76b2',writes==[0x5d7655,0x5d76b2],str([hex(x) for x in writes]))
ck('push esi at 5d7662/5d76a1',pushes==[0x5d7662,0x5d76a1],str([hex(x) for x in pushes]))
# rel32
for a,exp in [(0x5d766b,0x526d90),(0x5d76a9,0x528c00)]:
    b=read(a,5); t=a+5+struct.unpack('<i',b[1:])[0]
    ck(f'rel32 {a:x}',t==exp,f'{b.hex()}->{t:x}')
# callee profile and callers
def prof(s):
    body=[]
    for rec in lite.disasm_lite(read(s,0x800),s):
        body.append(rec)
        if rec[2]=='ret': break
    e8=0
    for a in [x[0] for x in body]:
        if read(a,1)==b'\xe8': e8+=1
    return len(body),e8,body[-1][2],body[-1][3]
p1=prof(0x526d90);p2=prof(0x528c00)
ck('526d90 84/6/ret0xc',p1==(84,6,'ret','0xc'),str(p1))
ck('528c00 146/11/ret0x10',p2==(146,11,'ret','0x10'),str(p2))
def callers(t):
    out=[]
    for a in range(0x401000,0x401000+0x3df38d-5):
        if blob[a-BASE]!=0xe8: continue
        if a+5+struct.unpack('<i',blob[a-BASE+1:a-BASE+5])[0]==t:
            d=list(lite.disasm_lite(blob[a-BASE:a-BASE+5],a))
            if len(d)==1 and d[0][2]=='call' and d[0][1]==5: out.append(a)
    return out
c1=callers(0x526d90);c2=callers(0x528c00)
ck('callers 3/67',len(c1)==3 and len(c2)==67,f'{len(c1)}/{len(c2)} {[hex(x) for x in c1]}')
ck('POS 7b4630 bytes',read(0x7b4630,10).hex()=='53568b74240c8bd985f6')
# loop backedge semantics: sole branch into 0x5d7655 is jl at 0x5d7c7a
loop_preds=[]
for a in range(0x401000,0x401000+0x3df38d-6):
    b=blob[a-BASE]
    if b==0x0f and 0x80<=blob[a-BASE+1]<=0x8f:
        rel=struct.unpack('<i',blob[a-BASE+2:a-BASE+6])[0]
        if a+6+rel==0x5d7655: loop_preds.append(a)
ck('sole loop backedge into 5d7655 at 5d7c7a',loop_preds==[0x5d7c7a],str([hex(x) for x in loop_preds]))
ck('5d7653 is 2-byte jmp skipping 5d7655',any(i.address==0x5d7653 and i.mnemonic=='jmp' and len(i.bytes)==2 for i in ins))
ck('NEG fake no insns',len(list(lite.disasm_lite(b'',0x59999999)))==0)
print('SUMMARY',sum(1 for _,c in checks if c),'/',len(checks),'PASS')
print('DONE')
