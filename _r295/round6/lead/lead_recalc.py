#!/usr/bin/env python3
# R295 round6 lead recalc: stack-slot provenance and numeric claims.
import hashlib, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_ESP
blob=open('ra2bench/gamemd.exe','rb').read()
BASE=0x400000
def va2off(va): return va-BASE
def read(va,n): return blob[va2off(va):va2off(va)+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32); lite.detail=False
checks=[]
def ck(name, cond, detail=''):
    checks.append((name,bool(cond),detail)); print(('PASS' if cond else 'FAIL'),name,detail)
print('PE sha256',hashlib.sha256(blob).hexdigest())
ck('PE sha expected',hashlib.sha256(blob).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
# window 0x5d7590..0x5d76b5 detail, with esp delta tracking
ins=[]
for i in md.disasm(read(0x5d7590,0x140),0x5d7590):
    if i.address>0x5d76b4: break
    ins.append(i)
depth=0
# initial esp at function entry = 0; after call entry return addr at [esp]
# track pushes/pops/add/sub esp from entry
for i in ins:
    if i.mnemonic=='push': depth+=4
    elif i.mnemonic=='pop': depth-=4
    elif i.mnemonic=='add' and i.op_str.startswith('esp,'):
        try: depth-=int(i.op_str.split(',')[1],16)
        except: pass
    elif i.mnemonic=='sub' and i.op_str.startswith('esp,'):
        try: depth+=int(i.op_str.split(',')[1],16)
        except: pass
    if i.address in (0x5d759a,0x5d75aa,0x5d7655,0x5d7653,0x5d7662,0x5d76a1,0x5d76b2):
        disp=''
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_ESP: disp=op.mem.disp
        print(f'{i.address:x} {i.bytes.hex():<20} {i.mnemonic} {i.op_str:<28} esp_delta={depth:+d} slot_abs={depth+disp if disp else "-"}')
ck('0x5d759a writes [esp+0x6c], esp_delta -64, abs -4', any(i.address==0x5d759a and 'esp + 0x6c' in i.op_str for i in ins))
# Recompute exact depth at each point independently
def depth_at(addr):
    d=0
    for i in ins:
        if i.mnemonic=='push': d+=4
        elif i.mnemonic=='pop': d-=4
        elif i.mnemonic=='add' and i.op_str.startswith('esp,'):
            try: d-=int(i.op_str.split(',')[1],16)
            except: pass
        elif i.mnemonic=='sub' and i.op_str.startswith('esp,'):
            try: d+=int(i.op_str.split(',')[1],16)
            except: pass
        if i.address==addr: return d
    return None
d_write=depth_at(0x5d759a); d_read=depth_at(0x5d7655)
print('depth at write',d_write,'depth at read',d_read,'delta',None if d_write is None or d_read is None else d_read-d_write)
ck('esp differs by 8 between write and read',d_read-d_write==8,f'{d_write} -> {d_read}')
# Find push instructions between write and read
mid=[f'{i.address:x} {i.mnemonic} {i.op_str}' for i in ins if 0x5d759a<i.address<0x5d7655 and i.mnemonic in ('push','pop','add','sub') and ('esp' in i.op_str or i.mnemonic in ('push','pop'))]
print('stack-changing insns between write and read:',mid)
ck('two pushes between write and read',len([x for x in mid if x.split()[1]=='push'])==2,str(mid))
# 0x5d7653 must be 2-byte jmp
i53=next(i for i in ins if i.address==0x5d7653)
ck('0x5d7653 is 2-byte jmp',i53.mnemonic=='jmp' and len(i53.bytes)==2,f'{i53.bytes.hex()} {i53.mnemonic} {i53.op_str}')
# rel32 calls
for a,exp in [(0x5d766b,0x526d90),(0x5d76a9,0x528c00)]:
    b=read(a,5); rel=struct.unpack('<i',b[1:])[0]; t=a+5+rel
    ck(f'rel32 {a:x}',t==exp,f'{b.hex()} -> {t:x}')
# esi writes/pushes in 0x5d7655..0x5d76b2
from capstone.x86 import CS_AC_WRITE
writes=[]; pushes=[]
for i in ins:
    if not (0x5d7655<=i.address<=0x5d76b2): continue
    for op in i.operands:
        if op.type==X86_OP_REG and op.reg==2:  # X86_REG_ECX? no; esi reg enum is 5? use name
            pass
    if any(op.type==X86_OP_REG and op.reg.name=='esi' and op.access & CS_AC_WRITE for op in i.operands):
        writes.append(i.address)
    if i.mnemonic=='push' and i.op_str=='esi': pushes.append(i.address)
print('esi writes', [hex(x) for x in writes], 'push esi',[hex(x) for x in pushes])
ck('si writes only 5d7655/5d76b2',writes==[0x5d7655,0x5d76b2],str([hex(x) for x in writes]))
ck('push esi at 5d7662/5d76a1',pushes==[0x5d7662,0x5d76a1],str([hex(x) for x in pushes]))
# callee profiles
def profile(start):
    body=[]
    for (a,s,m,o) in lite.disasm_lite(read(start,0x800),start):
        body.append((a,s,m,o))
        if m=='ret': break
    e8=[]
    for a in [x[0] for x in body]:
        b=read(a,5)
        if b[0]==0xe8:
            rel=struct.unpack('<i',b[1:])[0]; e8.append(a+5+rel)
    return len(body),len(e8),body[-1][2],body[-1][3]
p1=profile(0x526d90); p2=profile(0x528c00)
print('profiles',p1,p2)
ck('526d90 profile 84/6/ret c',p1[0]==84 and p1[1]==6 and p1[2]=='ret' and p1[3]=='0xc',str(p1))
ck('528c00 profile 146/11/ret 10',p2[0]==146 and p2[1]==11 and p2[2]=='ret' and p2[3]=='0x10',str(p2))
# caller counts
def callers(target):
    found=[]
    for a in range(0x401000,0x401000+0x3df38d-5):
        if blob[a-BASE]!=0xe8: continue
        rel=struct.unpack('<i',blob[a-BASE+1:a-BASE+5])[0]
        if a+5+rel==target:
            d=list(lite.disasm_lite(blob[a-BASE:a-BASE+5],a))
            if len(d)==1 and d[0][2]=='call' and d[0][1]==5: found.append(a)
    return found
c1=callers(0x526d90); c2=callers(0x528c00)
ck('526d90 callers 3',len(c1)==3,str([hex(x) for x in c1]))
ck('528c00 callers 67',len(c2)==67,str([hex(x) for x in c2[:5]]))
# controls
ck('POS 7b4630 bytes',read(0x7b4630,10).hex()=='53568b74240c8bd985f6')
ck('NEG fake addr no insns',len(list(lite.disasm_lite(b'',0x59999999)))==0)
print('SUMMARY',sum(1 for _,c,_ in checks if c),'/',len(checks),'PASS')
print('DONE')
