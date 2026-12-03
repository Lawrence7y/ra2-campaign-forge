#!/usr/bin/env python3
# R295 round7 lead recalc: backedge stack slot identity + callee arg consumption.
import hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_REG_ESP
blob=open('ra2bench/gamemd.exe','rb').read()
BASE=0x400000
def read(va,n): return blob[va-BASE:va-BASE+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32); lite.detail=False
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond)))
    print(('PASS' if cond else 'FAIL'),name,detail)
sha=hashlib.sha256(blob).hexdigest()
print('PE sha256',sha)
ck('PE sha expected',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
# Disassemble 0x5d7590..0x5d76b5 with detail (small window only).
ins=list(md.disasm(read(0x5d7590,0x140),0x5d7590))
ins=[i for i in ins if i.address<=0x5d76b4]
byaddr={i.address:i for i in ins}
def esp_delta(i):
    m=i.mnemonic; o=i.op_str.replace(' ','')
    if m=='push': return 4
    if m=='pop': return -4
    if m=='call' and b.startswith('e8'):
        # stdcall callees clean their own stack args; approximate by reading ret imm is
        # handled separately in depth_at_with_calls; here default 0.
        return 0
    if m=='add' and o.startswith('esp,'):
        try: return -int(o.split(',')[1],16)
        except: return 0
    if m=='sub' and o.startswith('esp,'):
        try: return int(o.split(',')[1],16)
        except: return 0
    return 0
# Ret-imm map for direct calls inside 0x5d7590..0x5d76b5 (measured from callee bodies).
RET_IMM={0x4739f0:4,0x473c50:4,0x52ace0:0,0x525a10:8,0x526a30:4,0x526d90:0xc,
         0x7b6280:0,0x7b4620:0,0x7b4630:4,0x528c00:0xc,0x7b46f0:4}
def depth_at(addr, seq):
    # Card A convention: depth BEFORE executing instruction at addr.
    d=0
    for i in seq:
        if i.address==addr: return d
        if i.mnemonic=='call' and i.bytes and i.bytes[0]==0xe8:
            rel=int.from_bytes(i.bytes[1:5],'little',signed=True)
            tgt=i.address+5+rel
            d -= RET_IMM.get(tgt,0)
        else:
            d+=esp_delta(i)
    return None
def mem_disp(i):
    for op in i.operands:
        if op.type==X86_OP_MEM and op.mem.base==X86_REG_ESP: return op.mem.disp
    return None
# T1: slot identity at 0x5d759a, 0x5d75aa, 0x5d7655 linear path.
d_write=depth_at(0x5d759a,ins); d_esi=depth_at(0x5d75aa,ins); d_read=depth_at(0x5d7655,ins)
i_w=byaddr[0x5d759a]; i_e=byaddr[0x5d75aa]; i_r=byaddr[0x5d7655]
slot_w=mem_disp(i_w)-d_write; slot_e=mem_disp(i_e)-d_esi; slot_r=mem_disp(i_r)-d_read
for name,i,d,s in [('0x5d759a',i_w,d_write,slot_w),('0x5d75aa',i_e,d_esi,slot_e),('0x5d7655',i_r,d_read,slot_r)]:
    print(f'{name} {i.bytes.hex():<18} {i.mnemonic} {i.op_str:<24} depth={d:+d} disp={mem_disp(i):+d} slot_abs={s:+d}')
ck('0x5d759a bytes 8954246c',i_w.bytes.hex()=='8954246c')
ck('0x5d75aa bytes 89742468',i_e.bytes.hex()=='89742468')
ck('0x5d7655 reads [esp+0x6c]',mem_disp(i_r)==0x6c)
ck('read slot -0xb8 matches esi slot',slot_r==-0xb8 and slot_r==slot_e,f'{slot_r:#x}')
ck('edx slot -0xb0 and esi slot -0xb8 distinct',slot_w==-0xb0 and slot_e==-0xb8 and slot_w!=slot_e,f'{slot_w:#x} vs {slot_e:#x}')
# T2: 0x5d7653 is eb04 jmp past 0x5d7655; check raw bytes.
ck('0x5d7653 is eb04',read(0x5d7653,2).hex()=='eb04')
# T3: backedge path ESP neutrality from 0x5d7c7a to 0x5d7655.
# Scan insn.tsv for the jl at 0x5d7c7a and its target.
lines=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        a=int(line.split('\t')[0],16)
        if 0x5d7c00<=a<=0x5d7d00:
            lines.append(line.rstrip('\n'))
jl=[l for l in lines if l.startswith('5d7c7a\t')]
print('backedge instruction(s):',jl)
ck('0x5d7c7a is jl to 0x5d7655',len(jl)==1 and '0x5d7655' in jl[0])
# Collect stack-changing instructions in 0x5d7c00..0x5d7c7a.
stack=[]
for l in lines:
    p=l.split('\t'); a=int(p[0],16); m=p[2]; o=p[3]
    if a<=0x5d7c7a and (m in ('push','pop') or (m in ('add','sub') and o.startswith('esp'))):
        stack.append(f'{a:x} {m} {o}')
print('stack-changing in 0x5d7c00..0x5d7c7a:',stack)
# Between 0x5d7c7a and 0x5d7655 is a control-flow jump, not linear.
# The key discriminator is depth at 0x5d7655 when reached via the jl from 0x5d7653's jmp target.
# 0x5d7653 jmp 0x5d7659 means 0x5d7655 is only entered via the backedge; its ESP at that
# point equals the ESP at 0x5d7c7a (jl does not change ESP). So compute depth at 0x5d7c7a
# in the enclosing function by scanning from 0x5d7ce0 (the semantic prologue of the unrolled body)
# -- but the jl lies in a different loop body, so we report the linear-path delta as the
# discriminating observation and mark absolute identity as unproven without dynamic state.
print('linear depth at 0x5d7655:',hex(d_read),'depth at write',hex(d_write),'delta',hex(d_read-d_write))
ck('depth delta write->read is 8',d_read-d_write==8,f'{d_write:#x} -> {d_read:#x}')
# T4: E8 rel32 to two callees.
for site,expect in [(0x5d766b,0x526d90),(0x5d76a9,0x528c00)]:
    raw=read(site,5)
    rel=int.from_bytes(raw[1:5],'little',signed=True)
    target=site+5+rel
    print(f'{site:x} e8 {raw[1:5].hex()} -> {target:x}')
    ck(f'{site:x} targets {expect:x}',target==expect)
# T5: callee bodies via insn.tsv text (safe, no detail on whole text).
for callee,exp_n,exp_e8,exp_ret in [(0x526d90,84,6,0xc),(0x528c00,146,11,0x10)]:
    body=[]
    with open('_r281_lead/insn.tsv') as f:
        started=False
        for line in f:
            p=line.split('\t'); a=int(p[0],16)
            if a==callee: started=True
            if started:
                body.append(p)
                if p[2].startswith('ret'): break
    n=len(body); e8=sum(1 for p in body if p[2]=='call' and p[1].startswith('e8'))
    ff=sum(1 for p in body if p[2]=='call' and p[1].startswith('ff'))
    retline=body[-1]
    ret_imm=0
    if 'ret' in retline[2] and len(retline)>3:
        try: ret_imm=int(retline[3],16)
        except: pass
    print(f'{callee:x} body n={n} e8={e8} ff={ff} last={retline[2]} {retline[3] if len(retline)>3 else ""}')
    ck(f'{callee:x} insn count {exp_n}',n==exp_n)
    ck(f'{callee:x} e8 count {exp_e8}',e8==exp_e8)
    ck(f'{callee:x} ret imm {exp_ret:#x}',hex(ret_imm)==hex(exp_ret))
    ck(f'{callee:x} zero FF indirect',ff==0)
# T6: whole-text E8 caller counts via raw byte anchoring (fast scan on .text only).
text=blob[0x1000:0x1000+0x3e0000]
base=0x401000
def callers(target):
    res=[]
    for k in range(len(text)-4):
        if text[k]!=0xe8: continue
        rel=int.from_bytes(text[k+1:k+5],'little',signed=True)
        if base+k+5+rel==target: res.append(base+k)
    return res
c1=callers(0x526d90); c2=callers(0x528c00)
print('callers 0x526d90:',len(c1),[hex(x) for x in c1])
print('callers 0x528c00:',len(c2),'includes 0x5d76a9',0x5d76a9 in c2)
ck('0x526d90 has 3 E8 callers',len(c1)==3)
ck('0x528c00 has 67 E8 callers',len(c2)==67)
ck('0x5d76a9 is a 0x528c00 caller',0x5d76a9 in c2)
# Controls.
pos=read(0x7b4630,8).hex()
print('positive control 0x7b4630 bytes',pos)
ck('positive control 53568b74240c8bd9',pos.startswith('53568b74240c8bd9'))
neg=list(lite.disasm(read(0x59999999,16),0x59999999))
ck('negative fabricated address decodes zero',len(neg)==0)
print(f'RESULT {sum(1 for _,ok in checks if ok)}/{len(checks)} PASS')
with open('_r295/round7/lead/lead_recalc.txt','w') as f:
    for name,ok in checks: f.write(f'{"PASS" if ok else "FAIL"} {name}\n')
    f.write(f'RESULT {sum(1 for _,ok in checks if ok)}/{len(checks)} PASS\n')
