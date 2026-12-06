#!/usr/bin/env python3
# R272 m12 (rule D recompute): R271 claimed "0x42c290 reads 3 units / 6 slots".
# R272-A says: function 0x42c290..0x42c8ed has ZERO unit-slot absolute operands.
# Independent test here, not reusing work_A code paths:
#   * unit->slot map from _r271/m2_units.tsv (same input both sides used)
#   * disassemble 0x42c290 until first ret; collect every memory operand with base=0,index=0
#   * PLUS every memory operand whose base/index is a register that was loaded with a
#     slot address by a preceding lea/mov in the same function (2-instr dataflow)
#   * report the slot set, then look at where else R271 could have got 6 slots:
#     maybe it used [reg+disp] where reg holds slot_bank_base.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
secs=[(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: o=pr+(va-v); return D[o:o+n]
    return b''

SLOTS=set(); UNIT_OF={}
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    ui=int(p[0]); 
    for s in p[3].split(','):
        a=int(s,16); SLOTS.add(a); UNIT_OF[a]=ui
print('# unit table: %d slots, %d units'%(len(SLOTS), len(set(UNIT_OF.values()))))

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def body(start, limit=0x2000):
    out=[]
    for ins in md.disasm(rd(start,limit), start):
        out.append(ins)
        if ins.mnemonic in ('ret','retn') and ins.address>start: break
        if ins.mnemonic=='int3' and len(out)>1: break
        if len(out)>2000: break
    return out

ins=body(0x42c290)
print('# body 0x%x..0x%x : %d insns'%(ins[0].address, ins[-1].address+ins[-1].size, len(ins)))
print('# first 8:'); 
for i in ins[:8]: print('   %08x %-7s %s'%(i.address,i.mnemonic,i.op_str))
print('# last 3:')
for i in ins[-3:]: print('   %08x %-7s %s'%(i.address,i.mnemonic,i.op_str))

absops=[]; regslot=collections.defaultdict(set); hits=[]
for i in ins:
    for op in i.operands:
        if op.type==3:
            m=op.mem
            if m.base==0 and m.index==0:
                a=m.disp & 0xffffffff
                absops.append(a)
                if a in SLOTS: hits.append((i.address,a,i.mnemonic,i.op_str))
print('# absolute memory operands: %d distinct %d'%(len(absops), len(set(absops))))
print('#   values:', [hex(x) for x in sorted(set(absops))])
print('#   of which unit slots: %d'%len(hits))
for h in hits: print('    HIT %08x slot=%08x %s %s'%h)
# register-carried slot addresses
for i in ins:
    if i.mnemonic in ('mov','lea') and len(i.operands)==2:
        d,s=i.operands
        if d.type==1 and s.type==2:
            v=s.imm & 0xffffffff
            if v in SLOTS: regslot[i.reg_name(d.reg)].add(v)
carried=set()
for r,vs in regslot.items(): carried|=vs
print('# slot addrs materialized into registers: %d %s'%(len(carried),[hex(x) for x in sorted(carried)]))
# any [reg+disp] where reg is such a register
extra=[]
for i in ins:
    for op in i.operands:
        if op.type==3 and op.mem.base:
            nm=i.reg_name(op.mem.base)
            if nm in regslot:
                ea=(sorted(regslot[nm])[0]+ (op.mem.disp or 0)) & 0xffffffff
                if ea in SLOTS: extra.append((i.address, ea, nm))
print('# [reg+disp] resolving to a slot: %d'%len(extra))
# control: the same test on a function known to read slots
ctrl=body(0x4af540)
ch=[(i.address,(op.mem.disp&0xffffffff)) for i in ctrl for op in i.operands
    if op.type==3 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff) in SLOTS]
print('# POSITIVE CONTROL 0x4af540: slot reads=%d %s'%(len(ch),[hex(a) for _,a in ch[:6]]))
print('# NEGATIVE CONTROL: same test on 0x401000..0x401200 (random .text head)')
neg=body(0x401000,0x400)
nh=[(i.address,(op.mem.disp&0xffffffff)) for i in neg for op in i.operands
    if op.type==3 and op.mem.base==0 and op.mem.index==0 and (op.mem.disp&0xffffffff) in SLOTS]
print('#   hits=%d'%len(nh))
