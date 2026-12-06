# -*- coding: utf-8 -*-
"""R279 m01: AbstractTypeClass 0x7e2000 (27 slots) + AbstractClass 0x7e1f50 (24 slots)
per-slot ABI table with bounded body disassembly.

Body rule: disassemble from fn with <=0x400 byte window, stop at the FIRST ret-form
instruction followed by >=2 bytes of padding (0x90/0xcc/0x00) OR when the next known
function entry is reached. This avoids the R278 mistake of reading past a function end.
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
from n_util import _data

BOUNDS = sorted(set([
 0x410170,0x4101c0,0x4101f0,0x410260,0x410300,0x410310,0x410320,0x4103e0,0x410410,0x410440,
 0x410450,0x410470,0x410480,0x410490,0x4104a0,0x4104b0,0x4104c0,0x4104f0,0x410520,0x410530,
 0x410540,0x410570,0x410580,0x410590,0x4105a0,0x4105e0,0x4105f0,0x410600,0x410800,0x410a60,
 0x410b90,0x410be0,0x410c20,0x410c30,0x4c9150,0x41f580,0x41fb10,0x46ccd0,0x511850,0x6918a0,
 0x6917f0,0x6e6080,0x6e6160,0x6e8420,0x6e8510,0x6f1090,0x6f1550,0x721a50,0x727240,0x7276a0,
 0x75d3a0,0x772080]))
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
PAD={0x90,0xcc,0x00}

def body(fn, maxlen=0x400):
    b=rd(fn,maxlen)
    if b is None: return []
    nxt=[k for k in BOUNDS if k>fn]
    hard=nxt[0] if nxt else fn+maxlen
    out=[]
    for i in M.disasm(b,fn):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            after=i.address+i.size
            pad=rd(after,2)
            if pad is None or all(x in PAD for x in pad) or after>=hard:
                break
        if i.address+i.size>=hard: break
    return out

def summarize(fn):
    ins=body(fn)
    if not ins: return dict(ok=False)
    rets=[i.op_str or '0' for i in ins if i.mnemonic.startswith('ret')]
    last=ins[-1]
    retform=(last.op_str if last.mnemonic.startswith('ret') else None)
    vcalls=[]; fields=set(); iat=[]; dsts=[]
    for i in ins:
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM:
                if op.mem.base and op.mem.index==0 and op.mem.disp!=0:
                    rn=i.reg_name(op.mem.base)
                    fields.add((rn,op.mem.disp))
                if i.mnemonic in ('call','jmp') and i.operands and i.operands[0] is op \
                   and op.mem.base and op.mem.index==0:
                    if op.mem.base==0 or i.reg_name(op.mem.base) not in ('esp','ebp'):
                        vcalls.append(op.mem.disp)
                    if op.mem.base==0:
                        iat.append(op.mem.disp)
            elif op.type==capstone.x86.X86_OP_IMM and i.mnemonic=='call':
                dsts.append(op.imm)
    return dict(ok=True,n=len(ins),end=last.address+last.size,rets=rets,retform=retform,
                vcalls=vcalls,fields=sorted(fields),iat=iat,dsts=sorted(set(dsts)),
                bytes0=ins[0].bytes.hex())

def table(base,cnt,label):
    print(f"\n===== {label} base={base:#x} slots={cnt} =====")
    print(f"{'k':>2} {'off':>5} {'fn':>9} {'n':>3} {'ret':>5}  vcalldisp  fields(reg,disp)   self-calls")
    for k in range(cnt):
        fn=u32(base+4*k)
        s=summarize(fn)
        if not s['ok']:
            print(f"{k:2d} {4*k:#05x} {fn:#09x}  UNREADABLE"); continue
        fld=','.join(f"{r}+{d:#x}" for r,d in s['fields'])[:70]
        print(f"{k:2d} {4*k:#05x} {fn:#09x} {s['n']:3d} {str(s['retform']):>5}  "
              f"{','.join(hex(d) for d in sorted(set(s['vcalls'])))[:26]:26s} {fld:70s} "
              f"{','.join(hex(x) for x in s['dsts'])[:40]}")
    return

table(0x7e2000,27,'AbstractTypeClass view0')
table(0x7e1f50,24,'AbstractClass view0')

print("\n--- control: 0x4c9150 full bytes ---")
b=rd(0x4c9150,16); print(' ',b.hex() if b else None)
print("--- control: inherited prefix equality (k=0..22) ---")
diff=[k for k in range(23) if u32(0x7e2000+4*k)!=u32(0x7e1f50+4*k)]
print('  differing slots in 0..22:',diff)
print("--- control: ATC extra slots 23..26 vs AC count 24 ---")
print('  ATC23..26:',[hex(u32(0x7e2000+4*k)) for k in range(23,27)])
print('  AC23     :',hex(u32(0x7e1f50+4*23)))
print("--- control: 0x4105a0 vptr writes ---")
for i in M.disasm(rd(0x4105a0,0x20),0x4105a0):
    if i.mnemonic=='mov' and 'dword ptr [esi' in i.op_str: print('  ',hex(i.address),i.op_str)
