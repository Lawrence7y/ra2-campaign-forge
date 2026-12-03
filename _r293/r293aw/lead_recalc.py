#!/usr/bin/env python3
# R293AW/AX 主会话规则 D 独立复算；不导入子代理脚本；所有数字从二进制/TSV 重新实测
import sys, os, hashlib, struct, subprocess
BIN='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
with open(BIN,'rb') as f: data=f.read()
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86, CS_MODE_32)
md_lite=Cs(CS_ARCH_X86, CS_MODE_32); md_lite.detail=False
# exe sha
exe_sha=hashlib.sha256(data).hexdigest()
print('EXE_SHA', exe_sha)
# 由 TSV 读 .text 地址->字节 (一次性顺序流式, 只保留需要的低地址块)
# 先用 pefile 得 raw 映射
import pefile
pe=pefile.PE(BIN)
text=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
VA=pe.OPTIONAL_HEADER.ImageBase+text.VirtualAddress
RAW=text.PointerToRawData
SZ=text.SizeOfRawData
print('TEXT', hex(VA), 'VS', hex(t.Misc_VirtualSize), 'RS', hex(SZ), 'RAW', hex(RAW))
def off(va): return RAW+(va-VA)
def rd(va,n): return data[off(va):off(va)+n]
# TSV 行数 + 载入地址->(bytes,mnem,ops) 的字典用于边界扫描(只存 text 范围, ~140万行可接受? 内存约300MB, 谨慎)
# 改为: 一次流式, 收集 E8 call 目标 0x5bda80, 以及 ret/int3 地址集合, 以及 s9/control 引用统计(按操作数文本数值)
TARGET=0x5bda80
S9_LO,S9_HI=0x7e1950,0x7e19b0
CT_LO,CT_HI=0x7e2000,0x7e2060
call_sites=[]
rets=set(); int3s=set()
s9_all=[]; ct_all=[]
count=0
import re
num_re=re.compile(r'0x[0-9a-fA-F]+')
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        count+=1
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: continue
        try: va=int(parts[0],16)
        except: continue
        if not (VA<=va<VA+SZ): continue
        bs=parts[1]; mnem=parts[2]; ops=parts[3]
        # E8 rel32 call
        if len(bs)==10 and bs.startswith('e8') and mnem=='call':
            rel=struct.unpack('<i',bytes.fromhex(bs[2:]))[0]
            if va+5+rel==TARGET:
                call_sites.append((va,bs))
        if mnem=='ret': rets.add(va)
        if mnem=='int3': int3s.add(va)
        # 字面引用: 操作数中任一 hex 数值落在范围
        for tok in num_re.findall(ops):
            v=int(tok,16)
            if S9_LO<=v<=S9_HI: s9_all.append((va,bs,mnem,ops,v)); break
            if CT_LO<=v<=CT_HI: ct_all.append((va,bs,mnem,ops,v)); break
print('TSV_LINES', count)
print('E8_CALL_COUNT', len(call_sites))
for va,bs in call_sites:
    # capstone detail 单指令复核
    code=bytes.fromhex(bs)
    ins=next(md.disasm(code,va),None)
    tgt=ins.op_str if ins else 'NONE'
    print('CALL',hex(va),bs,'=>',tgt, 'OK' if ins and ins.mnemonic=='call' and hex(TARGET)==tgt.lower() else 'FAIL')
print('S9_ALL',len(s9_all))
for r in s9_all: print(' S9',hex(r[0]),r[1],r[2],r[3],hex(r[4]))
print('CT_ALL',len(ct_all))
for r in ct_all: print(' CT',hex(r[0]),r[1],r[2],r[3],hex(r[4]))
# 12 宿主窗口: 以最近 ret/int3 边界; 检查每个窗口内 s9_all/ct_all 命中数
import bisect
rs=sorted(rets); ix=sorted(int3s)
allb=sorted(rets|int3s)
def win(va):
    i=bisect.bisect_left(allb,va)
    lo=allb[i-1]+1 if i>0 else VA
    hi=allb[i] if i<len(allb) else VA+SZ
    return lo,hi
host_s9=0; host_ct=0
for va,bs in call_sites:
    lo,hi=win(va)
    n9=sum(1 for r in s9_all if lo<=r[0]<hi)
    nc=sum(1 for r in ct_all if lo<=r[0]<hi)
    host_s9+=n9; host_ct+=nc
    print('HOST',hex(va),hex(lo),hex(hi),'s9',n9,'ct',nc)
print('HOST_S9_SUM',host_s9,'HOST_CT_SUM',host_ct)
# ===== R293AX 核心字节复算 =====
print('=== R293AX BYTE RECHECK ===')
# 写点字节
for w in [0x40d1b2,0x40d295,0x5bda4a,0x5be0ad]:
    b=rd(w,10)
    print('WRITE',hex(w),b.hex())
# 0x5be0ad 函数边界字节: nop 填充 + prologue
print('BOUNDARY_BYTES', rd(0x5bdf60,24).hex())
# 重点链字节: 0x5be128..0x5be137
chain=rd(0x5be128,0x10)
print('CHAIN_BYTES', chain.hex())
for va,code in [(0x5be128,rd(0x5be128,3)),(0x5be12b,rd(0x5be12b,2)),(0x5be12d,rd(0x5be12d,3)),(0x5be130,rd(0x5be130,3)),(0x5be133,rd(0x5be133,2)),(0x5be135,rd(0x5be135,3)),(0x5be138,rd(0x5be138,3)),(0x5be150,rd(0x5be150,3))]:
    ins=next(md.disasm(code,va),None)
    print(' I',hex(va),code.hex(),ins.mnemonic+' '+ins.op_str if ins else 'NONE')
# 函数尾字节
print('TAIL_BYTES', rd(0x5be6b8,8).hex())
for va,code in [(0x5be6b8,rd(0x5be6b8,1)),(0x5be6b9,rd(0x5be6b9,1)),(0x5be6ba,rd(0x5be6ba,1)),(0x5be6bb,rd(0x5be6bb,1)),(0x5be6bc,rd(0x5be6bc,3)),(0x5be6bf,rd(0x5be6bf,3))]:
    ins=next(md.disasm(code,va),None)
    print(' T',hex(va),code.hex(),ins.mnemonic+' '+ins.op_str if ins else 'NONE')
