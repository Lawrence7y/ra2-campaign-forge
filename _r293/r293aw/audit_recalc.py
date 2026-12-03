#!/usr/bin/env python3
# 主会话规则 D：对审计 R293AY 的 D1/D2/D5/D6/D10 逐条独立复算
import struct, hashlib, re
from capstone import *
from capstone.x86 import X86_OP_REG, X86_OP_MEM
import pefile
BIN='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data=open(BIN,'rb').read()
pe=pefile.PE(BIN)
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
VA=pe.OPTIONAL_HEADER.ImageBase+t.VirtualAddress
VS=t.Misc_VirtualSize; RS=t.SizeOfRawData; RAW=t.PointerToRawData
print('SECTION_VA',hex(VA),'VS',hex(VS),'RS',hex(RS),'RAW',hex(RAW))
print('TAIL_ZERO_ALL', all(b==0 for b in data[RAW+VS:RAW+RS]) if VS<RS else 'VS>=RS')
def rd(va,n): return data[RAW+(va-VA):RAW+(va-VA)+n]
# D2: 从 0x7e1964 起连续 .text 指针计数 (dword 落在 .text VA..VA+VS)
base=0x7e1964; cnt=0; vals=[]
for i in range(256):
    v=struct.unpack('<I',rd(base+i*4,4))[0]
    if VA<=v<VA+VS:
        cnt+=1; vals.append((base+i*4,v))
    else:
        break
print('D2_TABLE_LEN',cnt,'FIRST',hex(vals[0][1]),'SLOT0x48',hex(struct.unpack('<I',rd(base+0x48,4))[0]),'SLOT0x60',hex(struct.unpack('<I',rd(base+0x60,4))[0]))
# D5: lead_recalc ret 4 截字节
b2=rd(0x5be6bf,2); b3=rd(0x5be6bf,3)
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('D5_RET4_2B',b2.hex(), next(md.disasm(b2,0x5be6bf),None))
print('D5_RET4_3B',b3.hex(), next(md.disasm(b3,0x5be6bf),None))
# D1: mov reg,[mem] 与 call [reg+disp] 计数 (AX 区间 0x5be0ad..0x5be6bf)
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=True
code=rd(0x5be0ad,0x5be6bf-0x5be0ad)
movc=0; callc=0
for ins in mdl.disasm(code,0x5be0ad):
    if ins.mnemonic.startswith('mov') and len(ins.operands)==2:
        d,s=ins.operands
        if d.type==X86_OP_REG and s.type==X86_OP_MEM: movc+=1
    if ins.mnemonic=='call' and len(ins.operands)==1 and ins.operands[0].type==X86_OP_MEM: callc+=1
print('D1_MOV_REG_FROM_MEM',movc,'CALL_MEM',callc)
# D6: 陈旧装载假阳性验证: 构造 mov edx,[ebp]; call 0x401000; call [edx+0x60]
tcode=bytes.fromhex('8b5500e800000000ff5260c3')
hits=0; det=[]
for ins in mdl.disasm(tcode,0x401000):
    det.append(ins.mnemonic+' '+ins.op_str)
    if ins.mnemonic=='call' and len(ins.operands)==1 and ins.operands[0].type==X86_OP_MEM: hits+=1
print('D6_STALE_LOAD_CALL_MEM',hits,'DISASM',' | '.join(det))
# 重点链 0x5be130..0x5be135 间是否有 call
between=rd(0x5be133,2)
print('D6_FOCUS_BETWEEN',between.hex(),'IS_MOV_ECX_EBP',between==bytes.fromhex('8bcd'))
# D10: ret vs retf 计数 (TSV)
ret=retf=0
for line in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.split('\t')
    if len(p)>=3:
        if p[2]=='ret': ret+=1
        elif p[2]=='retf': retf+=1
print('D10_RET',ret,'RETF',retf,'SUM',ret+retf)
