#!/usr/bin/env python3
# R293AA 主会话独立复算：不复用子代理脚本，全部从权威数据重算
import hashlib, struct, json, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE='ra2bench/gamemd.exe'
TSV='_r281_lead/insn.tsv'
data=open(EXE,'rb').read()
sha=hashlib.sha256(data).hexdigest()
P=[]; F=[]
def chk(name, cond, detail=''):
    (P if cond else F).append(name)
    print(('PASS' if cond else 'FAIL'), name, detail)

print('EXE_SHA', sha)
chk('exe_sha_expected', sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# --- TSV 流式统计 ---
writes=[]; reads_mov=0; reads_imul=0; other_add=0
call_7c8e17_text=0
call_7c8e17_bytes=0
opnd_offsets=set()   # TSV 指令中 dcc28900 操作数字节的 file offset
tsv_lines=0
target=0x7c8e17
for line in open(TSV, encoding='utf-8', errors='replace'):
    parts=line.rstrip('\n').split('\t')
    if len(parts)<4: continue
    tsv_lines+=1
    addr=int(parts[0],16); bs=parts[1]; mnem=parts[2]; operand=parts[3]
    txt=mnem+' '+operand
    is_imm = ('0x89c2dc' in operand and '[0x89c2dc]' not in operand)
    if '[0x89c2dc]' in operand:
        if operand.index('[')<operand.index(','):
            writes.append((addr,bs,txt))
        else:
            if mnem.startswith('imul'): reads_imul+=1
            else: reads_mov+=1
    if is_imm: other_add+=1
    if mnem=='call' and operand=='0x7c8e17': call_7c8e17_text+=1
    # E8 rel32 字节解码（独立于文本）
    if bs.startswith('e8') and len(bs)>=10:
        rel=struct.unpack('<i', bytes.fromhex(bs[2:10]))[0]
        if addr+5+rel==target: call_7c8e17_bytes+=1
    # 只把 capstone 确认含 [0x89c2dc] 内存操作数的指令字节计入操作数偏移
    if '[0x89c2dc]' in operand:
        pos=bs.find('dcc28900')
        while pos!=-1:
            opnd_offsets.add((addr-0x400000)+pos//2)
            pos=bs.find('dcc28900', pos+1)

print('TSV_LINES', tsv_lines)
print('WRITES', writes)
print('READ_MOV', reads_mov, 'READ_IMUL', reads_imul, 'TOTAL_READ', reads_mov+reads_imul)
print('OTHER_IMM', other_add)
print('CALL_7C8E17_TEXT', call_7c8e17_text, 'BYTES_DECODE', call_7c8e17_bytes)

chk('tsv_lines_1392706', tsv_lines==1392706)
chk('write_count_1', len(writes)==1, str(writes))
chk('write_addr_42ac60', len(writes)==1 and writes[0][0]==0x42ac60)
chk('write_bytes_a3dcc28900', len(writes)==1 and writes[0][1]=='a3dcc28900')
chk('read_mov_63', reads_mov==63)
chk('read_imul_162', reads_imul==162)
chk('call_7c8e17_2832', call_7c8e17_text==2832 and call_7c8e17_bytes==2832,
    'text=%d bytes=%d'%(call_7c8e17_text,call_7c8e17_bytes))

# --- 裸字节 dc c2 89 00 计数与分类 ---
pat=b'\xdc\xc2\x89\x00'
raw=[]; i=0
while True:
    j=data.find(pat,i)
    if j<0: break
    raw.append(j); i=j+1
in_op=[o for o in raw if o in opnd_offsets]
out_op=[o for o in raw if o not in opnd_offsets]
print('RAW_COUNT', len(raw))
print('RAW_IN_OPERAND', len(in_op), 'RAW_OUT_OPERAND', len(out_op), [hex(x) for x in out_op[:10]])
chk('raw_count_227', len(raw)==227)
chk('raw_in_operand_226', len(in_op)==226)
chk('raw_out_operand_1', len(out_op)==1)

# 例外那一条解码：应落在 add eax,0x89c2dc 立即数（5a1001 附近）
if out_op:
    o=out_op[0]; va=o+0x400000
    md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=False
    # 立即数字节起点向前 1 字节即 add eax,imm32 的操作码 05
    insns=list(md.disasm(data[o-1:o+4], va-1))
    for ins in insns:
        print('EXCEPTION_INSN', hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str)
    chk('exception_is_add_imm', len(insns)==1 and insns[0].mnemonic=='add' and '0x89c2dc' in insns[0].op_str,
        'VA 0x5a1001 add eax,0x89c2dc 立即数非内存操作数')

# --- capstone 精解 0x42ac42..0x42ac96（仅小区间 detail=False，防 OOM）---
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=True
start=0x42ac42; end=0x42ac96
fo=start-0x400000
seq=[]
for ins in md.disasm(data[fo:end-0x400000], start):
    seq.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    print('INSN', hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str)
writes_in_seq=[s for s in seq if s[2]=='mov' and '[0x89c2dc]' in s[3] and s[3].index('[')<s[3].index(',')]
chk('seq_unique_write', len(writes_in_seq)==1 and writes_in_seq[0][0]==0x42ac60)
chk('dim_lea_ecx_edx', any(s[0]==0x42ac5c and s[2]=='lea' and 'ecx + edx + 1' in s[3] for s in seq))
chk('dim_imul_square', any(s[0]==0x42ac65 and s[2]=='imul' and s[3]=='eax, eax' for s in seq))
chk('edi_dim2_x4', any(s[0]==0x42ac68 and s[2]=='lea' and 'eax*4' in s[3] for s in seq))
calls=[s for s in seq if s[2]=='call' and s[3]=='0x7c8e17']
print('FUNC_CALLS_7C8E17', [hex(s[0]) for s in calls])
chk('four_calls_7c8e17', [s[0] for s in calls]==[0x42ac70,0x42ac79,0x42ac82,0x42ac8b])

# --- 正控/负控 ---
chk('POS_ALWAYS_TRUE', 1==1, '正控: 复算框架可用')
chk('NEG_89c2dd_zero', b'\xdd\xc2\x89\x00' not in data, '负控: 0x89c2dd 裸字节零命中')

# --- 与两卡 summary 交叉核对 ---
for tag,p in [('A','_r293/r293aa/cardA/summary.json'),('B','_r293/r293aa/cardB/summary.json')]:
    try:
        s=json.load(open(p,encoding='utf-8'))
        print('SUMMARY_'+tag, json.dumps(s,ensure_ascii=False)[:900])
    except Exception as e:
        print('SUMMARY_'+tag+'_ERR', repr(e))

print('RESULT', len(P),'PASS', len(F),'FAIL')
json.dump({'pass':P,'fail':F,'sha':sha}, open('_r293/r293aa/lead_recalc.json','w'), ensure_ascii=False, indent=1)
sys.exit(1 if F else 0)
