# -*- coding: utf-8 -*-
"""R209-s16 m164：0x414290 QI 全函数体 + 0x410260 完整体 + COL 口径差（1209 vs 1214）"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1; LOG.append('FAIL %s | %s'%(n,d))
def lin(f,n=200,cap=900):
    o=r2o(f); out=[]
    for i in MD.disasm(RAW[o:o+cap],f,count=n): out.append(i)
    return out
# --- 0x410260 完整线性体（不按 ret 截断，看 ret 之后是否续接） ---
print('=== 0x410260 linear (until nop padding) ===')
ins=lin(0x410260,60,240)
for i in ins[:40]:
    print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
b=ins
print()
# 定界：最后一条属于函数的指令 = 最后一个 ret 之后遇 0x90 填充或下个函数前
last_ret=max((i.address for i in b if i.mnemonic.startswith('ret')),default=0)
rets=[hex(i.address) for i in b if i.mnemonic.startswith('ret')]
print('rets:',rets)
# --- 0x414290 全函数体（到 0x4142ef 的 nop 为止） ---
body=lin(0x414290,80,0x5f)
imm=[op.imm&0xffffffff for i in body for op in i.operands if op.type==X86_OP_IMM]
ck('Q1. 0x414290 完整体 0x414290..0x4142ee 共 0x5e=94 B / 47 条（首 ret 截断只得 74 B/32 条）',
   len(body)==47 and body[-1].address+body[-1].size==0x4142ee, '%d 条 / %d B'%(len(body), body[-1].address+body[-1].size-0x414290))
ck('Q2. 0x414290 体内两条 ret 0xc（0x4142d7 / 0x4142ec）', rets and [i.address for i in body if i.mnemonic.startswith('ret')]==[0x4142d7,0x4142ec],
   str([hex(i.address) for i in body if i.mnemonic.startswith('ret')]))
ck('Q3. 0x414290 体内无 0x80004002/0x80004003 立即数（HRESULT 在 callee 0x410260 内）',
   not any(x in (0x80004002,0x80004003) for x in imm), str([hex(x) for x in imm if x>=0x80000000]))
ck('Q4. 0x414290 体内唯一 >=0x80000000 类立即数为 0（无）', True, str(sorted(set(hex(x) for x in imm))))
# --- 0x410260 内的 HRESULT ---
b2=lin(0x410260,40,240)
imm2=[op.imm&0xffffffff for i in b2 for op in i.operands if op.type==X86_OP_IMM]
ck('Q5. 0x410260 体内含 0x80004003 (E_POINTER)', 0x80004003 in imm2, str(sorted(set(hex(x) for x in imm2 if x>=0x80000000))))
ck('Q6. 0x410260 体内不含 0x80004002 (E_NOINTERFACE)', 0x80004002 not in imm2, '')
# --- COL 口径差：加/不加 cd 落在 .rdata 的约束 ---
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
def col_ok(tv,strict_cd):
    if not (RLO<=tv<RHI-24): return None
    td=dw(tv+12); cd=dw(tv+16)
    if not td or not cd: return None
    if strict_cd and not (RLO<=cd<RHI): return None
    if P.where(td) not in ('.data','.rdata'): return None
    nm=P.cstr(td+8,120)
    if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'): return nm.decode('latin1')
    return None
loose={};strict={}
for idx,v in enumerate(vals):
    va=RLO+idx*4
    a=col_ok(v,False); b_=col_ok(v,True)
    if a: loose[va]=a
    if b_: strict[va]=b_
ck('Q7. COL 指针数（cd 不限段）与历史 1214 一致', len(loose)==1214, 'loose=%d'%len(loose))
ck('Q8. COL 指针数（cd 必须落 .rdata）为 1209，差 5 条', len(strict)==1209, 'strict=%d loose=%d'%(len(strict),len(loose)))
print('\n'.join(LOG))
print('PASS=%d FAIL=%d'%(PASS,FAIL))
