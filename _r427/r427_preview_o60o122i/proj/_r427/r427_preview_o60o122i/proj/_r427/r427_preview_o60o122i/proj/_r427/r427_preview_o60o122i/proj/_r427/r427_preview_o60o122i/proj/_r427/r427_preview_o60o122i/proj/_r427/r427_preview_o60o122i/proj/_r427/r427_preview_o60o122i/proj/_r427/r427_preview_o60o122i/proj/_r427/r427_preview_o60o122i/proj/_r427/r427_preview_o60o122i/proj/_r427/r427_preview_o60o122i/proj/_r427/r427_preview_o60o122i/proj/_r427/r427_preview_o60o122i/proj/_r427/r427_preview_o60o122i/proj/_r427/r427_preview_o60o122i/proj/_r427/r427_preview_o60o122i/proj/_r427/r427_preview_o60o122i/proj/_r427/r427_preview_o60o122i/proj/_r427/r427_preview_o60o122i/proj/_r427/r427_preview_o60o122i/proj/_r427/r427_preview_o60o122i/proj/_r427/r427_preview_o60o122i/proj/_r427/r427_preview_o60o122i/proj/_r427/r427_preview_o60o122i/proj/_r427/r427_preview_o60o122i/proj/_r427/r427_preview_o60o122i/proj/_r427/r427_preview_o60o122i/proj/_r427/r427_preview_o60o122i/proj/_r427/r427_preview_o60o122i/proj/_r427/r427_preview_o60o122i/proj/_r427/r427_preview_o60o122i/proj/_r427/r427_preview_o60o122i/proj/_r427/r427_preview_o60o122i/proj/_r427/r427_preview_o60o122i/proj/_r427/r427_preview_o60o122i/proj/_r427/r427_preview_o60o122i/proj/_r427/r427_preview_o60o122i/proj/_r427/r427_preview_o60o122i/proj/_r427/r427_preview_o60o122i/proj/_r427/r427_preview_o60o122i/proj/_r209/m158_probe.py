# -*- coding: utf-8 -*-
"""R209-s16 m158：主会话独立复核 0x414290 全函数体（自测+正反控）"""
import sys,json,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1; LOG.append('FAIL %s | %s'%(n,d))
def body(f,maxins=400):
    o=r2o(f); out=[]
    if o is None: return out
    for i in MD.disasm(RAW[o:o+1200],f,count=maxins):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
res={}
for va in (0x414290,0x4105e0,0x41bc30,0x41c640,0x41c670):
    b=body(va)
    imms=[op.imm & 0xffffffff for i in b for op in i.operands if op.type==X86_OP_IMM]
    big=[x for x in imms if x>=0x80000000]
    hr=[x for x in imms if x in (0x80004002,0x80004003,0x80004005,0x80070057,0x80004001)]
    vt=[op.imm for i in b for op in i.operands if op.type==X86_OP_IMM and 0x7e1000<=op.imm<0x812000]
    res[hex(va)]={'n':len(b),'end':hex(b[-1].address) if b else None,
      'last':b[-1].mnemonic+' '+b[-1].op_str if b else None,
      'bytes':(b[-1].address+b[-1].size-va) if b else 0,
      'big_imms':[hex(x) for x in sorted(set(big))],'hr_hits':len(hr),
      'vt_imms':[hex(x) for x in sorted(set(vt))],
      'cmpsd':sum(1 for i in b if i.mnemonic in ('cmpsd','repe cmpsd','cmps')),
      'arms':[i.mnemonic+' '+i.op_str for i in b if i.mnemonic.startswith('j') or i.mnemonic=='ret']}
# 断言：0x414290 是无 HRESULT 常量的转发型
r=res['0x414290']
ck('P1. 0x414290 有界切片条数 <= 400 且以 ret 收尾', 0 < r['n'] <= 400 and r['last'].startswith('ret'), '%d 条 / 末条 %s'%(r['n'],r['last']))
ck('P2. 0x414290 体内无 E_NOINTERFACE/E_POINTER 等 HRESULT 立即数', r['hr_hits']==0, 'hr=%d big=%s'%(r['hr_hits'],r['big_imms']))
ck('P3. 正控：其余 4 个已定稿 Q 族样本体内确有 HRESULT 立即数', all(res[k]['hr_hits']>0 for k in ('0x4105e0','0x41bc30','0x41c640','0x41c670')), str({k:res[k]['hr_hits'] for k in ('0x4105e0','0x41bc30','0x41c640','0x41c670')}))
ck('P4. 0x414290 体内不含 riid 比较指令（cmps/cmpsd 计数 0）', r['cmpsd']==0, 'cmpsd=%d'%r['cmpsd'])
print(json.dumps({'res':res,'PASS':PASS,'FAIL':FAIL,'log':LOG},indent=1,ensure_ascii=False))
