#!/usr/bin/env python3
"""独立复算 R292 两执行卡关键断言，不复用卡脚本。只读 insn.tsv + PE 小窗口。"""
import re, hashlib, sys
import pefile
ROOT='/home/t628/projects/ra2-campaign-forge'
INS=f'{ROOT}/_r281_lead/insn.tsv'
EXE=f'{ROOT}/ra2bench/gamemd.exe'
# 一次加载语料到轻量列表
rows=[]; addr2idx={}
with open(INS,encoding='utf-8',errors='replace') as f:
    for i,line in enumerate(f):
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        rows.append((a,p[1],p[2],p[3],i+1))
        addr2idx[a]=len(rows)-1
print(f'ROWS {len(rows)}')
def sha(p):
    h=hashlib.sha256(); 
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()[:8]
print('SHA_INSN',sha(INS),'SHA_EXE',sha(EXE))
# 连续函数体：从入口起按地址严格连续，直到出现 nop 或地址跳跃（或首次 ret 之后再一段结尾）
def body(start):
    idx=addr2idx.get(start)
    if idx is None: return []
    out=[]
    for j in range(idx,len(rows)):
        if j>idx and rows[j][0]!=rows[j-1][0]+len(rows[j-1][1])//2: break
        out.append(rows[j])
        if rows[j][2]=='nop': break
    return out
def countbody(name,start):
    b=body(start)
    dc=sum(1 for r in b if r[2]=='call' and re.fullmatch(r'0x[0-9a-f]+',r[3].strip()))
    ic=sum(1 for r in b if r[2]=='call' and not re.fullmatch(r'0x[0-9a-f]+',r[3].strip()))
    rets=[r for r in b if r[2]=='ret']
    b = b[:max(i for i,r in enumerate(b) if r[2]=='ret')+1] if any(r[2]=='ret' for r in b) else b
    print(f'{name} start={start:#x} count={len(b)} direct_calls={dc} indirect_calls={ic} rets={len(rets)} last={b[-1][0]:#x} first_ret={rets[0][0]:#x}' if rets else f'{name} count={len(b)} no ret')
    return b
b1=countbody('slot1CTL',0x5d8550)
b2=countbody('slot2',0x5d8730)
b0=countbody('slot0',0x5d8900)
ba=countbody('ctor7b5230',0x7b5230)
# 0x7b5230 vtable immediate writes + call targets
imm_w=[r for r in ba if r[2]=='mov' and re.search(r'\[[^\]]+\]',r[3]) and re.search(r',\s*(0x[0-9a-f]+|\d+)\s*$',r[3])]
def immval(r):
    m=re.search(r',\s*(0x[0-9a-f]+|\d+)\s*$',r[3]); return int(m.group(1),0) if m else None
vt_w=[r for r in imm_w if immval(r) is not None and 0x7e0000<=immval(r)<=0x7f0000]
print('CTOR_IMM_WRITES',len(imm_w),[(hex(r[0]),r[1],r[3],hex(immval(r))) for r in imm_w])
print('CTOR_VTABLE_IMM_WRITES',len(vt_w))
ctor_calls=[(hex(r[0]),r[3]) for r in ba if r[2]=='call']
print('CTOR_CALLS',len(ctor_calls),ctor_calls)
# 0xabfda0 direct refs +0x28 direct writes
refs=[r for r in rows if '0xabfda0' in r[3] or re.fullmatch(r'(?:8b15|a1|c705|893d|b8|b9)[0-9a-f]*',r[1]) and 'abfda0' in r[1]]
print('ABFD_A0_REFS',len(refs))
plus28=[r for r in rows if re.search(r'\[0xabfda0\s*\+\s*0x28\]',r[3])]
print('DIRECT_PLUS28_WRITES',len(plus28))
# slot2/slot0 allocator, vtable imm, plus28
for name,b in [('slot2',b2),('slot0',b0)]:
    alloc=[(hex(r[0]),r[3]) for r in b if r[2]=='call' and re.search(r'0x(7c8e17|7c9442|7c8b3d)\b',r[3])]
    vtimm=[(hex(r[0]),r[3]) for r in b if 0x7e0000<=immval(r or r)<=0x7f0000] if False else [(hex(r[0]),r[3]) for r in b if r[2]=='mov' and immval(r) is not None and 0x7e0000<=immval(r)<=0x7f0000]
    p28=[(hex(r[0]),r[2],r[3]) for r in b if '0x28]' in r[3]]
    print(name,'ALLOC',len(alloc),alloc,'VTIMM',len(vtimm),vtimm,'PLUS28',len(p28),p28)
# direct callers whole corpus
for target in ['0x5d8730','0x5d8900','0x5d8550']:
    hits=[r for r in rows if r[2]=='call' and target in r[3]]
    print('CALLERS',target,len(hits))
# PE bytes + vtable
pe=pefile.PE(EXE); ib=pe.OPTIONAL_HEADER.ImageBase
def rd(va,n): return pe.get_data(va-ib,n).hex()
for va in [0x5d8730,0x5d8900,0x5d8550]:
    print('PE48',hex(va),rd(va,48))
print('VT32',rd(0x7eed1c,32))
print('CTOR32',rd(0x7b5230,32))
# controls
print('CTRL 0x5d8731_is_insn',0x5d8731 in addr2idx,'0x5d8733_is_insn',0x5d8733 in addr2idx)
print('CTRL slot0_c70640ed7e00',rd(0x5d8900,8)=='568bf18b4604c706','slot1_has_c706',rd(0x5d8550,16).find('c70640ed7e00')>=0)
