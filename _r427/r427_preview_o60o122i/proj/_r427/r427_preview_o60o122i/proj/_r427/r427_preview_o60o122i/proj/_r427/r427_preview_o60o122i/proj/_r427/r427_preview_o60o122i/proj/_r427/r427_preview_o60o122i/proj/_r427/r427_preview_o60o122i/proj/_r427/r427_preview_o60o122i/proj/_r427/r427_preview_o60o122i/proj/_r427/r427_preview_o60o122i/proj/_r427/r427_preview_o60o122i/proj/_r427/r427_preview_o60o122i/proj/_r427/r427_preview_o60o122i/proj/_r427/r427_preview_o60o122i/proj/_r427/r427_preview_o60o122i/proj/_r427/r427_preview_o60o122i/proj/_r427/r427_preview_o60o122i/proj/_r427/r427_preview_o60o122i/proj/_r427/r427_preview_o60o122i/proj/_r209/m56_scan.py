# -*- coding: utf-8 -*-
"""R209-s10: TypeList vtable 0x7eac28/48/68 十槽全解 + RTTI 正解 + 73B 同构族全 .text 枚举"""
import sys,struct,hashlib,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RAW=P.RAW
OUT={}

# ---------- 1. RTTI 正解：TD = {pVFTable(4), spare(4), char name[]} ----------
def rtti(vt):
    col=P.dw(vt-4); r={'col':col}
    if not col or P.where(col)!='.rdata': r['colsec']=P.where(col); return r
    r['sig']=P.dw(col); r['off']=P.dw(col+4); r['cdoff']=P.dw(col+8)
    td=P.dw(col+0xc); r['td']=td
    if td:
        r['td_vft']=P.dw(td); r['td_spare']=P.dw(td+4)
        r['td_name']=P.cstr(td+8,120)
        chd=P.dw(td+0x14); r['chd']=chd
        if chd:
            n=P.dw(chd+8); r['numBase']=n
            # CHD: sig,attr,numBase,pTypeArray(4)
            pa=P.dw(chd+0xc); r['ptypearray']=pa
            bases=[]
            if pa and P.where(pa)=='.rdata':
                for i in range(min(n or 0,16)):
                    e=P.dw(pa+4*i)
                    bases.append(P.cstr(e+8,90) if e else None)
            r['bases']=bases
    return r

SLOT_DESC={0:'~dtor/scalar-deleting',1:'operator==',2:'Copy/Set(alloc)',3:'Clear Items',
           4:'?',5:'?',6:'operator[]',7:'RTTI ptr',8:'?',9:'?'}
for vt in (0x7e4db8,0x7e4dd8,0x7eac28,0x7eac48,0x7eac68):
    OUT['vt_%x'%vt]=rtti(vt)

# ---------- 2. 体界定：count=1 递归至首个 ret ----------
def body(va,lim=1200):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0]; ins.append(i); cur=i.address+i.size
        if i.mnemonic in ('ret','retn'): break
        if i.mnemonic=='jmp' and not i.op_str.startswith(('dword','e','0x')): break
    return ins
def norm(ins):
    """抹立即数与地址，仅保助记符+寄存器名骨架"""
    s=[]
    for i in ins:
        op=re.sub(r'0x[0-9a-f]+','#',i.op_str); s.append(i.mnemonic+' '+op)
    return hashlib.sha1('\n'.join(s).encode()).hexdigest()[:8]
def fullbody(va,lim=1500):
    """从入口线性跟到 ret，不因内部分支截断：用 capstone 顺序反汇编直到 ret（含多 ret 计数）"""
    ins=[];cur=va;rets=[]
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0]; ins.append(i); cur=i.address+i.size
        if i.mnemonic in ('ret','retn'): rets.append((i.address,i.op_str))
    return ins,rets

def vt_slots(vt,n=10):
    res=[]
    for k in range(n):
        v=P.dw(vt+4*k); e={'slot':k,'target':v,'sec':P.where(v)}
        if v and P.where(v)=='.text':
            ins,rets=fullbody(v)
            e['n_ins']=len(ins); e['span']=ins[-1].address+ins[-1].size-v if ins else 0
            e['rets']=rets; e['tmpl']=norm(ins)
            e['writes_vt']=[hex(i.address) for i in ins if i.mnemonic=='mov' and 'dword ptr [' in i.op_str and ', 0x' in i.op_str and P.dw(int(i.op_str.split(', ')[-1],16) or 0) is not None]
            e['calls']=[i.op_str for i in ins if i.mnemonic=='call' and i.op_str.startswith('0x')]
        res.append(e)
    return res

for vt in (0x7eac28,0x7eac48,0x7eac68):
    OUT['slots_%x'%vt]=vt_slots(vt)
for vt in (0x7e4db8,0x7e4dd8):
    OUT['slots_%x'%vt]=vt_slots(vt)

# ---------- 3. 全 .text 逐字节重同步 rel32 扫描（纯字节，无 capstone） ----------
def rel32_sites(tgt):
    hits=[];i=TLO
    o0=P.r2o(TLO);o1=P.r2o(THI-1)+1
    buf=RAW[o0:o1];n=len(buf)
    for k in range(n-4):
        b=buf[k]
        if b in (0xe8,0xe9):
            rel=struct.unpack_from('<i',buf,k+1)[0]
            if TLO+k+5+rel==tgt: hits.append(TLO+k)
    return hits
# 不可重同步的 caveat：纯字节扫描 E8/E9 可能落在指令中间产生伪命中 -> 用"前一字节非立即数"不可判，故同时给出 capstone 口径
def capstone_calls(tgts):
    """逐字节重同步线性扫描，统计 call/jmp imm 到每个目标（真指令口径）"""
    cnt={t:set() for t in tgts};cur=TLO;o1=P.r2o(THI-1)+1
    bad=0;n=0
    while cur<THI:
        o=P.r2o(cur)
        if o is None or o>=o1: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g:
            cur+=1;bad+=1;continue
        i=g[0];n+=1
        if i.mnemonic in ('call','jmp') and i.op_str.startswith('0x'):
            try: t=int(i.op_str,16)
            except: t=None
            if t in cnt: cnt[t].add(i.address)
        if i.size==0: cur+=1;bad+=1
        else: cur=i.address+i.size
    return {t:sorted(v) for t,v in cnt.items()},n,bad

targets=[0x512ae0,0x512b30,0x512b80,0x512e20,0x512dc0,0x513740,0x513860,0x5137d0]
c,n,bad=capstone_calls(targets)
OUT['text_scan']={'ins':n,'resync':bad,'calls':{hex(k):[hex(x) for x in v] for k,v in c.items()}}
OUT['text_scan']['byte_rel32']={hex(t):[hex(x) for x in rel32_sites(t)] for t in targets}
print(json.dumps(OUT,ensure_ascii=False,indent=1,default=str))
