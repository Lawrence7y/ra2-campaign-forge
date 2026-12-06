# -*- coding: utf-8 -*-
"""R208 m33：obj+0x14 子对象的 +0xd4 虚表安装点定位（R230 未取得①）
判据 A：全 .text 内 mov dword ptr [reg+0xd4], imm32 且 imm32 解析出 vftable(RTTI .?A 名)
判据 B：0x407860 / 0x4036c0 / 0x402440 / 0x4072d0 四函数体内对 +0xd4 的任何写
正控：已知 vftable 0x7f47d0 能被 RTTI 解出 .?AVTeamTypeClass@@
反控：未知 imm32 0x12345678 必须解不出名字
"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
# COL 表
COL={}
for sn in ('.rdata','.data'):
    s=P.B[sn]; n=s['rawsize']//4; base=s['lo']
    w=struct.unpack_from('<%dI'%n,P.RAW,s['rawptr'])
    for i in range(n-4):
        if w[i] not in (0,1,2) or w[i+2]!=0: continue
        if P.where(w[i+3])!='.data' or P.where(w[i+4])!='.rdata': continue
        nm=P.cstr(w[i+3]+8,400)
        if not (nm and nm.startswith(b'.?A') and nm.endswith(b'@@')): continue
        COL[base+4*i]=nm.decode('latin1')
print('COL',len(COL))
def vname(vt):
    c=P.dw(vt-4)
    if c in COL: return COL[c]
    return None
print('POS 0x7f47d0 ->',vname(0x7f47d0))
print('CTRL- 0x12345678 ->',vname(0x12345678))
RX=re.compile(r'^dword ptr \[[^\]]*\+ 0xd4\], (0x[0-9a-f]+)$')
hits=[]; allD4=[]
off=T0; nins=0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
        nins+=1
        if '+ 0xd4]' in op: allD4.append((a,mn,op))
        if mn=='mov':
            m=RX.match(op)
            if m:
                v=int(m.group(1),16); nm=vname(v)
                hits.append((a,v,nm))
    off=term
print('ins=%d  +0xd4 站点=%d  imm32写并解析出 vftable=%d'%(nins,len(allD4),len(hits)))
for a,v,nm in hits: print('   %08x = 0x%x  %s'%(a,v,nm if nm else '<非vftable>'))
print('== 四函数体内 +0xd4 站点 ==')
def body(a,cap=3000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+cap*8],a):
        out.append(i)
        if len(out)>=cap: break
    res=[]
    for k,i in enumerate(out):
        res.append(i)
        if i.mnemonic.startswith('ret'): break
    return res
for f in (0x407860,0x4036c0,0x402440,0x4072d0,0x4035f0):
    b=body(f); d=[(i.address,i.mnemonic,i.op_str) for i in b if '+ 0xd4]' in i.op_str]
    print('  %08x n=%d  +0xd4 站点=%d %s'%(f,len(b),len(d),[(hex(a),m,o) for a,m,o in d]))
