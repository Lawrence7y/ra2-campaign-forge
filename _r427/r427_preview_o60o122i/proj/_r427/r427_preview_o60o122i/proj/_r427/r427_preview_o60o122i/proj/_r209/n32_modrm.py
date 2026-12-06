# -*- coding: utf-8 -*-
"""双臂订正：call dword ptr [reg+disp] 的站点统计必须同时处理
 (a) ModRM mod=01/10 且无 SIB 的简单形式（miss 的 0x7bad14 是 SIB 形式 ff 54 24 64）
 (b) 线性流失步（aligned 臂漏 0x6691aa 等 8 处）
本条给出「字节级 ModRM/SIB 全形式扫描臂」作为第三臂，并与前两臂求并集后逐站点裁决。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0,T1=P.B['.text']['lo'],P.B['.text']['hi_file']
raw=P.RAW; blob=raw[P.r2o(T0):P.r2o(T1)]
def modrm_scan(disp):
    """遍历所有 FF /2 (call r/m32)，解出 [base + disp] 形式，返回 (pc, disp, text)。"""
    out=[]
    for i in range(len(blob)-8):
        if blob[i]!=0xFF: continue
        m=blob[i+1]
        if (m>>3)&7 != 2: continue        # /2 = call near indirect
        mod=m>>6; rm=m&7
        if mod==0: continue               # [reg] 无位移
        if rm==4:                          # SIB
            sib=blob[i+2]; base=sib&7
            if mod==1: d=struct.unpack_from('<b',blob,i+3)[0]; seg=blob[i:i+4]
            else: d=struct.unpack_from('<i',blob,i+3)[0]; seg=blob[i:i+7]
        else:
            if mod==1: d=struct.unpack_from('<b',blob,i+2)[0]; seg=blob[i:i+3]
            else: d=struct.unpack_from('<i',blob,i+2)[0]; seg=blob[i:i+6]
        if d==disp: out.append((T0+i,seg.hex()))
    return out
def brute(disp):
    out=[]
    for i in range(len(blob)-3):
        if blob[i]==0xFF and 0x50<=blob[i+1]<=0x57 and blob[i+2]==disp: out.append(T0+i)
        if blob[i]==0xFF and 0x90<=blob[i+1]<=0x97 and struct.unpack_from('<i',blob,i+2)[0]==disp: out.append(T0+i)
    return out
INS=[]
off=T0
while off<T1:
    e=min(T1,off+0x10000)
    for x in md.disasm_lite(raw[P.r2o(off):P.r2o(e)],off): INS.append(x)
    off=e
def aligned(disp):
    return [a for (a,sz,mn,op) in INS if mn=='call' and re.search(r'dword ptr \[[a-z0-9]+ \+ 0x%x\]$'%disp,op.strip())]
for disp in (0x64,0x68):
    b=set(brute(disp)); a=set(aligned(disp)); m=set(x[0] for x in modrm_scan(disp))
    print('== disp 0x%02x : brute=%d aligned=%d modrm=%d'%(disp,len(b),len(a),len(m)))
    print('   brute-aligned:',[hex(x) for x in sorted(b-a)])
    print('   aligned-brute:',[hex(x) for x in sorted(a-b)])
    print('   modrm-brute  :',[hex(x) for x in sorted(m-b)])
    print('   brute-modrm  :',[hex(x) for x in sorted(b-m)])
    u=sorted(b|a|m)
    print('   并集=%d'%len(u))
    for x in u:
        inb=x in b; ina=x in a; inm=x in m
        o=P.r2o(x); bs=raw[o:o+8].hex()
        print('      0x%-8x %s  brute=%-5s aligned=%-5s modrm=%-5s'%(x,bs,inb,ina,inm))
