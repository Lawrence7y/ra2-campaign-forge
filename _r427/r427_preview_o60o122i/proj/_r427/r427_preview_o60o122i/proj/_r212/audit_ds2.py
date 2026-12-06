# -*- coding: utf-8 -*-
import sys, struct, json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
def dump(va,n,tag):
    o=X.r2o(va)
    print('--- DUMP %s @%x n=%d'%(tag,va,n))
    for i in mdd.disasm(RAW[o:o+n],va):
        print('  %x %-8s %s'%(i.address,i.mnemonic,i.op_str))
def rd32(va):
    o=X.r2o(va); return struct.unpack_from('<I',RAW,o)[0]
# ---------- C5: 0x7d3679 ----------
dump(0x7d3679,0x60,'C5 0x7d3679')
# 逐指令看 xor/sub/cmp 与返回常量
o=X.r2o(0x7d3679); code=[]
for i in mdd.disasm(RAW[o:o+0x100],0x7d3679):
    code.append(i)
print('C5 all up to 0x7d3779:')
for i in code:
    print('   %x %-8s %s'%(i.address,i.mnemonic,i.op_str))
# ---------- C10 prev-inst of 10 sites ----------
sites=[]
lo,hi=X.B['.text']['rawptr'],X.B['.text']['rawptr']+X.B['.text']['rawsize']
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False; mdl.skipdata=True
off=lo
while off<hi:
    ch=RAW[off:min(off+0x10000,hi)]; va=X.B['.text']['va']+(off-lo)
    for i in mdl.disasm_lite(ch,va):
        if i[2]=='call' and i[3].split()[0]=='0x7cd917': sites.append(i[0])
    off+=0x10000
print('C10 sites:',[hex(a) for a in sites],len(sites))
for a in sites:
    best=[]
    for L in range(1,16):
        s=a-L; oo=X.r2o(s)
        g=list(mdd.disasm(RAW[oo:oo+L],s))
        if len(g)==1 and g[0].address+g[0].size==a: best.append((L,g[0].mnemonic,g[0].op_str,RAW[oo:oo+L].hex()))
    print('  site %x prev_cands %s'%(a,best))
# ---------- C8 mem-disp/imm scan in 0x7d5f31 body 339B ----------
ob=X.r2o(0x7d5f31); body=RAW[ob:ob+339]
for val in (0x87cba8,0x87cc38):
    pat=struct.pack('<I',val); pos=[]; p=body.find(pat)
    while p!=-1: pos.append(hex(0x7d5f31+p)); p=body.find(pat,p+1)
    print('C8 body contains %#x -> %s'%(val,pos))
print('C8 body sha? len',len(body), body[:8].hex(), body[-8:].hex())
# 也查 0x7d5f31 前 8 字节与后 8 字节（边界确认）
print('C8 tail bytes 0x7d6081..0x7d6090', RAW[X.r2o(0x7d6081):X.r2o(0x7d6081)+0x10].hex())
# ---------- C13: WinMain ----------
dump(0x6bb9a0,0x30,'C13 head 0x6bb9a0')
dump(0x6bbe30,0x40,'C13 0x6bbe30 (CFG end 区)')
# 字节级 E8/E9/0F8x 扫描：全 .text 找出所有指向 0x6be0cb/0x6be14e/0x6be15b 的 rel 目标
tg={0x6be0cb:'tb0',0x6be14e:'tb1',0x6be15b:'tb2'}
hits={k:[] for k in tg}
pat_e8=[]
for fo in range(lo,hi-5):
    b=RAW[fo]
    if b==0xE8 or b==0xE9:
        rel=struct.unpack_from('<i',RAW,fo+1)[0]; tgt=X.B['.text']['va']+(fo-lo)+5+rel
        if tgt in hits: hits[tgt].append((hex(X.B['.text']['va']+(fo-lo)),hex(b)))
    elif b==0x0F and 0x80<=RAW[fo+1]<=0x8F:
        rel=struct.unpack_from('<i',RAW,fo+2)[0]; tgt=X.B['.text']['va']+(fo-lo)+6+rel
        if tgt in hits: hits[tgt].append((hex(X.B['.text']['va']+(fo-lo)),'0f%02x'%RAW[fo+1]))
print('C13 byte-level rel-jumps to targets:',{hex(k):v for k,v in hits.items()})
# 0x6be0cb 前的函数边界：往前找 push ebp;mov ebp,esp 或 int3 填充
o0=X.r2o(0x6bd000)
seq=list(mdd.disasm(RAW[o0:X.r2o(0x6be200)],0x6bd000))
prol=[hex(i.address) for idx,i in enumerate(seq) if i.mnemonic=='push' and i.op_str=='ebp' and idx+1<len(seq) and seq[idx+1].mnemonic=='mov' and seq[idx+1].op_str=='ebp, esp']
print('C13 prologues in 0x6bd000..0x6be200:',prol)
# 0x6be0a0..0x6be180 反汇编
dump(0x6be0a0,0xe0,'C13 0x6be0a0')
# ---------- C3 交叉核验：0x7d3482 起 直扫无 ret 截断，看整段到下一函数 ----------
o3=X.r2o(0x7d3482)
seq3=list(mdd.disasm(RAW[o3:X.r2o(0x7d3482)+0x220],0x7d3482))
print('C3 linear-full rets at:',[hex(i.address) for i in seq3 if i.mnemonic=='ret'])
print('C3 first 20:',[(hex(i.address),i.mnemonic,i.op_str) for i in seq3[:20]])
print('C3 around 0x7d34a0-0x7d34d0:',[(hex(i.address),i.mnemonic,i.op_str) for i in seq3 if 0x7d3498<=i.address<=0x7d34d8])
print('C3 tail 0x7d3620-0x7d3660:',[(hex(i.address),i.mnemonic,i.op_str) for i in seq3 if 0x7d3620<=i.address<=0x7d3660])
