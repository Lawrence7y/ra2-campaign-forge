# -*- coding: utf-8 -*-
"""R209S18 定稿脚本：0x6bb9a0=WinMain 直接调用 + 体界订正 + lite 假阴性根因 + IID 0x7f7c70=IPersist + QI 分发器族 82 体 + 0xa8e8c8 BSS"""
import struct,sys,collections,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
P_=[0];F_=[0];LOG=[]
def ck(n,c,d=''):
    if c:P_[0]+=1;LOG.append('PASS %s | %s'%(n,d))
    else:F_[0]+=1;LOG.append('FAIL %s | %s'%(n,d))
def gd(va):
    o=r2o(va)
    if o is None: return '(unmapped)'
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
def cfg(ent,span=0x600):
    seen={};work=[ent]
    while work:
        a=work.pop()
        while True:
            if a in seen or not(ent<=a<ent+span): break
            o=r2o(a); ii=None
            for i in md.disasm(RAW[o:o+32],a): ii=i; break
            if ii is None: break
            seen[a]=ii; m,ops=ii.mnemonic,ii.op_str
            if m=='jmp':
                if ops.startswith('0x'):
                    t=int(ops,16)
                    if ent<=t<ent+span: work.append(t)
                break
            if m.startswith('j') and ops.startswith('0x'):
                t=int(ops,16)
                if ent<=t<ent+span: work.append(t)
            if m.startswith('ret'): break
            a=ii.address+ii.size
    return [seen[k] for k in sorted(seen)]
T=P.B['.text']; n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
def scan_rel(t):
    res=[];i=n0
    while i<n1-4:
        if RAW[i] in (0xe8,0xe9):
            rel=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
            if va+5+rel==t: res.append((va,'E8' if RAW[i]==0xe8 else 'E9'))
        i+=1
    return res
print('=== A. 目标文件 ===')
ck('A0 sha256=73201cc0…3476 / 4825360 B',
   hashlib.sha256(RAW).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' and len(RAW)==4825360,'')
pe=struct.unpack_from('<I',RAW,0x3c)[0]
ch=struct.unpack_from('<H',RAW,pe+22)[0]; ss=struct.unpack_from('<H',RAW,pe+24+68)[0]
ep=struct.unpack_from('<I',RAW,pe+24+16)[0]+0x400000
ck('A1 EXE（未置 0x2000）+ GUI 子系统 2 + EP 0x7cd80f',(not ch&0x2000) and ss==2 and ep==0x7cd80f,'0x%04x/%d/0x%x'%(ch,ss,ep))
r=scan_rel(0x6bb9a0)
ck('A2 0x6bb9a0 全 .text rel32 站点恰 1 = 0x7cd8ea E8（S17「站点 0」是假阴性）',r==[(0x7cd8ea,'E8')],str(r))
ck('A3 站点字节 E8 B1 E0 EE FF  rel32=-1122127', RAW[r2o(0x7cd8ea):r2o(0x7cd8ea)+5].hex()=='e8b1e0eeff','')
ck('A4 反控：目标 0x6bb9a1（错 1 字节）→ 0 站点', scan_rel(0x6bb9a1)==[],'')
eb=cfg(0x7cd80f,0x400)
ck('A5 WinMain 体 81 条 253 B，唯一 ret 0x7cd90b', len(eb)==81 and eb[-1].mnemonic=='ret' and eb[-1].address==0x7cd90b,'%d 条'%len(eb))
ck('A6 四实参 = WinMain(GetModuleHandleA(NULL),0,[ebp-0x64],nCmdShow)',
   any('0x7e1240' in i.op_str for i in eb) and any(i.op_str=='0xa' for i in eb)
   and any(i.op_str=='dword ptr [ebp - 0x64]' for i in eb) and any(i.op_str=='dword ptr [0x7e1264]' for i in eb),'')
print('\n=== B. 0x6bb9a0 真实体界（填充围栏 0x6be1b5）===')
S,FENCE=0x6bb9a0,0x6be1b5
body=list(md.disasm(RAW[r2o(S):r2o(FENCE)],S))
rets=[(i.address,i.op_str) for i in body if i.mnemonic.startswith('ret')]
ck('B1 体 = 0x6bb9a0..0x6be1b5（10261 B / 2937 条 / 7 个 ret 分支）', len(body)==2937 and len(rets)==7 and FENCE-S==10261,'%d 条 %d ret'%(len(body),len(rets)))
ck('B2 体内含 jmp 0x4c8fe0 跳板（0x6be06f），围栏 0x6be1b5 起 8 B 全 0x90',
   any(i.mnemonic=='jmp' and i.op_str=='0x4c8fe0' for i in body) and RAW[r2o(0x6be1b5):r2o(0x6be1b5)+8].hex()=='9090909090909090','')
cnt={}
for i in body:
    if i.mnemonic=='call': cnt[i.op_str]=cnt.get(i.op_str,0)+1
ck('B3 体内 call 0x6c6400=78 / call 0x7c8e17=84 / call esi=82',
   cnt.get('0x6c6400')==78 and cnt.get('0x7c8e17')==84 and cnt.get('esi')==82,
   '%d/%d/%d'%(cnt.get('0x6c6400',0),cnt.get('0x7c8e17',0),cnt.get('esi',0)))
ck('B4 🔴 自错订正：0x6bec44 的 jmp 0x7b86b0 属围栏后另一函数，此前把 0x6bec44 当 0x6bb9a0 尾是错的', 0x6bec44>FENCE,'')
print('\n=== C. lite 假阴性根因（块大小敏感性）===')
for B in (0x1000,0x4000,0x10000,0x40000):
    m=Cs(CS_ARCH_X86,CS_MODE_32); hit=0; tot=0
    for b0 in range(n0,n1,B):
        for a,sz,mn,op in m.disasm_lite(RAW[b0:min(b0+B,n1)],TLO+(b0-n0)):
            tot+=1
            if a==0x7cd8ea: hit=1
    print('   块 0x%-6x lite %7d 条 命中=%d'%(B,tot,hit))
l=list(md.disasm_lite(RAW[n0+((r2o(0x7cd8ea)-n0)//0x10000)*0x10000:][:0x10000],TLO+((r2o(0x7cd8ea)-n0)//0x10000)*0x10000))
ck('C1 lite 64 KB 块在 0x7c5d91 后遇 0xfe 即整块静默放弃',l[-1][0]==0x7c5d91 and RAW[r2o(0x7c5d92)]==0xfe,'%d 条，末条 0x%x'%(len(l),l[-1][0]))
print('\n=== D. IID 块 0x7f7c70..0x7f7ca0 ===')
for va in (0x7f7c70,0x7f7c80,0x7f7c90,0x7f7ca0): print('   %08x %s'%(va,gd(va)))
ck('D1 0x7f7c70={0000010C}/0x7f7c80={00000109}/0x7f7c90={00000000}/0x7f7ca0={00000001}',
   [gd(x) for x in (0x7f7c70,0x7f7c80,0x7f7c90,0x7f7ca0)]==['{0000010C-0000-0000-C000-000000000046}','{00000109-0000-0000-C000-000000000046}','{00000000-0000-0000-C000-000000000046}','{00000001-0000-0000-C000-000000000046}'],'')
pat=struct.pack('<I',0x7f7c70); res=[];j=n0
while j<n1-4:
    j=RAW.find(pat,j,n1)
    if j<0: break
    res.append(TLO+(j-n0)); j+=1
ck('D2 0x7f7c70 全 .text imm32 站点 4 个',res==[0x4102b1,0x4f68c9,0x5125dd,0x55aa2d],str([hex(x) for x in res]))
print('\n=== E. QI 分发器族 ===')
PAT=bytes.fromhex('8b44240c5385c0'); hits=[];j=n0
while True:
    j=RAW.find(PAT,j,n1)
    if j<0: break
    hits.append(TLO+(j-n0)); j+=1
groups=collections.defaultdict(list)
for h in hits:
    bs=cfg(h)
    iid=tuple(int(t,16) for i in bs for t in i.op_str.replace('[',' ').replace(']',' ').replace(',',' ').split() if t.startswith('0x7f7c') or t.startswith('0x7e9'))
    groups[iid].append((h,len(bs),bs[-1].address+bs[-1].size-h,tuple(i.op_str for i in bs if i.mnemonic.startswith('ret'))))
g=groups[(0x7f7c90,0x7f7ca0)]
ck('E1 模板站点 82；其中 77 = IUnknown→IClassFactory（步长 0x180 / 39 条 / 101 B / 3×ret 0xc）',
   len(hits)==82 and len(g)==77 and set(g[i+1][0]-g[i][0] for i in range(76))=={0x180}
   and all(n==39 and b==101 and r==('0xc','0xc','0xc') for _,n,b,r in g),'%d/%d'%(len(hits),len(g)))
d2=cfg(0x410260)
ck('E2 0x410260 体 60 条 155 B，序列 0x7f7c90→0x7f7c80→0x7f7c70→0x7e9ae0',
   len(d2)==60 and [t for i in d2 for t in i.op_str.replace('[',' ').replace(']',' ').replace(',',' ').split() if t.startswith('0x7f7c') or t.startswith('0x7e9')]==['0x7f7c90','0x7f7c80','0x7f7c70','0x7e9ae0'],'')
ent=[]
for pat2 in ('85d27508b803400080c20c00','85c07508b803400080c20c00'):
    j=n0
    while True:
        j=RAW.find(bytes.fromhex(pat2),j,n1)
        if j<0: break
        ent.append(TLO+(j-n0)-4); j+=1
ent=sorted(set(ent))
ck('E3 另两宿主 = 0x4f6830 / 0x55a9b0',ent==[0x4f6830,0x55a9b0],str([hex(x) for x in ent]))
b1=cfg(0x4f6830); b2=cfg(0x55a9b0)
ck('E4 0x4f6830 体 82 条 215 B / 5 IID；0x55a9b0 体 63 条 164 B / 3 IID',
   len(b1)==82 and b1[-1].address+b1[-1].size-0x4f6830==215 and len(b2)==63 and b2[-1].address+b2[-1].size-0x55a9b0==164,
   '%d/%d'%(len(b1),len(b2)))
print('\n=== F. 0xa8e8c8 ===')
A=0xa8e8c8
pat=struct.pack('<I',A); res2=[];j=RAW.find(pat)
while j>=0:
    for s in P.SECS:
        if s['rawptr']<=j<s['rawptr']+(s['hi_file']-s['lo']): res2.append((s['name'],s['lo']+(j-s['rawptr']))); break
    j=RAW.find(pat,j+1)
ck('F1 0xa8e8c8 在 .data BSS 尾 + 全镜像 2 站点 0x4e7ce2/0x6bc436',
   P.r2o(A) is None and sorted(x[1] for x in res2)==[0x4e7ce2,0x6bc436],str([hex(x[1]) for x in res2]))
ck('F2 反控：0xa8e8c8 不在 77 族表地址域 0x7f3768..0x7f3e88', not(0x7f3768<=A<=0x7f3e88),'')
print('\n=== 判据 %d PASS / %d FAIL ==='%(P_[0],F_[0]))
for l in LOG: print(l)
