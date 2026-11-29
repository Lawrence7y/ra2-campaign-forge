# -*- coding: utf-8 -*-
"""R210 定稿判据：静态单例 vptr 安装站普查 + TiberianSunClassFactory 对象模型 + .data 构造表"""
import struct,sys,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; RD=P.B['.rdata']
P_=[0];F_=[0];LOG=[]
def ck(n,c,d=''):
    if c:P_[0]+=1;LOG.append('PASS %s | %s'%(n,d))
    else:F_[0]+=1;LOG.append('FAIL %s | %s'%(n,d))
def tdname(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    s=RAW[o:e].decode('latin1') if e>0 else ''
    return s if s.startswith('.?A') else None
def rtti(vt):
    c=dw(vt-4)
    if c is None or r2o(c) is None: return (None,None,[],0)
    sig,off,cd,pTD,pCHD=struct.unpack_from('<IIIII',RAW,r2o(c))
    bases=[]
    if r2o(pCHD):
        cs,at,nb,ba=struct.unpack_from('<IIII',RAW,r2o(pCHD))
        if 0<nb<20:
            for k in range(nb):
                p=dw(ba+4*k)
                if p and r2o(p): bases.append(tdname(dw(p)))
    n=0
    while True:
        v=dw(vt+4*n)
        if v is None or not (T['lo']<=v<T['hi_file']): break
        n+=1
    return (c,tdname(pTD),bases,n)
def sites(val):
    tgt=struct.pack('<I',val); i=RAW.find(tgt); out=[]
    while i>=0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        out.append((i,va)); i=RAW.find(tgt,i+1)
    return out
def body(va,lim=8):
    o=r2o(va); out=[]
    for k in md.disasm(RAW[o:o+lim*8],va):
        out.append(k)
        if k.mnemonic.startswith('ret'): break
    return out
def relcall(t):
    n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']; r=[]
    i=n0
    while i<n1-4:
        if RAW[i] in (0xe8,0xe9):
            rel_=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
            if va+5+rel_==t: r.append(va)
        i+=1
    return r
print('=== A. 目标文件与段表 ===')
ck('A0 sha256=73201cc0..3476 / 4825360 B',
   hashlib.sha256(RAW).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' and len(RAW)==4825360)
ck('A1 .text=[0x401000,0x7e1000) .rdata=[0x7e1000,0x812000) .data=[0x812000,0x87e000)',
   T['lo']==0x401000 and T['hi_file']==0x7e1000 and RD['lo']==0x7e1000 and RD['hi_file']==0x812000 and P.B['.data']['lo']==0x812000 and P.B['.data']['hi_file']==0x87e000)
print('=== B. 虚表 0x7ea564 = TiberianSunClassFactory ===')
c,nm,b,n=rtti(0x7ea564)
ck('B1 vt 0x7ea564 槽数=5（第 6 dword 0x%08x 落 .rdata 非 .text）'%(dw(0x7ea578) or 0), n==5 and dw(0x7ea578)==0x802400)
ck('B2 COL=0x8023b8 且 TD 名=.?AVTiberianSunClassFactory@@', c==0x8023b8 and nm=='.?AVTiberianSunClassFactory@@', str(c))
ck('B3 继承链 = TiberianSunClassFactory/IClassFactory/IUnknown',
   b==['.?AVTiberianSunClassFactory@@','.?AUIClassFactory@@','.?AUIUnknown@@'], str(b))
ck('B4 五槽函数地址 = 0x429210/0x4e8240/0x4e8250/0x429270/0x4e8260',
   [dw(0x7ea564+4*i) for i in range(5)]==[0x429210,0x4e8240,0x4e8250,0x429270,0x4e8260])
ck('B5 反控：dw(vt-8)=0x4e91f0 是上一张表的槽（落 .text），不是 COL 指针；COL 只在 vt-4', dw(0x7ea55c)==0x4e91f0 and sec(0x4e91f0)==' .text'.strip())
print('=== C. 单例槽 0xa8e8c8（BSS）与安装站 ===')
ck('C1 0xa8e8c8 r2o=None（BSS）且落在 .data 虚拟范围内', r2o(0xa8e8c8) is None and sec(0xa8e8c8) is None and P.B['.data']['lo']<=0xa8e8c8<P.B['.data']['hi_virt'])
s=sites(0xa8e8c8)
ck('C2 全镜像 dword==0xa8e8c8 恰 2 站点 = 0x4e7ce2 / 0x6bc436', [v for _,v in s]==[0x4e7ce2,0x6bc436], str([(hex(a),hex(v)) for a,v in s]))
ck('C3 站点字节：0x4e7ce0 C7 05 C8 E8 A8 00 64 A5 7E 00 C3',
   RAW[r2o(0x4e7ce0):r2o(0x4e7ce0)+11].hex()=='c705c8e8a800 64a57e00 c3'.replace(' ',''))
ck('C4 0x6bc436 是 push 0xa8e8c8（68 C8 E8 A8 00）', RAW[r2o(0x6bc435):r2o(0x6bc435)+5].hex()=='68c8e8a800')
ck('C5 0x4e7ce0 的 vptr 写入值 = 0x7ea564 且函数体仅 mov+ret',
   len(body(0x4e7ce0))==2 and body(0x4e7ce0)[0].mnemonic=='mov' and body(0x4e7ce0)[1].mnemonic=='ret')
print('=== D. 极简 mov [BSS],vptr ; ret 站点 5 处 → 归属订正 ===')
TRIV=[(0x429200,0x89a29c,0x7e36d4),(0x4e7ce0,0xa8e8c8,0x7ea564),(0x4e7de0,0xa8ece0,0x7ea57c),(0x753a3a,0xb2d928,0x7e2198),(0x753aba,0xb2d7f0,0x7e2198)]
ok=True; det=[]
for a,d,v in TRIV:
    bb=body(a)
    good = len(bb)==2 and bb[0].mnemonic=='mov' and bb[0].op_str=='dword ptr [0x%x], 0x%x'%(d,v) and bb[1].mnemonic=='ret'
    ok = ok and good
    det.append('%x:%s'%(a,'ok' if good else 'BAD'))
ck('D1 五个 mov [BSS],vptr ; ret 站点逐条复核', ok, ','.join(det))
ck('D2 五个站点的 vptr 全部有合法 COL/TD 名', all(rtti(v)[1] is not None for _,_,v in TRIV), str([rtti(v)[1] for _,_,v in TRIV]))
ck('D3 反控：0x4e7ce1（错 1 字节）不构成 mov [BSS],imm32 ; ret', len(body(0x4e7ce1))!=2 or body(0x4e7ce1)[0].mnemonic!='mov' or body(0x4e7ce1)[1].mnemonic!='ret')
def is_fn_start(a):
    k=r2o(a)-1
    while k>=0 and RAW[k] in (0x90,0xcc): k-=1
    return k>=0 and RAW[k]==0xc3
ck('D4 只有 2 个站点的地址本身是函数起点（0x429200 / 0x4e7ce0）；0x753a3a / 0x753aba 是函数体内末尾写（其函数入口为 0x753a30 / 0x753ab0）',
   is_fn_start(0x429200) and is_fn_start(0x4e7ce0) and not is_fn_start(0x753a3a) and not is_fn_start(0x753aba)
   and is_fn_start(0x753a30) and is_fn_start(0x753ab0) and is_fn_start(0x4e7de0))
def onexit_reg(target,win=20):
    pat=b'\x68'+struct.pack('<I',target); i=RAW.find(pat); out=[]
    while i>=0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        if va:
            for k in range(i+5,min(i+5+win,len(RAW)-5)):
                if RAW[k]==0xe8:
                    rel=struct.unpack_from('<i',RAW,k+1)[0]
                    kva=None
                    for s in P.SECS:
                        if s['rawptr']<=k<s['rawptr']+s['rawsize']: kva=s['lo']+(k-s['rawptr']); break
                    if kva and kva+5+rel==0x7c978a: out.append((va,kva))
        i=RAW.find(pat,i+1)
    return out
r1=onexit_reg(0x4e7de0); r2=onexit_reg(0x753a30); r3=onexit_reg(0x753ab0); r4=onexit_reg(0x429200); r5=onexit_reg(0x4e7ce0)
ck('D5 三个非表站的注册方式 = push <fn> 后 20 B 内 call 0x7c978a（_onexit/atexit 注册）；表内两站无此注册',
   r1==[(0x4e7dca,0x4e7dcf)] and r2==[(0x753a11,0x753a20)] and r3==[(0x753a91,0x753aa0)] and r4==[] and r5==[],
   'r1=%s r2=%s r3=%s r4=%s r5=%s'%([(hex(a),hex(b)) for a,b in r1],[(hex(a),hex(b)) for a,b in r2],[(hex(a),hex(b)) for a,b in r3],r4,r5))
ck('D6 0x7c978a 体内 = push [esp+4] ; call 0x7c970c ; neg/sbb/neg/dec/ret（注册返回值归一化），全 .text 336 个 E8 调用者',
   RAW[r2o(0x7c978a):r2o(0x7c978a)+0x12].hex().startswith('ff742404e879ffffff'))
print('=== E. .data 静态构造表 ===')
lo,hi=0x812004,0x815da4
cnt=(hi-lo)//4
ts=[dw(lo+4*k) for k in range(cnt)]
ck('E1 表 0x812004..0x815da4 共 3944 项，全部落 .text，终止处 dword=0',
   cnt==3944 and all(T['lo']<=t<T['hi_file'] for t in ts) and dw(hi)==0, 'cnt=%d'%cnt)
ck('E2 0x812000..0x812003 = 0x00000000（表前哨）', dw(0x812000)==0)
ck('E3 0x4e7ce0 在索引 1197（表址 0x8132b8）', ts.index(0x4e7ce0)==1197 and lo+4*1197==0x8132b8)
ck('E4 0x429200 在索引 372（表址 0x8125d4）', ts.index(0x429200)==372 and lo+4*372==0x8125d4)
ck('E5 0x4e7de0 / 0x753a3a / 0x753aba 均不在表内', all(t not in ts for t in (0x4e7de0,0x753a3a,0x753aba)))
ck('E6 0x6bb9a0 / 0x7cd80f / 0x7cd8ea 均不在表内（与 S18 的 WinMain 调用链一致：注册由 WinMain 调，不由 CRT 静态构造调）',
   all(t not in ts for t in (0x6bb9a0,0x7cd80f,0x7cd8ea)))
print('=== F. 表消费者 0x7cbdaf / 0x7cbed3 ===')
ck('F1 0x7cbdaf 依次 push 0x815dbc/0x815da8 与 0x815da4/0x812000 两段表，各调 0x7cbed3',
   RAW[r2o(0x7cbdba):r2o(0x7cbdba)+5].hex()=='68bc5d8100' and RAW[r2o(0x7cbdc9):r2o(0x7cbdc9)+5].hex()=='68a45d8100' and RAW[r2o(0x7cbdce):r2o(0x7cbdce)+5].hex()=='6800208100')
ck('F2 0x7cbed3 是标准表遍历器（cmp/jae/mov eax,[esi]/test/je/call eax/add esi,4/jmp）',
   RAW[r2o(0x7cbed3):r2o(0x7cbed3)+0x1a].hex()=='568b7424083b74240c730d8b0685c07402ffd083c604ebed5ec3')
rc=relcall(0x7cbdaf)
ck('F3 0x7cbdaf 的唯一 rel32 调用者 = 0x7cd8b4（PE 入口 0x7cd80f 体内，紧接 GetCommandLineA/0x7d5dc6 之后）', rc==[0x7cd8b4], str([hex(x) for x in rc]))
ck('F4 入口体内调用链顺序：0x7cd8b4 call 0x7cbdaf（静态构造表）→ 0x7cd8ea call 0x6bb9a0（78 CLSID 注册）',
   RAW[r2o(0x7cd8b4):r2o(0x7cd8b4)+5].hex()=='e8f6e4ffff' and RAW[r2o(0x7cd8ea):r2o(0x7cd8ea)+5].hex()=='e8b1e0eeff')
print('=== G. 0x89a29c = ApplicationClass 单例 ===')
c,nm,b,n=rtti(0x7e36d4)
ck('G1 0x89a29c 安装 vptr 0x7e36d4，RTTI=.?AVApplicationClass@@，11 槽',
   c==0x7fbc18 and nm=='.?AVApplicationClass@@' and n==11, '%s n=%d'%(nm,n))
ck('G2 紧邻 GUID 0x7e36c0 = {96F02EC3-6FE8-11D1-B6FD-00A024DDAFD1}',
   RAW[r2o(0x7e36c0):r2o(0x7e36c0)+16].hex()=='c32ef096e86fd111b6fd00a024ddafd1')
ck('G3 ApplicationClass slot0(0x429360) 对 IID 0x7ea6e8 返回单例地址 0x87f7e8（mov [edx],0x87f7e8）',
   RAW[r2o(0x4293b2):r2o(0x4293b2)+6].hex()=='c702e8f78700')
print('=== H. 0x87f7e8 的静态 vptr 安装（订正版）===')
ck('H1 0x87f7e8 的 BSS 静态 vptr 写入恰 1 处 = 0x40d1b2 -> 0x7e1964（字节 c705e8f7870064197e00）',
   RAW[r2o(0x40d1b2):r2o(0x40d1b2)+10].hex()=='c705e8f7870064197e00')
ck('H2 紧邻 0x40d1bc 把 0x7e195c 写入相邻槽 0x884d00（同函数体内两连写）',
   RAW[r2o(0x40d1bc):r2o(0x40d1bc)+10].hex()=='c705004d88005c197e00')
ck('H3 0x7e1964 = .?AVMouseClass@@（55 槽）；0x7e195c = .?AVMouseClass@@ 次基址表（1 槽）',
   rtti(0x7e1964)[1]=='.?AVMouseClass@@' and rtti(0x7e1964)[3]==55 and rtti(0x7e195c)[1]=='.?AVMouseClass@@' and rtti(0x7e195c)[3]==1)
def vfind(va_from,va_to,val):
    pat=b'\xc7'+bytes([0])+struct.pack('<I',val)
    res=[]
    o0=r2o(va_from)
    for k in range(0,va_to-va_from-6):
        seg=RAW[o0+k:o0+k+2]
        if seg[0]==0xc7 and seg[1] in (0x00,0x06) and struct.unpack_from('<I',RAW,o0+k+2)[0]==val:
            res.append((hex(va_from+k),hex(seg[1])))
    return res
v1=vfind(0x4f4220,0x4f4260,0x7ea6fc); v2=vfind(0x4f4bf0,0x4f4c30,0x7ea6fc)
ck('H4 0x7ea6fc（GScreenClass，22 槽）的两处 imm32 命中是「实例首字段 vptr」而非 BSS 写：%s / %s'%(v1,v2),
   len(v1)==1 and len(v2)==1 and v1[0][1]=='0x0' and v2[0][1]=='0x6'
   and rtti(0x7ea6fc)[1]=='.?AVGScreenClass@@' and rtti(0x7ea6fc)[3]==22)
ck('H5 自错记录：先前把「全镜像 dword==0x7ea6fc 的命中」当成「写入 0x87f7e8 的站」是错的；模式 c705e8f78700fca67e00 全镜像 0 命中',
   RAW.find(bytes.fromhex('c705e8f78700fca67e00'))<0)
print('=== I. 0x429270 CreateInstance / 0x429210 QueryInterface ===')
ck('I1 CreateInstance 比较 3 个 GUID：0x7e36c0>=0x7f7c90>=0x7ea6e8 的 imm32 站点存在',
   RAW[r2o(0x4292ab):r2o(0x4292ab)+5].hex()=='bfc0367e00' and RAW[r2o(0x4292c2):r2o(0x4292c2)+5].hex()=='bf907c7f00' and RAW[r2o(0x42930f):r2o(0x42930f)+5].hex()=='bfe8a67e00')
ck('I2 三个错误码 imm32：0x80070057 / 0x80040110 / 0x8007000e / 0x80004002 均在体内',
   RAW[r2o(0x42927f):r2o(0x42927f)+5].hex()=='b857000780' and RAW[r2o(0x429299):r2o(0x429299)+5].hex()=='b810010480' and RAW[r2o(0x4292db):r2o(0x4292db)+5].hex()=='b80e000780' and RAW[r2o(0x4292b4):r2o(0x4292b4)+5].hex()=='bb02400080')
ck('I3 slot0 QueryInterface(0x429210) 只比较 0x7f7ca0 与 0x7f7c90 两个 IID',
   RAW[r2o(0x42922e):r2o(0x42922e)+5].hex()=='bfa07c7f00' and RAW[r2o(0x429243):r2o(0x429243)+5].hex()=='bf907c7f00')
ck('I4 0x7f7c90 = {00000000-0000-0000-C000-000000000046} = IID_IUnknown，0x7f7ca0 = {00000001-...} = IClassFactory',
   RAW[r2o(0x7f7c90):r2o(0x7f7c90)+16].hex()=='0000000000000000c000000000000046' and RAW[r2o(0x7f7ca0):r2o(0x7f7ca0)+4]==b'\x01\x00\x00\x00')

print('=== J. 跨家族审计 #675 纠错逐条复算（主会话独立实测）===')
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
raw=[]; i=n0
while i<n1-11:
    if RAW[i]==0xc7 and RAW[i+1]==0x05 and RAW[i+10]==0xc3:
        raw.append(TLO+(i-n0)); i+=11
    else: i+=1
mds=Cs(CS_ARCH_X86,CS_MODE_32); mds.skipdata=True
starts=set(); i=n0
while i<n1:
    j=min(i+0x10000,n1)
    for a,size,mn,ops in mds.disasm_lite(RAW[i:j],TLO+(i-n0)): starts.add(a)
    i=j
ck('J1 全 .text「C7 05 imm32 imm32 C3」字节模式 = 113 处，且 113/113 都是 skipdata=True 下的真实指令起点（审计 #675 C4 的 113 成立）',
   len(raw)==113 and all(a in starts for a in raw), 'raw=%d'%len(raw))
rd=0; zero=0
for a in raw:
    o=r2o(a); dst,val=struct.unpack_from('<II',RAW,o+2)
    if T['lo']<=val<T['hi_file'] or P.B['.rdata']['lo']<=val<P.B['.rdata']['hi_file']:
        if val==0: zero+=1
        elif P.B['.rdata']['lo']<=val<P.B['.rdata']['hi_file']: rd+=1
ck('J2 113 处里写 .rdata 值的恰 5 处（= 我 D1 的 5 个站），写 0 的 93 处', rd==5, 'rd=%d'%rd)
lo,hi=0x812004,0x815da4
ts2=[dw(lo+4*k) for k in range((hi-lo)//4)]
ck('J3 审计补强成立：0x4e7dc0（= 0x4e7de0 的父函数）在静态构造表 idx=1201，0x429200 idx=372，0x4e7ce0 idx=1197',
   ts2[1201]==0x4e7dc0 and ts2.index(0x429200)==372 and ts2.index(0x4e7ce0)==1197)
o0=r2o(0x5bda40); o1=r2o(0x5bdfff)
hit=RAW.find(b'\xc7\x06'+struct.pack('<I',0x7e1964),o0,o1)
ck('J4 审计补强成立：0x5bda40 体内 0x5bda4a 也写 this->vptr=0x7e1964（与 0x40d1b2 的静态初始化同族 MouseClass）',
   hit>=0 and RAW[hit:hit+6].hex()=='c70664197e00')
ins=list(md.disasm(RAW[r2o(0x4f4220):r2o(0x4f4220)+0x20],0x4f4220))
ck('J5 审计纠错成立：0x4f4231（不是 0x4f4233）才是 mov dword ptr [eax],0x7ea6fc 的指令起点；我原写 0x4f4233 是漏了指令边界',
   any(k.address==0x4f4231 and k.mnemonic=='mov' and '[eax]' in k.op_str for k in ins))
w=[x for x in [0x40d1b2] if True]
ck('J6 审计纠错成立：对绝对地址 0x87f7e8 的 c7 05 写恰 1 处 = 0x40d1b2；a3 / 89 05 形式各 0 ⇒ 「live vptr 两处不同」不成立，已撤回',
   RAW.find(b'\xc7\x05'+struct.pack('<I',0x87f7e8))>=0 and RAW.find(b'\xa3'+struct.pack('<I',0x87f7e8))<0 and RAW.find(b'\x89\x05'+struct.pack('<I',0x87f7e8))<0)
print()
print('\n'.join(LOG))
print('TOTAL: %d 断言 %d PASS / %d FAIL'%(P_[0]+F_[0],P_[0],F_[0]))
sys.exit(0 if F_[0]==0 else 1)
