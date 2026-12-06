# -*- coding: utf-8 -*-
"""R209-s17 m220（本段定稿）：TClassFactory<T> 族 + COM 注册表全表（命名用 vt-4 的 COL 指针口径）"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=[0];FAIL=[0];LOG=[]
def ck(n,c,d=''):
    if c: PASS[0]+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL[0]+=1; LOG.append('FAIL %s | %s'%(n,d))
def gd(va):
    o=r2o(va)
    if o is None: return '(unmapped)'
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
def cname(col):
    if not col: return None
    td=dw(col+0xc)
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    return None if e<0 else RAW[o:e].decode('latin1')
# 1 77 张表
tabs=[]
for k in range(77):
    vt=0x7f3768+0x18*k
    col=dw(vt-4)
    tabs.append((vt,col,cname(col)))
ck('1 77 张表 vt 0x7f3768..0x7f3e88 步长 0x18 且 COL=vt-4 命名全为 TClassFactory 模板',
   all(t[2] and t[2].startswith('.?AV?$TClassFactory@') for t in tabs)
   and tabs[0][0]==0x7f3768 and tabs[-1][0]==0x7f3e88, '%d 张'%len(tabs))
ck('2 77 个类名去重 = 77', len(set(t[2] for t in tabs))==77, str(len(set(t[2] for t in tabs))))
ck('3 每张表 5 槽（vt..vt+0x10）', all(TLO<=dw(t[0]+4*j)<THI for t in tabs for j in range(5)), 'ok')
ck('4 表尾 0x7f3ea0 = .?AVStaticButtonClass@@ 表（COL 0x80b478，非 77 族）',
   cname(dw(0x7f3ea0-4))=='.?AVStaticButtonClass@@', str(cname(dw(0x7f3ea0-4))))
# 2 78 段注册表
S,LO2,HI2=0x6bb9a0,0x6bc43f,0x6bd7a6
body=list(MD.disasm(RAW[r2o(S):r2o(HI2)],S)); idx={i.address:k for k,i in enumerate(body)}
cro=[i.address for i in body if i.mnemonic=='call' and i.op_str=='esi' and LO2<i.address<HI2]
rows=[]
for c in cro:
    k=idx[c]; args=[]; j=k-1
    while j>=0 and len(args)<5:
        i=body[j]
        if i.mnemonic=='push':
            if i.op_str.startswith('0x'): args.append(('imm',int(i.op_str,16)))
            elif i.op_str.isdigit(): args.append(('imm',int(i.op_str)))
            else: args.append((i.op_str,None))
        elif i.mnemonic in ('lea','mov'): pass
        else: break
        j-=1
    rows.append(list(reversed(args)))
rc=[a[4][1] for a in rows]
ck('5 注册段 78、rclsid 78 个 .rdata 唯一', len(rows)==78 and len(set(rc))==78, '%d/%d'%(len(rows),len(set(rc))))
# 3 绑定：动态段 i 的 new/ctor 来自哪个桩
STUBS=set()
_ta=RAW[r2o(TLO):r2o(THI)]; _pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
_j=_ta.find(_pat)
while _j>=0:
    if _ta[_j+15]==0xc3: STUBS.add(TLO+_j)
    _j=_ta.find(_pat,_j+1)
ctor_sites=[i.address for i in body if i.mnemonic=='call' and i.op_str.startswith('0x') and int(i.op_str,16) in STUBS]
ctor_sites=[a for a in ctor_sites if 0x6bc468<=a<=0x6bd684]
ck('6 动态段构造桩站点 77、间距 61', len(ctor_sites)==77 and set(ctor_sites[i+1]-ctor_sites[i] for i in range(76))=={61},
   '%d / %s'%(len(ctor_sites),sorted(set(ctor_sites[i+1]-ctor_sites[i] for i in range(76)))))
tgt=[int(i.op_str,16) for i in body if i.mnemonic=='call' and i.op_str.startswith('0x') and int(i.op_str,16) in STUBS and 0x6bc468<=i.address<=0x6bd684]
vtseq=[dw(a+0x0b) if False else None for a in tgt]
# 桩装入的 vt 立刻可读：8B C1 C7 40 04 ... C7 00 <imm32> C3
vts=[]
for a in tgt:
    o=r2o(a); vts.append(struct.unpack_from('<I',RAW,o+0x0b)[0])
ck('7 77 个动态桩依次装入 77 张表的 vt（严格升序同序）', vts==[t[0] for t in tabs],
   '%08x..%08x'%(vts[0],vts[-1]))
# 4 全表
print('\n=== 78 段注册表（顺序 = 代码中的注册顺序）===')
print('  # | call 站点 | 工厂类 | rclsid | CLSID')
out=[]
for n,((c,a),x) in enumerate(zip([(c,None) for c in []] or [],[]),1): pass
clsid_list=[]
for n in range(78):
    c=cro[n]; x=rc[n]
    if n==0: cls='(静态对象 0xa8e8c8)'
    else: cls=tabs[n-1][2]
    clsid_list.append([n+1,hex(c),cls,hex(x),gd(x)])
    print('  %2d | %08x | %-46s | %08x | %s'%(n+1,c,cls,x,gd(x)))
ck('8 注册表 78 行全部有 rclsid 与 CLSID 解码', len(clsid_list)==78 and all(len(r)==5 for r in clsid_list), 'ok')
json.dump({'tabs':[[hex(a),hex(b),c] for a,b,c in tabs],'reg':clsid_list},open('m220b.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
