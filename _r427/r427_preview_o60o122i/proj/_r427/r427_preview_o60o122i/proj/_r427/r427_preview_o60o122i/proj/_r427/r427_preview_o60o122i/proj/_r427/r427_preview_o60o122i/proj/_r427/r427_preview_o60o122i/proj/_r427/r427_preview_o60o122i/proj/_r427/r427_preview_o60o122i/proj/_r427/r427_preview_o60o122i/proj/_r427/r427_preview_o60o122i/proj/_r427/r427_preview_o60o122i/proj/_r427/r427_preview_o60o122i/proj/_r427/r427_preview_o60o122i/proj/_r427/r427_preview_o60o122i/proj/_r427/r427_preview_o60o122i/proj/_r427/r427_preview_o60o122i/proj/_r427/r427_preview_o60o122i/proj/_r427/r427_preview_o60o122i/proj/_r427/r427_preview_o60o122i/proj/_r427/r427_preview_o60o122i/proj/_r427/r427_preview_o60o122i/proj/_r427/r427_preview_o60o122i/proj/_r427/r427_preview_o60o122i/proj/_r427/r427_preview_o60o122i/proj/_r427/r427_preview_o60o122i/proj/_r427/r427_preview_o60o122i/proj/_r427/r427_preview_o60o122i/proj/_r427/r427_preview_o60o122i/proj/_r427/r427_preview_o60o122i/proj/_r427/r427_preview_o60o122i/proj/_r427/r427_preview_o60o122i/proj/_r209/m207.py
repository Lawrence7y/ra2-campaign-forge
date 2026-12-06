# -*- coding: utf-8 -*-
"""R209-s17 m207（定稿·收口用）：注册函数 0x6bb9a0 的体界、CoRegister 站点总数、调用者、静态对象 0xa8e8c8"""
import sys,struct,json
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
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
# 1 体界：从 0x6bb9a0 线性解到首个 >=6 连续 90
o=r2o(0x6bb9a0)
ins=list(MD.disasm(RAW[o:o+0x2400],0x6bb9a0))
end=None; k=0; n=len(ins)
while k<n:
    if ins[k].bytes==b'\x90':
        j=k
        while j<n and ins[j].bytes==b'\x90': j+=1
        if j-k>=6 and ins[k].address>0x6bba00: end=ins[k].address; break
        k=j
    else: k+=1
body=[i for i in ins if end is None or i.address<end]
rets=[i.address for i in body if i.mnemonic.startswith('ret')]
print('函数 0x6bb9a0..%s 体=%s B / %d 条  ret=%d %s'%(hex(end) if end else '?',
      (end-0x6bb9a0) if end else '?',len(body),len(rets),[hex(x) for x in rets]))
ck('1 体界为 0x6bb9a0..0x6bbd60 与 1 条 ret 0x6bbd5b',
   end==0x6bbd60 and len(rets)==1 and rets[0]==0x6bbd5b, '%s / %s'%(hex(end) if end else None,[hex(x) for x in rets]))
# 2 CoRegister 站点
cro=[i for i in body if i.mnemonic=='call' and i.op_str in ('esi','dword ptr [0x7e15d8]')]
mov_load=[i.address for i in body if i.mnemonic=='mov' and i.op_str=='esi, dword ptr [0x7e15d8]']
print('CoRegister 调用站点(call esi / call [0x7e15d8])=%d ; 载入 esi=%d 处 %s'%(
      len(cro),len(mov_load),[hex(x) for x in mov_load]))
ck('2 CoRegister 站点 = 78（77 动态工厂 + 1 静态对象）', len(cro)==78, str(len(cro)))
# 3 rclsid 序列
rs=[]
for c in cro:
    prev=[i for i in body if c.address-0x20<i.address<c.address and i.mnemonic=='push' and i.op_str.startswith('0x')]
    rs.append((c.address,int(prev[-1].op_str,16) if prev else None))
print('rclsid 站点=%d 去重=%d 全 .rdata=%s'%(len(rs),len(set(x for a,x in rs if x)),
      sorted(set(P.where(x) for a,x in rs if x))))
print('首 3 个:',[(hex(a),hex(x),gd(x)) for a,x in rs[:3]])
print('末 2 个:',[(hex(a),hex(x),gd(x)) for a,x in rs[-2:]])
ck('3 rclsid 全部 78 个互不相同且在 .rdata', len(set(x for a,x in rs if x))==78, str(len(set(x for a,x in rs if x))))
# 4 调用者
callers=[]; a=TLO
while a<THI:
    e2=min(a+0x10000,THI); o1=r2o(a); o2=r2o(e2)
    for i in MD.disasm(RAW[o1:o2 if o2 is not None else len(RAW)],a):
        if i.mnemonic=='call' and i.op_str in ('0x6bb9a0',): callers.append(i.address)
    a=e2
print('调用 0x6bb9a0 的 E8 站点=%d %s'%(len(callers),[hex(x) for x in callers]))
# 5 静态对象 0xa8e8c8
print('0xa8e8c8 段=%s ; 首个注册 rclsid=%s'%(P.where(0xa8e8c8),gd(rs[0][1])))
# 6 dword 引用计数
import collections
cnt=collections.Counter()
for g in set(x for a,x in rs if x):
    for s in P.SECS:
        blk=RAW[s['rawptr']:s['rawptr']+s['rawsize']]
        q=struct.pack('<I',g); i=0
        while True:
            j2=blk.find(q,i)
            if j2<0: break
            cnt[s['name']]+=1; i=j2+1
print('78 个 rclsid 的裸 dword 站点按段:',dict(cnt))
json.dump({'start':'0x6bb9a0','end':hex(end) if end else None,'ins':len(body),'rets':[hex(x) for x in rets],
 'cro':len(cro),'rclsid':[[hex(a),hex(x)] for a,x in rs],'callers':[hex(x) for x in callers],
 'refs':dict(cnt)},open('m207.json','w'),indent=1)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
