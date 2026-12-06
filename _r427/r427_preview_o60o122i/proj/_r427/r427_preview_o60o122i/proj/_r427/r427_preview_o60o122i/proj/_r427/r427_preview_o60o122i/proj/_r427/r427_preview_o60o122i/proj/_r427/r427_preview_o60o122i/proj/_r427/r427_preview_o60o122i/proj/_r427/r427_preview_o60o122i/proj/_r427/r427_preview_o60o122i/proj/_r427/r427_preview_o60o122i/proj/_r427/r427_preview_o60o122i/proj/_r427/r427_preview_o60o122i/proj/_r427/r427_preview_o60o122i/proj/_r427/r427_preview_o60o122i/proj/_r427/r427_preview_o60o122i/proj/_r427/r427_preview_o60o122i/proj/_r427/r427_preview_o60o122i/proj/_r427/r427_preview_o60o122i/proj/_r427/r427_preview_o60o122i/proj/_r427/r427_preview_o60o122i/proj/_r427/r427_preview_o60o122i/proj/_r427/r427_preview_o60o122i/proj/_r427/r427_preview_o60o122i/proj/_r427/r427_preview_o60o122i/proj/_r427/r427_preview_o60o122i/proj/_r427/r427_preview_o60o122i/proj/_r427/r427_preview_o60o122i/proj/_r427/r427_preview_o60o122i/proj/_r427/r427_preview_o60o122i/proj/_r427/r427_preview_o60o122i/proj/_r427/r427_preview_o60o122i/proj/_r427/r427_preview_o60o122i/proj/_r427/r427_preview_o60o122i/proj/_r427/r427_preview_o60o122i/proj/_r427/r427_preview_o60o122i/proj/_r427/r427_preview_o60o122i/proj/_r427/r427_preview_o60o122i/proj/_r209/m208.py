# -*- coding: utf-8 -*-
"""R209-s17 m208（收口定稿）：注册器 0x6bb9a0 的良性解码区 [0x6bb9a0,0x6bd900) 内 CoRegister 站点 78 个
   + 体界局限（0x6bd890 附近线性失步）如实声明 + ret 清单"""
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
S=0x6bb9a0; HIP=0x6bd900
body=list(MD.disasm(RAW[r2o(S):r2o(HIP)],S))
rets=[i.address for i in body if i.mnemonic.startswith('ret')]
print('良性区 0x%08x..0x%08x 解出 %d 条 ; ret=%d %s'%(S,HIP,len(body),len(rets),[hex(x) for x in rets]))
cro=[]
for i in body:
    if i.mnemonic=='call' and i.op_str in ('esi','dword ptr [0x7e15d8]'):
        prev=[j for j in body if i.address-0x20<j.address<i.address and j.mnemonic=='push' and j.op_str.startswith('0x')]
        cro.append((i.address,int(prev[-1].op_str,16) if prev else None,
                    int(prev[-3].op_str,16) if len(prev)>=3 else None))
print('CoRegister 站点=%d'%len(cro))
ck('1 CoRegister 站点 = 78', len(cro)==78, str(len(cro)))
rs=[x for a,x,lr in cro]
ck('2 rclsid 78 个全在 .rdata 且互不相同',
   sorted(set(P.where(x) for x in rs))==['.rdata'] and len(set(rs))==78,
   '%s / %d'%(sorted(set(P.where(x) for x in rs)),len(set(rs))))
lr=[lr for a,x,lr in cro]
print('lpdwRegister 立即数去重=%d 首 3=%s'%(len(set(x for x in lr if x)),[hex(x) for x in lr[:3] if x]))
ck('3 lpdwRegister 恒为同一静态 dword 0xb0bc88', len(set(x for x in lr if x))==1 and lr[0]==0xb0bc88,
   str(sorted(set(x for x in lr if x))))
print('\n=== 78 个 rclsid（前 5 / 后 5）===')
for a,x,lr2 in cro[:5]: print('   %08x rclsid=%08x %s'%(a,x,gd(x)))
print('   ...')
for a,x,lr2 in cro[-5:]: print('   %08x rclsid=%08x %s'%(a,x,gd(x)))
# 体界局限
o=r2o(0x6bd880)
print('\n=== 尾部 0x6bd880..0x6bd8c0 ===')
for i in MD.disasm(RAW[o:o+0x40],0x6bd880):
    print('   %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
# 调用者
callers=[]; a=P.B['.text']['lo']
while a<P.B['.text']['hi_file']:
    e2=min(a+0x10000,P.B['.text']['hi_file']); o1=r2o(a); o2=r2o(e2)
    for i in MD.disasm(RAW[o1:o2 if o2 is not None else len(RAW)],a):
        if i.mnemonic=='call' and i.op_str=='0x6bb9a0': callers.append(i.address)
    a=e2
print('\n调用 0x6bb9a0 的 E8 站点=%d %s'%(len(callers),[hex(x) for x in callers]))
json.dump({'start':hex(S),'hip':hex(HIP),'ins':len(body),'rets':[hex(x) for x in rets],
 'cro':len(cro),'rclsid':[[hex(a),hex(x),hex(l) if l else None] for a,x,l in cro],
 'callers':[hex(x) for x in callers]},open('m208.json','w'),indent=1)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
