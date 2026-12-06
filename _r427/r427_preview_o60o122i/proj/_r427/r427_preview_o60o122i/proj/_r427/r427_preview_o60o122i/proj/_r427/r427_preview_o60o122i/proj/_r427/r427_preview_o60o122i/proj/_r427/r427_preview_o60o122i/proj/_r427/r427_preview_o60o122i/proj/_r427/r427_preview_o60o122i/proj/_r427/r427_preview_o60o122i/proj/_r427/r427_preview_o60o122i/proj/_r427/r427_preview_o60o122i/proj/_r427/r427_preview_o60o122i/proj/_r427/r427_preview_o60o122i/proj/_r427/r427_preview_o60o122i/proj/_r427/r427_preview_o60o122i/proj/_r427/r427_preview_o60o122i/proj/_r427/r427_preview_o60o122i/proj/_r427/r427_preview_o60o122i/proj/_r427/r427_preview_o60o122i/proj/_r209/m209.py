# -*- coding: utf-8 -*-
"""R209-s17 m209（收口定稿 v2）：注册器 0x6bb9a0 —— esi 持有 CoRegisterClassObject 的区间内 call esi 站点，
   逐站点回读 rclsid 与 lpdwRegister。区间由 esi 的重载点界定（0x6bc43f 装入，0x6bd7a6 覆写）。"""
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
S,LO,HI=0x6bb9a0,0x6bc43f,0x6bd7a6
body=list(MD.disasm(RAW[r2o(S):r2o(HI)],S))
cro=[i.address for i in body if i.mnemonic=='call' and i.op_str=='esi' and LO<=i.address<HI]
print('esi 持 CoRegister 区间内 call esi 站点=%d 首=%s 末=%s'%(len(cro),hex(cro[0]),hex(cro[-1])))
ck('1 站点数 78', len(cro)==78, str(len(cro)))
ck('2 相邻间距恒 61', sorted(set(cro[i+1]-cro[i] for i in range(len(cro)-1)))==[61],
   str(sorted(set(cro[i+1]-cro[i] for i in range(len(cro)-1)))))
rows=[]
for c in cro:
    prev=[j for j in body if c-0x20<j.address<c and j.mnemonic=='push' and j.op_str.startswith('0x')]
    vals=[int(j.op_str,16) for j in prev]
    rd=[v for v in vals]
    rows.append((c,rd))
print('\n=== 每站点 push 立即数序列（前 5 / 后 3）===')
for c,rd in rows[:5]: print('   %08x  %s'%(c,[hex(x) for x in rd]))
print('   ...')
for c,rd in rows[-3:]: print('   %08x  %s'%(c,[hex(x) for x in rd]))
# rclsid = 最后一个 .rdata 立即数
rs=[];lrs=[]
for c,rd in rows:
    rdv=[v for v in rd if P.where(v)=='.rdata']
    rdl=[v for v in rd if v!=0 and P.where(v)!='.rdata']
    rs.append(rdv[-1] if rdv else None)
    lrs.append(rdl[0] if rdl else None)
ck('3 78 个 rclsid 全在 .rdata 且互不相同',
   all(P.where(x)=='.rdata' for x in rs) and len(set(rs))==78, '%d uniq'%len(set(rs)))
ck('4 lpdwRegister 恒为 0xb0bc88', len(set(x for x in lrs if x))==1 and lrs[0]==0xb0bc88,
   str(sorted(set(x for x in lrs if x))))
print('\n=== 78 个 CLSID（全表）===')
for (c,rd),x in zip(rows,rs):
    print('   %08x rclsid=%08x %s  lpdwRegister=%s'%(c,x,gd(x),hex(lrs[rows.index((c,rd))]) if lrs[rows.index((c,rd))] else None))
json.dump({'sites':[hex(c) for c,_ in rows],'rclsid':[hex(x) for x in rs],
 'lpdwReg':[hex(x) if x else None for x in lrs]},open('m209.json','w'),indent=1)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
