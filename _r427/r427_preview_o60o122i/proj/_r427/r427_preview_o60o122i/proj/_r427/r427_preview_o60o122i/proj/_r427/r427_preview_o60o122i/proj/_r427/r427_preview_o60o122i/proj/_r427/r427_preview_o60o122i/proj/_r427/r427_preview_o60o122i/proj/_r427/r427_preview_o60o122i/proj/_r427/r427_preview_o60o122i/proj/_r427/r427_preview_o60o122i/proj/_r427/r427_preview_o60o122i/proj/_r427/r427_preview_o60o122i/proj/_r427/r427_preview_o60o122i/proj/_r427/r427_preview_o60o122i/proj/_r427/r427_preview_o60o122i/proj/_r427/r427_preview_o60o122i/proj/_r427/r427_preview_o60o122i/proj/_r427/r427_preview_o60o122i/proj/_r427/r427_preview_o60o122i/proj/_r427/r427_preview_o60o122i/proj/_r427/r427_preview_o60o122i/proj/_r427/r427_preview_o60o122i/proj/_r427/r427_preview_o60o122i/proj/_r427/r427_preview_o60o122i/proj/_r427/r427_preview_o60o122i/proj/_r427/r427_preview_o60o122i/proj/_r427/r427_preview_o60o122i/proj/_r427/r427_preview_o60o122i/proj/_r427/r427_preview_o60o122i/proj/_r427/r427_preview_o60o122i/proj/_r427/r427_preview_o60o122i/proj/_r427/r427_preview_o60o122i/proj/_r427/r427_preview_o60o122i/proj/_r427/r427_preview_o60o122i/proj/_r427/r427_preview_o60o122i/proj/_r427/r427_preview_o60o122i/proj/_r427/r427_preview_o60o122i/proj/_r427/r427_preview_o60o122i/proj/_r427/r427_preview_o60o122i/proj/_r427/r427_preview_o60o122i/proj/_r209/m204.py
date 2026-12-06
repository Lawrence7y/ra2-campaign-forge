# -*- coding: utf-8 -*-
"""R209-s17 m204（定稿）：77 段注册模板的 CLSID 常量族 + pUnk 来源 + 全局容器 0xb0bc88"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
def gd(va):
    o=r2o(va); d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
# 族
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
body=list(MD.disasm(RAW[r2o(0x6bb9a0):r2o(0x6bb9a0)+0x2400],0x6bb9a0))
# 每个 CoRegisterClassObject 间接调用 = call esi/ebp 前 6 条内有 mov reg,[0x7e15d8]
reg=[]
for i in body:
    pass
# 用 push imm32 序列定位：rclsid = push 后紧跟 call esi 的前 5 条
seqs=[]
for k,i in enumerate(body):
    if i.mnemonic=='call' and i.op_str in ('esi','dword ptr [0x7e15d8]'):
        win=body[max(0,k-6):k]
        ps=[(w.address,int(w.op_str,16)) for w in win if w.mnemonic=='push' and w.op_str.startswith('0x')]
        if len(ps)>=1: seqs.append((i.address,ps))
print('CoRegisterClassObject 站点（call esi 形态）=%d'%len(seqs))
cl=[p[-1][1] for a,p in seqs]
print('rclsid 常量首 5: %s'%[hex(x) for x in cl[:5]])
print('rclsid 间距:',sorted(set(cl[i+1]-cl[i] for i in range(len(cl)-1))))
print('rclsid 段:',sorted(set(P.where(x) for x in cl)))
print('rclsid 去重=%d'%len(set(cl)))
print('\n=== 前 6 个 CLSID ===')
for x in cl[:6]: print('   %08x %s'%(x,gd(x)))
print('\n=== 末 3 个 CLSID ===')
for x in cl[-3:]: print('   %08x %s'%(x,gd(x)))
# 全部 GUID 去重
print('\n全部 %d 个 rclsid 的 GUID（唯一 %d）:'%(len(cl),len(set(cl))))
for x in cl: print('   %08x %s'%(x,gd(x)))
# pUnk 来源：第二段起是 new 出来的工厂
print('\n=== 每段 pUnk 与 lpdwRegister 立即数 ===')
for a,ps in seqs[:4]:
    print('   call@%08x push序列=%s'%(a,[(hex(x),hex(v)) for x,v in ps]))
print('\n=== 0xa8e8c8 / 0xb0bc88 上下文 ===')
for g in (0xa8e8c8,0xb0bc88):
    print('   %08x 段=%s 前 16B=%s'%(g,P.where(g),RAW[r2o(g):r2o(g)+16].hex() if P.where(g) in ('.data','.rdata') else '-'))
refs=collections.Counter()
for g in (0xa8e8c8,0xb0bc88):
    for s in P.SECS:
        blk=RAW[s['rawptr']:s['rawptr']+s['rawsize']]
        q=struct.pack('<I',g); i=0; c=0
        while True:
            j2=blk.find(q,i)
            if j2<0: break
            c+=1; i=j2+1
        refs[(hex(g),s['name'])]=c
print('   dword 引用:',dict(refs))
json.dump({'reg_sites':len(seqs),'clsid':[hex(x) for x in cl],
 'clsid_uniq':len(set(cl)),'spacing':sorted(set(cl[i+1]-cl[i] for i in range(len(cl)-1)))},
 open('m204.json','w'),indent=1)
