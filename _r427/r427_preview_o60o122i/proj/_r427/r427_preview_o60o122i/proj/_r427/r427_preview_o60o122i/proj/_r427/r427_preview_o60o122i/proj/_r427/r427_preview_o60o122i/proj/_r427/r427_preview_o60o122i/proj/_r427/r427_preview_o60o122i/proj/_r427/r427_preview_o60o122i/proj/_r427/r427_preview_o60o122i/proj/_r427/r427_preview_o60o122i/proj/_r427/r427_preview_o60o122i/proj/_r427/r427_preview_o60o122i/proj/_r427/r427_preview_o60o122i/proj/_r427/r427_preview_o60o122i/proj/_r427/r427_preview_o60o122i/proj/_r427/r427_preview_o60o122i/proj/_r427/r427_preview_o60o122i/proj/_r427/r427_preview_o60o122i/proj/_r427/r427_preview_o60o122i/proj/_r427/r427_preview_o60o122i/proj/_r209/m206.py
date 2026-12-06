# -*- coding: utf-8 -*-
"""R209-s17 m206（定稿）：77 段注册模板逐段绑定 —— E8 站点 -> 目标构造桩 -> 其后 push CLSID -> call esi(CoRegisterClassObject)"""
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
tb=RAW[r2o(TLO):r2o(THI)]
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
famd={va:vt for va,vt in fam}
body=list(MD.disasm(RAW[r2o(0x6bb9a0):r2o(0x6bb9a0)+0x2400],0x6bb9a0))
# E8 站点
sites=[i for i in body if i.mnemonic=='call' and i.op_str.startswith('0x') and int(i.op_str,16) in famd]
ck('1 注册函数 0x6bb9a0 体内命中 77 个族构造桩', len(sites)==77, str(len(sites)))
sp=sorted(set(sites[i+1].address-sites[i].address for i in range(len(sites)-1)))
ck('2 相邻站点间距恒 61 (0x3d)', sp==[61], str(sp))
rows=[]
for s in sites:
    tgt=int(s.op_str,16); vt=famd[tgt]
    col=dw(vt+0x14); td=dw(col+0xc); nm=P.cstr(td+8,300).decode('latin1')
    # 其后 0x20 B 内：push imm32 且段为 .rdata 的最后一条（rclsid），以及 call esi
    win=[i for i in body if s.address<i.address<=s.address+0x24]
    cs=[i for i in win if i.mnemonic=='call' and i.op_str=='esi']
    ps=[i for i in win if i.mnemonic=='push' and i.op_str.startswith('0x')]
    clsid=int(ps[-1].op_str,16) if ps else None
    rows.append((s.address,tgt,nm,clsid,cs[0].address if cs else None))
ok=[r for r in rows if r[3] and r[4]]
ck('3 全部 77 段均绑定 rclsid 与 call esi', len(ok)==77, str(len(ok)))
wheres=sorted(set(P.where(r[3]) for r in ok))
ck('4 rclsid 全在 .rdata', wheres==['.rdata'], str(wheres))
cl=[r[3] for r in ok]
ck('5 77 个 rclsid 互不相同', len(set(cl))==77, str(len(set(cl))))
print('\n=== 77 段绑定表（工厂类 -> CLSID）===')
for a,t,nm,c,cs in rows:
    print('  call@%08x -> ctor %08x  %-46s rclsid=%08x %s  call_esi@%08x'%(a,t,nm,c,gd(c),cs))
print('\nrclsid 段=%s 去重=%d'%(wheres,len(set(cl))))
print('相邻 rclsid 差值集合=%s'%sorted(set(cl[i+1]-cl[i] for i in range(len(cl)-1)))[:12])
json.dump([[hex(a),hex(t),n,hex(c),hex(cs)] for a,t,n,c,cs in rows],open('m206_rows.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
