# -*- coding: utf-8 -*-
"""R209 m44: 0xa8b230 单例身份取证 + +0x1180/+0x11e4 站点普查"""
import sys,re,json,hashlib,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
print('sha256=%s'%hashlib.sha256(P.RAW).hexdigest())
# RTTI 名字全表
names={}
for s in P.SECS:
    if s['name'] not in ('.rdata','.data'): continue
    raw=P.RAW[s['rawptr']:s['rawptr']+s['rawsize']]; i=0
    while True:
        j=raw.find(b'.?A',i)
        if j<0: break
        e=raw.find(b'\0',j,min(len(raw),j+200))
        if e<0: i=j+2; continue
        t=raw[j:e]
        if t.endswith(b'@@') and len(t)>10:
            names[s['lo']+j-8]=t.decode('latin1'); i=e+1
        else: i=j+2
scn=[(a,n) for a,n in names.items() if 'Scenario' in n]
print('Scenario RTTI names=%d %s'%(len(scn),[(hex(a),n) for a,n in scn][:10]))
# 全量重同步解码
ins={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); ins[a]=(sz,mn,op)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
ks=sorted(ins)
print('ins=%d rst=%d'%(len(ks),rst))
def encl(addr):
    i=bisect.bisect_right(ks,addr)-1
    j=i
    while j>0:
        sz,mn,op=ins[ks[j]]
        if mn.startswith('ret') or mn=='int3': break
        j-=1
    # skip nop padding
    while j+1<len(ks) and ks[j+1]<=addr and ins[ks[j+1]][1]=='nop': j+=1
    return ks[j+1]
TGT={0xa8b230:'scn_ptr',0x11e4:'off_11e4'}
# 找 [0xa8b230] 及其位移用法
offhits={}
st2=[]
for a in ks:
    sz,mn,op=ins[a]
    if '0xa8b230' in op: st2.append((a,mn,op))
    m=re.match(r'^(?:mov|cmp|add|lea|test)\s+\w+, dword ptr \[(e[a-d]x|esi|edi|ebp) \+ (0x1[0-9a-f]{3})\]$',op)
print('== [0xa8b230] 站点 %d =='%len(st2))
for a,mn,op in st2[:8]: print('   0x%x %-8s %s'%(a,mn,op))
