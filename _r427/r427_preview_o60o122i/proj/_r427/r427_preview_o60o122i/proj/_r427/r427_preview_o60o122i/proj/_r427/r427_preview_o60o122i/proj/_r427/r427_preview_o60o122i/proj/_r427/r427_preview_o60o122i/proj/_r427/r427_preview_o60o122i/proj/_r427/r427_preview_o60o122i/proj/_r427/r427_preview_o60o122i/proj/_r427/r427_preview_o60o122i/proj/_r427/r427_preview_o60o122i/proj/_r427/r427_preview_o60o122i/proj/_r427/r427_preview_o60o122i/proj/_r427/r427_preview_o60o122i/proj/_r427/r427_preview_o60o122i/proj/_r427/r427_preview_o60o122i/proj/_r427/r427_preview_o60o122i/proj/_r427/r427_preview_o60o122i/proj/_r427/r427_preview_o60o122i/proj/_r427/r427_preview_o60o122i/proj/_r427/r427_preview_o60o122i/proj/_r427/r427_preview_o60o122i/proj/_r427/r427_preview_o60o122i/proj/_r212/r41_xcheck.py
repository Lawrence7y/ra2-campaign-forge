# -*- coding: utf-8 -*-
"""R212 §2.12 规则 D：把跨家族审计 #681 的 14 条结论逐条复算（自写独立实现）"""
import sys,struct,json
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def d32(v): return struct.unpack_from('<I',R,X.r2o(v))[0]
def walk(start,limit=80000):
    todo=[start]; vis={}
    while todo and len(vis)<limit:
        a=todo.pop()
        if a in vis or not(lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+4096],a):
            if i.address in vis: break
            vis[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
    return vis
def info(va):
    v=walk(va); ks=sorted(v)
    return len(v),ks[-1]+v[ks[-1]].size-va,sum(1 for a in ks if v[a].mnemonic.startswith('ret')),sum(v[a].size for a in v)
A=json.load(open('_r212/audit_deepseek_r212.json'))
items={i['id']:i for i in A['items']}
chk=[]
def C(i,cond,note): chk.append((i,cond,note))
C('C1',[d32(0x87c958+0x30*k) for k in range(5)]==[0x3a4,0x3a8,0x3b5,0x3b6,0x551] and 0x87c958+5*0x30==0x87ca48,'cp 五值 + 上界')
C('C2',R[X.r2o(0x87c950):X.r2o(0x87c954)]==b'\x01\x02\x04\x08' and d32(0x87c954)==0,'flags')
n,sz,rt,sb=info(0x7d3482)
C('C3',(n,sz,rt)==(143,429,1),'%d/%d/%d'%(n,sz,rt))
v=walk(0x7d3482)
C('C4',sum(1 for x in v.values() if x.mnemonic=='movsd')==3,'movsd=3')
C('C5',info(0x7d3679)[:3]==(19,51,5) and d32(0)==0 if False else info(0x7d3679)[:3]==(19,51,5),'51/19/5')
CH=64*1024; tot=0; pseu=0
for a in range(lo,hi,CH):
    b=min(a+CH,hi); o=X.r2o(a)
    for off,size,mn,op in X.md_l.disasm_lite(R[o:o+(b-a)],a):
        tot+=1
        if mn=='.byte': pseu+=1
C('C6',(tot,pseu)==(1394300,139),'%d/%d'%(tot,pseu))
CODES=[d32(0x87cba8+8*k) for k in range(18)]
C('C7',CODES==[2,8,9,10,16,17,18,19,24,25,26,27,28,120,121,122,252,255] and 0x87cc38-0x87cba8==144,'18 项')
C('C8',info(0x7d5f31)[:3]==(100,339,1),str(info(0x7d5f31)[:3]))
C('C9',info(0x7cd917)[:3]==(10,37,1) and d32(0x87c2a0)==0x7cbded,'37/10/1')
p9=[s for s in json.load(open('_r212/r4_calls.json'))['calls'].get('0x7cd917',[]) if R[X.r2o(s-2):X.r2o(s)]==b'\x6a\x09']
C('C10',p9==[0x7d5b0e,0x7d5b3d,0x7dabe8],str([hex(x) for x in p9]))
x1=[d32(v) for v in range(0x812000,0x815da4,4)]; x2=[d32(v) for v in range(0x815da8,0x815dbc,4)]
C('C11',len(x1)==3945 and x1.count(0)==1 and x2==[0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac],'%d/%d'%(len(x1),x1.count(0)))
vw=walk(0x6bb9a0); kw=sorted(vw)
C('C12',(len(vw),sum(vw[a].size for a in kw),kw[-1]+vw[kw[-1]].size)==(3773,13069,0x7b8724) and 0x6be0cb in vw,'3773/13069/0x7b8724')
C('C13',R.find(struct.pack('<I',0x6be0cb))<0 and R[X.r2o(0x6be0c6):X.r2o(0x6be0cb)].hex()=='e8758cd4ff','零引用 + 前驱 call')
C('C14',X.cstr_at(0x7f9b94,50).startswith('R6009') and 'environment' in X.cstr_at(0x7f9b94,50),'R6009')
ok=0
for i,cond,note in chk:
    s=items.get(i,{}).get('true')
    agree=(s is True)==bool(cond)
    ok+= agree and cond
    print('%s auditor=%s mine=%s %s %s'%(i,s,bool(cond),'AGREE' if agree else 'DISAGREE',note))
print('复算一致 %d/%d'%(ok,len(chk)))
json.dump([{'id':i,'auditor':items.get(i,{}).get('true'),'mine':bool(c),'agree':((items.get(i,{}).get('true') is True)==bool(c))} for i,c,nt in chk],open('_r212/r41_xcheck.json','w'),indent=1)
