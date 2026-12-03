import hashlib, os, sys, re, json
ROOT='/home/t628/projects/ra2-campaign-forge'
PE=os.path.join(ROOT,'ra2bench/gamemd.exe')
CORPUS=os.path.join(ROOT,'_r281_lead/insn.tsv')
PE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
checks=[]
def ck(name,got,exp):
    ok=(got==exp)
    checks.append((name,ok,got,exp))
    print(('PASS ' if ok else 'FAIL ')+name+' got='+repr(got)+' exp='+repr(exp))
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
ck('PE sha256',sha(PE),PE_SHA)
ck('corpus sha256',sha(CORPUS),COR_SHA)
rows=[]
with open(CORPUS,encoding='utf-8',errors='replace') as f:
    for ln,line in enumerate(f,1):
        p=line.rstrip('\n').split('\t')
        if len(p)!=4: continue
        try: va=int(p[0],16)
        except ValueError: continue
        rows.append((va,ln,p[1],p[2],p[3]))
ck('corpus parsed rows',len(rows),1392706)
idx={va:i for i,(va,*_) in enumerate(rows)}
def rng(a,b): return [r for r in rows if a<=r[0]<=b]
# A2 helper window
w=rng(0x7b4630,0x7b468b)
ck('helper window instruction count',len(w),41)
ck('helper window start',hex(w[0][0]),'0x7b4630')
ck('helper window end',hex(w[-1][0]),'0x7b468b')
ck('helper last bytes',w[-1][2],'c20400')
writes=[(hex(r[0]),r[3],r[4]) for r in w if (r[3]=='mov' and any(x in r[4] for x in ('[ebx],','[eax],'))) or r[3] in ('rep movsd','rep movsb')]
ck('helper writes count',len(writes),5)
print('helper writes',writes)
ck('helper arg source',[r[4] for r in w if r[0]==0x7b4632],['esi, dword ptr [esp + 0xc]'])
# A3 six triples
callers=[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36]
e8=[va for va,ln,b,m,o in rows if m=='call' and o.startswith('0x') and int(o,16)==0x5d7590 and b.startswith('e8')]
ck('E8 calls to 5d7590',[hex(x) for x in e8],[hex(x) for x in callers])
ck('caller stride',[callers[i+1]-callers[i] for i in range(5)],[0x2c]*5)
tri=[]
for c in callers:
    # exact absolute address window: 20 bytes before caller through caller+0x14
    win=[r for r in rows if c-0x30 <= r[0] <= c+0x14]
    c7463=[r for r in win if r[3]=='call' and r[4]=='0x7b4630']
    # lea ecx immediately before 0x7b4630 call
    j=next(k for k,r in enumerate(win) if r[0]==c7463[0][0])
    ecx=[r for r in win[:j] if r[3]=='lea' and r[4].startswith('ecx,')]
    vts=[r for r in win if r[3]=='mov' and 'dword ptr [esp' in r[4] and '0x7ee' in r[4] and r[0]<=c7463[0][0]]
    edx=[r for r in win if r[3]=='lea' and r[4].startswith('edx,') and r[0]<c]
    ecx2=[r for r in win if r[3]=='lea' and r[4].startswith('ecx,') and c7463[0][0]<r[0]<c]
    f0=[r for r in win if r[3]=='call' and r[4]=='0x7b46f0' and r[0]>c]
    def slot(s):
        m=re.search(r'\[esp \+ (?:0x)?([0-9a-f]+)\]',s)
        if not m: raise ValueError('no slot in '+s)
        return int(m.group(1),16)
    print('DBG',hex(c),'win',[(hex(r[0]),r[3],r[4]) for r in win]); t=dict(caller=hex(c),c7463=hex(c7463[0][0]),ecx_arg=slot(ecx[-1][4]),vtslot=slot(vts[0][4]),vt=int(re.search(r', (0x[0-9a-f]+)$',vts[0][4]).group(1),16),edx=slot(edx[-1][4]),ecx_reg=slot(ecx2[-1][4]),c746f0=hex(f0[0][0]))
    tri.append(t)
    print('TRIPLE',json.dumps(t))
ck('ecx_arg slots',[t['ecx_arg'] for t in tri],[0xc,8,8,8,8,8])
ck('vtslot slots',[t['vtslot'] for t in tri],[0x10,0x10,0x14,0x18,0x1c,0x20])
ck('edx slots',[t['edx'] for t in tri],[0xc,0x10,0x14,0x18,0x1c,0x20])
ck('vtslot == ecx_arg T2..T6',[t['vtslot']==t['ecx_arg'] for t in tri[1:]],[False]*5)
ck('edx == vtslot T2..T6',[t['edx']==t['vtslot'] for t in tri[1:]],[True]*5)
ck('T1 edx != vtslot',tri[0]['edx']!=tri[0]['vtslot'],True)
ck('vt sequence',[t['vt'] for t in tri],[0x7eeebc,0x7eeeb0,0x7eeea4,0x7eee98,0x7eee8c,0x7eee80])
ck('ecx_reg == 8',[t['ecx_reg'] for t in tri],[8]*6)
ck('c746f0=caller+9',[int(t['c746f0'],16)-int(t['caller'],16) for t in tri],[9]*6)
# negative controls
ck('fabricated caller lines',sum(1 for r in rows if r[0]==0x12345670),0)
ck('fabricated vtable stores',sum(1 for r in rows if r[3]=='mov' and '0x7eeec0' in r[4]),0)
ck('fabricated helper call',sum(1 for r in rows if r[3]=='call' and r[4]=='0x7b4632'),0)
print('TOTAL',len(checks),'PASS',sum(1 for _,ok,_,_ in checks if ok))
assert all(ok for _,ok,_,_ in checks),'lead recompute failed'
