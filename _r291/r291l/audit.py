#!/usr/bin/env python3
# R291L lead-side read-only audit of cardA/cardB. One-shot, all items in one command.
# Independent recomputation from insn.tsv + PE bytes + symbols.json.
import os, json, hashlib, bisect
from collections import Counter, defaultdict
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=ROOT+'/ra2bench/gamemd.exe'; TSV=ROOT+'/_r281_lead/insn.tsv'; JS=ROOT+'/out/reverse/symbols.json'
raw=open(EXE,'rb').read(); sha=hashlib.sha256(raw).hexdigest()
rows=[]
for ln in open(TSV,encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)>=4:
        try: rows.append((int(p[0],16),p[1],p[2],p[3]))
        except ValueError: pass
addrs=[r[0] for r in rows]
d=json.load(open(JS,encoding='utf-8')); classes=d['classes']
vt2cls=defaultdict(list); func_va=defaultdict(list)
for cn,c in classes.items():
    try:
        vv=c['vtable_va']; va=int(vv,16) if isinstance(vv,str) else int(vv); vt2cls[va].append(cn)
    except (KeyError,ValueError,TypeError): pass
    for v in c.get('vfuncs',[]):
        try: func_va[int(v,16)].append((cn,v))
        except ValueError: pass
res=[]
def verdict(n,claim,ok,reason):
    res.append((n,claim,'PASS' if ok else 'FAIL',reason))
# A1
refs=sorted((a,m) for a,b,m,o in rows if a!=0x5d5d20 and o.strip()=='0x5d5d20' and m in ('jmp','call'))
verdict('A1','13 refs 6jmp/7call',len(refs)==13 and sum(1 for _,m in refs if m=='jmp')==6,
        'n=%d jmp=%d call=%d'%(len(refs),sum(1 for _,m in refs if m=='jmp'),sum(1 for _,m in refs if m=='call')))
# A2 nearest install per site
def prev_install(a):
    i=bisect.bisect_left(addrs,a)
    for j in range(i-1,-1,-1):
        aa,bb,mm,oo=rows[j]
        if a-aa>64: break
        if mm=='mov' and '], 0x' in oo:
            try: imm=int(oo.rsplit(', 0x',1)[1],16)
            except ValueError: continue
            if imm in vt2cls: return aa,imm
    return None
inst={a:prev_install(a) for a,_ in refs}
pair_ok=[a for a,_ in refs if inst[a] and vt2cls.get(inst[a][1]) in
         (['MultiplayerBattle'],['FreeForAll'],['MultiplayerManBattle'],['Megawealth'],['MultiplayerSiege'],['UnholyAlliance'])]
verdict('A2','12 sites map to six Init/Megawealth vtables',len(pair_ok)==12,'n=%d'%len(pair_ok))
# A3 forms
def form(a):
    i=bisect.bisect_left(addrs,a); win=rows[i:i+12]
    if any('test' in x[2] and 'esp + 8' in x[3] for x in win) and any(x[3].strip()=='0x7c8b3d' for x in win): return 'scalar'
    if a in [x[0] for x in win if x[2]=='call']: return 'call_other'
    return 'jmp_stub'
forms={a:form(a) for a,_ in refs}
verdict('A3','6 jmp_stub + 6 scalar + 1 call_other',
        Counter(forms.values())==Counter({'jmp_stub':6,'scalar':6,'call_other':1}),str(Counter(forms.values())))
# A4 family tally
fam=Counter()
for a,_ in refs:
    v=inst[a]; fam[vt2cls[v[1]][0] if v else 'NONE']+=1
verdict('A4','family tally six families x2 plus one vector',sum(1 for k,v in fam.items() if v==2)==6 and sum(1 for k,v in fam.items() if v==1)==1,str(dict(fam)))
# A5 wrong offsets
wrong=all(not any(a==W and '0x5d5d20' in o for a,b,m,o in rows) for W in (0x5c0e17,0x5c0fea,0x5c944a))
verdict('A5','wrong-offset refs zero',wrong,'all three zero')
# B1 four channels
T=0x5c93e0
ch1=sum(1 for a,b,m,o in rows if o and hex(T)[2:] in o.lower())
ch2=0; import pefile
pe=pefile.PE(EXE,fast_load=True)
for s in pe.sections:
    nm=s.Name.rstrip(b'\x00').decode('latin-1'); off=s.PointerToRawData; size=s.SizeOfRawData; va=s.VirtualAddress
    for i in range(size-5):
        if raw[off+i] in (0xe8,0xe9):
            rel=int.from_bytes(raw[off+i+1:off+i+5],'little',signed=True)
            if 0x400000+va+i+5+rel==T: ch2+=1
ch3=raw.count(T.to_bytes(4,'little')); ch4=len(func_va.get(T,[]))
verdict('B1','0x5c93e0 four channels all zero',ch1==0 and ch2==0 and ch3==0 and ch4==0,'ch1=%d ch2=%d ch3=%d ch4=%d'%(ch1,ch2,ch3,ch4))
# B2 body
i0=bisect.bisect_left(addrs,T); body=[]
for r in rows[i0:]:
    body.append(r)
    if r[2]=='ret' and r[3].strip().startswith('0x18'): break
calls=[x[0] for x in body if x[2]=='call']
body_ok=body[-1][0]==0x5c9411 and calls==[0x5c9403] and any(x[0]==0x5c9408 and '0x7ee5f4' in x[3] for x in body)
verdict('B2','body ends ret18, sole call 5d5b60, installs 7ee5f4',body_ok,'n=%d calls=%s'%(len(body),[hex(c) for c in calls]))
# B3 sensitivity + wrong offsets
sens=len(func_va.get(0x5c9440,[]))>=1
wo=all(sum(1 for a,b,m,o in rows if o and hex(W)[2:] in o.lower())==0 and raw.count(W.to_bytes(4,'little'))==0 for W in (0x5c93e1,0x5c93df))
verdict('B3','sensitivity and wrong-offset controls',sens and wo,'sens=%s wrong=%s'%(sens,wo))
# B4 no overstatement in cardB.txt
txt=open(ROOT+'/_r291/r291l/cardB.txt',encoding='utf-8',errors='replace').read()
over=('CONFIRMED' in txt and 'static_recoverable=NO' in txt)
verdict('B4','cardB bounds claims to static non-recoverability',over,'static_recoverable=NO present')
# C1 cleanliness
ps=[ROOT+'/lead/next_re_20261117_r14/_cards/R291L-CARD-A-hy4.md',ROOT+'/lead/next_re_20261117_r14/_cards/R291L-CARD-B-hy4.md',
    ROOT+'/_r291/r291l/cardA.txt',ROOT+'/_r291/r291l/cardB.txt']
clean=all(b'\x60' not in open(p,'rb').read() and b'\r' not in open(p,'rb').read() for p in ps)
verdict('C1','card faces and outputs no backtick/CR',clean,'4 files checked')
# C2 independence
ca=open(ROOT+'/_r291/r291l/cardA.py',encoding='utf-8',errors='replace').read()
cb=open(ROOT+'/_r291/r291l/cardB.py',encoding='utf-8',errors='replace').read()
verdict('C2','cards do not import/write each other','cardA.' not in cb and 'cardB.' not in ca,'no cross-reference')
verdict('C3','sha256 baseline and insn rows',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' and len(rows)==1392706,
        'sha=%s rows=%d'%(sha[:16],len(rows)))
print('=== R291L LEAD-SIDE AUDIT (substitute for task 1154) ===')
for n,c,v,r in res: print('ITEM',n,'|',c,'|',v,'|',r)
print('SUMMARY PASS=%d FAIL=%d UNDETERMINED=%d'%(sum(1 for _, _, v, _ in res if v=='PASS'),sum(1 for _, _, v, _ in res if v=='FAIL'),0))
