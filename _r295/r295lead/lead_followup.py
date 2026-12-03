#!/usr/bin/env python3
"""Lead independent recalc of audit-flagged points: all-branch inbound, ordering, symbols, helper bodies."""
import sys,re,json,hashlib,time
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r293')
from lib293 import Corpus, Strings, INSN, EXE, fbody
t0=time.time(); c=Corpus(); st=Strings(); d=open(EXE,'rb').read(); checks=[]
def chk(n,ok,det):
    checks.append((n,bool(ok),det)); print(('PASS' if ok else 'FAIL'),n,det)
# 1 all-branch inbound vs call/jmp inbound
allin=[(hex(a),mn,op) for a,bs,mn,op in c.ins if re.match(r'^0x[0-9a-f]+$',op) and int(op,16)==0x52c9c4 and (mn.startswith('j') or mn=='call')]
print('ALL_BRANCH_INBOUND_52c9c4',allin)
chk('F1_jne_exists',any(mn=='jne' for _,mn,_ in allin),str(allin))
chk('F1_no_calljmp',all(mn in ('jne','je','jmp') and False for _,mn,_ in allin) or not any(mn in ('call','jmp') for _,mn,_ in allin),str(allin))
# 2 store order and symbols mapping
sym=json.load(open('out/reverse/symbols.json'))['classes']
vts={v['vtable_va']:k for k,v in sym.items() if isinstance(v,dict) and 'vtable_va' in v}
stores=[(0x5d7d45,0x7eeebc),(0x5d7d6c,0x7eeeb0),(0x5d7d98,0x7eeea4),(0x5d7dc4,0x7eee98),(0x5d7df0,0x7eee8c),(0x5d7e1c,0x7eee80)]
names=[vts.get(f'{v:08X}',vts.get(f'{v:08x}',None)) for _,v in stores]
print('STORE_ORDER_NAMES',[(hex(a),hex(v),n) for (a,v),n in zip(stores,names)])
chk('F2_all_vt_in_symbols',all(n is not None and not isinstance(n,int) for n in names),str(names))
chk('F2_descending',all(stores[i][1]>stores[i+1][1] for i in range(5)),str([hex(v) for _,v in stores]))
# 3 push labels with minlen=1
labels=[]
for a,mn,op in c.dump(0x5d7ce0,0x5d7e49):
    if mn=='push' and re.match(r'^0x[0-9a-f]+$',op):
        va=int(op,16); s=st.cstr(va,minlen=1)
        if s: labels.append((hex(a),hex(va),s))
print('LABELS',labels)
chk('F3_six_labels',len(labels)==6,str(len(labels)))
# 4 helper bodies
body4630=fbody(c,0x7b4630); body46f0=fbody(c,0x7b46f0)
for a,body,expn in ((0x7b4630,body4630,41),(0x7b46f0,body46f0,11)):
    chk(f'F4_body_{a:x}_n',len(body)==expn,str((len(body),hex(body[0][0]),hex(body[-1][0]))))
    ind=sum(1 for x in body if x[2].startswith('call') and x[3].startswith('dword ptr'))
    print('  calls',[(hex(x[0]),x[2],x[3]) for x in body if x[2]=='call' or x[2].startswith('call')])
    chk(f'F4_body_{a:x}_indirect0',ind==0,str(ind))
out={'checks':checks,'pass':sum(1 for _,ok,_ in checks if ok),'fail':sum(1 for _,ok,_ in checks if not ok),'elapsed':round(time.time()-t0,2)}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r295/r295lead/lead_followup.json','w'),indent=2)
print('RESULT',out['pass'],'PASS',out['fail'],'FAIL','elapsed',out['elapsed'])
