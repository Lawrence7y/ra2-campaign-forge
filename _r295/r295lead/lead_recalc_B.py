#!/usr/bin/env python3
"""R295 lead independent recalc: card B core assertions. Read-only TSV/PE."""
import sys, re, hashlib, json, time
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r293')
from lib293 import Corpus, Strings, INSN, EXE
t0=time.time(); c=Corpus(); st=Strings(); d=open(EXE,'rb').read(); checks=[]
def chk(n,ok,det):
    checks.append((n,bool(ok),det)); print(('PASS' if ok else 'FAIL'),n,det)
# 6 vptr stores with actual imm
stores=[(0x5d7d45,0x7eeebc),(0x5d7d6c,0x7eeeb0),(0x5d7d98,0x7eeea4),(0x5d7dc4,0x7eee98),(0x5d7df0,0x7eee8c),(0x5d7e1c,0x7eee80)]
for a,imm in stores:
    ins=c.at(a)
    ok=ins and ins[2]=='mov' and ins[3].endswith(f'0x{imm:x}')
    chk(f'B6_store_{a:x}',ok,str(ins))
    o=st.off(a); raw=d[o:o+8].hex()
    chk(f'B6_pe_{a:x}', raw==ins[1], raw)
# 7 call bytes
for a,bs,tgt in ((0x5d7e13,'e8d8c81d00','0x7b46f0'),(0x5d7e3f,'e8acc81d00','0x7b46f0'),(0x5d7e29,'e802c81d00','0x7b4630'),(0x5d7e36,'e855f7ffff','0x5d7590')):
    ins=c.at(a); chk(f'B7_{a:x}',ins and ins[1]==bs and ins[2]=='call' and ins[3]==tgt,str(ins))
# 8 entry bytes
for a,bs in ((0x7b4630,'53'),(0x7b46f0,'56')):
    ins=c.at(a); chk(f'B8_entry_{a:x}',ins and ins[1]==bs,str(ins))
# 9 store count and push labels in linear window
win=c.dump(0x5d7ce0,0x5d7e49)
nstore=sum(1 for a,mn,op in win if mn=='mov' and op.startswith('dword ptr [esp') and re.search(r'0x7eee[0-9a-f]{2}$',op))
chk('B9_store_count_6',nstore==6,str(nstore))
labels=[(a,op,st.cstr(int(op,16))) for a,mn,op in win if mn=='push' and re.match(r'^0x[0-9a-f]+$',op)]
labels=[(hex(a),op,s) for a,op,s in labels if s]
chk('B9_push_labels_5',len(labels)==5,str(labels))
chk('B9_no_7eeebc_push',all(op!='0x7eeebc' for _,op,_ in labels),str(labels))
# 10 entry/exit
chk('B10_entry',c.at(0x5d7ce0) and c.at(0x5d7ce0)[1]=='83ec1c',str(c.at(0x5d7ce0)))
chk('B10_ret',c.at(0x5d7e49) and c.at(0x5d7e49)[1]=='c3',str(c.at(0x5d7e49)))
chk('B10_5d7cd6_ret',c.at(0x5d7cd6) and c.at(0x5d7cd6)[2]=='ret',str(c.at(0x5d7cd6)))
out={'checks':checks,'pass':sum(1 for _,ok,_ in checks if ok),'fail':sum(1 for _,ok,_ in checks if not ok),
     'exe_sha256':hashlib.sha256(d).hexdigest(),'tsv_sha256':hashlib.sha256(open(INSN,'rb').read()).hexdigest(),
     'elapsed_s':round(time.time()-t0,2)}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r295/r295lead/lead_recalc_B.json','w'),indent=2)
print('RESULT',out['pass'],'PASS',out['fail'],'FAIL','elapsed',out['elapsed_s'])
