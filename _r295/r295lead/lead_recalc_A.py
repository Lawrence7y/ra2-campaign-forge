#!/usr/bin/env python3
"""R295 lead independent recalc: card A assertions. Read-only over TSV/PE."""
import sys, re, hashlib, json, pefile, time
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r293')
from lib293 import Corpus, Strings, INSN, EXE
t0=time.time(); c=Corpus(); st=Strings()
res={}; checks=[]
def chk(name,ok,detail):
    checks.append((name,bool(ok),detail)); print(('PASS' if ok else 'FAIL'),name,detail)
# 1 call bytes + PE
ins=c.at(0x52caf6)
chk('A1_TSV', ins and ins[1]=='e8e5b10a00' and ins[2]=='call' and ins[3]=='0x5d7ce0', str(ins))
o=st.off(0x52caf6); d=open(EXE,'rb').read()
chk('A1_PE', d[o:o+5].hex()=='e8e5b10a00', d[o:o+5].hex())
# 2 callers
for a,exp in ((0x52c9c4,0),(0x52caf6,0),(0x5d7ce0,1)):
    cl=c.callers(a)
    chk(f'A2_callers_{a:x}', len(cl)==exp, f'n={len(cl)} src={[hex(x) for x in cl][:10]}')
chk('A2_unique_5d7ce0', c.callers(0x5d7ce0)==[0x52caf6], str([hex(x) for x in c.callers(0x5d7ce0)]))
# 3 strings
for va,txt in ((0x825cf0,'Game Init Completed.\n'),(0x825d08,'Init Commands\n')):
    got=st.cstr(va)
    chk(f'A3_str_{va:x}', got==txt, repr(got))
for a,va,bs in ((0x52cad7,0x825d08,'68085d8200'),(0x52cae9,0x825cf0,'68f05c8200')):
    ins=c.at(a)
    chk(f'A3_push_{a:x}', ins and ins[1]==bs and ins[2]=='push' and ins[3]==f'0x{va:x}', str(ins))
# 4 loop + calls
loop=[(a,mn,op) for a,bs,mn,op in c.ins if 0x52ca94<=a<=0x52cac1]
chk('A4_loop_add70', any(mn=='add' and op=='ecx, 0x70' for a,mn,op in loop), str(loop[-4:]))
calls4068=[hex(a) for a,bs,mn,op in c.ins if 0x52c9c4<=a<=0x52cb4c and mn=='call' and op=='0x4068e0']
chk('A4_call4068e0_2', len(calls4068)==2, str(calls4068))
# 5 final ret
chk('A5_ret', c.at(0x52cb4c) and c.at(0x52cb4c)[1]=='c3', str(c.at(0x52cb4c)))
# hashes + provenance
res['exe_sha256']=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
res['tsv_sha256']=hashlib.sha256(open(INSN,'rb').read()).hexdigest()
res['insn_lines']=c.N
res['checks']=checks
res['pass']=sum(1 for _,ok,_ in checks if ok); res['fail']=sum(1 for _,ok,_ in checks if not ok)
res['elapsed_s']=round(time.time()-t0,2)
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r295/r295lead/lead_recalc_A.json','w'),indent=2)
print('RESULT',res['pass'],'PASS',res['fail'],'FAIL','elapsed',res['elapsed_s'])
print('SHA_EXE',res['exe_sha256'][:16],'SHA_TSV',res['tsv_sha256'][:16])
