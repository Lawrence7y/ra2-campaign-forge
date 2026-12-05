from pathlib import Path
import hashlib
root=Path('/home/t628/projects/ra2-campaign-forge')
corpus=root/'_r281_lead/insn.tsv'
pe=root/'ra2bench/gamemd.exe'
a=root/'_r352/cardA/result.txt'
b=root/'_r352/cardB/result.txt'
out=[]
def h(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def chk(name,cond,detail=''):
    out.append(('PASS' if cond else 'FAIL')+'\t'+name+('\t'+detail if detail else ''))
chk('TSV_SHA',h(corpus)=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',h(corpus))
chk('PE_SHA',h(pe)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',h(pe))
for p in (a,b):
    raw=p.read_bytes(); chk(p.name+'_LF_ONLY',b'\r' not in raw and b'`' not in raw, f'bytes={len(raw)} cr={raw.count(bytes([13]))} bt={raw.count(bytes([96]))}')
# One bounded streaming pass indexing only explicit assertion addresses.
assertions=[
 ('A_entry_0x7cf7e8',0x7cf7e8,'55','push'),
 ('A_ret_0x7cfb12',0x7cfb12,'c3','ret'),
 ('A_call_0x7cfad6',0x7cfad6,'e8','call'),
 ('A_iat_heapfree_0x7cfaac',0x7cfaac,'ff15','call'),
 ('A_iat_vfree_0x7cfa3f',0x7cfa3f,'ffd7','call'),
 ('A_iat_vfree_0x7cfa9a',0x7cfa9a,'ffd7','call'),
 ('A_store_0x7cfae1',0x7cfae1,'ff0d','dec'),
 ('A_store_0x7cfaf8',0x7cfaf8,'89','mov'),
 ('A_store_0x7cfb03',0x7cfb03,'a3','mov'),
 ('A_store_0x7cfb08',0x7cfb08,'89','mov'),
 ('B_lookup_0x7cf7bd',0x7cf7bd,'a1','mov'),
 ('B_lookup_ret_0x7cf7e7',0x7cf7e7,'c3','ret'),
 ('B_call_0x7c93f9',0x7c93f9,'e8','call'),
 ('B_call_0x7d0f88',0x7d0f88,'e8','call'),
 ('B_call_0x7d108a',0x7d108a,'e8','call'),
 ('B_g1_and_0x7cf7a3',0x7cf7a3,'8325','and'),
 ('B_g1_dec_0x7cfae1',0x7cfae1,'ff0d','dec'),
 ('B_g1_inc_0x7cfebc',0x7cfebc,'ff05','inc'),
 ('B_g1_dec_0x7d0381',0x7d0381,'ff0d','dec'),
 ('B_g2_mov_0x7cf794',0x7cf794,'a3','mov'),
 ('B_g2_mov_0x7cfe55',0x7cfe55,'a3','mov'),
]
wanted={a for _,a,_,_ in assertions}
idx={}; total=0; parse_fail=0
with corpus.open('r',encoding='utf-8',errors='strict') as f:
    for line in f:
        total+=1
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: parse_fail+=1; continue
        try: addr=int(parts[0],16)
        except: parse_fail+=1; continue
        if addr in wanted: idx[addr]=parts
chk('TSV_ROWS',total==1392706,str(total))
chk('TSV_PARSE',parse_fail==0,str(parse_fail))
for name,addr,pref,mnem in assertions:
    r=idx.get(addr)
    chk(name,bool(r) and r[1].startswith(pref) and r[2]==mnem, ('\t'.join(r) if r else 'MISSING'))
ara=a.read_text().splitlines(); bra=b.read_text().splitlines()
chk('A_VERDICT_H2',any('VERDICT' in ln and 'H2' in ln for ln in ara))
chk('B_verdict_H2_in_summary','H2' in (root/'_r352/cardB/SUMMARY_B.md').read_text())
chk('A_controls',any('POSCTRL' in ln and 'PASS' in ln for ln in ara),'presence only')
chk('B_controls',any('CONTROL' in ln and 'PASS' in ln for ln in bra),'presence only')
p=root/'_r352/lead/lead_recompute.txt'
p.write_text('\n'.join(out)+'\n')
print('\n'.join(out))
print('TOTAL',len(out),'PASS',sum(x.startswith('PASS') for x in out),'FAIL',sum(x.startswith('FAIL') for x in out))
