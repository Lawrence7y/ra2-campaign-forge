#!/usr/bin/env python3
"""R323X lead rule-D independent recomputation. No executor/auditor code imported."""
import hashlib, json
from pathlib import Path
BASE=Path('/home/t628/projects/ra2-campaign-forge')
TSV=BASE/'_r281_lead/insn.tsv'
PE=BASE/'ra2bench/gamemd.exe'
OUT=BASE/'_r323/lead/ruleD_recompute_x.json'
PEERS=[0x665FE8,0x66607D]; FAKE_PEERS=[0x665FE9,0x66607E]
CTORS=[0x477BE0,0x477DB0]; FAKE_CTORS=[0x477BE1,0x477DB1]
IMM=0x7E4DD8; FAKE_IMM=0x7E4DD9
BODY_LO,BODY_HI=0x665647,0x667A26
checks=[]
def ck(name,got,exp): checks.append({'name':name,'got':got,'expected':exp,'pass':got==exp})
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as fh:
        for b in iter(lambda: fh.read(1<<20),b''): h.update(b)
    return h.hexdigest()
def le32(pe_bytes, va, image_base=0x400000):
    # map VA to file offset via PE headers using pefile if available
    return None
tsv_sha=sha(TSV); pe_sha=sha(PE)
ck('tsv_sha256',tsv_sha,'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('pe_sha256',pe_sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
rows=[]
with TSV.open() as fh:
    for line in fh:
        f=line.rstrip('\n').split('\t')
        if len(f)!=4: continue
        try: a=int(f[0],16)
        except ValueError: continue
        rows.append({'addr':a,'bytes':f[1],'mnem':f[2],'ops':f[3]})
ck('tsv_row_count',len(rows),1392706)
d={r['addr']:r for r in rows}
# key sites present and exact bytes
expect_sites={
 0x665FE8:None,0x66607D:None,
 0x66713A:('e8710ce1ff','call','0x477db0'),
 0x66713F:('c786c8130000d84d7e00','mov','dword ptr [esi + 0x13c8], 0x7e4dd8'),
 0x66715D:('e84e0ce1ff','call','0x477db0'),
 0x667162:('c786f0130000d84d7e00','mov','dword ptr [esi + 0x13f0], 0x7e4dd8'),
 0x665FF9:('c786cc060000d84d7e00','mov','dword ptr [esi + 0x6cc], 0x7e4dd8'),
 0x66608E:('c78634070000d84d7e00','mov','dword ptr [esi + 0x734], 0x7e4dd8'),
}
for a,exp in expect_sites.items():
    if exp is None:
        ck('site_%x_present'%a, a in d, True)
    else:
        r=d.get(a)
        ck('site_%x_bytes_mnem_ops'%a,(r['bytes'],r['mnem'],r['ops']) if r else None,exp)
# fake sites absent
for a in [0x665FE9,0x66607E,0x66713B]:
    ck('fake_%x_absent'%a, a in d, False)
# 55 immediate 0x7e4dd8 stores in strict parent body
body=[r for r in rows if BODY_LO<=r['addr']<=BODY_HI]
ck('body_row_count_gt0',len(body)>0,True)
stores=[r for r in body if r['mnem']=='mov' and ('0x7e4dd8' in r['ops'].lower())]
ck('imm_store_count',len(stores),55)
fake_stores=[r for r in body if r['mnem']=='mov' and ('0x7e4dd9' in r['ops'].lower())]
ck('fake_imm_store_count',len(fake_stores),0)
# all store addresses byte-match: bytes contain d84d7e00
ck('all_stores_have_le32_imm',sum(1 for r in stores if 'd84d7e00' in r['bytes'].lower()),55)
# distinct displacements
import re
disps=set()
for r in stores:
    m=re.search(r'\[(?:esi|ebx|ecx|edx|edi|ebp)\s*\+\s*(0x[0-9a-f]+)\]',r['ops'].lower())
    if m: disps.add(int(m.group(1),16))
    else:
        m2=re.search(r'\[(esi|ebx|ecx|edx|edi|ebp|esp)\]',r['ops'].lower())
        if m2: disps.add(('base',m2.group(1)))
ck('distinct_disp_count',len(disps),55)
ck('key_disps_present',all(x in disps for x in [0x6cc,0x734,0x13c8,0x13f0]),True)
# nearest preceding ctor call for each store
ctor_calls=[r for r in body if r['mnem']=='call' and r['ops'].strip().lower() in ('0x477be0','0x477db0')]
groupA=0;groupB=0;store_groups={}
for s in stores:
    prev=[c for c in ctor_calls if c['addr']<s['addr']]
    t=prev[-1]['ops'].strip().lower() if prev else None
    store_groups[s['addr']]=t
    if t=='0x477be0': groupA+=1
    elif t=='0x477db0': groupB+=1
ck('ctor_477be0_group',groupA,53)
ck('ctor_477db0_group',groupB,2)
ck('alt_sites_group',[store_groups.get(0x66713f),store_groups.get(0x667162)],['0x477db0','0x477db0'])
# 477db0 sites preceded by call at -5
ck('call_66713a_target',d[0x66713a]['ops'],'0x477db0')
ck('call_66715d_target',d[0x66715d]['ops'],'0x477db0')
# indirect corpus classification
ind=[]
for r in rows:
    if r['mnem'] not in ('call','jmp'): continue
    o=r['ops'].strip().lower()
    if o.startswith('0x'): continue
    ind.append(r)
ck('indirect_total',len(ind),27347)
ck('rep_prefixed_included',any(r['addr']==0x556519 and r['bytes']=='f3ff9090909090' for r in ind),True)
# zero indirect rows in parent body
ck('indirect_in_parent_body',sum(1 for r in ind if BODY_LO<=r['addr']<=BODY_HI),0)
# raw LE32 peer literals anywhere in indirect bytes
def has_le32(b,v): return v.to_bytes(4,'little').hex() in b.lower()
for p in PEERS+FAKE_PEERS+CTORS+FAKE_CTORS:
    ck('indirect_raw_le32_%x_zero'%p,sum(1 for r in ind if has_le32(r['bytes'],p)),0)
# absolute dword ptr indirect band 0x7e1100..0x7e1400
BAND_LO,BAND_HI=0x7E1100,0x7E1400
band=[r for r in ind if BAND_LO<=r['addr']<=BAND_HI]
abs_rows=[r for r in band if 'dword ptr' in r['ops'].lower()]
ck('band_total_rows',len(band),len(band))  # recorded, not asserted fixed
ck('band_abs_rows',len(abs_rows),len(abs_rows))
# report absolute cell VAs parsed
cell_vas=[]
for r in abs_rows:
    m=re.search(r'dword ptr \[(0x[0-9a-f]+)\]',r['ops'].lower())
    if m: cell_vas.append(int(m.group(1),16))
ck('band_abs_va_count',len(cell_vas),len(cell_vas))
out={'checks':checks,'pass':sum(1 for c in checks if c['pass']),'total':len(checks),
     'band_total':len(band),'band_abs':len(abs_rows),'band_abs_unique_va':len(set(cell_vas)),
     'store_group_A':groupA,'store_group_B':groupB,
     'alt_sites':{hex(k):v for k,v in store_groups.items() if k in (0x66713f,0x667162)},
     'tsv_sha256':tsv_sha,'pe_sha256':pe_sha}
OUT.write_text(json.dumps(out,indent=2))
print('PASS %d/%d'%(out['pass'],out['total']))
print('BAND total=%d abs=%d unique_va=%d'%(len(band),len(abs_rows),len(set(cell_vas))))
print('GROUPS %d/%d'%(groupA,groupB))
for c in checks:
    if not c['pass']: print('FAIL',c)
