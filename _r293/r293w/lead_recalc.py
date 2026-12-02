#!/usr/bin/env python3
# R293W lead-side authoritative recalc. PE bytes + TSV + RTTI; positive/negative controls. No backticks.
import pathlib, hashlib, json, re, struct, bisect, pefile
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'; TSV = ROOT/'_r281_lead/insn.tsv'; SYM = ROOT/'out/reverse/symbols.json'
OUT = ROOT/'_r293/r293w'; OUT.mkdir(parents=True, exist_ok=True)
raw = EXE.read_bytes(); sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(EXE)); sec = next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE = 0x400000 + sec.VirtualAddress; OFF = sec.PointerToRawData
rows=[]
for line in TSV.open():
    a,b,m,o = line.rstrip('\n').split('\t')
    rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
sym=json.loads(SYM.read_text()); cs=sym['classes']
vt={int(v['vtable_va'],16):k for k,v in cs.items() if v.get('vtable_va')}
checks=[]
def ok(name,cond,detail=''):
    cond=bool(cond); checks.append((name,cond,str(detail)))
    print(('PASS ' if cond else 'FAIL ')+name+(' '+str(detail) if detail else ''))
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n].hex()
def ct(a,b):
    if b[:1]!=b'\xe8' or len(b)!=5: return None
    return a+5+struct.unpack('<i',b[1:5])[0]
# --- inputs ---
ok('exe_sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
ok('tsv_rows',len(rows)==1392706,len(rows))
ok('tsv_ascending',all(rows[i-1][0]<rows[i][0] for i in range(1,len(rows))))
ok('text_base',BASE==0x401000,hex(BASE))
ok('class_count',len(cs)==988,len(cs))
ok('vtable_count',len(vt)>=950,len(vt))
# --- ctor 0x58bdc0 ---
ctor=[r for r in rows if 0x58bdc0<=r[0]<=0x58be15]
ok('ctor_insn_count_28',len(ctor)==28,len(ctor))
ok('ctor_ret_1byte',ctor[-1][0]==0x58be15 and ctor[-1][1].hex()=='c3',ctor[-1][1].hex())
ok('ctor_prev_ret',rows[idx[0x58bdc0]-1][0]==0x58bdbf,hex(rows[idx[0x58bdc0]-1][0]))
ok('ctor_pe_tsv_all',all(at(a,len(b))==b.hex() for a,b,_,_ in ctor))
c7ctor=[(a,b,o) for a,b,m,o in ctor if b[:1]==b'\xc7']
ok('ctor_c7_count_1',len(c7ctor)==1,[(hex(a),b.hex()) for a,b,o in c7ctor])
ok('ctor_c7_not_vptr',ct(0x58bdf5,rows[idx[0x58bdf5]][1]) is None and 0xffffffff not in vt, c7ctor[0][1].hex() if c7ctor else '')
ok('ctor_e8_count_0',sum(1 for a,b,m,o in ctor if b[:1]==b'\xe8')==0)
p38ctor=[(a,b,o) for a,b,m,o in ctor if re.search(r'\[eax \+ 0x38\]',o)]
ok('ctor_plus38_zero',p38ctor and p38ctor[0][0]==0x58bdef and p38ctor[0][1].hex()=='894838',[(hex(a),b.hex()) for a,b,o in p38ctor])
xor_ecx=[r for r in ctor if r[0]==0x58bdc2]
ok('ctor_xor_ecx',xor_ecx and xor_ecx[0][1].hex()=='33c9')
ok('ctor_plus4a_1',rows[idx[0x58be0e]][1].hex()=='c6404a01' and at(0x58be0e,4)=='c6404a01')
# written byte offsets in ctor
written=set()
for a,b,m,o in ctor:
    mm=re.search(r'\[eax(?: \+ (0x[0-9a-f]+))?\]',o)
    if not mm: continue
    off=int(mm.group(1),16) if mm.group(1) else 0
    if b[:1]==b'\x66': n=2
    elif b[:1]==b'\x88': n=1
    elif b[:1] in (b'\x89',b'\xc7'): n=4
    else: continue
    written.update(range(off,off+n))
ok('ctor_written_0_4b_gap_04_07',set(range(0x04,0x08)).isdisjoint(written),sorted(hex(x) for x in range(0,0x4c) if x not in written))
ok('ctor_written_4c_4f_none',set(range(0x4c,0x50)).isdisjoint(written))
ok('ctor_written_count_65',len([x for x in written if x<0x50])==65,len([x for x in written if x<0x50]))
# --- true boundary of 0x59d510 ---
def next_ret(a):
    i=idx[a]+1
    while rows[i][2].lower()!='ret': i+=1
    return rows[i]
first=next_ret(0x59d510); second=next_ret(first[0])
ok('59d510_early_ret',first[0]==0x59e533 and first[1].hex()=='c21000',hex(first[0]))
ok('59d510_true_ret',second[0]==0x59e62f and second[1].hex()=='c21000',hex(second[0]))
ok('59d510_code_after_early_ret',rows[idx[0x59e533]+1][1].hex()=='33ff' and rows[idx[0x59e533]+2][1].hex().startswith('8bb3'),rows[idx[0x59e533]+1][1].hex())
jumps=[]
for a,b,m,o in rows[idx[0x59d510]:idx[0x59e62f]+1]:
    if m.lower().startswith('j') and re.search(r'59e53[0-9a-f]',o): jumps.append((a,b.hex(),o))
ok('59d510_jumps_past_early_ret',len(jumps)>=3,[(hex(a),h,o) for a,h,o in jumps][:6])
body=[r for r in rows if 0x59d510<=r[0]<=0x59e62f]
ok('59d510_full_insn_1077',len(body)==1077,len(body))
ok('59d510_partial_insn_1008',idx[0x59e533]-idx[0x59d510]+1==1008)
# vptr scan in full body
def scan_vptr(rs):
    out=[]
    for a,b,m,o in rs:
        if not b.startswith(b'\xc7') or m.lower()!='mov': continue
        mm=re.search(r', (0x[0-9a-f]+)$',o)
        if not mm: continue
        v=int(mm.group(1),16)
        if v in vt: out.append((a,b.hex(),o,hex(v),vt[v]))
    return out
ok('59d510_full_vptr_0',len(scan_vptr(body))==0,scan_vptr(body)[:3])
c7body=[(a,b,o) for a,b,m,o in body if b[:1]==b'\xc7']
ok('59d510_full_c7_all_esp',len(c7body)==12 and all('[esp' in o for a,b,o in c7body),len(c7body))
# +0x38 object accesses in full body (exclude esp/ebp stack)
p38body=[(a,b,o) for a,b,m,o in body if '[esp' not in o and '[ebp' not in o and re.search(r'\+ 0x38\]',o)]
ok('59d510_full_plus38_14',len(p38body)==14,[(hex(a),b.hex(),o) for a,b,o in p38body])
ok('59d510_partial_plus38_8',sum(1 for a,b,o in p38body if a<=0x59e533)==8)
ok('59d510_plus38_after_early',sum(1 for a,b,o in p38body if a>0x59e533)==6,[(hex(a),b.hex()) for a,b,o in p38body if a>0x59e533])
# key bytes grid sentinel
ANCHORS=[(0x59d52e,'894c243c'),(0x59d524,'8b4508'),(0x59e2c2,'8b1510edab00'),(0x59e2ea,'8b4c1138'),(0x59e2f2,'8b4838'),(0x59e2f5,'3bcf'),(0x59e2f9,'81f9ffff0000'),(0x59e301,'8b15180eaa00'),(0x59e307,'895038'),(0x5f1966,'8b4e38'),(0x5f15fa,'894838')]
for va,exp in ANCHORS:
    ok('anchor_%x'%va,at(va,len(exp)//2)==exp and rows[idx[va]][1].hex()==exp,at(va,len(exp)//2))
# queue-pop eax at 0x59e2b7
ok('59e2b7_call_578290',ct(0x59e2b7,rows[idx[0x59e2b7]][1])==0x578290)
ok('578290_pop_field',rows[idx[0x578290]][1].hex()=='8b8114010000' and rows[idx[0x578290]][3].endswith('+ 0x114]'),rows[idx[0x578290]][3])
# sentinel replacement semantics
ok('sentinel_zero_ffff',rows[idx[0x59e2f9]][1].hex()=='81f9ffff0000' and rows[idx[0x59e307]][1].hex()=='895038' and rows[idx[0x59e301]][1].hex()=='8b15180eaa00')
ok('vtable_min_above_ffff',min(vt)>=0x10000,hex(min(vt)))
# positive controls: global c7 -> vtable writes outside audited bodies
gpc=[]
for a,b,m,o in rows:
    if b[:1]!=b'\xc7' or m.lower()!='mov': continue
    if 0x58bdc0<=a<=0x58be15 or 0x59d510<=a<=0x59e62f: continue
    mm=re.search(r', (0x[0-9a-f]+)$',o)
    if mm and int(mm.group(1),16) in vt: gpc.append((a,b.hex(),o,int(mm.group(1),16)))
ok('global_c7_vtable_positive',len(gpc)>100,len(gpc))
ok('global_c7_example_401953',any(a==0x401953 and v==0x7e1668 for a,b,o,v in gpc))
# negative controls
ok('neg_5f1966_outside_bodies',not(0x58bdc0<=0x5f1966<=0x58be15 or 0x59d510<=0x5f1966<=0x59e62f))
ok('neg_5f15fa_outside_ctor',not(0x58bdc0<=0x5f15fa<=0x58be15))
# cluster direct callers and stores
for ca,sa in [(0x578ea7,0x578eb2),(0x57a109,0x57a114),(0x5856ff,0x58570a),(0x585d4e,0x585d5d)]:
    ok('call_58bdc0_%x'%ca,ct(ca,rows[idx[ca]][1])==0x58bdc0,hex(ct(ca,rows[idx[ca]][1]) or 0))
    ok('cluster_store_%x'%sa,rows[idx[sa]][1].hex()=='892d10edab00' or rows[idx[sa]][1].hex()=='891d10edab00',rows[idx[sa]][1].hex())
# output
np=sum(1 for _,c,_ in checks if c); nf=len(checks)-np
summary={'exe_sha256':sha,'ctor_insn_count':len(ctor),'func_true_end':hex(second[0]),'func_full_insn':len(body),'func_plus38':len(p38body),'ctor_written_count':len([x for x in written if x<0x50]),'global_c7_vtable_hits':len(gpc),'PASS':np,'FAIL':nf,'checks':[{'name':n,'pass':c,'detail':d} for n,c,d in checks]}
(OUT/'lead_recalc_summary.json').write_text(json.dumps(summary,indent=2))
print('SUMMARY PASS=%d FAIL=%d'%(np,nf))
assert nf==0, 'lead recalc has FAIL'
print('LEAD_RECALC_OK')
