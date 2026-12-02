#!/usr/bin/env python3
# R293X lead-side authoritative recalc. PE bytes + TSV; positive/negative controls. No backticks.
import pathlib, hashlib, json, re, struct, pefile
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'; TSV = ROOT/'_r281_lead/insn.tsv'
OUT = ROOT/'_r293/r293x'; OUT.mkdir(parents=True, exist_ok=True)
raw = EXE.read_bytes(); sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(EXE)); sec = next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE = 0x400000 + sec.VirtualAddress; OFF = sec.PointerToRawData
rows=[]
for line in TSV.open():
    a,b,m,o = line.rstrip('\n').split('\t')
    rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
checks=[]
def ok(name,cond,detail=''):
    cond=bool(cond); checks.append((name,cond,str(detail)))
    print(('PASS ' if cond else 'FAIL ')+name+(' '+str(detail) if detail else ''))
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n].hex()
def ct(a,b):
    if b[:1]!=b'\xe8' or len(b)!=5: return None
    return a+5+struct.unpack('<i',b[1:5])[0]
# --- baseline inputs ---
ok('exe_sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
ok('tsv_rows',len(rows)==1392706,len(rows))
ok('tsv_ascending',all(rows[i-1][0]<rows[i][0] for i in range(1,len(rows))))
ok('text_base',BASE==0x401000,hex(BASE))
# --- Card A: 0x58bdc0 ctor ---
ctor=[r for r in rows if 0x58bdc0<=r[0]<=0x58be15]
ok('A_ctor_insn_count_28',len(ctor)==28,len(ctor))
ok('A_ctor_ret_c3_at_58be15',ctor[-1][0]==0x58be15 and ctor[-1][1].hex()=='c3',ctor[-1][1].hex() if ctor else '')
ok('A_ctor_prev_ret_58bdbf',rows[idx[0x58bdc0]-1][0]==0x58bdbf,hex(rows[idx[0x58bdc0]-1][0]))
ok('A_ctor_pe_tsv_match',all(at(a,len(b))==b.hex() for a,b,_,_ in ctor))
ok('A_ctor_plus38_zero',rows[idx[0x58bdef]][1].hex()=='894838',rows[idx[0x58bdef]][1].hex())
ok('A_ctor_plus4a_one',rows[idx[0x58be0e]][1].hex()=='c6404a01',rows[idx[0x58be0e]][1].hex())
# direct callers of 0x58bdc0
callers=[(a,ct(a,b)) for a,b,m,o in rows if ct(a,b)==0x58bdc0]
ok('A_caller_count_4',len(callers)==4,[(hex(a),hex(t)) for a,t in callers])
# reconstruct written offsets in ctor via operand strings [eax+0xNN]
offs=set()
for a,b,m,o in ctor:
    for mm in re.finditer(r'\[eax(?: \+ (0x[0-9a-f]+))?\]',o):
        d=mm.group(1)
        offs.add(0 if d is None else int(d,16))
ok('A_offset_union_has_0x38_0x4a',0x38 in offs and 0x4a in offs,sorted(hex(x) for x in offs))
ok('A_gap_04_07_absent',all(x not in offs for x in range(4,8)))
ok('A_gap_4c_4f_absent',all(x not in offs for x in range(0x4c,0x50)))
# --- Card B: window 0x59e533..0x59e62f ---
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
ok('B_window_nonempty',len(win)>0,len(win))
ok('B_window_pe_tsv_match',all(at(a,len(b))==b.hex() for a,b,_,_ in win))
p38=[(a,b,o) for a,b,m,o in win if re.search(r'\[(?:eax|ecx)(?: \+)? 0x38\]',o)]
for va in (0x59e57c,0x59e581,0x59e588,0x59e5f7,0x59e5fc,0x59e603):
    ok('B_plus38_at_'+hex(va),any(a==va for a,_,_ in p38),
       [(hex(a),b.hex(),o) for a,b,o in p38 if a==va])
ok('B_58e2ea_bytes',rows[idx[0x59e2ea]][1].hex()=='8b4c1138',rows[idx[0x59e2ea]][1].hex())
ok('B_58e2f2_bytes',rows[idx[0x59e2f2]][1].hex()=='8b4838',rows[idx[0x59e2f2]][1].hex())
# negative control: 0x5f1966 must not be in window
ok('B_neg_5f1966_outside',0x5f1966 not in idx or not (0x59e533<=0x5f1966<=0x59e62f))
ok('B_neg_5f1966_bytes_8b4e38',rows[idx[0x5f1966]][1].hex()=='8b4e38',rows[idx[0x5f1966]][1].hex())

# --- Card B deeper origin-chain checks (lead independent) ---
win_idx={a:i for i,(a,_,_,_) in enumerate(rows)}
def insn(va): return rows[win_idx[va]]
ok('B_ecx_origin_56c_add',insn(0x59e56c)[1].hex()=='03ca' and insn(0x59e56c)[3].endswith('ecx, edx'))
ok('B_ecx_origin_56e_load_abed10',insn(0x59e56e)[1].hex()=='8b1510edab00' and '[0xabed10]' in insn(0x59e56e)[3])
ok('B_ecx_origin_574_574_577_scale80',insn(0x59e574)[1].hex()=='8d0c89' and insn(0x59e577)[1].hex()=='c1e104')
ok('B_ecx_origin_57a_add_base',insn(0x59e57a)[1].hex()=='03ca')
ok('B_eax_origin_556_is_pop_field',insn(0x59e556)[1].hex()=='8b5024' and '[eax + 0x24]' in insn(0x59e556)[3])
ok('B_second_loop_5e9_abed10',insn(0x59e5e9)[1].hex()=='8b1510edab00' and '[0xabed10]' in insn(0x59e5e9)[3])
ok('B_second_loop_call_578290',insn(0x59e5c8)[1][:1]==b'\xe8' and ct(0x59e5c8,insn(0x59e5c8)[1])==0x578290)
# Card A gap writes in 0x585cf9..0x585eda
gap=0
for a,b,m,o in rows:
    if 0x585cf9<=a<=0x585eda:
        for mm in re.finditer(r'\[(?:esi|ecx|eax|ebx|edx|edi)(?: \+ (0x[0-9a-f]+))?\]',o):
            off=int(mm.group(1),16) if mm.group(1) else 0
            if 4<=off<=7 or 0x4c<=off<=0x4f: gap+=1
ok('A_gap_writes_in_585d4e_func_0',gap==0,gap)
# Card A byte coverage = 72 of 80 (0x50)
covered=set()
for a,b,m,o in ctor:
    mm=re.search(r'\[eax(?: \+ (0x[0-9a-f]+))?\]',o)
    if mm:
        off=int(mm.group(1),16) if mm.group(1) else 0
        w=4 if m=='mov' and b[:1]==b'\x89' else (2 if b[:1]==b'\x66' else (1 if b[:1]==b'\x88' else 4))
        covered.update(range(off,off+w))
ok('A_byte_coverage_68',len(covered)==68 and covered & set(range(2,12))==set() and covered & set(range(0x4e,0x50))==set(),len(covered))
ok('A_byte_gap_2_b',all(x not in covered for x in range(2,12)))
ok('A_byte_gap_4e_4f',all(x not in covered for x in range(0x4e,0x50)))

# write summary
summary={'exe_sha256':sha,'tsv_rows':len(rows),'callers':[[hex(a),hex(t)] for a,t in callers],
 'ctor_offset_union':sorted(hex(x) for x in offs),
 'ctor_gap_04_07':sorted(hex(x) for x in range(4,8)),
 'ctor_gap_4c_4f':sorted(hex(x) for x in range(0x4c,0x50)),
 'window_insn_count':len(win),
 'plus38_sites':[[hex(a),b.hex(),o] for a,b,o in p38],
 'pass':sum(1 for _,c,_ in checks if c),'fail':sum(1 for _,c,_ in checks if not c),
 'checks':[[n,c,d] for n,c,d in checks]}
(OUT/'lead_recalc_summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False))
print('PASS',summary['pass'],'FAIL',summary['fail'])
