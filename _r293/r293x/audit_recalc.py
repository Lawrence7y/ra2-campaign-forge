#!/usr/bin/env python3
# R293X lead-side authoritative AUDIT recalc (rule D). Independently recompute every audit correction. No backticks.
import pathlib, hashlib, re, struct, pefile
ROOT=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'; TSV=ROOT/'_r281_lead/insn.tsv'
raw=EXE.read_bytes(); sha=hashlib.sha256(raw).hexdigest()
pe=pefile.PE(str(EXE)); sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE=0x400000+sec.VirtualAddress; OFF=sec.PointerToRawData
rows=[]
for line in TSV.open():
    a,b,m,o=line.rstrip('\n').split('\t'); rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
def at(va,n):return raw[OFF+va-BASE:OFF+va-BASE+n].hex()
def ct(a,b):return a+5+struct.unpack('<i',b[1:5])[0] if b[:1]==b'\xe8' and len(b)==5 else None
checks=[]
def ok(n,c,d=''):
    c=bool(c);checks.append((n,c,str(d)));print(('PASS ' if c else 'FAIL ')+n+(' '+str(d) if d else ''))
ok('exe_sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
ok('tsv_rows',len(rows)==1392706,len(rows))
# A1: 0x58bdbf is nop, true prev ret at 0x58bda3
ok('A1_58bdbf_is_nop',rows[idx[0x58bdbf]][1].hex()=='90' and rows[idx[0x58bdbf]][2]=='nop',(hex(rows[idx[0x58bdbf]][0]),rows[idx[0x58bdbf]][1].hex(),rows[idx[0x58bdbf]][2]))
ok('A1_true_prev_ret_58bda3',rows[idx[0x58bda3]][1].hex()=='c3' and rows[idx[0x58bda3]][2]=='ret',(hex(rows[idx[0x58bda3]][0]),rows[idx[0x58bda3]][1].hex()))
between=[a for a in range(0x58bda3+1,0x58bdc0) if a in idx]
ok('A1_jumptable_between',len(between)<=20 and all(rows[idx[a]][1].hex()!='c3' for a in between),len(between))
# A3: exact byte coverage using opcode-aware widths and decimal displacement parsing
covered=set(); disp=set(); writes=0
for a,b,m,o in rows:
    if 0x58bdc0<=a<=0x58be15:
        mm=re.search(r'\[eax(?: \+ (0x[0-9a-f]+|[0-9]+))?\]',o)
        if mm and (m=='mov' or 'mov' in m):
            d=mm.group(1); off=int(d,0) if d else 0
            h=b[:1]
            w=2 if h==b'\x66' else (1 if h in (b'\x88',b'\xc6') else 4)
            writes+=1;disp.add(off);covered.update(range(off,off+w))
ok('A3_write_insn_count_25',writes==25,writes)
ok('A3_distinct_disp_25',len(disp)==25,sorted(hex(x) for x in disp))
ok('A3_byte_coverage_72',len(covered)==72,len(covered))
ok('A3_gaps_8_exact',sorted(x for x in range(0x50) if x not in covered)==[4,5,6,7,0x4c,0x4d,0x4e,0x4f],sorted(hex(x) for x in range(0x50) if x not in covered))
ok('A3_pe_tsv_all_match',all(at(a,len(b))==b.hex() for a,b,_,_ in rows[idx[0x58bdc0]:idx[0x58be15]+1]))
# A4: 0x585d83 +0x4a write targets grid slot via 0x58c2c0, not ctor object
ok('A4_helper_58c2c0_returns_grid',rows[idx[0x58c2c0]][1].hex()=='8d0489' and rows[idx[0x58c2c3]][1].hex()=='8b0d10edab00' and rows[idx[0x58c2c9]][1].hex()=='c1e004' and rows[idx[0x58c2cc]][1].hex()=='03c1',[(hex(a),rows[idx[a]][1].hex()) for a in (0x58c2c0,0x58c2c3,0x58c2c9,0x58c2cc)])
ok('A4_call_helper_before_585d83',rows[idx[0x585d7d]][1][:1]==b'\xe8' and ct(0x585d7d,rows[idx[0x585d7d]][1])==0x58c2c0,hex(ct(0x585d7d,rows[idx[0x585d7d]][1])) if ct(0x585d7d,rows[idx[0x585d7d]][1]) else '')
ok('A4_585d83_plus4a',rows[idx[0x585d83]][1].hex()=='c6404a01',rows[idx[0x585d83]][1].hex())
ok('A4_call_ctor_7c8e17_at_585d32',rows[idx[0x585d32]][1][:1]==b'\xe8' and ct(0x585d32,rows[idx[0x585d32]][1])==0x7c8e17,hex(ct(0x585d32,rows[idx[0x585d32]][1])) if ct(0x585d32,rows[idx[0x585d32]][1]) else '')
# B1/B2/B3: key audit-recalc claims
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
ok('B1_window_70',len(win)==70,len(win))
ok('B1_ret_2',sum(1 for a,b,m,o in win if b[:1]==b'\xc2')==2)
ok('B1_e8_6',sum(1 for a,b,m,o in win if b[:1]==b'\xe8')==6)
ok('B2_no_seventh_plus38',sum(1 for a,b,m,o in win if re.search(r'\[(?:eax|ecx)(?: \+)? 0x38\]',o))==6)
ok('B2_578290_ring_pop',rows[idx[0x578290]][1].hex()=='8b8114010000' and rows[idx[0x578297]][1].hex()=='8ba918010000' and rows[idx[0x5782cf]][1].hex()=='8b4500' and rows[idx[0x5782d4]][1].hex()=='c3' and rows[idx[0x578334]][1].hex()=='8d0482',[(hex(a),rows[idx[a]][1].hex()) for a in (0x578290,0x578297,0x5782cf,0x5782d4,0x578334)])
ok('B3_59e2f2_8b4838',rows[idx[0x59e2f2]][1].hex()=='8b4838')
ok('B3_aa0e18_two_writers',sum(1 for a,b,m,o in rows if re.search(r'\[0xaa0e18\]',o) and m=='mov' and '],' in o)==2)
print('PASS',sum(1 for _,c,_ in checks if c),'FAIL',sum(1 for _,c,_ in checks if not c))
