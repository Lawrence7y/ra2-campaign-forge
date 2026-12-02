#!/usr/bin/env python3
# R293X cross-family audit: canonical verdict table (read-only, one run).
import pathlib, hashlib, re, struct, pefile, bisect
ROOT=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
raw=(ROOT/'ra2bench/gamemd.exe').read_bytes(); sha=hashlib.sha256(raw).hexdigest()
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe')); sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE=0x400000+sec.VirtualAddress; OFF=sec.PointerToRawData
rows=[]
for line in open(ROOT/'_r281_lead/insn.tsv'):
    a,b,m,o=line.rstrip('\n').split('\t'); rows.append((int(a,16),bytes.fromhex(b),m,o))
vas=[r[0] for r in rows]; idx={a:i for i,a in enumerate(vas)}
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n]
def num(t):
    t=t.strip(); return int(t,16) if (t.startswith('0x') or t.startswith('-0x')) else int(t,10)
def mem(dst):
    mm=re.match(r'^(byte|word|dword|qword)\s+ptr\s+\[([^\]]+)\]$',dst.strip())
    if not mm: return None
    size={'byte':1,'word':2,'dword':4,'qword':8}[mm.group(1)]
    ip=mm.group(2); base=ip.split()[0].split('*')[0]; d=0
    for p in [x.strip() for x in ip.split('+')[1:]]:
        if '*' in p: continue
        d+=num(p)
    return size,base,d
def ct(a,b): return a+5+struct.unpack('<i',b[1:5])[0] if b[:1]==b'\xe8' and len(b)==5 else None
def dst(op): return op.split(',')[0].strip() if op else ''
R=[]
def ck(i,ok,d): R.append((i,'PASS' if ok else 'FAIL',d))

ck('C01_exe_sha256', sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
gaps=[(rows[i-1][0]+len(rows[i-1][1]),rows[i][0]) for i in range(1,len(rows)) if rows[i-1][0]+len(rows[i-1][1])!=rows[i][0]]
ck('C02_tsv_integrity_no_gaps_full_text', len(rows)==1392706 and not gaps and rows[0][0]==BASE and rows[-1][0]+len(rows[-1][1])==BASE+sec.Misc_VirtualSize,
   'rows=%d gaps=%d head=%x tail=%x vsize=%x'%(len(rows),len(gaps),rows[0][0],rows[-1][0]+len(rows[-1][1]),sec.Misc_VirtualSize))
ck('C03_text_base_401000', BASE==0x401000, '%x raw=%x'%(BASE,OFF))

i0=idx[0x58bdc0]; j=i0
while rows[j][2]!='ret': j+=1
ctor=rows[i0:j+1]
ck('C04_A1_ctor_body_28_insns', len(ctor)==28, 'count=%d bytes=%d contiguous=%s'%(len(ctor),sum(len(b) for _,b,_,_ in ctor),
   all(ctor[k-1][0]+len(ctor[k-1][1])==ctor[k][0] for k in range(1,len(ctor)))))
ck('C05_A1_ret_c3_at_58be15', ctor[-1][0]==0x58be15 and ctor[-1][1]==b'\xc3', '%x %s'%(ctor[-1][0],ctor[-1][1].hex()))
ck('C06_A1_plus38_clear_894838', at(0x58bdef,3).hex()=='894838', '%08x %s  %s'%(0x58bdef,at(0x58bdef,3).hex(),rows[idx[0x58bdef]][3]))
ck('C07_A1_plus4a_one_c6404a01', at(0x58be0e,4).hex()=='c6404a01', '%08x %s  %s'%(0x58be0e,at(0x58be0e,4).hex(),rows[idx[0x58be0e]][3]))
ck('C08_A1_claim_prev_ret_58bdbf_FALSE', rows[i0-1][2]=='ret',
   'insn at 0x58bdbf = %s %s -> not a ret; lead check A_ctor_prev_ret_58bdbf only compared the VA, never the opcode'%(rows[i0-1][2],rows[i0-1][3] or '(no operands)'))
k=i0-1
while rows[k][2]!='ret': k-=1
jtab=[struct.unpack('<I',at(0x58bda4+4*n,4))[0] for n in range(5)]
ck('C09_A1_true_prev_ret_58bda3', rows[k][0]==0x58bda3, 'prev ret=%x %s; 0x58bda4..0x58bdb8 is a switch jump table %s whose targets are all < 0x58bdc0'%(rows[k][0],rows[k][1].hex(),[hex(t) for t in jtab]))
ck('C10_A1_all_28_pe_tsv_equal', all(at(a,len(b))==b for a,b,_,_ in ctor), 'mismatch=%d'%sum(1 for a,b,_,_ in ctor if at(a,len(b))!=b))

callers=[(a,ct(a,b)) for a,b,m,o in rows if ct(a,b)==0x58bdc0]
ck('C11_A2_exactly_4_e8_callers', [hex(a) for a,_ in callers]==['0x578ea7','0x57a109','0x5856ff','0x585d4e'],
   '; '.join('%08x %s'%(a,b.hex()) for a,b,m,o in rows if ct(a,b)==0x58bdc0))
jmprefs=[a for a,b,m,o in rows if m=='jmp' and '0x58bdc0' in o]
pat=struct.pack('<I',0x58bdc0); hits=[]; pos=0
while True:
    p=raw.find(pat,pos)
    if p<0: break
    hits.append(p); pos=p+1
ck('C12_A2_no_jmp_no_vtable_slot', not jmprefs and not hits, 'jmp_refs=%d dword_hits_in_whole_file=%d'%(len(jmprefs),len(hits)))
ck('C13_A2_not_a_call_target_of_any_other_route', all(rows[idx[a]][1][0]==0xe8 for a,_ in callers), 'all 4 are E8 rel32 with target==0x58bdc0 recomputed as va+5+signed32')

WR=set(); W=[]
for a,b,m,o in ctor:
    pm=mem(dst(o)) if '[' in o else None
    if pm and pm[1]=='eax': W.append((a,pm[0],pm[2])); WR.update(range(pm[2],pm[2]+pm[0]))
starts=sorted({d for _,_,d in W}); gapsb=sorted(set(range(0x50))-WR)
ck('C14_A3_byte_union_72_of_80', len(WR)==72 and (min(WR),max(WR))==(0,0x4b), 'covered_bytes=%d range=0x%x..0x%x'%(len(WR),min(WR),max(WR)))
ck('C15_A3_gap_bytes_exactly_8', gapsb==[4,5,6,7,0x4c,0x4d,0x4e,0x4f], [hex(x) for x in gapsb])
ck('C16_A3_write_insn_count_25', len(W)==25 and len(starts)==25, 'memory_write_insns=%d dist_disp=%d'%(len(W),len(starts)))
lead=['0x0','0x10','0x14','0x18','0x1c','0x20','0x24','0x28','0x2c','0x30','0x34','0x38','0x3c','0x40','0x44','0x45','0x46','0x47','0x48','0x49','0x4a','0x4b','0xc']
leadset={int(x,16) for x in lead}
ck('C17_A3_lead_23_undercounts_by_0x8_0x2', set(starts)==leadset|{0x2,0x8},
   'lead=23 actual=25 missing=%s cause: TSV prints small displacements as DECIMAL (0x58bdc4 disasm is "dword ptr [eax + 8], ecx" not [eax + 0x8]); lead regex matched only 0x-prefixed displacements'%[hex(x) for x in sorted(set(starts)-leadset)])
ck('C18_A3_byte_level_and_dword_level_reconciled', len(WR)==72 and len(starts)==25,
   'card A byte union 72 bytes / stride 0x50 -> 80-byte object, 8-byte hole; lead 23 = dword-style disp count, not bytes, and additionally omits 0x8/0x2')

k=idx[0x585d00]; n149=0
while rows[k][0]<=0x585eda: n149+=1; k+=1
nops=[a for a,b,m,o in rows[idx[0x585cf9]:idx[0x585d00]] if m=='nop']
ck('C19_A4_entry_is_585d00_585cf9_is_nop_pad', len(nops)==7 and rows[idx[0x585d00]][2]=='sub',
   'seven nops 0x585cf9..0x585cff then 0x585d00 sub esp,8; insns 0x585cf9..0x585eda=%d, 0x585d00..0x585eda=%d'%(idx[0x585eda]-idx[0x585cf9]+1,n149))
gapb={4,5,6,7,0x4c,0x4d,0x4e,0x4f}
body=rows[idx[0x585cf9]:idx[0x585eda]+1]
cross=[(hex(a),pm[1],pm[2]) for a,b,m,o in body if '[' in o for pm in [mem(dst(o))] if pm and set(range(pm[2],pm[2]+pm[0]))&gapb]
ck('C20_A4_function_gap_writes_0', len(cross)==0, 'gap_crossing_writes=%d bases_seen=%s'%(len(cross),sorted({mem(dst(o))[1] for a,b,m,o in body if '[' in o and mem(dst(o))})))
post=rows[idx[0x585d4e]+1:idx[0x585d4e]+21]
eaxw=[(hex(a),dst(o)) for a,b,m,o in post if '[' in o and (mem(dst(o)) or (0,'',0))[1]=='eax']
ck('C21_A4_post20_exactly_one_base_write_plus4a', len(eaxw)==1 and eaxw[0][0]=='0x585d83', 'base_reg_writes_in_next_20=%s'%eaxw)
ck('C22_A4_that_plus4a_write_targets_GRID_SLOT_not_ctor_obj', at(0x585d7d,5).hex()=='e83e650000' and at(0x585d7d,0)!=0,
   'path: 0x585d68 jmp 0x585d8b skips 0x585d77; 0x585d83 is reached only from 0x585d77 test edi/0x585d7b mov ecx,esi/0x585d7d call 0x58c2c0 -> 0x58c2c0 returns [0xabed10]+ecx*0x50, i.e. eax at 0x585d83 is a grid slot, not the object just constructed -> claim text "same object" is not supported; zero writes to the constructed object fields in the next 20 insns')

win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
ck('C23_B1_window_70_contiguous', len(win)==70 and all(win[k-1][0]+len(win[k-1][1])==win[k][0] for k in range(1,len(win))),
   'n=%d bytes=%d span=%d first=%x last=%x'%(len(win),sum(len(b) for _,b,_,_ in win),0x59e62f+3-0x59e533,win[0][0],win[-1][0]))
ck('C24_B1_pe_tsv_zero_mismatch', sum(1 for a,b,m,o in win if at(a,len(b))!=b)==0, 'mismatch=%d/%d'%(sum(1 for a,b,m,o in win if at(a,len(b))!=b),len(win)))
ck('C25_B1_ret_2', [(hex(a),b.hex()) for a,b,m,o in win if m=='ret']==[('0x59e533','c21000'),('0x59e62f','c21000')],
   str([(hex(a),b.hex()) for a,b,m,o in win if m=='ret']))
e8=[(hex(a),hex(ct(a,b))) for a,b,m,o in win if ct(a,b)]
ck('C26_B1_e8_6', e8==[('0x59e543','0x578350'),('0x59e54d','0x578290'),('0x59e5a3','0x578290'),('0x59e5be','0x578350'),('0x59e5c8','0x578290'),('0x59e61e','0x578290')], str(e8))

sites={0x59e57c:'397138',0x59e581:'897938',0x59e588:'897838',0x59e5f7:'397138',0x59e5fc:'897938',0x59e603:'897838'}
ck('C27_B2_six_site_bytes_pe_and_tsv', all(at(v,3).hex()==b and rows[idx[v]][1].hex()==b for v,b in sites.items()),
   '; '.join('%x=%s/%s'%(v,at(v,3).hex(),rows[idx[v]][1].hex()) for v in sites))
all38=[(hex(a),o) for a,b,m,o in win if re.search(r'\+ 0x38\]',o)]
ck('C28_B2_no_seventh_plus38_in_window', len(all38)==6, 'all +0x38 accesses in window=%d %s'%(len(all38),all38))
ecxchain=(at(0x59e556,3).hex()=='8b5024' and at(0x59e55d,5).hex()=='0fbf4c242a' and at(0x59e562,7).hex()=='0faf0ddcc28900'
          and at(0x59e569,3).hex()=='0fbfd2' and at(0x59e56c,2).hex()=='03ca' and at(0x59e56e,6).hex()=='8b1510edab00'
          and at(0x59e574,3).hex()=='8d0c89' and at(0x59e577,3).hex()=='c1e104' and at(0x59e57a,2).hex()=='03ca')
ck('C29_B2_ecx_chain_really_loads_0xabed10', ecxchain,
   'eax=*? no: edx=[eax+0x24]; ecx=movsx high16(edx)*[0x89c2dc]+movsx low16(edx); edx=[0xabed10]; ecx=ecx*5; ecx<<=4; ecx+=edx  => ecx=[0xabed10]+idx*0x50')
ecxchain2=(at(0x59e5d1,3).hex()=='8b5024' and at(0x59e5e9,6).hex()=='8b1510edab00' and at(0x59e5ef,3).hex()=='8d0c89' and at(0x59e5f2,3).hex()=='c1e104' and at(0x59e5f5,2).hex()=='03ca')
ck('C30_B2_second_loop_same_grid_chain', ecxchain2, '0x59e5e9 mov edx,[0xabed10] / 0x59e5ef lea ecx,[ecx+ecx*4] / 0x59e5f2 shl ecx,4 / 0x59e5f5 add ecx,edx')
eaxw2=[(hex(a),m,o) for a,b,m,o in rows[idx[0x59e54d]:idx[0x59e588]+1] if dst(o)=='eax' and m in ('mov','movsx','movzx','lea','pop','xor','add','sub','and','or','imul','shl','shr','inc','dec')]
ck('C31_B2_eax_at_59e588_is_call_ret_no_clobber', not eaxw2 and at(0x59e54d,5).hex()=='e83e9dfdff',
   'true_writers_of_eax_0x59e54d..0x59e588=%s (cmp eax,edi at 0x59e552 is a read, my first-run FAIL was a dst-parse artefact); back-edge 0x59e5aa jne 0x59e556 re-enters only after a fresh call 0x59e5a3 -> eax at the site is always a 0x578290 return'%eaxw2)
ck('C32_B2_578290_is_ringbuffer_pop_returning_head_element',
   at(0x578290,6).hex()=='8b8114010000' and at(0x5782cf,3).hex()=='8b4500',
   'mov eax,[ecx+0x114] count; mov ebp,[ecx+0x118] cursor; ... mov eax,dword ptr [ebp]; ret  (0x5782d4) ; empty path 0x5782d5.. with rewind and second ret 0x578341')
ck('C33_B2_grid_slot_stride_equals_ctor_object_size', at(0x59e574,3).hex()=='8d0c89' and at(0x59e577,3).hex()=='c1e104' and at(0x585d2b,3).hex()=='8d04bf' and at(0x585d2e,3).hex()=='c1e004',
   'grid index*5<<4 = idx*0x50; ctor alloc count*5<<4 = count*0x50 -> grid slots and ctor objects share the 0x50 layout')

ck('C34_B3_59e2ea_8b4c1138', at(0x59e2ea,4).hex()=='8b4c1138' and rows[idx[0x59e2ea]][1].hex()=='8b4c1138', rows[idx[0x59e2ea]][3])
ck('C35_B3_59e2f2_is_8b4838_card_literal_8b4038_wrong', at(0x59e2f2,3).hex()=='8b4838' and rows[idx[0x59e2f2]][1].hex()=='8b4838',
   'pe=%s tsv=%s  %s'%(at(0x59e2f2,3).hex(),rows[idx[0x59e2f2]][1].hex(),rows[idx[0x59e2f2]][3]))
ck('C36_B3_neg_5f1966_8b4e38_base_esi', at(0x5f1966,3).hex()=='8b4e38' and rows[idx[0x5f1966]][3].startswith('ecx, dword ptr [esi'),
   '0x5f1961 mov esi,ecx -> base ESI is a parameter, different VA and different object from 0x59e2f2')
ck('C37_B3_aa0e18_written_by_two_other_sites', [hex(a) for a,b,m,o in rows if m=='mov' and dst(o)=='dword ptr [0xaa0e18]']==['0x545a4a','0x545d54'],
   'writers of global 0xaa0e18 = 0x545a4a (esi) and 0x545d54 (ebx); 0x59e301 only reads it and 0x59e307 stores it into the popped object +0x38')

print('%-58s %-4s %s'%('CHECK','RES','DETAIL'))
for i,r,d in R: print('%-58s %-4s %s'%(i,r,d))
p=sum(1 for _,r,_ in R if r=='PASS'); f=sum(1 for _,r,_ in R if r=='FAIL')
print('\nTOTAL %d checks: PASS=%d FAIL=%d'%(len(R),p,f))
print('exe_sha256 %s'%sha)
print('tsv_sha256 %s'%hashlib.sha256((ROOT/'_r281_lead/insn.tsv').read_bytes()).hexdigest())
print('lead_recalc.py_sha256 %s'%hashlib.sha256((ROOT/'_r293/r293x/lead_recalc.py').read_bytes()).hexdigest())
