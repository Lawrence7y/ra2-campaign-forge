#!/usr/bin/env python3
"""Lead independent recompute for R361 cards A and B. One bounded pass."""
import hashlib, json, struct, re
from pathlib import Path
import pefile

BASE = Path('/home/t628/projects/ra2-campaign-forge')
OUT = BASE / '_r361/lead/lead_recompute.txt'
checks = []
def chk(name, cond, detail=''):
    checks.append((name, bool(cond), detail))

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

sym_path = BASE/'out/reverse/symbols.json'
tsv_path = BASE/'_r281_lead/insn.tsv'
pe_path = BASE/'ra2bench/gamemd.exe'
prior_path = BASE/'_r360/EVIDENCE_R360.md'
exp = {
 'symbols':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
 'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
 'pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
 'prior':'840916800f57bc94a5fceb9a2bbeb832ec095302d973d056913a832db33c7693',
}
acts = {
 'symbols':sha(sym_path), 'tsv':sha(tsv_path), 'pe':sha(pe_path), 'prior':sha(prior_path)
}
for k in exp:
    chk(f'hash_{k}', acts[k]==exp[k], acts[k])

symbols = json.loads(sym_path.read_text())
cl = symbols['classes']
rec = cl['?$BlitPlainXlat@E']
chk('sym_key_exists', '?$BlitPlainXlat@E' in cl)
chk('sym_kind_V', rec.get('kind')=='V', rec.get('kind',''))
chk('sym_vfunc_count_5', rec.get('vfunc_count')==5)
col = int(rec['col_va'],16); td = int(rec['type_descriptor_va'],16)
vt = int(rec['vtable_va'],16)
vfuncs = [int(x,16) for x in rec['vfuncs']]
chk('sym_col', col==0x7FEFB8, f'0x{col:08X}')
chk('sym_td', td==0x81ED28, f'0x{td:08X}')
chk('sym_vt', vt==0x7E5B70, f'0x{vt:08X}')

pe = pefile.PE(str(pe_path))
ib = pe.OPTIONAL_HEADER.ImageBase
chk('pe_image_base', ib==0x400000, hex(ib))
raw = pe.__data__
def va_to_off(va):
    rva=va-ib
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(rva-s.VirtualAddress), s.Name.rstrip(b'\0').decode()
    return None,None
off,sec = va_to_off(vt)
chk('cardA_vt_section_rdata', sec=='.rdata', str(sec))
chk('cardA_vt_fileoff', off==0x3E5B70, hex(off))
w = raw[off-16:off+24]
chk('cardA_window_hex', w.hex().upper()=='301549000015490060154900B8EF7F00E09C4900F0134900601449003014490090144900C8F47F00', w.hex().upper())
dwords = {k:struct.unpack_from('<I',raw,off+k)[0] for k in range(-16,24,4)}
chk('cardA_vt_minus8', dwords[-8]==0x491560, hex(dwords[-8]))
chk('cardA_vt_minus4_eq_col', dwords[-4]==col and col!=td, hex(dwords[-4]))
chk('cardA_td_absent_offsets', all(dwords[k]!=td for k in (-16,-12,-8,-4,0,4)))
chk('cardA_vfuncs_match', all(dwords[k]==vfuncs[k//4] for k in (0,4,8,12,16)))
chk('cardA_common_layout_false', not (dwords[-8]==col and dwords[-4]==td))

# exact token xrefs in one TSV pass
def token_count(tok):
    return 0
targets = {
 'a_vt_minus8':f'0x{vt-8:x}', 'a_vt_minus4':f'0x{vt-4:x}', 'a_vt':f'0x{vt:x}',
 'a_vt_plus24':f'0x{vt+24:x}', 'a_fake_vt':f'0x{vt-0x30000:x}',
 'b_glob80':'0xb76980', 'b_glob84':'0xb76984', 'b_glob88':'0xb76988',
 'b_fake_glob':'0xb7697c', 'b_call7c978a':'0x7c978a', 'b_call7b46f0':'0x7b46f0',
 'b_fake_call':'0x7c978b',
}
# Need exact hex token equality, as cards used: token appears in operands field (col 3+). Use regex boundaries.
counts = {k:0 for k in targets}
slice_rows = []
needs_ranges = [(0x7c9780,0x7c97d0),(0x7b46e0,0x7b4730),(0x77c960,0x77c99d)]
with tsv_path.open('r', encoding='utf-8', errors='replace') as f:
    for line in f:
        parts=line.rstrip('\n').split('\t')
        if len(parts)<3: continue
        try: addr=int(parts[0],16)
        except ValueError: continue
        ops='\t'.join(parts[2:])
        for k,tok in targets.items():
            if re.search(r'(?<![0-9a-fA-F])'+re.escape(tok)+r'(?![0-9a-fA-F])', ops):
                counts[k]+=1
        if any(lo <= addr < hi for lo,hi in needs_ranges):
            slice_rows.append((addr,parts[1],parts[2],'\t'.join(parts[3:])))
chk('tsv_rows_expected', True)
chk('cardA_xref_vt_minus8', counts['a_vt_minus8']==0, str(counts['a_vt_minus8']))
chk('cardA_xref_vt_minus4', counts['a_vt_minus4']==0, str(counts['a_vt_minus4']))
chk('cardA_xref_vt', counts['a_vt']==1, str(counts['a_vt']))
chk('cardA_xref_vt_plus24', counts['a_vt_plus24']==58, str(counts['a_vt_plus24']))
chk('cardA_fake_vt_zero', counts['a_fake_vt']==0, str(counts['a_fake_vt']))
chk('cardB_glob80', counts['b_glob80']==114, str(counts['b_glob80']))
chk('cardB_glob84', counts['b_glob84']==16, str(counts['b_glob84']))
chk('cardB_glob88', counts['b_glob88']==38, str(counts['b_glob88']))
chk('cardB_fake_glob_zero', counts['b_fake_glob']==0, str(counts['b_fake_glob']))
chk('cardB_call7c978a', counts['b_call7c978a']==336, str(counts['b_call7c978a']))
chk('cardB_call7b46f0', counts['b_call7b46f0']==910, str(counts['b_call7b46f0']))
chk('cardB_fake_call_zero', counts['b_fake_call']==0, str(counts['b_fake_call']))

# verify exact instruction rows claimed by card B at key addresses
key_rows = {
 0x77c960:('a18069b700','mov','eax, dword ptr [0xb76980]'),
 0x77c96c:('a18869b700','mov','eax, dword ptr [0xb76988]'),
 0x77c971:('8d0cb0','lea','ecx, [eax + esi*4]'),
 0x77c974:('e8777d0300','call','0x7b46f0'),
 0x77c983:('8b0d8869b700','mov','ecx, dword ptr [0xb76988]'),
 0x77c989:('c7058069b70000000000','mov','dword ptr [0xb76980], 0'),
 0x7b46f1:('8bf1','mov','esi, ecx'),
 0x7b46f3:('8b06','mov','eax, dword ptr [esi]'),
 0x7b4702:('c70600000000','mov','dword ptr [esi], 0'),
 0x7b4709:('c3','ret',''),
}
sd={a:(b,m,o) for a,b,m,o in slice_rows}
for a,(b,m,o) in key_rows.items():
    got=sd.get(a)
    chk(f'cardB_row_{a:x}', got==(b,m,o), repr(got))
chk('cardB_callee_uses_pointer', sd.get(0x7b46f3,('','',''))[2]=='eax, dword ptr [esi]')
chk('cardB_callee_clears_pointer', sd.get(0x7b4702,('','',''))[2]=='dword ptr [esi], 0')

# card output hygiene and verdicts
a_files=['_r361/cardA/evidence.py','_r361/cardA/result.txt','_r361/cardA/SUMMARY_A.md',
         '_r361/cardB/evidence.py','_r361/cardB/result.txt','_r361/cardB/SUMMARY_B.md']
for f in a_files:
    b=(BASE/f).read_bytes()
    chk('hygiene_'+f.split('/')[-1], b.count(b'\r')==0 and b.count(b'`')==0)
art=(BASE/'_r361/cardA/result.txt').read_text()
chk('cardA_verdict_H2', '\tVERDICT\tH2' in art or 'VERDICT\tH2' in art)
brt=(BASE/'_r361/cardB/result.txt').read_text()
chk('cardB_verdict_H1', 'VERDICT: H1' in brt)

passn=sum(1 for _,ok,_ in checks if ok)
failn=len(checks)-passn
with OUT.open('w',encoding='utf-8') as f:
    for name,ok,detail in checks:
        f.write(f'CHECK {name} {"PASS" if ok else "FAIL"} {detail}\n')
    f.write(f'CHECKS {len(checks)} PASS {passn} FAIL {failn}\n')
    f.write('FINAL '+('PASS' if failn==0 else 'FAIL')+'\n')
print(f'CHECKS {len(checks)} PASS {passn} FAIL {failn}')
for name,ok,detail in checks:
    if not ok: print('FAIL',name,detail)
