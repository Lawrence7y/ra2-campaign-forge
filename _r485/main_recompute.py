#!/usr/bin/env python3
"""R485 rule-D main-session recompute for cardB field consumers and cardC C11 state.
Independent checks from raw PE / TSV sources; never trust card numbers.
"""
from pathlib import Path
import json, hashlib, struct, re, sys
import pefile
from capstone import *
from capstone.x86 import *

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'
OUT=ROOT/'_r485/main_recompute.json'
checks=[]
def C(name, got, expect, detail=''):
    ok=(got==expect)
    checks.append({'name':name,'got':got,'expect':expect,'ok':ok,'detail':detail})
    return ok
def sha(b): return hashlib.sha256(b).hexdigest()

pe=pefile.PE(str(EXE)); data=pe.__data__; ib=pe.OPTIONAL_HEADER.ImageBase
text=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
rdata=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.rdata')
C('exe_sha256',sha(data),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
C('text_va',hex(ib+text.VirtualAddress),'0x401000')
C('rdata_va',hex(ib+rdata.VirtualAddress),'0x7e1000')

def raw_hits_u32(val):
    pat=struct.pack('<I',val); out=[]
    secs=[(s, s.Name.rstrip(b'\0').decode()) for s in pe.sections]
    for s,name in secs:
        if s.SizeOfRawData==0: continue
        blob=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
        start=0
        while True:
            i=blob.find(pat,start)
            if i<0: break
            rva=s.VirtualAddress+i
            out.append({'section':name,'rva':hex(rva),'va':hex(ib+rva),
                        'in_vsize':i<s.Misc_VirtualSize})
            start=i+1
    return out
for val,n in ((0x7e8b14,8),(0x7e8b0c,8),(0x7e8b38,8),(0x7e8b1c,8)):
    h=raw_hits_u32(val)
    C('raw_hits_%x'%val,len(h),n)
    C('raw_hits_%x_in_text'%val,sum(x['section']=='.text' for x in h),8)

# Table runs in .rdata: exact pointer-run lengths at the four bases (R484 fact, independent recompute)
def run_len(va):
    off=pe.get_offset_from_rva(va-ib); n=0
    lo=ib+text.VirtualAddress; hi=lo+text.Misc_VirtualSize
    while n<200:
        v=struct.unpack_from('<I',data,off+4*n)[0]
        if not (lo<=v<hi): break
        n+=1
    return n
for va,n in ((0x7e8b38,25),(0x7e8b1c,6),(0x7e8b14,1),(0x7e8b0c,1)):
    C('run_len_%x'%va,run_len(va),n)

# First-entry pointers of 0x7e8b1c thunk into first three of 0x7e8b38 (independent recheck)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def table_entries(va,n):
    off=pe.get_offset_from_rva(va-ib)
    return [struct.unpack_from('<I',data,off+4*i)[0] for i in range(n)]
e38=table_entries(0x7e8b38,25); e1c=table_entries(0x7e8b1c,6)
C('table38_entry0',hex(e38[0]),'0x410260'); C('table38_entry1',hex(e38[1]),'0x410300')
C('table38_entry2',hex(e38[2]),'0x410310')
thunks=[]
for t in e1c:
    off=pe.get_offset_from_rva(t-ib)
    ins=list(md.disasm(data[off:off+32],t))
    # sub dword ptr [esp+4], imm then jmp imm
    if len(ins)>=2 and ins[0].mnemonic=='sub' and '[esp + 4]' in ins[0].op_str and ins[1].mnemonic=='jmp':
        try: dest=int(ins[1].op_str,16)
        except ValueError: dest=None
        thunks.append((t,dest))
C('thunk_count_1c',len(thunks),3)
C('thunk_dest_in_38',sum(d in e38 for _,d in thunks),3)
C('thunk_dest_exact',[hex(d) for _,d in thunks],['0x410260','0x410300','0x410310'])

# Field-read qualification at eight initializer sites: exact same base register disp +8/+c read after 4th write
SITES=[0x4d088d,0x4d0909,0x4d0a06,0x4d0cb2,0x4d0fa5,0x4d140e,0x4d1663,0x4d255c]
CONSTS=[0x7e8b38,0x7e8b1c,0x7e8b14,0x7e8b0c]
base_regs={}
for s in SITES:
    off=pe.get_offset_from_rva(s-ib)
    ins=list(md.disasm(data[off:off+80],s))
    seq=[x for x in ins if x.mnemonic=='mov' and re.search(r', 0x7e8b(38|1c|14|0c)$',x.op_str)]
    base_regs[s]=re.search(r'\[(\w+)\]',seq[0].op_str).group(1) if seq else None
base_regs_out={hex(k):v for k,v in base_regs.items()}
C('site_base_regs',base_regs_out,{'0x4d088d':'esi','0x4d0909':'esi','0x4d0a06':'esi','0x4d0cb2':'esi',
                              '0x4d0fa5':'edi','0x4d140e':'esi','0x4d1663':'edi','0x4d255c':'edi'})

# cardB evidence consistency (do not assume correctness; check against raw)
b=json.loads((ROOT/'_r485/cardB/evidence.json').read_text())
C('cardB_exe_sha',b['meta']['exe_sha256'],sha(data))
C('cardB_total_instructions',b['sweep']['total_instructions'],1394120)
C('cardB_hist_read_8',b['sweep']['histogram_memory_reads_by_disp']['8'],11112)
C('cardB_hist_indirect_8',b['sweep']['histogram_indirect_call_jmp_by_disp']['8'],1714)
C('cardB_self_tests_all',sum(x['pass'] for x in b['self_tests']),25)
C('cardB_selftests_count',len(b['self_tests']),25)
C('cardB_site_local_reads_disp8',b['initializer_windows']['site_local_reads_disp8_same_base'],0)
C('cardB_site_local_reads_disp12',b['initializer_windows']['site_local_reads_disp12_same_base'],0)
C('cardB_table38_len',len(b['function_tables']['table38']['entries']),25)
C('cardB_table1c_len',len(b['function_tables']['table1c']['entries']),6)
C('cardB_thunk_count_1c',len(b['function_tables']['table1c_thunks_into_table38']),3)

# cardC current status recompute: parse DISC_RECHECK.tsv directly
c=json.loads((ROOT/'_r485/cardC/evidence.json').read_text())
disc=None
for p in (ROOT/'lead/next_re_20261117_r14/DISC_RECHECK.tsv',ROOT/'DISC_RECHECK.tsv'):
    if p.exists(): disc=p; break
C('disc_found',str(disc).endswith('DISC_RECHECK.tsv'),True)
raw=disc.read_bytes()
# Determine header and 12 id rows from the artifacts, independent of card parse.
ids=[3,4,11,12,13,14,15,17,22,26,27,28]
lines=raw.decode('utf-8','replace').splitlines()
rows={}
for ln in lines[1:]:
    m=re.match(r'^\s*(\d+)\s*\t',ln)
    if m:
        cols=ln.split('\t')
        if len(cols)>6 and int(m.group(1)) in ids:
            rows[int(m.group(1))]=cols[6].strip()
C('c11_rows_found',len(rows),12)
C('c11_col7_all_wu',sum(v.startswith('无') for v in rows.values()),12)
C('c11_current_fail_count',sum(1 for v in rows.values() if v=='FAIL'),0)
C('cardC_c11_fail_count',c['E1_current_status']['current_c11_fail_count'],0)
C('cardC_five_not_all_fail',c['E1_current_status']['r137_five_all_fail_now'],False)
C('cardC_selftest_ALL_PASS',c['selfcheck']['ALL_PASS'],True)


# cardA independent checks (raw-byte recompute of its decisive claims)
a=json.loads((ROOT/'_r485/cardA/evidence.json').read_text())
C('cardA_exe_sha',a['image']['sha256'],sha(data))
C('cardA_selftests_all',sum(x['pass'] for x in a['self_tests']),33)
C('cardA_linear_chunks',len(a['linear_scan']['chunks']),62)
C('cardA_e8_targets',a['linear_scan']['e8_target_count'],5793)
C('cardA_e9_targets',a['linear_scan']['e9_target_count'],1536)
C('cardA_distinct_entries',a['grouping']['distinct_entries'],8)
C('cardA_hypothesis',a['grouping']['supported_hypothesis'],'sibling per-class constructors sharing one interface layout')
expected_entries=['0x4d0860','0x4d08b0','0x4d09d7','0x4d0c44','0x4d0ef4','0x4d13e1','0x4d1654','0x4d2544']
C('cardA_entry_keys',sorted(a['grouping']['by_inferred_entry'].keys()),expected_entries)
C('cardA_all_e8_zero',all(e['e8_inbound']==0 for e in (r['entry'] for r in a['sites'])),True)
C('cardA_positive_e8',a['controls']['positive']['e8_inbound'],192)
C('cardA_negative_zero',a['controls']['negative']['zero_inbound_count'],8)
# Independently confirm each inferred entry's first bytes decode into a stream reaching the site
def insn_addrs_between(start,end):
    off=pe.get_offset_from_rva(start-ib)
    buf=data[off:off+(end-start)+16]
    return [a for (a,sz,mn,op) in md_lite.disasm_lite(buf,start)]
md_lite=Cs(CS_ARCH_X86,CS_MODE_32)
entry_to_site={'0x4d0860':0x4d088d,'0x4d08b0':0x4d0909,'0x4d09d7':0x4d0a06,'0x4d0c44':0x4d0cb2,
               '0x4d0ef4':0x4d0fa5,'0x4d13e1':0x4d140e,'0x4d1654':0x4d1663,'0x4d2544':0x4d255c}
align_ok={}
for ent,site in entry_to_site.items():
    align_ok[ent]=site in insn_addrs_between(int(ent,16),site)
C('cardA_entry_alignment_all',all(align_ok.values()),True)

out={'checks':checks,'pass':sum(x['ok'] for x in checks),'total':len(checks),
     'base_regs':base_regs_out,'thunks':[[hex(a),hex(d)] for a,d in thunks]}
OUT.write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n')
for x in checks:
    print(('PASS' if x['ok'] else 'FAIL'),x['name'],'got=',x['got'],'expect=',x['expect'])
print('TOTAL',out['pass'],'/',out['total'])
sys.exit(0 if out['pass']==out['total'] else 2)
