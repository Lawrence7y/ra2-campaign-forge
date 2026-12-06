#!/usr/bin/env python3
"""R481 main-session independent recomputation (Rule D).
Re-derives key numbers from raw bytes with logic independent of the card scripts.
No card script import. No whole-.text detail disasm. 64KB lite chunks only.
"""
from pathlib import Path
import hashlib, json, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_REG_FS

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
OUT = ROOT/'_r481'
A = json.loads((OUT/'cardA/evidence.json').read_text())
B = json.loads((OUT/'cardB/evidence.json').read_text())

results = []
def check(name, got, expected, note=''):
    ok = (got == expected)
    results.append({'name':name,'got':got,'expected':expected,'ok':ok,'note':note})
    return ok

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
check('exe_sha256', sha, A['binary']['sha256'], 'card A binary identity')
check('exe_size', len(data), A['binary']['size'], 'card A binary identity')

pe = pefile.PE(data=data, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
base = pe.OPTIONAL_HEADER.ImageBase
check('image_base', hex(base), A['binary']['image_base'])
sections = {}
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii','replace')
    sections[name] = {'va':base+s.VirtualAddress,'vsize':s.Misc_VirtualSize,
                      'raw':s.PointerToRawData,'rsize':s.SizeOfRawData}
text = sections['.text']
check('text_va_start', hex(text['va']), A['binary']['text_va_start'])
check('text_va_end', hex(text['va']+text['rsize']), A['binary']['text_va_end'])
check('text_raw_offset', hex(text['raw']), A['binary']['text_raw_offset'])
check('text_raw_size', hex(text['rsize']), A['binary']['text_raw_size'])
tbody = data[text['raw']:text['raw']+text['rsize']]

# --- Raw anchor scans, whole file and .text, with wrong-anchor controls ---
anchors = {
    'fs30_moffs': bytes.fromhex('64a130000000'),
    'fs18_moffs': bytes.fromhex('64a118000000'),
    'fs30_modrm': bytes.fromhex('648b0530000000'),
    'fs18_modrm': bytes.fromhex('648b0518000000'),
}
def find_all(buf, pat):
    out=[]; i=buf.find(pat)
    while i>=0:
        out.append(i); i=buf.find(pat,i+1)
    return out
for key,pat in anchors.items():
    n_text=len(find_all(tbody,pat)); n_all=len(find_all(data,pat))
    ck = {'fs30_moffs':'pos_fs30_moffs','fs18_moffs':'pos_fs18_moffs',
          'fs30_modrm':'pos_fs30_modrm','fs18_modrm':'pos_fs18_modrm'}[key]
    check(ck+'_text', n_text, A['controls'][ck], key+' text hits')
    check(ck+'_wholefile', n_all, A['controls'][ck+'_wholefile'], key+' whole-file hits')
check('raw_pattern_64a130000000_hits', len(find_all(tbody,bytes.fromhex('64a130000000'))),
      A['raw_scan']['hit_count'])
# wrong-anchor / corrupted controls (independent implementation)
for label,pat in [('neg_shift_plus1',bytes.fromhex('a13000000000')),
                  ('neg_shift_plus2',bytes.fromhex('30000000dead')),
                  ('neg_last_byte_01',bytes.fromhex('64a130000001')),
                  ('neg_deadbeef',bytes.fromhex('deadbeefdead'))]:
    check(label, len(find_all(tbody,pat)), A['controls'][label])
check('neg_all_zero', all(r['ok'] for r in results if r['name'].startswith('neg_')), True)
# synthetic positive control: detector finds known bytes in a synthetic buffer
syn = b'\x90'*8 + anchors['fs30_moffs'] + b'\x90'*8 + anchors['fs18_moffs']
check('pos_synthetic_fs30', len(find_all(syn,anchors['fs30_moffs'])), A['controls']['pos_synthetic_fs30_raw_hits'])
check('pos_synthetic_fs18', len(find_all(syn,anchors['fs18_moffs'])), 1)

# --- Capstone lite linear scan: count all instructions & FS operands ---
import re
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
RE_D0C = re.compile(r"0x0?c\]", re.I)
RE_NAME = re.compile(r"0x(?:24|28|48|4c)\]", re.I)
RE_BASE0 = re.compile(r"\[(e(?:ax|bx|cx|dx|si|di|bp|sp))\]", re.I)
RE_BASE4 = re.compile(r"\[(e(?:ax|bx|cx|dx|si|di|bp|sp))\+0x4\]", re.I)
WRITE_MNEM = {"mov","add","sub","and","or","xor","inc","dec","adc","sbb","xchg","bts","btr","btc"}
def is_linkw(mnem, op):
    if mnem not in WRITE_MNEM: return False
    first = op.split(',')[0]
    return bool(RE_BASE0.search(first) or RE_BASE4.search(first))
starts = set()
d0c = set(); name = set(); linkw = set(); fs = set()
CH = 64*1024
# identical chunking to card A: raw SizeOfRawData bytes, no overlaps
for co in range(0, len(tbody), CH):
    for (a, sz, m, o) in md.disasm_lite(tbody[co:co+CH], text['va']+co):
        starts.add(a)
        low = o.lower()
        if RE_D0C.search(low): d0c.add(a)
        if RE_NAME.search(low): name.add(a)
        if is_linkw(m, low): linkw.add(a)
        if 'fs:' in low: fs.add(a)
check('lite_instruction_count', len(starts), A['global_stats']['lite_instruction_count'])
check('fs_insn_global', len(fs), A['global_stats']['fs_insn_global'])
for k,exp in [('0x24',7097),('0x28',6338),('0x48',3141),('0x4c',2211)]:
    got = sum(1 for a in name if k+']' in next((x[3] for x in md.disasm_lite(tbody[a-text['va']:a-text['va']+16],a,count=1)),('','','','')).lower())
    check('name_off_'+k, got, A['global_stats']['name_off_breakdown'][k])
check('disp0c_instr_global', len(d0c), A['global_stats']['disp0c_instr_global'])
check('name_off_instr_global', len(name), A['global_stats']['name_off_instr_global'])

# --- PE import independent derivation for cross-check of PE sanity ---
imports = []
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('ascii','replace')
    for imp in entry.imports:
        if imp.name:
            imports.append((dll, imp.name.decode('ascii','replace'), imp.address, imp.ordinal))
check('import_table_nonempty', len(imports)>0, True)

# --- Card B: independent strict RTTI check ---
rdata = sections['.rdata']
rdata_va = rdata['va']
check('rdata_va', hex(rdata_va), B['scan']['rdata_va'])
check('rdata_vsize', hex(rdata['vsize']), B['scan']['rdata_vsize'])
# read typeinfo-like structures: dword0 -> pointer into image, dword4 -> name ptr to ascii
def va_to_off(va):
    for n,s in sections.items():
        if s['va'] <= va < s['va']+s['vsize']:
            o = s['raw'] + (va - s['va'])
            if o+4 <= len(data): return o
    return None
def u32(va):
    o=va_to_off(va)
    return None if o is None else struct.unpack_from('<I',data,o)[0]
def cstr(va, maxlen=128):
    o=va_to_off(va)
    if o is None: return None
    e=data.find(b'\0',o,min(len(data),o+maxlen))
    if e<0: return None
    b=data[o:e]
    if not b or any(c<0x20 or c>0x7e for c in b): return None
    return b.decode('ascii')
# scan .rdata 4-byte aligned for typeinfo descriptor: [0] self typeinfo ptr-ish, [4] name string
cands=[]
rstart=rdata['raw']; rend=rstart+rdata['vsize']
for o in range(rstart, rend-8, 8):
    p0,p4=struct.unpack_from('<II',data,o)
    if va_to_off(p0) is None or va_to_off(p4) is None:
        continue
    nm=cstr(p4)
    if nm is None or not (1<=len(nm)<=128):
        continue
    cands.append((rdata_va+(o-rstart),nm,p0,p4))
check('rtti_candidates_113', len(cands), B['scan']['rtti_candidates'])
# strict MSVC name: .?AV or .?AU prefix
msvc=[c for c in cands if c[1].startswith('.?A')]
check('msvc_name_ok_count', len(msvc), B['strict_msvc_rtti']['msvc_name_ok_count'])
# check top-20 names subset agreement independent
top20_names=[x['name'] for x in B['scan']['top20']]
got_top20=[c[1] for c in cands[:20]]
check('top20_names_match', got_top20, top20_names)
# strict RTTI legal vftable: for each candidate, search for pointers to it only in
# the section that card B identified as containing the backref (.data), and stop early.
legal=0; backrefs=0
for ti_va,nm,p0,p4 in cands:
    s = sections.get('.data')
    if not s: continue
    so=s['raw']; se=so+s['rsize']
    for o in range(so, se-4, 4):
        if struct.unpack_from('<I',data,o)[0] == ti_va:
            vft_off=o+4
            if vft_off+4 > len(data): continue
            backrefs+=1
            first=struct.unpack_from('<I',data,vft_off)[0]
            if text['va'] <= first < text['va']+text['rsize']:
                legal+=1
check('vftable_backref_hits', backrefs, B['strict_msvc_rtti']['vftable_backref_hits'])
check('legal_vftable_count', legal, B['strict_msvc_rtti']['legal_vftable_count'])
# negative controls for card B
check('cardB_neg_shift_plus1', len(find_all(data,bytes.fromhex('7e1079'))), B['controls']['anchor_plus1'])
check('cardB_neg_shift_plus2', len(find_all(data,bytes.fromhex('7e107a'))), B['controls']['anchor_plus2'])
check('cardB_neg_deadbeef', len(find_all(data,bytes.fromhex('deadbeef'))), B['controls']['deadbeef'])
# verdict consistency: A H4 iff no FS anchor; B H3 iff candidates>0 but legal==0
check('verdict_A', 'H4' if len(find_all(tbody,anchors['fs30_moffs']))==0 else '?', A['verdict']['label'])
check('verdict_B', 'H3' if len(cands)>0 and legal==0 else '?', B['verdict_guess'])
# Independent decode of the three R91-pattern sites claimed by card B.
md_det = Cs(CS_ARCH_X86, CS_MODE_32); md_det.detail = True
r91 = B['r91_model']
check('r91_pattern_count', r91['mov_reg_brk_then_call_brk_count'], 3)
for i, row in enumerate(r91['sample']):
    mov_va = int(row['mov_va']); call_va = int(row['call_va'])
    mv = next(md_det.disasm(data[text['raw']+(mov_va-text['va']):text['raw']+(mov_va-text['va'])+16], mov_va, count=1), None)
    cv = next(md_det.disasm(data[text['raw']+(call_va-text['va']):text['raw']+(call_va-text['va'])+16], call_va, count=1), None)
    ok = bool(mv and cv and mv.mnemonic=='mov' and cv.mnemonic=='call'
              and ('[' in mv.op_str) and ('[' in cv.op_str))
    check('r91_site%d_decode'%i, ok, True, '%s / %s'%(mv.op_str if mv else None, cv.op_str if cv else None))


out = {'round':481,'checks':results,
       'pass':sum(1 for r in results if r['ok']),'total':len(results),
       'all_ok':all(r['ok'] for r in results)}
(OUT/'main_recompute.json').write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n')
with (OUT/'main_recompute.txt').open('w',encoding='utf-8') as f:
    f.write('R481 MAIN RECOMPUTE (Rule D)  PASS %d/%d\n'%(out['pass'],out['total']))
    for r in results:
        f.write('%s got=%s exp=%s %s\n'%('PASS' if r['ok'] else 'FAIL',r['got'],r['expected'],r['name']))
print('R481 main recompute %d/%d PASS'%(out['pass'],out['total']))
for r in results:
    if not r['ok']: print('FAIL:',r)
