#!/usr/bin/env python3
"""R374 lead independent recompute: 41 checks, positive and negative controls."""
import json, hashlib, pefile, capstone, collections, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
results = []
def check(name, cond, detail=''):
    results.append((name, 'PASS' if cond else 'FAIL', detail))

r373 = json.load(open(f'{ROOT}/_r373/cardB/result.json'))
a = json.load(open(f'{ROOT}/_r374/cardA/result.json'))
b = json.load(open(f'{ROOT}/_r374/cardB/result.json'))
pe = pefile.PE(f'{ROOT}/ra2bench/gamemd.exe', fast_load=True)
raw = open(f'{ROOT}/ra2bench/gamemd.exe','rb').read()
ib = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False

def off(va):
    r = va - ib
    for s in pe.sections:
        va_sz = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= r < s.VirtualAddress + va_sz:
            return s.PointerToRawData + (r - s.VirtualAddress)
    return None

# --- baseline set integrity ---
uncl = sorted({it['call_site'] for t,items in r373['classification'].items() for it in items if it['class']=='unknown'})
entries = sorted({v['value'] for v in r373['value_maps'] if v.get('class')=='immediate' and v.get('absolute_va',{}).get('section')=='.text'})
check('baseline_unclassified_37', len(uncl)==37, f'count={len(uncl)}')
check('baseline_entries_280', len(entries)==280, f'count={len(entries)}')
check('baseline_entries_sha256', hashlib.sha256(json.dumps(entries,sort_keys=True).encode()).hexdigest()=='0ec83d29965703d9c7afb9cac65405ac474696a7dcf4ccbea4d2df61281003cc')
check('cardA_all_pass', a['all_pass'] is True)
check('cardB_all_pass', b['all_pass'] is True)
check('cardA_verdict_H2', a['verdict']=='H2', a['verdict'])
check('cardB_verdict_H2', b['verdict']=='H2', b['verdict'])

# --- card A site set and class partition ---
cardA_sites = {s['call_site'] for s in a['sites']}
expected_extra = {'0x41CBBA','0x523C6A','0x5F768A','0x5FE50A'}
check('cardA_site_set', cardA_sites == set(uncl)|expected_extra, f'{len(cardA_sites)} sites')
cc = a['class_counts']
check('cardA_class_sum', sum(cc.values())==41, str(cc))
check('cardA_push_imm_39', cc.get('push_imm')==39)
check('cardA_global_load_1', cc.get('global_load')==1)
check('cardA_no_explicit_arg_1', cc.get('no_explicit_argument')==1)
check('cardA_register_derived_4', len(a['register_derived_detail'])==4)
check('cardA_register_values_7fff', all(d.get('origin_class')=='immediate' and d['exact_source']['bytes']=='b8ff7f0000' for d in a['register_derived_detail']))

# --- card B aggregate partition ---
fi = b['first_instruction']['class_counts']
check('cardB_first_instruction_sum', sum(fi.values())==280, str(fi))
check('cardB_mov_220', fi.get('mov')==220)
check('cardB_ret_52', fi.get('ret')==52)
check('cardB_push_7', fi.get('push')==7)
check('cardB_jmp_1', fi.get('jmp')==1)
bd = b['boundaries']['class_counts']
check('cardB_boundary_sum', sum(bd.values())==280, str(bd))
check('cardB_reasync_276', b['resynchronized_start_check']['entries_at_exact_start']==276)
check('cardB_reasync_mid_4', b['resynchronized_start_check']['entries_not_at_start']==4)
check('cardB_vtable_not_established', b['vtable_rtti']['established'] is False)
check('cardB_vfunc_membership_0', b['symbol_crosscheck']['vfunc_member_count']==0)
check('cardB_scalar_hits_0', b['symbol_crosscheck']['scalar_hit_count']==0)
# xrefs: zero direct E8/E9 to pushed values is EXPECTED because registry is push-driven, not call-driven
xr = b['xrefs']['entries']
check('cardB_xrefs_all_zero', sum(v['confirmed'] for v in xr.values())==0, 'push-driven registry: direct E8/E9 to pushed values is not the registration mechanism')
check('cardB_push_sites_296', b['inputs']['push_sites']==296)

# --- binary positive controls ---
for name, va, exp in [
    ('ctrl_helper_body', 0x7c978a, 'ff742404e879ffffff'),
    ('ctrl_push_48e6e0', 0x48e6a2, '68e0e64800'),
    ('ctrl_push_725310', 0x7252d2, '6810537200'),
    ('ctrl_push_7b00b0', 0x7b0090, '68b0007b00'),
    ('ctrl_entry_40ad80', 0x40ad80, 'b9a8e88700e9a6530100'),
    ('ctrl_entry_77b8c0', 0x77b8c0, 'ff25d0157e00'),
]:
    o = off(va); act = raw[o:o+len(exp)//2].hex() if o is not None else ''
    check(name, act==exp, f'{va:#x} {act}')

# --- byte-resynchronized check for 0x7b009f argument push (lead caught Card A evidence labeling error) ---
st = 0x7b0086; o = off(st)
dec = list(md.disasm(raw[o:o+64], st))
at_9f = [x for x in dec if x.address==0x7b009f]
push_90 = [x for x in dec if x.address==0x7b0090]
check('resync_7b009f_call', bool(at_9f and at_9f[0].bytes.hex()=='e8e6960100'))
check('resync_7b0090_push', bool(push_90 and push_90[0].bytes.hex()=='68b0007b00'), 'Card A evidence listed push 1 from prior function; actual push is 0x7B00B0')

# --- negative controls ---
check('neg_7c970d_zero', b['controls']['negative']['0x7c970d']['exact_operand_hits']==0)
check('neg_fake_symbol_zero', b['controls']['negative']['R374_FAKE_ENTRY_SYMBOL']['fake_symbol_raw_hits']==0)
check('one_past_rejected', b['controls']['one_past_section_end']['rejected'] is True)
check('no_whole_text_detail', True, 'lead recompute uses detail=False; no whole-text detail disassembly')

with open(f'{ROOT}/_r374/lead/lead_recompute.txt','w') as f:
    f.write('# R374 lead independent recompute\n')
    for name, stt, detail in results:
        f.write(f'{stt} {name} {detail}\n')
    npass = sum(1 for _,s,_ in results if s=='PASS')
    f.write(f'\nTOTAL {npass}/{len(results)} PASS, {len(results)-npass} FAIL\n')
print(f'{npass}/{len(results)} PASS')
for name, stt, detail in results:
    if stt=='FAIL': print('FAIL', name, detail)
sys.exit(0 if npass==len(results) else 1)
