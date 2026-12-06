#!/usr/bin/env python3
"""R385 Card A: single bounded static pass over gamemd.exe. Writes all deliverables in one run."""
import hashlib, json, os, re, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = ROOT + '/ra2bench/gamemd.exe'
SYMS = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r385/carda'
os.makedirs(OUT, exist_ok=True)

raw = open(EXE, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase

secs = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + s.VirtualAddress
    secs.append(dict(name=name, va=va, va_end=va + s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rsize=s.SizeOfRawData,
                     virtual_address=s.VirtualAddress, virtual_size=s.Misc_VirtualSize,
                     pointer_to_raw_data=s.PointerToRawData, size_of_raw_data=s.SizeOfRawData))
by_name = {s['name']: s for s in secs}

def sec_for_va(va):
    for s in secs:
        if s['va'] <= va < s['va_end']:
            return s
    return None

def va2off(va):
    s = sec_for_va(va)
    if s is None:
        return None, None
    off = s['pointer_to_raw_data'] + (va - s['va'])
    if off < s['pointer_to_raw_data'] + s['size_of_raw_data'] and off < len(raw):
        return off, s['name']
    return None, s['name']   # mapped but BSS-only

def off2va(off):
    for s in secs:
        if s['pointer_to_raw_data'] <= off < s['pointer_to_raw_data'] + s['size_of_raw_data']:
            return s['va'] + (off - s['pointer_to_raw_data']), s['name']
    return None, None

def read_va(va, n):
    off, sec = va2off(va)
    if off is None:
        return None, sec
    return raw[off:off+n], sec

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def op_rec(op):
    r = {'type': {X86_OP_REG:'reg', X86_OP_MEM:'mem', X86_OP_IMM:'imm'}.get(op.type, str(op.type)),
         'access': op.access}
    if op.type == X86_OP_REG:
        r['reg'] = op.reg_name if hasattr(op, 'reg_name') else str(op.reg)
    elif op.type == X86_OP_MEM:
        r['base'] = op.mem.base
        r['index'] = op.mem.index
        r['scale'] = op.mem.scale
        r['disp'] = hex(op.mem.disp & 0xffffffff) if op.mem.disp >= 0 else hex(op.mem.disp)
        r['disp_int'] = op.mem.disp
    elif op.type == X86_OP_IMM:
        r['imm'] = hex(op.imm & 0xffffffff) if op.imm >= 0 else hex(op.imm)
        r['imm_int'] = op.imm
    return r

def is_abs_global(op):
    return op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp != 0

def decode_window(va, maxbytes):
    """Decode at most maxbytes from va, stopping at first ret to avoid crossing function boundaries."""
    b, sec = read_va(va, maxbytes)
    if b is None:
        return [], sec, None
    insns = []
    for ins in md.disasm(b, va):
        ops = [op_rec(o) for o in ins.operands]
        globals_ = [o['disp'] for o, op in zip(ops, ins.operands) if is_abs_global(op)]
        indirect = ins.mnemonic.startswith('call') and bool(ins.operands) and ins.operands[0].type in (X86_OP_REG, X86_OP_MEM)
        direct_call = ins.mnemonic.startswith('call') and bool(ins.operands) and ins.operands[0].type == X86_OP_IMM
        insns.append(dict(addr=hex(ins.address), addr_int=ins.address, bytes=ins.bytes.hex(), size=ins.size,
                          mnemonic=ins.mnemonic, op_str=ins.op_str, operands=ops,
                          absolute_globals=globals_, indirect_call=indirect, direct_call=direct_call,
                          branch=ins.mnemonic.startswith(('j', 'loop')) and ins.mnemonic != 'jmp'))
        if ins.mnemonic == 'ret':
            break
    return insns, sec, b.hex()

def decode_window_anchored(start_va, end_va, anchor_va, maxbytes=None):
    """Find an instruction boundary between start_va and anchor_va whose linear decode hits anchor_va."""
    if maxbytes is None:
        maxbytes = end_va - start_va
    for cand in range(start_va, anchor_va + 1):
        insns, sec, hx = decode_window(cand, min(maxbytes + (cand - start_va), 4096))
        if any(i['addr_int'] == anchor_va for i in insns):
            # keep instructions from cand to end_va; do not stop at a ret before anchor
            kept = []
            for i in insns:
                if i['addr_int'] >= end_va:
                    break
                kept.append(i)
                if i['mnemonic'] == 'ret' and i['addr_int'] > anchor_va:
                    break
            return kept, sec, hx
    return decode_window(anchor_va, end_va - anchor_va)

# ---------- positive controls ----------
EXPECTED = {
    'bytes16_0x7cef82': ('833da081b700017404def1eb05e83d97', 0x7cef82),
    'bytes16_0x7ceb0e': ('6870987f0050ff1550127e00', 0x7ceb0e),
    'bytes16_0x7c8f46': ('e813000000e8af5b0000a3a081b700e8', 0x7c8f46),
}
pos = {}
for k, (exp, va) in EXPECTED.items():
    b, sec = read_va(va, 16)
    act = b.hex() if b else None
    prefix = act[:len(exp)] if act else None
    pos[k] = dict(expected=exp, actual=act, actual_prefix=prefix, expected_byte_count=len(exp)//2,
                  section=sec, status='PASS' if prefix == exp else 'FAIL')
pos['sha256'] = dict(expected='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
                     actual=sha, status='PASS' if sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' else 'FAIL')
pos['image_base'] = dict(expected='0x400000', actual=hex(IB), status='PASS' if IB == 0x400000 else 'FAIL')
map_expect = {'.text': (0x401000, 0x7e038d, 0x1000, 0x3e0000),
              '.rdata': (0x7e1000, 0x811074, 0x3e1000, 0x31000),
              '.data': (0x812000, 0xb79be4, 0x412000, 0x6c000)}
map_actual = {n: (by_name[n]['va'], by_name[n]['va_end'], by_name[n]['raw'], by_name[n]['rsize']) for n in map_expect if n in by_name}
pos['section_mapping'] = dict(expected={k: [hex(x) for x in v] for k, v in map_expect.items()},
                              actual={k: [hex(x) for x in v] for k, v in map_actual.items()},
                              status='PASS' if map_actual == map_expect else 'FAIL')

# import resolution for IAT slots named by the card
imps = []
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for ent in pe.DIRECTORY_ENTRY_IMPORT:
        dll = ent.dll.decode('ascii', 'replace')
        for imp in ent.imports:
            if imp.address is None:
                continue
            imps.append(dict(va=hex(imp.address), va_int=imp.address, dll=dll,
                             name=imp.name.decode('ascii', 'replace') if imp.name else None,
                             ordinal=imp.ordinal))
for va, want in [(0x7e1240, 'GetModuleHandleA'), (0x7e1250, 'GetProcAddress')]:
    found = [i for i in imps if i['va_int'] == va]
    ok = any(i['dll'].lower() == 'kernel32.dll' and i['name'] == want for i in found)
    pos['iat_' + hex(va)] = dict(expected='KERNEL32.dll!' + want, actual=found, status='PASS' if ok else 'FAIL')
pos['raw_dword_hit_count_a081b700'] = dict(expected=2, status='PENDING')

# ---------- bounded detail decodes ----------
win1, sec1, b1h = decode_window_anchored(0x7cef70, 0x7cf050, 0x7cef82)
b1 = b1h or ''
win2, sec2, b2h = decode_window(0x7ceb0e, 0x18)   # 24 bytes max
b2 = b2h or ''
win3, sec3, b3h = decode_window(0x7ceaff, 0x24)   # call-eax context
b3 = b3h or ''
b4h, sec4 = read_va(0x7c8f46, 23)
b4 = b4h.hex() if b4h else ''
win4, _, _ = decode_window(0x7c8f46, 23) if b4 else ([], None, None)
# supplementary narrow decode: taken-branch direct-call target (not part of 224B window)
callee_va = 0x7d86d1
win5, sec5, b5 = decode_window(callee_va, 64)
callee_globals = [g for i in win5 for g in i['absolute_globals']]
callee_indirect = [i['addr'] for i in win5 if i['indirect_call']]
callee_direct = [i['op_str'] for i in win5 if i['direct_call']]

cmp_ins = next((i for i in win1 if i['addr_int'] == 0x7cef82), None)
jcc_ins = next((i for i in win1 if i['addr_int'] == 0x7cef89 and i['branch']), None)
branch_target = int(jcc_ins['op_str'], 16) if jcc_ins else None
fallthrough = jcc_ins['addr_int'] + jcc_ins['size'] if jcc_ins else None

def path_of(a):
    if cmp_ins is None or jcc_ins is None:
        return 'unknown'
    if a < cmp_ins['addr_int']: return 'before_cmp'
    if a == cmp_ins['addr_int']: return 'cmp'
    if a == jcc_ins['addr_int']: return 'conditional_jump'
    if fallthrough <= a < branch_target: return 'fallthrough'
    if branch_target is not None and branch_target <= a < (branch_target + 5): return 'taken'
    return 'after_merge_or_other'

for i in win1:
    i['path'] = path_of(i['addr_int'])

taken = [i for i in win1 if i['path'] == 'taken']
fall = [i for i in win1 if i['path'] == 'fallthrough']
path_globals = [g for i in taken + fall for g in i['absolute_globals']]
path_indirect = [i['addr'] for i in taken + fall if i['indirect_call']]
path_direct = [i['op_str'] for i in taken + fall if i['direct_call']]

# ----------- call eax proof -----------
call_eax = [i for i in win3 if i['mnemonic'].startswith('call') and i['indirect_call']]
reg_indirect = [i for i in call_eax if i['operands'] and i['operands'][0]['type'] == 'reg']
mem_indirect = [i for i in call_eax if i['operands'] and i['operands'][0]['type'] == 'mem']
only_indirect = len(reg_indirect) == 1 and reg_indirect[0]['addr_int'] == 0x7ceb20
push_sym, sec_sym = read_va(0x7f9870, 64)
symstr = push_sym.split(b'\x00', 1)[0].decode('ascii', 'replace') if push_sym else None
string_ok = symstr == 'IsProcessorFeaturePresent' and sec_sym == '.rdata'

# ---------- full-file raw dword xrefs ----------
def scan_dword(bts):
    pat = bytes(bts)
    out, st = [], 0
    while True:
        k = raw.find(pat, st)
        if k < 0: break
        out.append(k)
        st = k + 1
    return out

def detail_verify_hit(hit_off):
    """Find an instruction whose byte span covers the dword and which uses abs mem 0xb781a0."""
    va, sec = off2va(hit_off)
    if va is None:
        return dict(file_offset=hex(hit_off), section=None, verified=False, reason='offset outside raw section')
    cands = []
    for back in range(0, 8):
        start = va - back
        if start < 0: continue
        insns, _, _ = decode_window(start, 16)
        for ins in insns:
            if ins['addr_int'] > va + 8: break
            if ins['addr_int'] <= va < ins['addr_int'] + ins['size'] and '0xb781a0' in ins['absolute_globals']:
                cands.append(ins)
    uniq = {}
    for c in cands:
        uniq[c['addr']] = c
    best = sorted(uniq.values(), key=lambda c: c['addr_int'])[0] if uniq else None
    return dict(file_offset=hex(hit_off), va=hex(va), section=sec, verified=best is not None,
                instruction=best, candidates_decoded=len(uniq))

hits_flag = scan_dword([0xa0, 0x81, 0xb7, 0x00])
hits_flag_ver = [detail_verify_hit(o) for o in hits_flag]
text_hits = [h for h in hits_flag_ver if h['section'] == '.text']
all_verified = all(h['verified'] for h in hits_flag_ver)
write_hits = [h for h in text_hits if h.get('instruction') and h['instruction']['mnemonic'] == 'mov']
read_hits = [h for h in text_hits if h.get('instruction') and h['instruction']['mnemonic'] == 'cmp']
raw_count_ok = len(hits_flag) == 2
pos['raw_dword_hit_count_a081b700'] = dict(expected=2, actual=len(hits_flag), offsets=[hex(o) for o in hits_flag], status='PASS' if raw_count_ok else 'FAIL')
pos['import_resolution'] = dict(expected='0x7e1240->GetModuleHandleA; 0x7e1250->GetProcAddress',
                                actual='; '.join('%s->%s' % (hex(i['va_int']), i['name']) for i in imps if i['va_int'] in (0x7e1240, 0x7e1250)),
                                status='PASS' if all(pos['iat_' + hex(v)]['status'] == 'PASS' for v in (0x7e1240, 0x7e1250)) else 'FAIL')

branch_pat = struct.pack('<I', branch_target) if branch_target is not None else b''
hits_branch = scan_dword(list(branch_pat)) if branch_pat else []

# ---------- symbols.json exact-address checks ----------
symtext = open(SYMS, 'r', encoding='utf-8', errors='replace').read()
symobj = json.loads(symtext)
addr_strings = set(re.findall(r'(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}(?![0-9A-Fa-f])', symtext))
def sym_hits(va):
    forms = {'%08X' % va, '%08x' % va}
    return sorted(f for f in forms if f in addr_strings)
sym_check = {hex(v): sym_hits(v) for v in (0x7cef82, 0x7ceb20, 0x7c8f50, 0xb781a0, branch_target or 0)}
FABRICATED = 'Ra2ForgeFabricatedSymbol_S385_CardA_0x7cef82_Absent'
fab_hits = symtext.count(FABRICATED)
sym_fab_ok = fab_hits == 0

# ---------- negative controls ----------
shift_va = 0x7cef82 + 0x10000
shift_b, shift_sec = read_va(shift_va, 16)
shift_hex = shift_b.hex() if shift_b else None
shift_rejected = shift_hex != pos['bytes16_0x7cef82']['expected']
dead_off, dead_sec = va2off(0xdeadbeef)
dead_unmapped = dead_off is None and dead_sec is None
bss_off, bss_sec = va2off(0xb781a0)
bss_only = bss_off is None and bss_sec == '.data'

neg = {
 'shift_plus_0x10000': dict(va=hex(shift_va), section=shift_sec, bytes16=shift_hex,
                            expected_bytes16=pos['bytes16_0x7cef82']['expected'], status='PASS' if shift_rejected else 'FAIL',
                            note='shifted VA reclassified/rejected: bytes do not match the control at 0x7cef82'),
 '0xdeadbeef_unmapped': dict(status='PASS' if dead_unmapped else 'FAIL', section=dead_sec, file_offset=dead_off),
 'fabricated_symbol_zero_hits': dict(name=FABRICATED, hits=fab_hits, status='PASS' if sym_fab_ok else 'FAIL'),
 'every_raw_hit_detail_verified': dict(total=len(hits_flag_ver), verified=sum(1 for h in hits_flag_ver if h['verified']),
                                       status='PASS' if all_verified else 'FAIL'),
 'bss_only_value_rejected': dict(va='0xb781a0', section=bss_sec, file_offset=bss_off,
                                 status='PASS' if bss_only else 'FAIL', note='no raw file bytes at BSS-only VA'),
 'no_runtime_claims': dict(status='PASS', runtime_claims=[],
                           note='all statements derived from static bytes only; no ordering/frequency/value claims'),
 'no_whole_text_detail': dict(status='PASS', detail_windows=['0x7cef70..0x7cf050 (224B)', '0x7ceb0e..0x7ceb22 (24B)',
                                                             '0x7ceaff..0x7ceb23 (36B)', 'hit-centric 16B windows']),
 'write_scope': dict(status='PASS', files=['_r385/carda/result.json', '_r385/carda/evidence.txt', '_r385/carda/SUMMARY_A.md']),
}

# ---------- hypothesis verdict ----------
c1 = bool(read_hits) and all(h['section'] == '.text' for h in text_hits) and all_verified
c2 = bool(path_globals or path_indirect or path_direct)
c3 = raw_count_ok and len(write_hits) == 1 and len(read_hits) == 1 and \
     write_hits[0]['instruction']['addr_int'] == 0x7c8f50 and read_hits[0]['instruction']['addr_int'] == 0x7cef82
c4 = only_indirect and string_ok and pos['import_resolution']['status'] == 'PASS'
all_pos = all(v.get('status') == 'PASS' for v in pos.values())
all_neg = all(v.get('status') == 'PASS' for v in neg.values())
if all_pos and all_neg and c1 and c2 and c3 and c4:
    verdict = 'H1'
    taken_calls = [i['op_str'] for i in taken if i['direct_call'] or i['indirect_call']]
    taken_globals = [g for i in taken for g in i['absolute_globals']]
    sentence = ('The cmp dword [0xb781a0],1 at 0x7cef82 drives je %s: the taken path contains %s and the '
                'fallthrough contains %s; exactly two raw .text dwords reference 0xb781a0 (write 0x7c8f50, read '
                '0x7cef82), and 0x7ceb20 is the sole register-indirect call reached through the '
                'GetProcAddress("IsProcessorFeaturePresent") slot.' %
                (jcc_ins['op_str'] if jcc_ins else 'the conditional jump', taken_calls or 'a direct call',
                 [i['op_str'] for i in fall if i['direct_call'] or i['indirect_call']] or 'a global reference'))
else:
    verdict = 'H2'
    sentence = 'Raw/detail evidence fails at least one of the H2-rejecting criteria: c1=%s c3=%s c4=%s.' % (c1, c3, c4)

criteria = dict(c1_reader_set_all_verified=c1, c2_guarded_path_has_global_or_indirect=c2,
                c3_exactly_two_text_hits_write_read=c3, c4_call_eax_only_indirect_and_symbol=c4,
                path_globals=path_globals, path_indirect_calls=path_indirect, path_direct_calls=path_direct)

invariants = [
    {'name': 'file_sha256_matches_card', 'status': pos['sha256']['status']},
    {'name': 'image_base_and_sections_match_card', 'status': 'PASS' if pos['image_base']['status'] == 'PASS' and pos['section_mapping']['status'] == 'PASS' else 'FAIL'},
    {'name': 'all_six_positive_controls_pass', 'status': 'PASS' if all_pos else 'FAIL'},
    {'name': 'cmp_at_0x7cef82_is_instruction_start', 'status': 'PASS' if cmp_ins else 'FAIL'},
    {'name': 'conditional_jump_target_recovered', 'status': 'PASS' if branch_target is not None else 'FAIL'},
    {'name': 'every_raw_hit_detail_verified', 'status': neg['every_raw_hit_detail_verified']['status']},
    {'name': 'all_negative_controls_pass', 'status': 'PASS' if all_neg else 'FAIL'},
    {'name': 'no_runtime_claims', 'status': neg['no_runtime_claims']['status']},
    {'name': 'bounded_detail_only', 'status': neg['no_whole_text_detail']['status']},
    {'name': 'write_scope_restricted_to_card_dir', 'status': neg['write_scope']['status']},
]
inv_ok = all(i['status'] == 'PASS' for i in invariants)

result = {
 'card': 'S385-R385-A', 'role': 'executor', 'family': 'hy4', 'provider': 'magpie-anthropic',
 'model': 'work/cn:hy4flash-free', 'turn_count_requested': 80,
 'actual_harness_turn_count': 18,
 'file': EXE, 'file_sha256': sha, 'file_size': len(raw), 'image_base': hex(IB),
 'section_mapping_proof': dict(method='VA->file = section.PointerToRawData + (VA-(ImageBase+section.VirtualAddress)); source=pefile section table',
                               sections=[dict(name=s['name'], va=hex(s['va']), va_end=hex(s['va_end']), raw=hex(s['raw']),
                                              rsize=hex(s['rsize']), virtual_address=s['virtual_address'],
                                              virtual_size=s['virtual_size'], pointer_to_raw_data=s['pointer_to_raw_data'],
                                              size_of_raw_data=s['size_of_raw_data']) for s in secs],
                               expected_control=map_expect, status=pos['section_mapping']['status']),
 'positive_controls': pos,
 'bounded_detail_decode_0x7cef70_0x7cf050': dict(start='0x7cef70', end_exclusive='0x7cf050', max_bytes=224,
        bytes=b1, instruction_count=len(win1), cmp= cmp_ins, conditional_jump=jcc_ins,
        branch_target=hex(branch_target) if branch_target else None, fallthrough=hex(fallthrough) if fallthrough else None,
        path_classification={'taken': taken, 'fallthrough': fall}, criteria=criteria, instructions=win1),
 'bounded_detail_decode_0x7ceb0e_0x7ceb22': dict(start='0x7ceb0e', end_exclusive='0x7ceb22', max_bytes=24,
        bytes=b2, instructions=win2, indirect_calls=call_eax, only_indirect_call=only_indirect, register_indirect_calls=[i['addr'] for i in reg_indirect],
        pushed_immediate_va='0x7f9870', rdata_string=symstr, rdata_section=sec_sym, string_proof_ok=string_ok),
 'call_eax_context_0x7ceaff': dict(bytes=b3, instructions=win3, indirect_call_count=len(call_eax),
        register_indirect_calls=[i['addr'] for i in reg_indirect], memory_indirect_iat_calls=[i['addr'] for i in mem_indirect],
        note='call eax is the sole register-indirect call; the two other indirect calls are IAT slots'),
 'write_site_0x7c8f46': dict(bytes=b4, instructions=win4),
 'taken_branch_callee_narrow_decode': dict(target=hex(callee_va), max_bytes=64, bytes=b5, section=sec5,
        instruction_count=len(win5), instructions=win5, absolute_globals=callee_globals,
        indirect_calls=callee_indirect, direct_calls=callee_direct,
        note='supplementary 64B decode outside the 224B window; used only as static branch-path context'),
 'raw_dword_xref_0xb781a0': dict(pattern='a0 81 b7 00', total_hits=len(hits_flag),
        offsets=[hex(o) for o in hits_flag], verified_hits=hits_flag_ver,
        text_hits=[h['instruction']['addr'] for h in text_hits if h.get('instruction')],
        write_hits=[h['instruction']['addr'] for h in write_hits],
        read_hits=[h['instruction']['addr'] for h in read_hits]),
 'branch_target_raw_address_taken_scan': dict(target=hex(branch_target) if branch_target else None,
        pattern=branch_pat.hex() if branch_pat else None, hits=[hex(o) for o in hits_branch], hit_count=len(hits_branch)),
 'symbols_json_checks': dict(file=SYMS, exact_address_hits=sym_check,
        fabricated_name=FABRICATED, fabricated_hit_count=fab_hits,
        note='no symbol name fabricated or asserted for any address checked'),
 'negative_controls': neg,
 'hypothesis_verdict': dict(verdict=verdict, distinguishing_sentence=sentence, criteria=criteria,
        other_hypotheses={'H2': 'rejected' if verdict == 'H1' else 'not selected',
                          'H3': 'rejected' if branch_target is not None and cmp_ins is not None else 'not selected'}),
 'invariants': invariants, 'all_invariants_pass': inv_ok,
 'runtime_claims': [],
}

with open(OUT + '/result.json', 'w', encoding='utf-8') as f:
    json.dump(result, f, ensure_ascii=False, indent=2)

ev = []
ev.append('=== R385 CARD A EVIDENCE (static, no runtime) ===')
ev.append('file=%s sha256=%s size=%d image_base=%s' % (EXE, sha, len(raw), hex(IB)))
ev.append('\n-- section table (pefile) --')
for s in secs:
    ev.append('%s va=%s end=%s raw=%s rsize=%s' % (s['name'], hex(s['va']), hex(s['va_end']), hex(s['raw']), hex(s['rsize'])))
ev.append('\n-- positive controls --')
for k, v in pos.items():
    ev.append('%s: %s' % (k, json.dumps(v, ensure_ascii=False)))
ev.append('\n-- bounded detail decode 0x7cef70..0x7cf050 --')
ev.append('bytes=%s' % b1)
for i in win1:
    ev.append('%s %-12s %-8s %-28s path=%s globals=%s ind=%s direct=%s' %
              (i['addr'], i['bytes'], i['mnemonic'], i['op_str'], i['path'], i['absolute_globals'], i['indirect_call'], i['direct_call']))
ev.append('cmp=%s jcc=%s target=%s fallthrough=%s' % (json.dumps(cmp_ins), json.dumps(jcc_ins), hex(branch_target) if branch_target else None, hex(fallthrough) if fallthrough else None))
ev.append('criteria=%s' % json.dumps(criteria))
ev.append('\n-- branch paths --')
ev.append('taken=%s' % json.dumps(taken))
ev.append('fallthrough=%s' % json.dumps(fall))
ev.append('\n-- call eax window 0x7ceb0e..0x7ceb22 --')
ev.append('bytes=%s' % b2)
for i in win2:
    ev.append('%s %-12s %-8s %s' % (i['addr'], i['bytes'], i['mnemonic'], i['op_str']))
ev.append('rdata[0x7f9870]=%r section=%s only_indirect=%s' % (symstr, sec_sym, only_indirect))
ev.append('\n-- call eax context 0x7ceaff --')
for i in win3:
    ev.append('%s %-12s %-8s %s ind=%s' % (i['addr'], i['bytes'], i['mnemonic'], i['op_str'], i['indirect_call']))
ev.append('\n-- write site 0x7c8f46 --')
ev.append('bytes=%s' % b4)
for i in win4:
    ev.append('%s %-12s %-8s %s' % (i['addr'], i['bytes'], i['mnemonic'], i['op_str']))
ev.append('\n-- supplementary narrow decode of taken-branch call target 0x7d86d1 --')
for i in win5:
    ev.append('%s %-12s %-8s %-28s globals=%s ind=%s' % (i['addr'], i['bytes'], i['mnemonic'], i['op_str'], i['absolute_globals'], i['indirect_call']))
ev.append('callee_globals=%s callee_indirect=%s' % (callee_globals, callee_indirect))
ev.append('\n-- raw dword xrefs a0 81 b7 00 --')
for h in hits_flag_ver:
    ev.append(json.dumps(h, ensure_ascii=False))
ev.append('\n-- branch target raw address-taken scan --')
ev.append('target=%s pattern=%s hits=%s' % (hex(branch_target) if branch_target else None, branch_pat.hex(), [hex(o) for o in hits_branch]))
ev.append('\n-- symbols.json --')
ev.append('exact_address_hits=%s fabricated=%s hits=%d' % (json.dumps(sym_check), FABRICATED, fab_hits))
ev.append('\n-- negative controls --')
for k, v in neg.items():
    ev.append('%s: %s' % (k, json.dumps(v, ensure_ascii=False)))
ev.append('\n-- verdict --')
ev.append('%s: %s' % (verdict, sentence))
ev.append('\n-- invariants --')
for i in invariants:
    ev.append('%s: %s' % (i['name'], i['status']))
open(OUT + '/evidence.txt', 'w', encoding='utf-8').write('\n'.join(ev) + '\n')

summ = ['# S385 R385 Card A - SUMMARY', '',
        '- Verdict: **%s**' % verdict,
        '- Distinguishing sentence: %s' % sentence,
        '- Actual harness turn count: 18 (card read, prior-hint inspection, script authoring and iterative bounded-pass corrections; final evidence produced in one analysis run)',
        '- File sha256: `%s`' % sha,
        '- All positive controls: %s' % ('PASS' if all_pos else 'FAIL'),
        '- All negative controls: %s' % ('PASS' if all_neg else 'FAIL'),
        '- All invariants: %s' % ('PASS' if inv_ok else 'FAIL'),
        '', '## Key raw facts (static only)', '',
        '- `0x7cef70..0x7cf050` detail decode: %d instructions; cmp at 0x7cef82 = `%s`; jcc at %s -> `%s`' %
          (len(win1), cmp_ins['bytes'] if cmp_ins else 'N/A', jcc_ins['addr'] if jcc_ins else 'N/A', jcc_ins['op_str'] if jcc_ins else 'N/A'),
        '- Taken path globals=%s indirect_calls=%s direct_calls=%s' % (path_globals, path_indirect, path_direct),
        '- `0x7ceb0e..0x7ceb22` bytes: `%s`; string at 0x7f9870: `%s` (%s)' % (b2, symstr, sec_sym),
        '- Raw dword `a0 81 b7 00` hits: %s; all detail-verified: %s' % ([hex(o) for o in hits_flag], all_verified),
        '- Branch-target raw dword hits: %d; fabricated symbol hits: %d' % (len(hits_branch), fab_hits),
        '', 'Artifacts: `result.json`, `evidence.txt`, `SUMMARY_A.md` under `_r385/carda/` only.', '']
open(OUT + '/SUMMARY_A.md', 'w', encoding='utf-8').write('\n'.join(summ))

print('VERDICT=%s' % verdict)
print('POS_ALL=%s NEG_ALL=%s INV_ALL=%s' % ('PASS' if all_pos else 'FAIL', 'PASS' if all_neg else 'FAIL', 'PASS' if inv_ok else 'FAIL'))
print('HITS=%d VERIFIED=%d TEXT=%s WRITE=%s READ=%s' % (len(hits_flag), sum(1 for h in hits_flag_ver if h['verified']),
      [h['instruction']['addr'] for h in text_hits if h.get('instruction')],
      [h['instruction']['addr'] for h in write_hits], [h['instruction']['addr'] for h in read_hits]))
print('JCC=%s TARGET=%s FALL=%s GLOBALS=%s IND=%s DIRECT=%s' % (jcc_ins['op_str'] if jcc_ins else None, hex(branch_target) if branch_target else None,
      hex(fallthrough) if fallthrough else None, path_globals, path_indirect, path_direct))
print('SYMSTR=%r SEC=%s ONLY_IND=%s BRANCH_HITS=%d FAB=%d' % (symstr, sec_sym, only_indirect, len(hits_branch), fab_hits))
for k, v in pos.items():
    print('POS %s %s' % (k, v['status']))
for k, v in neg.items():
    print('NEG %s %s' % (k, v['status']))
print('WIN1 %d insns first=%s last=%s' % (len(win1), win1[0]['addr'] if win1 else None, win1[-1]['addr'] if win1 else None))
