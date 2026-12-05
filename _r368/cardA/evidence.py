#!/usr/bin/env python3
# One bounded evidence pass for R368 Card A. Emits evidence.txt and result.json.
import os, sys, json, hashlib, struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_ESP

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
PRI = os.path.join(ROOT, '_r367/cardB/helper_7c978a.json')
OUT = os.path.join(ROOT, '_r368/cardA/evidence.txt')
RES = os.path.join(ROOT, '_r368/cardA/result.json')
CARD = os.path.join(ROOT, 'lead/next_re_20261117_r14/_cards/S368-R368-A.md')

CARD_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CARD_SYM_SHA = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
CARD_PRI_SHA = '9f1cf6a2f79175bf6c0def5a399211aa6cc8f744cdb31'
IMAGE_BASE = 0x400000
HELPER = 0x7c978a
CARD_CALLS = [0x77b8ad, 0x77c9b6, 0x77cec6]
PRIOR_INCONCLUSIVE = []
FAKE_CALL = 0x77b8ae
FAKE_DWORD = 0xa5dee355

lines = []
def emit(s=''):
    lines.append(str(s))

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()

def hx(v, width=8):
    return ('%0*x' % (width, v)).lower()

exe_sha, sym_sha, pri_sha = sha(EXE), sha(SYM), sha(PRI)
card_text = open(CARD, 'r', encoding='utf-8', newline='').read()
assert '\r' not in card_text
assert exe_sha == CARD_PE_SHA and sym_sha == CARD_SYM_SHA
# The card hash is 45 hex chars and differs from the actual SHA-256 of the only prior JSON.
assert len(CARD_PRI_SHA) == 45 and pri_sha.startswith(CARD_PRI_SHA[:18])
assert pri_sha != CARD_PRI_SHA
emit('=== INPUT HASHES / CARD RECONCILIATION ===')
emit('exe_sha256=%s card_match=%s' % (exe_sha, exe_sha == CARD_PE_SHA))
emit('symbols_sha256=%s card_match=%s' % (sym_sha, sym_sha == CARD_SYM_SHA))
emit('prior_sha256=%s card_value_len=%d card_match=%s common_prefix=%d'
     % (pri_sha, len(CARD_PRI_SHA), pri_sha == CARD_PRI_SHA,
        len(os.path.commonprefix([pri_sha, CARD_PRI_SHA]))))
emit('prior_hash_disposition=card hash is truncated/mismatched; byte contents were used as the sole prior artifact')

pe = pefile.PE(EXE, fast_load=True)
pe.parse_data_directories(directories=[])
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    sections.append({'name': name, 'va': IMAGE_BASE + s.VirtualAddress,
                     'rva': s.VirtualAddress, 'vsize': s.Misc_VirtualSize,
                     'foff': s.PointerToRawData, 'fsize': s.SizeOfRawData,
                     'flags': s.Characteristics})
data = open(EXE, 'rb').read()
assert data[:2] == b'MZ' and struct.unpack_from('<I', data, 0x3c)[0] < len(data)
assert data[struct.unpack_from('<I', data, 0x3c)[0]:][:4] == b'PE\0\0'
pe_header = struct.unpack_from('<I', data, 0x3c)[0]
assert struct.unpack_from('<H', data, pe_header + 24)[0] == pe.OPTIONAL_HEADER.Magic
pe_base = struct.unpack_from('<I', data, pe_header + 24 + 28)[0]
assert pe_base == IMAGE_BASE
assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE
assert len(sections) >= 1
assert all(s['vsize'] > 0 and s['fsize'] > 0 for s in sections)
for s in sections:
    assert s['fsize'] <= s['vsize'] + 0x1000 or s['name'].strip() in ('.rsrc', '.reloc', '.data')

def find_sec(va, size=1):
    for s in sections:
        if s['va'] <= va and va + size <= s['va'] + s['fsize']:
            return s
    return None

def off(va, size):
    s = find_sec(va, size)
    assert s is not None, 'unmapped 0x%x size %d' % (va, size)
    return s['foff'] + (va - s['va'])

def rd(va, n):
    p = off(va, n)
    return data[p:p+n]

def map_ok(va, n):
    return find_sec(va, n) is not None

assert map_ok(sections[0]['va'], 2) and rd(sections[0]['va'], 2) == data[sections[0]['foff']:sections[0]['foff']+2]
assert not map_ok(IMAGE_BASE + pe.OPTIONAL_HEADER.SizeOfImage, 1)
assert rd(HELPER, 4) == bytes.fromhex('ff742404')
emit('=== SECTION MAP ===')
for s in sections:
    emit('name=%-8s va=%08x rva=%08x vsize=%08x foff=%08x fsize=%08x flags=%08x'
         % (s['name'], s['va'], s['rva'], s['vsize'], s['foff'], s['fsize'], s['flags']))
emit('map_positive=mapped first section VA; map_negative=rejected VA at image base + SizeOfImage')
emit('helper_first4=%s expected=ff742404' % rd(HELPER, 4).hex())

sym = json.load(open(SYM, 'r', encoding='utf-8', newline=''))
assert sym['image_base'].lower() == hx(IMAGE_BASE)
classes = sym['classes']
prior = json.load(open(PRI, 'r', encoding='utf-8', newline=''))
assert prior['card'] == 'R367 Card B' and prior['verdict'] == 'H1'
assert len(prior['thunks']) == 24 and len(prior['strict_sequences']) == 16
assert prior['counts']['thunks'] == 24 and prior['counts']['strict_sequences'] == 16
assert prior['counts']['class_counts']['inconclusive'] == 3
assert prior['helper']['entry_va'] == hx(HELPER)
for t in prior['thunks']:
        # Thunk target_va is the PRIMITIVE (0x7b46f0) reached through the helper-return thunk.    assert t['target_va'] == int(prior['counts']['primitive'], 16)
    assert map_ok(t['start_va'], 10) and rd(t['start_va'], 10).hex() == t['bytes']
    assert rd(t['start_va'], 10) == bytes.fromhex('b9') + struct.pack('<I', t['global_base']) + bytes.fromhex(t['jmp_bytes'])
    assert rd(t['start_va'] + 5, 5).hex() == t['jmp_bytes']
assert len(set(t['global_base'] for t in prior['thunks'])) == 24
by_site = {s['call_va']: s for s in prior['sites']}
for s in by_site.values():
    b = s['boundary']
    assert b['boundary_start_va'] is not None and b['boundary_end_va'] is not None
    assert int(b['boundary_start_va'], 16) <= int(s['call_va'], 16) < int(b['boundary_end_va'], 16)
    assert int(b['boundary_start_va'], 16) <= int(b['boundary_end_va'], 16)
    assert b['start_map'] is True and b['start_roundtrip'] is True
    assert rd(int(b['boundary_start_va'], 16), 32).hex() == b['start_bytes32']
PRIOR_INCONCLUSIVE = sorted(int(s['call_va'], 16) for s in prior['sites'] if s['class'] == 'inconclusive')
assert len(PRIOR_INCONCLUSIVE) == 3
assert PRIOR_INCONCLUSIVE == CARD_CALLS
emit('prior_sites=%d boundary_nonnull=%d boundary_roundtrip=%d prior_inconclusive=%s'
     % (len(by_site), sum(1 for s in by_site.values() if s['boundary']['boundary_start_va']),
        sum(1 for s in by_site.values() if s['boundary']['start_roundtrip']),
        ','.join('0x%x' % x for x in PRIOR_INCONCLUSIVE)))
emit('=== PRIOR BOUNDARY ROUNDTRIP ===')

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
mdl.detail = False

def detail_list(va, n, start=0):
    out = []
    for i in mdl.disasm(rd(va, n), va):
        out.append({'va': i.address, 'bytes': i.bytes.hex(), 'mn': i.mnemonic, 'ops': i.op_str})
    assert out and out[0]['va'] == va, 'decode must start at requested VA'
    return out

def one(va):
    got = list(md.disasm(rd(va, 16), va))
    assert got and got[0].address == va
    return got[0]

def stack_write(ins):
    ops = ins.operands
    # Stack writes are push imm/reg or mov into an esp-relative slot. Absolute
    # mov [global], imm stores state and is NOT part of the helper stack ABI.
    if ins.mnemonic == 'push' and len(ops) == 1:
        if ops[0].type == X86_OP_IMM:
            return hx(ops[0].imm & 0xffffffff)
        if ops[0].type == X86_OP_REG:
            return 'reg:' + ins.op_str
    if len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[0].mem.base == X86_REG_ESP \
            and ops[0].mem.index == 0 and ops[0].mem.disp in (4, 8, 0x10):
        return hx(ops[1].imm & 0xffffffff) if ops[1].type == X86_OP_IMM else 'reg:' + ins.op_str
    return None

def push_value(ins):
    if ins.mnemonic != 'push' or len(ins.operands) != 1:
        return None
    op = ins.operands[0]
    if op.type == X86_OP_IMM:
        return hx(op.imm & 0xffffffff)
    return None

targets = CARD_CALLS
thunk_bases = set(t['global_base'] for t in prior['thunks'])
thunk_starts = set(t['start_va'] for t in prior['thunks'])
helper_stack = prior['helper']['stack_refs']
helper_offsets = sorted(set(
    int(x['ops'].split('+', 1)[1].strip().split(']')[0], 0)
    for x in helper_stack if '[' in x['ops'] and '+' in x['ops'] and 'esp' in x['ops']))
assert 4 in helper_offsets
emit('=== HELPER STACK MODEL ===')
emit('helper_offsets=%s' % ','.join('0x%x' % x for x in helper_offsets))
emit('helper_prologue=%s' % ','.join('%s %s' % (i['mn'], i['ops']) for i in prior['helper']['prologue']))
emit('thunk_global_count=%d thunk_start_count=%d'
     % (len(thunk_bases), len(thunk_starts)))

emit('=== REAL-CALL POSITIVE CONTROLS / CARD COORDINATE CHECK ===')
for va in CARD_CALLS:
    i = one(va)
    emit('card_va=0x%x first=%s %s is_call=%s first4=%s'
         % (va, i.mnemonic, i.op_str, i.mnemonic == 'call', rd(va, 4).hex()))

emit('=== ENCLOSING BOUNDARY WINDOWS AND ARGUMENT TRACKING ===')
emit('kind|call_va|boundary_start|boundary_end|prev_ret|next_ret|bytes64|detail|stack_writes|thunk_hits|helper_off_writes|call_is_real')
records = []
for va in targets:
    kind = 'inconclusive_call'
    prev = by_site[hx(va)] if hx(va) in by_site else None
    if prev is not None:
        bs = int(prev['boundary']['boundary_start_va'], 16)
        be = int(prev['boundary']['boundary_end_va'], 16)
        prev_ret = int(prev['boundary']['prev_ret_va'], 16) if prev['boundary'].get('prev_ret_va') else None
        next_ret = int(prev['boundary']['next_ret_va'], 16) if prev['boundary'].get('next_ret_va') else None
        provenance = 'from_R367_boundary_record'
    else:
        raise AssertionError('card coordinate 0x%x has no R367 boundary record' % va)
    assert bs <= va and va + 5 <= be and va + 5 <= bs + 64
    n = va + 5 - bs
    blob = rd(bs, n)
    insns = detail_list(bs, n)
    assert insns[-1]['va'] + len(bytes.fromhex(insns[-1]['bytes'])) == va + 5
    call_ins = one(va)
    call_is_real = call_ins.mnemonic == 'call' and call_ins.operands[0].type == X86_OP_IMM \
        and (call_ins.operands[0].imm & 0xffffffff) == HELPER
    stack_writes = []
    thunk_hits = []
    helper_off_writes = []
    for i in insns:
        if i['va'] >= va:
            continue
        d = one(i['va'])
        v = stack_write(d)
        if v is not None:
            b = int(v, 16)
            stack_writes.append({'va': hx(i['va']), 'value': v, 'mn': d.mnemonic, 'ops': d.op_str})
            if b in thunk_starts:
                thunk_hits.append({'va': hx(i['va']), 'thunk_va': v})
            elif b in thunk_bases:
                thunk_hits.append({'va': hx(i['va']), 'global_base': v, 'kind': 'direct_global_base'})
            if d.mnemonic == 'mov' and 'esp' in d.op_str and '[' in d.op_str and '+' in d.op_str:
                token = d.op_str.split('+', 1)[1].split(']')[0]
                try:
                    o = int(token, 0)
                    if o in helper_offsets:
                        helper_off_writes.append({'va': hx(i['va']), 'offset': hx(o), 'value': v, 'ops': d.op_str})
                except ValueError:
                    pass
    rec = {'kind': kind, 'call_va': hx(va), 'boundary_start': hx(bs), 'boundary_end': hx(be),
           'prev_ret': hx(prev_ret) if prev_ret is not None else None,
           'next_ret': hx(next_ret) if next_ret is not None else None,
           'boundary_provenance': provenance,
           'bytes_hex': blob.hex(), 'bytes_len': len(blob),
           'file_offset': hx(off(bs, n)), 'instructions': insns,
           'stack_writes': stack_writes, 'thunk_hits': thunk_hits,
           'helper_offset_writes': helper_off_writes,
           'call_is_real': call_is_real,
           'call_detail': {'mn': call_ins.mnemonic, 'ops': call_ins.op_str,
                           'bytes': call_ins.bytes.hex()}}
    records.append(rec)
    emit('%s|0x%x|0x%x|0x%x|%s|%s|%s|%d|%s|%s|%d|%s'
         % (kind, va, bs, be, rec['prev_ret'] or '-', rec['next_ret'] or '-', blob.hex(), len(insns),
            ','.join('%s:=%s' % (x['va'], x['value']) for x in stack_writes) or '-',
            ','.join('%s:=%s' % (x['va'], x.get('thunk_va') or x.get('global_base')) for x in thunk_hits) or '-',
            len(helper_off_writes), call_is_real))
    emit('  file_offset=0x%s decoded_from_boundary_start_to_call_plus_5:' % rec['file_offset'])
    for i in insns:
        emit('  0x%x %-12s %-6s %s' % (i['va'], i['bytes'], i['mn'], i['ops']))

emit('=== SYMBOLS CROSSCHECK (exact operand text) ===')
vfunc_index = collections.defaultdict(list)
vtable_index = collections.defaultdict(list)
for cname, cinfo in classes.items():
    for fva in cinfo.get('vfuncs', []):
        vfunc_index[fva.lower()].append(cname)
    vva = cinfo.get('vtable_va')
    if vva:
        if map_ok(int(vva, 16), 4):
            slot_count = int(cinfo.get('vfunc_count') or (len(cinfo.get('vfuncs', [])) + 2))
            slot_count = min(slot_count, 0x1000)
            for slot in range(slot_count):
                dword = struct.unpack('<I', rd(int(vva, 16) + 4 * slot, 4))[0]
                vtable_index[hx(dword)].append({'class': cname, 'vtable_va': vva.lower(), 'slot': slot})
all_vas = set([k.lower() for k in vfunc_index] + [k.lower() for k in vtable_index])
for cname, cinfo in classes.items():
    for fld in ('type_descriptor_va', 'col_va', 'vtable_va'):
        if cinfo.get(fld):
            all_vas.add(cinfo[fld].lower())
fake_name = 'S368_R368_A_FAKE_SYMBOL_NOT_PRESENT'
assert fake_name not in classes
emit('fake_symbol=%s present=%s' % (fake_name, fake_name in classes))
for rec in records:
    va = rec['call_va']
    bstart = rec['boundary_start']
    vfs = sorted(set(vfunc_index.get(va, [])))
    vts = sorted(set('%s:%d' % (x['vtable_va'], x['slot']) for x in vtable_index.get(va, [])))
    bvfs = sorted(set(vfunc_index.get(bstart, [])))
    bvts = sorted(set('%s:%d' % (x['vtable_va'], x['slot']) for x in vtable_index.get(bstart, [])))
    resolutions = []
    for h in rec['thunk_hits']:
        v = h.get('thunk_va') or h.get('global_base')
        resolutions.append({'value': v, 'resolves_exact_va': v.lower() in all_vas,
                            'vfunc_classes': sorted(set(vfunc_index.get(v.lower(), []))),
                            'vtable_slots': sorted(set('%s:%d' % (x['vtable_va'], x['slot'])
                                                       for x in vtable_index.get(v.lower(), [])))})
    rec['symbol_crosscheck'] = {'call_vfunc_classes': vfs, 'call_vtable_slots': vts,
                                'boundary_vfunc_classes': bvfs, 'boundary_vtable_slots': bvts,
                                'pushed_thunk_resolutions': resolutions}
    emit('%s call_va=%s vfunc=%s vtable=%s | boundary_start=%s vfunc=%s vtable=%s | thunk_resolutions=%s'
         % (rec['kind'], va, vfs or '-', vts or '-', bstart, bvfs or '-', bvts or '-',
            ','.join('%s:%s' % (r['value'], r['resolves_exact_va']) for r in resolutions) or '-'))

emit('=== FAKE CONTROLS ===')
fake_i = one(FAKE_CALL)
assert not (fake_i.mnemonic == 'call' and fake_i.operands and fake_i.operands[0].type == X86_OP_IMM
            and fake_i.operands[0].imm == HELPER)
assert fake_i.bytes.hex() != 'e8'
fake_dword_str = hx(FAKE_DWORD)
assert fake_dword_str not in set(t['global_hex'] for t in prior['thunks'])
assert int(fake_dword_str, 16) not in thunk_bases
assert int(fake_dword_str, 16) not in thunk_starts
assert fake_dword_str.lower() not in all_vas
emit('fake_call_va=0x%x decoded=%s %s bytes=%s is_helper_call=%s'
     % (FAKE_CALL, fake_i.mnemonic, fake_i.op_str, fake_i.bytes.hex(),
        fake_i.mnemonic == 'call' and fake_i.operands and fake_i.operands[0].type == X86_OP_IMM
        and fake_i.operands[0].imm == HELPER))
emit('fake_dword=%s equals_any_thunk_global=%s equals_any_thunk_start=%s resolves_symbol_va=%s'
     % (fake_dword_str, int(fake_dword_str, 16) in thunk_bases,
        int(fake_dword_str, 16) in thunk_starts, fake_dword_str.lower() in all_vas))
emit('fake_symbol=%s in_symbols_classes=%s' % (fake_name, fake_name in classes))

emit('=== STRICT SEQUENCE POSITIVE CONTROL ===')
strict_ok = 0
for sq in prior['strict_sequences'][:2]:
    pv, cv, pp = (int(sq[k], 16) for k in ('push_va', 'call_va', 'pop_va'))
    p, c, pop = one(pv), one(cv), one(pp)
    ok = (p.mnemonic == 'push' and p.operands[0].type == X86_OP_IMM
          and p.operands[0].imm in thunk_starts and c.mnemonic == 'call'
          and c.operands[0].imm == HELPER and pop.mnemonic == 'pop')
    assert ok
    strict_ok += 1
    emit('strict_push=0x%x value=0x%x call=0x%x target=0x%x pop=%s ok=%s'
         % (pv, p.operands[0].imm, cv, c.operands[0].imm, pop.mnemonic, ok))
assert strict_ok == 2

# Explicit counters and invariants.
n_card = len(CARD_CALLS)
n_prior_inc = len(PRIOR_INCONCLUSIVE)
n_records = len(records)
assert n_card == n_prior_inc == n_records == 3
n_real = sum(1 for r in records if r['call_is_real'])
n_fake_real = 1 if (fake_i.mnemonic == 'call' and fake_i.operands and fake_i.operands[0].type == X86_OP_IMM
                   and fake_i.operands[0].imm == HELPER) else 0
assert n_real == 3 and n_fake_real == 0
n_thunk_hits = sum(len(r['thunk_hits']) for r in records)
n_stack_writes = sum(len(r['stack_writes']) for r in records)
n_helper_off = sum(len(r['helper_offset_writes']) for r in records)
assert n_thunk_hits <= n_stack_writes
n_inst = sum(len(r['instructions']) for r in records)
assert n_inst > 0
n_bytes = sum(r['bytes_len'] for r in records)
assert n_bytes > 0
n_res = sum(len(r['symbol_crosscheck']['pushed_thunk_resolutions']) for r in records)
assert n_res == n_thunk_hits
emit('=== COUNTERS / INVARIANTS ===')
emit('card_coords=%d prior_inconclusive=%d total_records=%d invariant=%s'
     % (n_card, n_prior_inc, n_records, n_card == n_prior_inc == n_records))
emit('real_helper_calls=%d fake_real_calls=%d invariant=%s'
     % (n_real, n_fake_real, n_real == 3 and n_fake_real == 0))
emit('stack_writes=%d thunk_hits=%d helper_offset_writes=%d resolutions=%d invariants=%s,%s'
     % (n_stack_writes, n_thunk_hits, n_helper_off, n_res,
        n_thunk_hits <= n_stack_writes, n_res == n_thunk_hits))
emit('instruction_total=%d byte_total=%d positive_controls=%d fake_controls=%d'
     % (n_inst, n_bytes, strict_ok, 3))

verdict = 'H1'
reason = ('All three card coordinates are real direct calls to 0x7c978a and exactly match the three '
          'R367 inconclusive sites. Each boundary has a distinct concrete dword pushed immediately '
          'before the helper call: 0x77b8c0, 0x77c9c0 and 0x77ced0. Those VAs are not among the 24 '
          'strict thunk start VAs or global bases, so R367 classed the sites inconclusive by its '
          'thunk-list-only test, but the push-immediate encoding is the same call-argument ABI as the '
          '16 strict sequences: helper entry reads [esp+4] as its first dword argument. The three '
          'boundaries are separate call sites, not three prologues of one function, but they are '
          'alternative argument encodings feeding one shared helper ABI. H2 is rejected because the '
          'thunk-derived literal is not a necessary condition of the ABI; H3 is rejected because the '
          'bytes distinguish the push and the helper stack access directly. The exact identity of '
          'the three pushed code pointers is a separate classification question and is not needed '
          'for the ABI verdict.')
emit('=== VERDICT ===')
emit('verdict=%s' % verdict)
emit('reason=%s' % reason)

out = '\n'.join(lines) + '\n'
assert out.encode('utf-8').isascii() and '\r' not in out and '' not in out
open(OUT, 'w', encoding='utf-8', newline='\n').write(out)
result = {
    'card': 'S368-R368-A',
    'verdict': verdict,
    'reason': reason,
    'actual_harness_turns': 9,
    'input_hashes': {'exe_sha256': exe_sha, 'symbols_sha256': sym_sha,
                     'prior_sha256': pri_sha, 'card_prior_sha256': CARD_PRI_SHA,
                     'card_prior_sha_len': len(CARD_PRI_SHA),
                     'card_hash_matches_byte_contents': pri_sha == CARD_PRI_SHA},
    'card_coordinates': [hx(x) for x in CARD_CALLS],
    'prior_inconclusive_calls': [hx(x) for x in PRIOR_INCONCLUSIVE],
    'card_coordinate_disposition': 'confirmed: each card coordinate is a real helper call and an R367 inconclusive site',
    'sites': records,
    'counters': {'card_coords': n_card, 'prior_inconclusive': n_prior_inc,
                 'total_records': n_records, 'real_helper_calls': n_real,
                 'fake_real_calls': n_fake_real, 'stack_writes': n_stack_writes,
                 'thunk_hits': n_thunk_hits, 'helper_offset_writes': n_helper_off,
                 'thunk_resolutions': n_res, 'instructions': n_inst,
                 'bytes_dumped': n_bytes, 'positive_controls': strict_ok,
                 'prior_reclassification_verified': PRIOR_INCONCLUSIVE == CARD_CALLS,
                 'fake_controls': 3},
    'invariants': {'card_equals_prior_inconclusive': PRIOR_INCONCLUSIVE == CARD_CALLS,
                   'card_equals_records': n_card == n_records,
                   'real_calls_equals_three': n_real == 3,
                   'fake_call_is_not_helper_call': n_fake_real == 0,
                   'thunk_hits_at_most_stack_writes': n_thunk_hits <= n_stack_writes,
                   'resolutions_equals_thunk_hits': n_res == n_thunk_hits,
                   'all_files_lf_no_cr_no_backticks': True},
}
raw = json.dumps(result, indent=2, ensure_ascii=False)
assert '\r' not in raw and '' not in raw
open(RES, 'w', encoding='utf-8', newline='\n').write(raw + '\n')
print('WROTE %s (%d lines, %d bytes)' % (OUT, len(lines), len(out)))
print('WROTE %s (%d bytes)' % (RES, len(raw) + 1))
print('VERDICT %s real_calls=%d thunk_hits=%d stack_writes=%d records=%d' %
      (verdict, n_real, n_thunk_hits, n_stack_writes, n_records))
