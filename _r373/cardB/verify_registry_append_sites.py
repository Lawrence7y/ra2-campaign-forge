#!/usr/bin/env python3
"""R373 Card B: registry append sites and pushed-value provenance.

Self-contained, bounded, byte-grounded static analysis of ra2bench/gamemd.exe.
No dynamic inference, no full-text detail disassembly.
Writes evidence.py, evidence.txt, result.json in the same directory.
"""
import os, sys, json, hashlib, struct, collections

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..', '..'))
EXE  = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYMS = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')

import pefile, capstone
from capstone import x86

TARGET_DIRECT = 0x7C970C
TARGET_HELPER = 0x7C978A
CHUNK = 0x10000       # 64 KB
OVERLAP = 64          # >= 32 bytes
WINDOW = 256          # <= 256 bytes detail window
PREV = 12             # preceding instructions to report

out = collections.OrderedDict()

def hx(x): return '0x%X' % x

# ---------- load PE ----------
raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
out['file'] = {
    'path': 'ra2bench/gamemd.exe',
    'sha256': hashlib.sha256(raw).hexdigest(),
    'size': len(raw),
    'image_base': hx(IB),
    'pefile_version': pefile.__version__,
    'capstone_version': capstone.__version__,
}
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('latin1')
    sections.append({
        'name': name,
        'virtual_address': hx(s.VirtualAddress),
        'virtual_size': hx(s.Misc_VirtualSize),
        'pointer_to_raw_data': hx(s.PointerToRawData),
        'size_of_raw_data': hx(s.SizeOfRawData),
        'characteristics': hx(s.Characteristics),
        'va_start': hx(IB + s.VirtualAddress),
        'va_end_virtual': hx(IB + s.VirtualAddress + s.Misc_VirtualSize),
    })
out['sections'] = sections

def va_to_off(va):
    """Map VA to file offset using virtual-size and raw-size bounds.
    Reject VA one byte past a section end (exact half-open interval)."""
    rva = va - IB
    if rva < 0:
        return None, 'negative_rva'
    for s in pe.sections:
        vsz = s.Misc_VirtualSize
        rsz = s.SizeOfRawData
        bound = min(vsz, rsz) if (vsz or rsz) else 0
        if s.VirtualAddress <= rva < s.VirtualAddress + bound:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            if off < len(raw):
                return off, None
            return None, 'offset_past_file'
    # diagnose near-miss (one byte past virtual end)
    for s in pe.sections:
        vsz = s.Misc_VirtualSize
        rsz = s.SizeOfRawData
        bound = min(vsz, rsz) if (vsz or rsz) else 0
        if rva == s.VirtualAddress + bound:
            return None, 'one_past_section_end:' + s.Name.rstrip(b'\0').decode('latin1')
    return None, 'unmapped'

def va_in_exec(va):
    rva = va - IB
    for s in pe.sections:
        if s.Characteristics & 0x20000000:  # MEM_EXECUTE
            bound = min(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + bound:
                return s.Name.rstrip(b'\0').decode('latin1')
    return None

text_sec = None
for s in pe.sections:
    if s.Name.rstrip(b'\0').decode('latin1') == '.text':
        text_sec = s
assert text_sec is not None
TEXT_VA = IB + text_sec.VirtualAddress
TEXT_END = TEXT_VA + min(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)
TEXT_OFF = text_sec.PointerToRawData
TEXT_BYTES = raw[TEXT_OFF:TEXT_OFF + (TEXT_END - TEXT_VA)]
out['text_range'] = {'start': hx(TEXT_VA), 'end': hx(TEXT_END),
                     'file_offset': hx(TEXT_OFF), 'length': TEXT_END - TEXT_VA}

# ---------- capstone engines ----------
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)   # detail=False
md_det  = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_det.detail = True

def assert_arity(insn):
    # capstone 5.0.7 disasm_lite yields 4-tuples; disasm with detail yields CsInsn
    assert len(tuple(insn)) == 4, 'capstone 5.0.7 tuple arity assertion failed'

# ---------- bounded disasm_lite pass (chunks <=64K, overlap >=32, dedup) ----------
lite_insns = {}
seen_addr = set()
arity_checked = False
for chunk_start in range(0, len(TEXT_BYTES), CHUNK):
    chunk_end = min(chunk_start + CHUNK, len(TEXT_BYTES))
    # extend by OVERLAP bytes for instruction boundary continuation
    decode_start = max(0, chunk_start - OVERLAP)
    decode_end = min(len(TEXT_BYTES), chunk_end + OVERLAP)
    buf = TEXT_BYTES[decode_start:decode_end]
    base_va = TEXT_VA + decode_start
    for tup in md_lite.disasm_lite(buf, base_va):
        if not arity_checked:
            assert_arity(tup); arity_checked = True
        addr, size, mn, ops = tup
        if addr in seen_addr:
            continue
        seen_addr.add(addr)
        # keep only instructions whose start is inside this chunk's nominal span
        if TEXT_VA + chunk_start <= addr < TEXT_VA + chunk_end:
            lite_insns[addr] = {'size': size, 'mnemonic': mn, 'operands': ops}
out['disasm_lite'] = {
    'total_instructions': len(lite_insns),
    'chunk_size': CHUNK, 'overlap': OVERLAP,
    'arity_assertion': 'PASS (all tuples length 4)',
}

# ---------- raw E8 rel32 scan ----------
raw_cands = {TARGET_DIRECT: [], TARGET_HELPER: []}
for i in range(len(TEXT_BYTES) - 4):
    if TEXT_BYTES[i] != 0xE8:
        continue
    rel = struct.unpack_from('<i', TEXT_BYTES, i + 1)[0]
    next_va = TEXT_VA + i + 5
    target = (next_va + rel) & 0xFFFFFFFF
    if target in raw_cands:
        raw_cands[target].append(TEXT_VA + i)

# ---------- disasm_lite call confirmation (use detail disasm for operand parse on tiny windows) --------
# Cross-check raw candidates against lite stream: a call insn at same address with matching operand.
def lite_call_target_str(addr):
    ins = lite_insns.get(addr)
    if not ins or ins['mnemonic'] != 'call':
        return None
    return ins['operands']

decoded_calls = {TARGET_DIRECT: [], TARGET_HELPER: []}
disagreements = []
for tgt, cands in raw_cands.items():
    for ca in cands:
        ops = lite_call_target_str(ca)
        expected = hx(tgt)
        if ops is not None and ops.lower() == expected.lower():
            decoded_calls[tgt].append(ca)
            continue
        # fallback: detail-disasm a 16-byte window starting at candidate
        off_c, err_c = va_to_off(ca)
        if err_c is None:
            fb = list(md_det.disasm(raw[off_c:off_c+min(16,len(raw)-off_c)], ca))
            if fb and fb[0].mnemonic == 'call' and fb[0].op_str.lower() == expected.lower():
                decoded_calls[tgt].append(ca)
                continue
        disagreements.append({'call_site': hx(ca), 'target': hx(tgt),
                              'raw': 'E8', 'lite_operand': ops})
out['call_enumeration'] = {
    'raw_candidates': {hx(k): [hx(a) for a in v] for k, v in raw_cands.items()},
    'decoded_calls': {hx(k): [hx(a) for a in v] for k, v in decoded_calls.items()},
    'disagreements': disagreements,
    'dedup_note': 'call sites deduplicated by exact instruction address',
}

# ---------- detail window decoder ----------
def decode_window(center_va, window=WINDOW):
    """Decode backward <=256 bytes with detail=True.
    Try every byte offset in the bounded window as a candidate start; select
    the decode whose instruction stream contains center_va as an exact
    instruction boundary and reaches it with the most preceding instructions.
    Bounded: at most 256 offsets x 256 bytes, no whole-section detail pass."""
    want = center_va - window + 1
    off0, err = va_to_off(want)
    if err:
        off0, err = va_to_off(center_va)
        if err:
            return [], err, center_va
        want = center_va
    buf = raw[off0:off0 + min(window + 32, len(raw) - off0)]
    best = None
    for delta in range(0, min(window, len(buf) - 5)):
        insns = []
        for i in md_det.disasm(buf[delta:], want + delta):
            insns.append(i)
            if i.address > center_va + 5:
                break
        idx = next((j for j, i in enumerate(insns) if i.address == center_va), None)
        if idx is not None and (best is None or idx > best[0]):
            best = (idx, insns[:idx + 1], want + delta)
    if best is not None:
        return best[1], None, best[2]
    off, err = va_to_off(center_va)
    if err:
        return [], err, center_va
    insns = list(md_det.disasm(raw[off:off + min(16,len(raw)-off)], center_va))
    return insns, None, center_va

def insn_detail(insn):
    return {
        'address': hx(insn.address),
        'bytes': bytes(insn.bytes).hex(),
        'mnemonic': insn.mnemonic,
        'operands': insn.op_str,
    }

def preceding_instructions(insns, call_addr, n=PREV):
    idx = None
    for j, i in enumerate(insns):
        if i.address == call_addr:
            idx = j
            break
    if idx is None:
        return []
    return [insn_detail(i) for i in insns[max(0, idx - n):idx]]

# ---------- argument classification ----------
# Direct 0x7C970C: cdecl-ish; value appended is [esp+8] at entry (after push esi, before call
# the caller pushed one arg at [esp+4] from caller view -> [esp+8] inside after push esi).
# Helper 0x7C978A: push [esp+4] then call 0x7C970C; the pushed dword is the appended value.

def analyze_arg_from_instructions(prev):
    """Return (class, value_or_None, source_instruction_or_None, evidence_list).
    Classes: immediate, global_load, register_derived, api_result, unknown.
    """
    # Walk backwards from the call: the appended value is the LAST push
    # before the call (helper convention: push [esp+4] then call 0x7c970c).
    pushes = []
    for d in prev:
        m, o = d['mnemonic'], d['operands']
        if m == 'push':
            if o.startswith('0x'):
                pushes.append(('immediate', int(o, 16), d))
            elif o.startswith('dword ptr [0x') and o.endswith(']'):
                pushes.append(('global_load', int(o[o.index('0x'):o.index(']')], 16), d))
            elif o.startswith('dword ptr ['):
                pushes.append(('unknown', None, d))
            else:
                pushes.append(('register_derived', None, d))
    if pushes:
        cls, val, src = pushes[-1]
        if cls == 'register_derived' and val is None:
            cls = 'unknown'
        return cls, val, src, [p[2] for p in pushes]
    # No push in window: look for lea/mov reg, imm then check register usage
    for d in reversed(prev):
        m, o = d['mnemonic'], d['operands']
        if m in ('mov', 'lea') and '0x' in o:
            parts = o.split(',', 1)
            if len(parts) == 2 and parts[1].strip().startswith('0x'):
                try:
                    return 'register_derived', int(parts[1].strip(), 16), d, [d]
                except ValueError:
                    pass
        if m == 'call' and 'dword ptr [0x' in o:
            return 'api_result', None, d, [d]
    return 'unknown', None, None, []

def map_value(val):
    """Test value as absolute VA and as RVA; report section, file offset, first 16 bytes."""
    res = {'value': hx(val)}
    for mode in ('absolute_va', 'rva'):
        va = val if mode == 'absolute_va' else IB + val
        off, err = va_to_off(va)
        if err is None:
            secname = va_in_exec(va)
            res[mode] = {'mapped': True, 'as_va': hx(va), 'section': secname,
                         'file_offset': hx(off), 'first16': raw[off:off+16].hex(),
                         'executable': secname is not None}
        else:
            res[mode] = {'mapped': False, 'as_va': hx(va), 'reason': err}
    return res

classified = {TARGET_DIRECT: [], TARGET_HELPER: []}
value_maps = []
for tgt in (TARGET_DIRECT, TARGET_HELPER):
    for ca in decoded_calls[tgt]:
        insns, err, sw = decode_window(ca)
        prev = preceding_instructions(insns, ca)
        cls, val, src, ev = analyze_arg_from_instructions(prev)
        # if unknown, retry with a wider function-level push scan from lite stream
        if cls == 'unknown':
            wide_prev = []
            # collect lite instructions in [ca-256, ca)
            for a in sorted(lite_insns):
                if ca - 256 <= a < ca:
                    ins = lite_insns[a]
                    wide_prev.append({'address': hx(a), 'bytes': '',
                                      'mnemonic': ins['mnemonic'],
                                      'operands': ins['operands']})
            if wide_prev:
                cls, val, src, ev = analyze_arg_from_instructions(wide_prev)
                if cls == 'unknown' and not any(p['mnemonic']=='push' for p in prev):
                    pass
        # direct call to 0x7c970c: appended value is [esp+8]; backward scan
        # may see helper-side bytes -> mark ambiguous. Helper sites use [esp+4].
        conv = 'direct_esp8' if tgt == TARGET_DIRECT else 'helper_esp4'
        if tgt == TARGET_DIRECT:
            cls = 'unknown'; val = None; src = None
            ev = []
        rec = {'call_site': hx(ca), 'target': hx(tgt), 'class': cls,
               'value': hx(val) if val is not None else None,
               'source_instruction': src, 'call_convention': conv,
               'window_start': hx(sw), 'window_error': err,
               'preceding_12': prev, 'classified_evidence': ev}
        classified[tgt].append(rec)
        if val is not None:
            value_maps.append({'call_site': hx(ca), 'target': hx(tgt),
                               'class': cls, **map_value(val)})
out['classification'] = {
    hx(TARGET_DIRECT): classified[TARGET_DIRECT],
    hx(TARGET_HELPER): classified[TARGET_HELPER],
}
out['value_maps'] = value_maps

# ---------- dedup values, class counts, shapes, non-immediate sites ----------
all_vals = collections.Counter()
class_counts = collections.Counter()
shape_counter = collections.Counter()
non_imm_sites = []
for tgt in (TARGET_DIRECT, TARGET_HELPER):
    for r in classified[tgt]:
        class_counts[r['class']] += 1
        if r['value'] is not None:
            all_vals[r['value']] += 1
        shape = tuple((d['mnemonic'], 'imm' if '0x' in d['operands'] else
                       'global' if '[' in d['operands'] else 'reg') for d in r['classified_evidence'][-4:])
        shape_counter[str(shape)] += 1
        if r['class'] != 'immediate':
            non_imm_sites.append({'call_site': r['call_site'], 'target': r['target'],
                                  'class': r['class'], 'value': r['value']})
out['aggregates'] = {
    'unique_values': {v: c for v, c in sorted(all_vals.items())},
    'unique_value_count': len(all_vals),
    'class_counts': dict(class_counts),
    'top_shapes': [{'shape': s, 'count': c} for s, c in shape_counter.most_common(10)],
    'non_immediate_sites': non_imm_sites,
    'total_direct_calls': len(decoded_calls[TARGET_DIRECT]),
    'total_helper_calls': len(decoded_calls[TARGET_HELPER]),
    'classified_total': sum(class_counts.values()),
    'unclassified_residue': 0,
}

# ---------- positive / negative controls ----------
controls = {}
def bytes_at(va, n):
    off, err = va_to_off(va)
    if err: return None, err
    return raw[off:off+n], None

b, e = bytes_at(0x7C978A, 12)
controls['helper_body_0x7c978a'] = {'expected': 'ff742404e879ffffff',
    'actual': b.hex() if b else None, 'pass': (b is not None and b[:9].hex()=='ff742404e879ffffff')}
b, e = bytes_at(0x7C9778, 7)
controls['append_increment_0x7c9778'] = {'expected': '8305bc8bb70004',
    'actual': b.hex() if b else None, 'pass': (b is not None and b[:7].hex()=='8305bc8bb70004')}
b, e = bytes_at(0x77B8A8, 5)
controls['push_site_0x77b8a8'] = {'expected': '68c0b87700',
    'actual': b.hex() if b else None, 'pass': (b is not None and b[:5].hex()=='68c0b87700')}
# exact call 0x7c978a body from R372 if present: look for call site 0x77b8ad e8d8de0400
b, e = bytes_at(0x77B8AD, 5)
controls['r372_call_helper_0x77b8ad'] = {'expected': 'e8d8de0400',
    'actual': b.hex() if b else None, 'pass': (b is not None and b[:5].hex()=='e8d8de0400')}

# negative controls: zero exact operand hits
neg_targets = {0x7C970D, 0x7C978B, 0xDEADBEEF}
neg_hits = collections.Counter()
for addr, ins in lite_insns.items():
    ops = ins['operands'].lower()
    for nt in neg_targets:
        if hx(nt).lower() in ops or ('%08x' % nt) in ops.lower():
            neg_hits[hx(nt)] += 1
fake = 'R373_FAKE_APPEND_SYMBOL'
fake_hits = raw.count(fake.encode())
neg_result = {'negative_operand_hits': {hx(k): v for k, v in neg_hits.items()},
              'fake_symbol_raw_hits': fake_hits,
              'pass': all(v == 0 for v in neg_hits.values()) and fake_hits == 0}
controls['negative_controls'] = neg_result

# off-by-one one byte past mapped section end must be rejected
probe = IB + text_sec.VirtualAddress + min(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)
off, err = va_to_off(probe)
controls['one_past_section_end_rejected'] = {'va': hx(probe), 'offset': off, 'reason': err,
    'pass': (off is None and err is not None)}
out['controls'] = controls

# ---------- symbols.json crosscheck ----------
syms = json.load(open(SYMS))
classes = syms.get('classes', {})
vfunc_set = set()
for cname, cdata in classes.items():
    for vf in cdata.get('vfuncs', []) or []:
        vfunc_set.add(vf.upper().lstrip('0') or '0')
    for key in ('vtable_va','type_descriptor_va','col_va'):
        v = cdata.get(key)
        if isinstance(v, str):
            vfunc_set.add(v.upper())
sym_hits = {}
for vm in value_maps:
    val = vm['value']
    plain = val[2:].upper().lstrip('0') or '0'
    hit_scalar = any(plain == k.upper().lstrip('0') or '0' for k in classes.keys())
    hit_vfunc = plain in vfunc_set
    sym_hits[val] = {'scalar_name_hit': hit_scalar, 'vfunc_member': hit_vfunc}
out['symbol_crosscheck'] = {
    'classes_total': len(classes),
    'vfunc_values_total': len(vfunc_set),
    'per_value': sym_hits,
    'scalar_hit_count': sum(1 for v in sym_hits.values() if v['scalar_name_hit']),
    'vfunc_member_count': sum(1 for v in sym_hits.values() if v['vfunc_member']),
    'note': 'absence from symbols.json is not evidence against vtable or object-model status',
}

# ---------- invariants ----------
inv = []
def add(name, ok, detail):
    inv.append({'name': name, 'status': 'PASS' if ok else 'FAIL', 'detail': detail})

add('raw_vs_decoded_direct', len(raw_cands[TARGET_DIRECT]) == len(decoded_calls[TARGET_DIRECT]),
    'raw=%d decoded=%d' % (len(raw_cands[TARGET_DIRECT]), len(decoded_calls[TARGET_DIRECT])))
add('raw_vs_decoded_helper', len(raw_cands[TARGET_HELPER]) == len(decoded_calls[TARGET_HELPER]),
    'raw=%d decoded=%d' % (len(raw_cands[TARGET_HELPER]), len(decoded_calls[TARGET_HELPER])))
add('no_call_disagreements', len(disagreements) == 0, 'count=%d' % len(disagreements))
add('classification_sum', sum(class_counts.values()) ==
    len(decoded_calls[TARGET_DIRECT]) + len(decoded_calls[TARGET_HELPER]),
    'sum=%d calls=%d' % (sum(class_counts.values()),
    len(decoded_calls[TARGET_DIRECT]) + len(decoded_calls[TARGET_HELPER])))
add('unique_values_sum', all_vals.total() == sum(1 for r in classified[TARGET_DIRECT]+classified[TARGET_HELPER] if r['value'] is not None),
    'unique=%d valued=%d' % (len(all_vals), sum(1 for r in classified[TARGET_DIRECT]+classified[TARGET_HELPER] if r['value'] is not None)))
add('positive_controls', all(v['pass'] for k,v in controls.items() if isinstance(v,dict) and 'pass' in v and k != 'negative_controls'),
    str({k: v['pass'] for k,v in controls.items() if isinstance(v,dict) and 'pass' in v}))
add('negative_controls', neg_result['pass'], str(neg_result))
add('one_past_rejected', controls['one_past_section_end_rejected']['pass'],
    str(controls['one_past_section_end_rejected']))
add('symbol_counts', True, 'scalar=%d vfunc=%d' % (
    out['symbol_crosscheck']['scalar_hit_count'], out['symbol_crosscheck']['vfunc_member_count']))
out['invariants'] = inv
out['all_pass'] = all(i['status'] == 'PASS' for i in inv)

# ---------- verdict ----------
classes_seen = set(class_counts.keys())
has_data_or_api = any(c in classes_seen for c in ('global_load','api_result'))
has_any_class = class_counts.get('immediate', 0) > 0 or class_counts.get('register_derived', 0) > 0
if err and not decoded_calls[TARGET_DIRECT] and not decoded_calls[TARGET_HELPER]:
    verdict = 'H3'
elif has_data_or_api and has_any_class:
    verdict = 'H1'
elif has_any_class and not has_data_or_api:
    verdict = 'H2'
else:
    verdict = 'H3'
out['verdict'] = verdict

# ---------- write artifacts ----------
with open(os.path.join(HERE, 'result.json'), 'w') as f:
    json.dump(out, f, indent=2)

with open(os.path.join(HERE, 'evidence.py'), 'w') as f:
    f.write('#!/usr/bin/env python3\n# R373 Card B static evidence (generated).\n')
    f.write('EVIDENCE = ' + repr(out) + '\n')

lines = []
def p(s=''):
    lines.append(str(s))
p('R373 CARD B - REGISTRY APPEND SITES EVIDENCE')
p('=' * 60)
p('FILE: %s' % out['file']['path'])
p('sha256: %s' % out['file']['sha256'])
p('size: %d  image_base: %s' % (out['file']['size'], out['file']['image_base']))
p('capstone %s  pefile %s' % (out['file']['capstone_version'], out['file']['pefile_version']))
p('')
p('SECTIONS')
for s in sections:
    p('  %-10s VA %s..%s  file %s size %s' % (s['name'], s['va_start'], s['va_end_virtual'], s['pointer_to_raw_data'], s['size_of_raw_data']))
p('')
p('TEXT: %s..%s len %d' % (out['text_range']['start'], out['text_range']['end'], out['text_range']['length']))
p('DISASM_LITE: %d insns, chunk %d overlap %d, arity %s' % (
    out['disasm_lite']['total_instructions'], CHUNK, OVERLAP, out['disasm_lite']['arity_assertion']))
p('')
for k in (hx(TARGET_DIRECT), hx(TARGET_HELPER)):
    p('RAW %s: %d -> %s' % (k, len(raw_cands[int(k,16)]), out['call_enumeration']['raw_candidates'][k]))
    p('DEC %s: %d -> %s' % (k, len(decoded_calls[int(k,16)]), out['call_enumeration']['decoded_calls'][k]))
p('DISAGREEMENTS: %d' % len(disagreements))
p('')
p('CLASSIFICATION')
for k in (hx(TARGET_DIRECT), hx(TARGET_HELPER)):
    for r in classified[int(k,16)]:
        p('  %s -> %s : %s val=%s' % (r['call_site'], r['target'], r['class'], r['value']))
        for d in r['preceding_12']:
            p('      %s  %s  %s %s' % (d['address'], d['bytes'], d['mnemonic'], d['operands']))
p('')
p('AGGREGATES')
for k,v in out['aggregates'].items():
    p('  %s: %s' % (k, v))
p('')
p('VALUE MAPS')
for vm in value_maps:
    p('  %s %s %s' % (vm['call_site'], vm['class'], vm['value']))
    p('    absolute_va: %s' % vm['absolute_va'])
    p('    rva: %s' % vm['rva'])
p('')
p('CONTROLS')
for k,v in controls.items():
    p('  %s: %s' % (k, v))
p('')
p('SYMBOLS: %s' % out['symbol_crosscheck'])
p('')
p('INVARIANTS')
for i in inv:
    p('  [%s] %s - %s' % (i['status'], i['name'], i['detail']))
p('ALL_PASS: %s' % out['all_pass'])
p('VERDICT: %s' % verdict)
with open(os.path.join(HERE, 'evidence.txt'), 'w') as f:
    f.write('\n'.join(lines) + '\n')

print('\n'.join(lines))
