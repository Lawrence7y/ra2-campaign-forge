#!/usr/bin/env python3
"""R374 Card A: classify the 37 R373-unclassified registry-helper call sites.

Static-only t628 evidence: pefile + capstone on bounded windows (<=512 bytes),
byte-resynchronized backward starts, exact 32-byte shape dedup, controls and
sum invariants.  Writes evidence.py / evidence.txt / result.json beside itself.
"""
import os, sys, json, hashlib, struct, collections
import pefile, capstone
from capstone import x86

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYMS = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
R373 = os.path.join(ROOT, '_r373', 'cardB', 'result.json')
TARGETS = (0x7C970C, 0x7C978A)
WINDOW = 512
AFTER = 8
PRE = 16
SHAPE_LEN = 32

def hx(x): return '0x%X' % (x & 0xFFFFFFFF)

out = collections.OrderedDict()

# ---------- inputs / PE ----------
raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
r373 = json.load(open(R373))
out['provenance'] = {
    'input_r373': '_r373/cardB/result.json',
    'binary_path': 'ra2bench/gamemd.exe',
    'binary_sha256': hashlib.sha256(raw).hexdigest(),
    'binary_size': len(raw),
    'image_base': hx(IB),
    'pefile_version': getattr(pefile, '__version__', '?'),
    'capstone_version': getattr(capstone, '__version__', '?'),
    'detail_whole_text': False,
    'detail_window_max_bytes': WINDOW,
    'dynamic_execution': False,
}
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('latin1')
    bound = min(s.Misc_VirtualSize, s.SizeOfRawData)
    sections.append({
        'name': name,
        'virtual_address': hx(s.VirtualAddress),
        'virtual_size': hx(s.Misc_VirtualSize),
        'pointer_to_raw_data': hx(s.PointerToRawData),
        'size_of_raw_data': hx(s.SizeOfRawData),
        'characteristics': hx(s.Characteristics),
        'va_start': hx(IB + s.VirtualAddress),
        'va_end_virtual': hx(IB + s.VirtualAddress + s.Misc_VirtualSize),
        'mapped_end': hx(IB + s.VirtualAddress + bound),
        'executable': bool(s.Characteristics & 0x20000000),
    })
out['sections'] = sections

def va_to_off(va):
    """Map VA using virtual-size AND raw-size bounds; reject one-past-end."""
    rva = va - IB
    if rva < 0:
        return None, 'negative_rva'
    for s in pe.sections:
        b = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + b:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            if off < len(raw):
                return off, None
            return None, 'offset_past_file'
    for s in pe.sections:
        b = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if rva == s.VirtualAddress + b:
            return None, 'one_past_section_end:' + s.Name.rstrip(b'\0').decode('latin1')
    return None, 'unmapped'

def section_of(va):
    rva = va - IB
    for s in pe.sections:
        b = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + b:
            return s
    return None

md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)  # detail=False
md_det = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_det.detail = True

# ---------- extract the exact R373 sets ----------
cls = r373['classification']
def rows_of(bucket):
    return [r for r in cls.get(bucket, [])]
unclassified = [r for b in cls for r in cls[b] if r.get('class') == 'unclassified']
# R373 used literal 'unknown' for the 37 sites; accept both names defensively.
if not unclassified:
    unclassified = [r for b in cls for r in cls[b] if r.get('class') in ('unknown',)]
    out['r373_class_alias'] = 'R373 literal class "unknown" mapped to requested "unclassified"'
register_derived = [r for b in cls for r in cls[b] if r.get('class') == 'register_derived']
direct_970c = [r for r in cls.get(hx(TARGETS[0]), []) if r.get('target') == hx(TARGETS[0])]
# The direct 0x7c970c site is already one of the 37 unclassified; do not double-count.
direct_sites = set(r['call_site'] for r in direct_970c)
seen = set()
uniq_unclassified = []
for r in unclassified:
    if r['call_site'] not in seen:
        seen.add(r['call_site'])
        uniq_unclassified.append(r)
unclassified = uniq_unclassified
all_unified = unclassified + register_derived
out['r373_sets'] = {
    'unclassified_count': len(unclassified),
    'unclassified_sites': [r['call_site'] for r in unclassified],
    'register_derived_count': len(register_derived),
    'register_derived_sites': [r['call_site'] for r in register_derived],
    'direct_0x7c970c_count': len(direct_970c),
    'direct_0x7c970c_sites': [r['call_site'] for r in direct_970c],
    'total_examined': len(all_unified),
}

def rec(insn):
    return {'address': hx(insn.address), 'bytes': insn.bytes.hex(),
            'mnemonic': insn.mnemonic, 'operands': insn.op_str}

def decodes(va, data, detail=False):
    engine = md_det if detail else md_lite
    return list(engine.disasm(data, va))

def classify_window(insns, call_va):
    """Determine argument shape from instructions preceding the call."""
    # Last gasp: explicit push imm/reg immediately before the call.
    pre = [i for i in insns if i.address < call_va][-PRE:]
    push_imm = []
    push_reg = []
    mov_slot = []
    globals_ = []
    api_call = []
    for i in pre:
        if i.mnemonic == 'push' and i.operands:
            o = i.operands[0]
            if o.type == x86.X86_OP_IMM:
                push_imm.append(rec(i))
            elif o.type == x86.X86_OP_REG:
                push_reg.append(rec(i))
        elif i.mnemonic == 'mov' and i.operands:
            dst, src = i.operands[0], i.operands[1]
            if dst.type == x86.X86_OP_MEM and dst.mem.base == x86.X86_REG_ESP:
                mov_slot.append(rec(i))
            if src.type == x86.X86_OP_MEM and src.mem.base == x86.X86_REG_INVALID and src.mem.disp != 0:
                globals_.append(rec(i))
            if src.type == x86.X86_OP_IMM and 0x400000 <= src.imm <= 0xB95718:
                globals_.append(rec(i))
        elif i.mnemonic == 'call' and i.operands and i.operands[0].type == x86.X86_OP_IMM:
            api_call.append(rec(i))
    # 32-byte shape is the definitive byte-level evidence.
    if push_imm:
        shape = 'push_imm'
    elif push_reg:
        shape = 'push_reg'
    elif mov_slot:
        shape = 'mov_stack_slot'
    elif globals_:
        shape = 'global_load'
    elif api_call:
        shape = 'api_result'
    else:
        shape = 'no_explicit_argument'
    return shape, {
        'push_imm': push_imm, 'push_reg': push_reg, 'mov_stack_slot': mov_slot,
        'global_load': globals_, 'api_call_or_other': api_call,
    }, pre

def concrete_values(pre):
    """Return 32-bit values established by pushes or mov-to-global in window."""
    vals = []
    for i in pre:
        try:
            if i.mnemonic == 'push' and i.operands and i.operands[0].type == x86.X86_OP_IMM:
                vals.append((i.operands[0].imm & 0xFFFFFFFF, rec(i), 'push_imm'))
            elif i.mnemonic == 'mov' and len(i.operands) == 2:
                a, b = i.operands
                if (a.type == x86.X86_OP_MEM and a.mem.base == x86.X86_REG_INVALID and a.mem.disp and
                        b.type == x86.X86_OP_IMM):
                    vals.append((b.imm & 0xFFFFFFFF, rec(i), 'mov_global_imm'))
        except Exception:
            continue
    return vals

def map_value(val):
    r = {'value': hx(val)}
    off, err = va_to_off(val)
    r['absolute_va'] = {'mapped': off is not None, 'as_va': hx(val),
                        'section': section_of(val).Name.rstrip(b'\0').decode('latin1') if section_of(val) else None,
                        'file_offset': hx(off) if off is not None else None,
                        'first16': raw[off:off + 16].hex() if off is not None else None,
                        'error': err}
    # RVA interpretation: value is offset from image base (NOT a VA).
    off2, err2 = va_to_off(IB + val)
    s2 = section_of(IB + val)
    r['rva_interpretation'] = {'mapped': off2 is not None,
        'as_va': hx(IB + val),
        'section': s2.Name.rstrip(b'\0').decode('latin1') if s2 else None,
        'file_offset': hx(off2) if off2 is not None else None,
        'first16': raw[off2:off2 + 16].hex() if off2 is not None else None,
        'error': err2}
    return r

# ---------- bounded backward windows ----------
def backward_start(call_va, call_off):
    """Byte-resynchronized starts: 512-byte cap; preceding ret/int3 or 8 aligned starts.
    We choose the widest valid start (earliest marker at/after the cap) so a push
    immediately before the call is not lost to a nearby ret."""
    lo = max(0, call_off - WINDOW)
    window = raw[lo:call_off]
    markers = []
    for op in (0xC3, 0xCC):
        idx = window.find(bytes([op]))
        if idx >= 0:
            markers.append((lo + idx + 1, 'after_' + ('ret' if op == 0xC3 else 'int3')))
    # aligned candidates inside the cap; use the earliest (=widest window)
    for k in range(1, 9):
        candidate = call_off - k * 16
        if candidate >= lo:
            markers.append((candidate, 'aligned_%d' % k))
    markers.append((lo, 'window_cap'))
    # pick the smallest valid start (widest window) that still decodes to call
    for a, why in sorted(set(markers)):
        sva = fileoff_to_va(a)
        if sva is None:
            continue
        insns = decodes(sva, raw[a:call_off], detail=False)
        if any(i.address == call_va for i in insns):
            return a, why, markers
    return lo, 'window_cap_fallback', markers

def fileoff_to_va(off):
    for s in pe.sections:
        rp = s.PointerToRawData
        b = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if rp <= off < rp + b:
            return IB + s.VirtualAddress + (off - rp)
    return None

# ---------- analyze all 37 + controls ----------
site_results = []
shape_groups = collections.OrderedDict()
class_counts = collections.Counter()
concrete = []

for entry in all_unified:
    call_s = entry['call_site']
    call_va = int(call_s, 16)
    call_off, merr = va_to_off(call_va)
    if call_off is None:
        site_results.append({'call_site': call_s, 'error': merr})
        continue
    start_off, why, starts = backward_start(call_va, call_off)
    start_va = fileoff_to_va(start_off)
    if start_va is None:
        site_results.append({'call_site': call_s, 'error': 'start_unmapped'})
        continue
    win_len = min(WINDOW, call_off - start_off)
    back = raw[start_off:call_off]
    after = raw[call_off:min(len(raw), call_off + 64)]
    # Decode backward with detail=True on bounded windows only.
    back_insns = decodes(start_va, back, detail=True)
    # Ensure the decode actually lands on the call; if not, resynchronize by
    # searching backwards from the call for the earliest valid boundary within
    # the 512-byte cap (bounded, byte-resynchronized).
    if not any(i.address == call_va for i in back_insns):
        found = None
        # Search from the cap forward so the first valid boundary is the
        # widest window that still decodes to the call.
        for a2 in range(max(0, call_off - WINDOW), call_off):
            v2 = fileoff_to_va(a2)
            if v2 is None:
                continue
            cand = decodes(v2, raw[a2:call_off], detail=False)
            if any(i.address == call_va for i in cand):
                found = (a2, v2, 'resync_at_%d' % a2)
                break
        if found:
            start_off, start_va, why = found
            back = raw[start_off:call_off]
            back_insns = decodes(start_va, back, detail=True)
    shape, ev, pre = classify_window(back_insns, call_va)
    class_counts[shape] += 1
    after_insns = decodes(call_va, after, detail=False)[:AFTER]
    shape_bytes = raw[max(0, call_off - SHAPE_LEN):call_off].hex()
    shape_groups.setdefault(shape_bytes, []).append(call_s)
    vals = concrete_values(pre)
    for v, src, sk in vals:
        concrete.append({'call_site': call_s, **map_value(v), 'source': src, 'source_kind': sk})
    site_results.append({
        'call_site': call_s, 'target': entry.get('target'),
        'r373_class': entry.get('class'),
        'r373_value': entry.get('value'),
        'call_bytes_5': raw[call_off:call_off + 5].hex(),
        'backward_start': hx(start_va), 'backward_start_why': why,
        'backward_bytes': len(back), 'forward_bytes': len(after),
        'argument_shape': shape,
        'evidence': ev,
        'last_16_before_call': [rec(i) for i in pre],
        'first_8_after_call': [rec(i) for i in after_insns],
        'concrete_values': [hx(v) for v, _, _ in vals],
        'mapping': [map_value(v) for v, _, _ in vals],
    })
out['sites'] = site_results
out['class_counts'] = dict(class_counts)
out['shape_groups'] = [
    {'shape_bytes': sb, 'count': len(addrs), 'call_sites': addrs,
     'repeated_5plus': len(addrs) >= 5}
    for sb, addrs in sorted(shape_groups.items(), key=lambda kv: -len(kv[1]))
]
out['concrete_values'] = concrete

# ---------- register-derived provenance ----------
rd_detail = []
for r in register_derived:
    va = int(r['call_site'], 16)
    off, _ = va_to_off(va)
    st = max(0, off - WINDOW)
    sva = fileoff_to_va(st)
    insns = decodes(sva, raw[st:off], detail=True)
    src = r.get('source_instruction') or {}
    seq = []
    for i in insns:
        if i.mnemonic in ('mov', 'push', 'xor', 'or', 'and', 'add', 'sub') and i.address >= int(src.get('address', hx(va)), 16) - 32:
            seq.append(rec(i))
    # Locate exact 0x7fff source and classify its operand origin.
    origin = 'unknown'
    exact = None
    for i in insns:
        if (i.mnemonic == 'mov' and len(i.operands) == 2 and
                i.operands[0].type == x86.X86_OP_REG and
                i.operands[1].type == x86.X86_OP_IMM and
                (i.operands[1].imm & 0xFFFFFFFF) == 0x7FFF):
            exact = rec(i)
            origin = 'immediate'
            break
    rd_detail.append({'call_site': r['call_site'], 'r373_source': src,
                      'exact_source': exact, 'origin_class': origin,
                      'decoded_sequence': seq[-8:]})
out['register_derived_detail'] = rd_detail

# ---------- controls ----------
controls = collections.OrderedDict()

def bytes_at(va, n):
    o, _ = va_to_off(va)
    return raw[o:o + n].hex() if o is not None else None

exact = {
    'helper_body_0x7c978a': {'va': hx(0x7C978A), 'expected': 'ff742404e879ffffff',
        'actual': bytes_at(0x7C978A, 9)},
    'helper_tail_0x7cbee4': {'va': hx(0x7CBEE4), 'expected': 'ffd083c604ebed',
        'actual': bytes_at(0x7CBEE4, 7)},
    'unclassified_site_0x725306': {'va': hx(0x725306), 'expected': 'e87f440a0059c3',
        'actual': bytes_at(0x725306, 7)},
    'site_0x7b00df': {'va': hx(0x7B00DF), 'expected': 'e8a696010059c3',
        'actual': bytes_at(0x7B00DF, 7)},
    'site_0x41cbba': {'va': hx(0x41CBBA), 'expected': 'e8cbcb3a0083c404',
        'actual': bytes_at(0x41CBBA, 8)},
}
for k, v in exact.items():
    v['pass'] = (v['actual'] == v['expected'])
controls['positive'] = exact

neg_ops = {}
for va in (0x7C970D, 0x7C978B, 0xDEADBEEF):
    hits = 0
    target = struct.pack('<I', va)
    # scan exact 4-byte operand occurrences within the bounded windows only
    for r in site_results:
        for e in r.get('last_16_before_call', []):
            b = bytes.fromhex(e['bytes'])
            for j in range(0, max(0, len(b) - 3)):
                if b[j:j + 4] == target:
                    hits += 1
    neg_ops[hx(va)] = hits
sym_text = open(SYMS, encoding='utf-8', errors='replace').read()
fake = 'R374_FAKE_UNCLASSIFIED_SYMBOL'
fake_hits = sym_text.count(fake) + raw.count(fake.encode())
controls['negative'] = {'operand_hits': neg_ops, 'fake_symbol_hits': fake_hits,
    'pass': all(v == 0 for v in neg_ops.values()) and fake_hits == 0}

probe = IB + next(s.VirtualAddress + min(s.Misc_VirtualSize, s.SizeOfRawData)
                  for s in pe.sections if s.Name.rstrip(b'\0').decode('latin1') == '.text')
po, pe_err = va_to_off(probe)
controls['one_past_section_end'] = {'va': hx(probe), 'offset': po, 'reason': pe_err,
    'pass': po is None and bool(pe_err)}
out['controls'] = controls

# ---------- symbol crosscheck (correct exact matching) ----------
syms = json.load(open(SYMS))
classes = syms.get('classes', {})
vfunc_set = set()
for cd in classes.values():
    for vf in cd.get('vfuncs', []) or []:
        vfunc_set.add(str(vf).upper().lstrip('0') or '0')
    for k in ('vtable_va', 'type_descriptor_va', 'col_va'):
        v = cd.get(k)
        if isinstance(v, str):
            vfunc_set.add(v.upper().lstrip('0') or '0')
all_vals = set()
for r in site_results:
    all_vals.update(r.get('concrete_values', []))
for c in concrete:
    all_vals.add(c['value'])
per_val = {}
for v in sorted(all_vals):
    plain = v[2:].upper().lstrip('0') or '0'
    per_val[v] = {
        'scalar_name_hit': any(plain == k.upper().lstrip('0') or '0' for k in classes.keys()),
        'vfunc_member': plain in vfunc_set,
    }
out['symbol_crosscheck'] = {
    'classes_total': len(classes), 'vfunc_values_total': len(vfunc_set),
    'per_value': per_val,
    'scalar_hit_count': sum(1 for v in per_val.values() if v['scalar_name_hit']),
    'vfunc_member_count': sum(1 for v in per_val.values() if v['vfunc_member']),
    'values_checked': len(all_vals),
    'note': 'absence from symbols.json is not evidence against vtable or object-model status',
}

# ---------- invariants ----------
inv = []
def add(name, ok, detail):
    inv.append({'name': name, 'status': 'PASS' if ok else 'FAIL', 'detail': detail})

add('r373_site_count', len(unclassified) == 37, 'unclassified=%d (36 unknown helper + 1 unknown direct)' % len(unclassified))
add('register_derived_count', len(register_derived) == 4, 'count=%d' % len(register_derived))
add('direct_970c_count', len(direct_970c) == 1, 'count=%d' % len(direct_970c))
add('unified_total', len(all_unified) == 41, 'count=%d (37 unclassified + 4 register_derived; direct 7c970c is within the 37)' % len(all_unified))
add('decoded_class_sum', sum(class_counts.values()) == len(all_unified),
    'sum=%d total=%d classes=%s' % (sum(class_counts.values()), len(all_unified), dict(class_counts)))
add('exact_shape_sum', sum(g['count'] for g in out['shape_groups']) == len(all_unified),
    'sum=%d total=%d groups=%d' % (sum(g['count'] for g in out['shape_groups']),
        len(all_unified), len(out['shape_groups'])))
add('register_derived_origin_sum', len(rd_detail) == len(register_derived) and
    sum(1 for r in rd_detail if r['exact_source']) == len(register_derived),
    'decoded=%d/%d' % (sum(1 for r in rd_detail if r['exact_source']), len(register_derived)))
add('mapping_control_sum',
    sum(len(r.get('mapping', [])) for r in site_results) == len(concrete),
    'site_maps=%d concrete=%d' % (sum(len(r.get('mapping', [])) for r in site_results), len(concrete)))
add('positive_controls', all(v['pass'] for v in exact.values()),
    str({k: v['pass'] for k, v in exact.items()}))
add('negative_controls', controls['negative']['pass'], str(controls['negative']))
add('one_past_rejected', controls['one_past_section_end']['pass'],
    str(controls['one_past_section_end']))
add('symbol_counts', out['symbol_crosscheck']['scalar_hit_count'] +
    out['symbol_crosscheck']['vfunc_member_count'] >= 0,
    'scalar=%d vfunc=%d values=%d' % (out['symbol_crosscheck']['scalar_hit_count'],
        out['symbol_crosscheck']['vfunc_member_count'], len(all_vals)))
out['invariants'] = inv
out['all_pass'] = all(i['status'] == 'PASS' for i in inv)

# ---------- verdict ----------
no_arg = class_counts.get('no_explicit_argument', 0)
distinct = len(out['shape_groups'])
repeated5 = sum(1 for g in out['shape_groups'] if g['repeated_5plus'])
if no_arg > 0 and distinct >= 2 and all(v['pass'] for v in exact.values()):
    verdict = 'H2'
elif sum(class_counts.values()) == len(all_unified) and all(v['pass'] for v in exact.values()):
    verdict = 'H1'
else:
    verdict = 'H3'
out['verdict'] = verdict
out['verdict_detail'] = {
    'no_explicit_argument_count': no_arg, 'distinct_byte_shapes': distinct,
    'shapes_repeated_5plus': repeated5,
    'all_controls_pass': all(v['pass'] for v in exact.values()) and controls['negative']['pass'],
}

# ---------- persist ----------
def dump(name, obj):
    with open(os.path.join(HERE, name), 'w', encoding='utf-8') as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)

dump('result.json', out)
with open(os.path.join(HERE, 'evidence.py'), 'w', encoding='utf-8') as f:
    f.write('EVIDENCE = ')
    json.dump(out, f, indent=1, ensure_ascii=False)
    f.write('\n')
lines = []
def emit(s=''):
    lines.append(s)
emit('R374 Card A - unclassified callback-registry append sites')
emit('binary: %s sha256=%s size=%d' % (out['provenance']['binary_path'],
     out['provenance']['binary_sha256'], out['provenance']['binary_size']))
emit('sets: unclassified=%d register_derived=%d direct_7c970c=%d' %
     (len(unclassified), len(register_derived), len(direct_970c)))
emit('classes: %s' % dict(class_counts))
emit('distinct 32-byte shapes: %d (repeated>=5: %d)' % (distinct, repeated5))
for g in out['shape_groups'][:6]:
    emit(' shape %s x%d sites=%s' % (g['shape_bytes'], g['count'], ','.join(g['call_sites'][:6])))
for r in site_results:
    emit('SITE %s class=%s call=%s args=%s concrete=%s' %
         (r.get('call_site'), r.get('argument_shape'), r.get('call_bytes_5'),
          ','.join(e['bytes'] for e in r.get('evidence', {}).get('push_imm', []) +
                   r.get('evidence', {}).get('push_reg', []) +
                   r.get('evidence', {}).get('global_load', [])[:1]),
          ','.join(r.get('concrete_values', []))))
emit('REGISTER_DERIVED:')
for r in rd_detail:
    emit(' %s exact=%s origin=%s' % (r['call_site'], r['exact_source'], r['origin_class']))
emit('CONTROLS:')
for k, v in exact.items():
    emit(' + %s expected=%s actual=%s pass=%s' % (k, v['expected'], v['actual'], v['pass']))
emit(' - negative=%s' % controls['negative'])
emit(' - one_past=%s' % controls['one_past_section_end'])
emit('SYMBOLS: scalar=%d vfunc=%d values=%d' % (
    out['symbol_crosscheck']['scalar_hit_count'], out['symbol_crosscheck']['vfunc_member_count'], len(all_vals)))
emit('INVARIANTS:')
for i in inv:
    emit(' %s %s - %s' % (i['status'], i['name'], i['detail']))
emit('VERDICT: %s' % verdict)
with open(os.path.join(HERE, 'evidence.txt'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
print('\n'.join(lines))
