#!/usr/bin/env python3
# R297 Card B - RTTI inheritance test for four PAD vtables.
# One streaming pass over insn.tsv; one load of symbols.json; small PE reads only.
import hashlib, json, os, re, struct, sys

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV  = BASE + '/_r281_lead/insn.tsv'
PE   = BASE + '/ra2bench/gamemd.exe'
SYM  = BASE + '/out/reverse/symbols.json'
OUT  = BASE + '/_r297/cardB'
RESULT = OUT + '/result.txt'
IB = 0x400000
TARGETS = [0x7e5bc4, 0x7e5be4, 0x7e5c04, 0x7e5c24]
SITES = [0x49eceb, 0x49ee16, 0x49efa6, 0x49eff6]
FAKE = 0x7e5c08
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_TSV_ROWS = 1392706
MAX_AFTER = 24

lines = []
def emit(s=''):
    lines.append(str(s))

def hx(v):
    if v is None:
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if s.lower() in ('', 'none', 'null'):
        return None
    try:
        return int(s, 16) if not s.lower().startswith('0x') else int(s, 16)
    except ValueError:
        return None

def hs(v):
    return hex(v) if isinstance(v, int) else ('NULL' if v is None else str(v))

def sha_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

# ---- PE section table (header only, then small seeks) ----
with open(PE, 'rb') as f:
    hdr = f.read(0x400)
lfanew = struct.unpack_from('<I', hdr, 0x3c)[0]
assert hdr[lfanew:lfanew+4] == b'PE\0\0'
nsec = struct.unpack_from('<H', hdr, lfanew + 6)[0]
ohsize = struct.unpack_from('<H', hdr, lfanew + 20)[0]
sections = []
for i in range(nsec):
    so = lfanew + 24 + ohsize + 40 * i
    name = hdr[so:so+8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, vaddr, rsize, praw = struct.unpack_from('<IIII', hdr, so + 8)
    sections.append((name, vaddr, vsize, praw, rsize))

def va_to_off(va):
    rva = va - IB
    for name, vaddr, vsize, praw, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return praw + (rva - vaddr), name
    return None, None

emit('=== INPUT HASHES AND CONTROLS ===')
pe_sha = sha_file(PE)
tsv_sha = sha_file(TSV)
emit('pe_sha256=%s expected=%s match=%s' % (pe_sha, EXPECT_PE_SHA, pe_sha == EXPECT_PE_SHA))
emit('tsv_sha256=%s expected=%s match=%s' % (tsv_sha, EXPECT_TSV_SHA, tsv_sha == EXPECT_TSV_SHA))
emit('pe_sections=%d' % nsec)
for name, va, vs, pr, rs in sections:
    emit('section name=%s va=%s vsize=%s praw=%s rawsize=%s' % (name, hex(va), hex(vs), hex(pr), hex(rs)))

# ---- symbols.json load ----
with open(SYM, 'r', encoding='utf-8') as f:
    sym = json.load(f)
classes = sym['classes']
emit('symbols_image_base=%s' % str(sym.get('image_base')))
emit('symbol_classes=%d' % len(classes))
by_name = {}
for k, v in classes.items():
    if isinstance(v, dict):
        by_name.setdefault(v.get('name'), []).append((k, v))
by_vt = {}
for k, v in classes.items():
    if not isinstance(v, dict):
        continue
    vt = hx(v.get('vtable_va'))
    if vt is not None:
        by_vt.setdefault(vt, []).append((k, v))

emit('')
emit('=== (1) CLASS RECORDS FOR TARGET VTABLES ===')
for t in TARGETS:
    recs = by_vt.get(t, [])
    emit('vtable=%s record_count=%d' % (hex(t), len(recs)))
    for k, v in recs:
        emit('record_key=%s' % k)
        emit('  name=%s' % v.get('name'))
        emit('  kind=%s' % v.get('kind'))
        emit('  type_descriptor_va=%s parsed=%s' % (v.get('type_descriptor_va'), hs(hx(v.get('type_descriptor_va')))))
        emit('  col_va=%s parsed=%s' % (v.get('col_va'), hs(hx(v.get('col_va')))))
        emit('  vtable_va=%s parsed=%s' % (v.get('vtable_va'), hs(hx(v.get('vtable_va')))))
        emit('  vfunc_count=%s' % v.get('vfunc_count'))
        emit('  bases=%s' % json.dumps(v.get('bases'), ensure_ascii=False))
        vf = v.get('vfuncs') or []
        emit('  vfuncs_count=%d' % len(vf))
        for i, fn in enumerate(vf):
            emit('  vfunc[%d]=%s parsed=%s' % (i, fn, hs(hx(fn))))
        emit('  record_keys=%s' % json.dumps(sorted(v.keys()), ensure_ascii=False))
        emit('  missing_rtti_fields=%s' % json.dumps([x for x in ('rtti_name','rtti_base','type_info','rtti') if x not in v], ensure_ascii=False))
emit('negative_control fake_vtable=%s record_count=%d' % (hex(FAKE), len(by_vt.get(FAKE, []))))
for t in TARGETS:
    emit('positive_control vtable=%s exactly_one=%s' % (hex(t), len(by_vt.get(t, [])) == 1))

emit('')
emit('=== (2) RTTI ANCHORS FROM PE vtable-4 ===')
rtti_rows = {}
for t in TARGETS:
    ptr_va_raw = t - 4
    off, sn = va_to_off(ptr_va_raw)
    if off is None:
        emit('vtable=%s ptr_slot_va=%s section=UNMAPPED' % (hex(t), hex(ptr_va_raw)))
        continue
    with open(PE, 'rb') as f:
        f.seek(off)
        raw4 = f.read(4)
    ptr = struct.unpack('<I', raw4)[0]
    off2, sn2 = va_to_off(ptr)
    if off2 is None:
        emit('vtable=%s ptr_slot_va=%s ptr_slot_section=%s ptr_va=%s ptr_section=UNMAPPED ptr_nonzero=%s' % (hex(t), hex(ptr_va_raw), sn, hex(ptr), ptr != 0))
        rtti_rows[t] = (ptr, None)
        continue
    with open(PE, 'rb') as f:
        f.seek(off2)
        b48 = f.read(48)
    frag = ''.join(chr(c) if (48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 or c in (36, 63, 64, 95)) else '.' for c in b48)
    rec = by_vt.get(t, [None])[0]
    td = hx(rec[1].get('type_descriptor_va')) if rec else None
    emit('vtable=%s ptr_slot_va=%s ptr_slot_section=%s ptr_va=%s ptr_section=%s ptr_nonzero=%s' % (hex(t), hex(ptr_va_raw), sn, hex(ptr), sn2, ptr != 0))
    emit('  bytes48=%s' % b48.hex())
    emit('  ascii48=%s' % frag)
    emit('  equals_type_descriptor_va=%s type_descriptor_va=%s' % (ptr == td, hs(td)))
    rtti_rows[t] = (ptr, b48)
pc_ptr, pc_bytes = rtti_rows.get(TARGETS[0], (None, None))
emit('positive_control rtti_ptr_at_7e5bc4_minus_4_nonzero=%s in_section=%s' % (
    pc_ptr is not None and pc_ptr != 0,
    bool(pc_ptr is not None and va_to_off(pc_ptr)[0] is not None)))

emit('')
emit('=== (3) BASE CHAINS WITH CYCLE GUARD ===')
chains = {}
for t in TARGETS:
    recs = by_vt.get(t, [])
    if not recs:
        emit('vtable=%s chain=UNAVAILABLE reason=no_symbol_record' % hex(t))
        chains[t] = []
        continue
    start = recs[0][1].get('name')
    chain = [start]
    seen = {start}
    notes = []
    cur = start
    for step in range(32):
        cur_recs = by_name.get(cur, [])
        if not cur_recs:
            notes.append('name=%s missing_symbol_record' % cur)
            break
        bases = cur_recs[0][1].get('bases') or []
        nxt = None
        for b in bases:
            if b in seen:
                notes.append('name=%s base=%s already_seen' % (cur, b))
                continue
            if not by_name.get(b):
                notes.append('name=%s base=%s missing_symbol_record' % (cur, b))
                continue
            nxt = b
            break
        if nxt is None:
            break
        chain.append(nxt)
        seen.add(nxt)
        cur = nxt
    else:
        notes.append('cycle_guard_limit_reached=32')
    chains[t] = chain
    emit('vtable=%s name=%s chain=%s' % (hex(t), start, ' -> '.join(chain)))
    emit('  notes=%s' % json.dumps(notes, ensure_ascii=False))
for a_i in range(len(TARGETS)):
    for b_i in range(a_i + 1, len(TARGETS)):
        a, b = TARGETS[a_i], TARGETS[b_i]
        ca, cb = chains[a], chains[b]
        common = 0
        while common < min(len(ca), len(cb)) and ca[common] == cb[common]:
            common += 1
        emit('divergence %s vs %s common_prefix_len=%d first_a=%s first_b=%s identical=%s' % (
            hex(a), hex(b), common,
            ca[common] if common < len(ca) else 'END',
            cb[common] if common < len(cb) else 'END',
            ca == cb))

emit('')
emit('=== (4) ONE STREAMING PASS OVER insn.tsv ===')
site_idx = {s: [] for s in SITES}
row_count = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        row_count += 1
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        for s in SITES:
            if s <= a <= s + 0x200:
                site_idx[s].append((a, p[1], p[2], p[3]))
emit('tsv_rows_read=%d expected=%d match=%s' % (row_count, EXPECT_TSV_ROWS, row_count == EXPECT_TSV_ROWS))

def is_ret(m):
    return m.lower() in ('ret', 'retn', 'retf', 'iret', 'iretd', 'sysret')

def is_field_write_esi(m, o):
    mm = m.lower()
    oo = o.strip()
    if not mm.startswith('mov'):
        return False
    parts = [x.strip() for x in oo.split(',')]
    if len(parts) != 2:
        return False
    dst = parts[0].lower().replace(' ', '')
    return bool(re.match(r'^(\[esi(?:[+-]0x[0-9a-f]+)?\]|byte\s*ptr\s*\[esi(?:[+-]0x[0-9a-f]+)?\]|dword\s*ptr\s*\[esi(?:[+-]0x[0-9a-f]+)?\]|word\s*ptr\s*\[esi(?:[+-]0x[0-9a-f]+)?\])$', dst))

def is_direct_call(m, o):
    return m.lower() in ('call', 'callf') and bool(re.match(r'^0[xX][0-9a-fA-F]+$', o.strip()))

sigs = {}
for s in SITES:
    rows = sorted(site_idx[s], key=lambda r: r[0])
    i = next((j for j, r in enumerate(rows) if r[0] == s), None)
    emit('')
    emit('--- store_site=%s indexed_rows=%d store_index=%s ---' % (hex(s), len(rows), i))
    if i is None:
        emit('store_row=MISSING')
        sigs[s] = ()
        continue
    a, b, m, o = rows[i]
    emit('store_row=%s' % '\t'.join((format(a, '08x'), b, m, o)))
    filtered = []
    emitted = 0
    ret_seen = False
    for rr in rows[i+1:]:
        if emitted >= MAX_AFTER or ret_seen:
            break
        ra, rb, rm, ro = rr
        emitted += 1
        kind = None
        val = None
        if is_field_write_esi(rm, ro):
            kind = 'FIELD_WRITE'
            val = ro.split(',', 1)[0].strip()
        elif is_direct_call(rm, ro):
            kind = 'DIRECT_CALL'
            val = ro.strip()
        if is_ret(rm):
            kind = 'RET'
            val = rm.lower()
            ret_seen = True
        emit('after=%02d addr=%s mnemonic=%s operands=%s kind=%s' % (emitted, format(ra, '08x'), rm, ro, kind or '-'))
        if kind:
            filtered.append((kind, val))
    sigs[s] = tuple(filtered)
    emit('site=%s window_rows=%d ret_seen=%s filtered_len=%d' % (hex(s), emitted, ret_seen, len(filtered)))

emit('')
emit('=== (5) STORE SIGNATURES AND EQUALITY MATRIX ===')
for s in SITES:
    emit('signature %s len=%d values=%s' % (hex(s), len(sigs[s]), json.dumps(sigs[s], ensure_ascii=False)))
for i in range(len(SITES)):
    for j in range(i + 1, len(SITES)):
        a, b = SITES[i], SITES[j]
        emit('equal %s vs %s = %s' % (hex(a), hex(b), sigs[a] == sigs[b]))

emit('')
emit('=== CONTROLS SUMMARY ===')
emit('positive pe_sha_match=%s' % (pe_sha == EXPECT_PE_SHA))
emit('positive tsv_sha_match=%s' % (tsv_sha == EXPECT_TSV_SHA))
emit('positive tsv_rows_match=%s' % (tsv_sha == EXPECT_TSV_SHA and row_count == EXPECT_TSV_ROWS))
for t in TARGETS:
    emit('positive exactly_one_symbol_record %s = %s' % (hex(t), len(by_vt.get(t, [])) == 1))
emit('positive rtti_ptr_nonzero_and_mapped=%s' % bool(pc_ptr is not None and pc_ptr != 0 and va_to_off(pc_ptr)[0] is not None))
emit('negative fake_vtable=%s has_no_record=%s' % (hex(FAKE), len(by_vt.get(FAKE, [])) == 0))
distinct_td = len({hx(by_vt[t][0][1].get('type_descriptor_va')) for t in TARGETS if by_vt.get(t)})
distinct_col = len({hx(by_vt[t][0][1].get('col_va')) for t in TARGETS if by_vt.get(t)})
distinct_names = len({by_vt[t][0][1].get('name') for t in TARGETS if by_vt.get(t)})
distinct_ptrs = len({rtti_rows[t][0] for t in TARGETS if t in rtti_rows})
distinct_chains = len({tuple(chains[t]) for t in TARGETS})
distinct_sigs = len(set(sigs.values()))
emit('summary distinct_type_descriptor_va=%d' % distinct_td)
emit('summary distinct_col_va=%d' % distinct_col)
emit('summary distinct_names=%d' % distinct_names)
emit('summary distinct_rtti_ptrs=%d' % distinct_ptrs)
emit('summary distinct_base_chains=%d' % distinct_chains)
emit('summary distinct_store_signatures=%d' % distinct_sigs)
emit('missing_evidence symbols_json_has_no_explicit_rtti_name_field=%s' % all('rtti_name' not in v for k, v in classes.items() if isinstance(v, dict)))
emit('missing_evidence no_base_link_beyond_listed_bases=%s' % all(not by_name.get(n) for chain in chains.values() for n in chain[1:] if by_name.get(n) is None))

PLACEHOLDER = 'sha256_of_all_emitted_lines=PENDING'
emit(PLACEHOLDER)
payload = '\n'.join(lines) + '\n'
idx = lines.index(PLACEHOLDER)
final_sha = hashlib.sha256('\n'.join(lines[:idx]).encode('utf-8')).hexdigest()
lines[idx] = 'sha256_of_all_emitted_lines=%s' % final_sha
text = '\n'.join(lines) + '\n'
if '\r' in text or chr(96) in text:
    sys.stderr.write('ERROR: CR or backtick in output\n')
    sys.exit(2)
os.makedirs(OUT, exist_ok=True)
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print(text)
