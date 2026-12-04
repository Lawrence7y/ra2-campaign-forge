#!/usr/bin/env python3
# R296 Card B: static PE RTTI COL chain and derived-vptr override check.
# One pass over symbols.json and insn.tsv; bounded PE seeks only.
# Outputs only _r296/cardB/result.txt and _r296/cardB/SUMMARY_B.md.
from pathlib import Path
import hashlib
import json
import os
import struct

ROOT = Path(__file__).resolve().parents[2]
SYM = ROOT / 'out/reverse/symbols.json'
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r296/cardB'
OUT.mkdir(parents=True, exist_ok=True)

TARGET_VAS = (0x7E5BC4, 0x7E5C24)
ANCHORS = ('0x7e5c24', '0x7ff560', '0x81f260')
FAKES = ('0x7e5c25', '0x7ff561', '0x81f261')
VBASE_SLOT0 = 0x49EE10


def clean(s):
    return str(s).replace('\r', '').replace(chr(96), '')


def pv(s):
    try:
        return int(str(s), 16)
    except Exception:
        return None


L = []


def A(s=''):
    L.append(clean(s))


def render(lines):
    return ('\n'.join(clean(x) for x in lines) + '\n').encode('utf-8')


# 1. Symbols JSON: one read, one parse.
sym_bytes = SYM.read_bytes()
sym_sha = hashlib.sha256(sym_bytes).hexdigest()
sym = json.loads(sym_bytes)
classes = sym['classes'] if isinstance(sym['classes'], list) else list(sym['classes'].values())

by_va = {}
for c in classes:
    v = pv(c.get('vtable_va'))
    if v in TARGET_VAS:
        by_va.setdefault(v, []).append(c)
matches = []
for v in TARGET_VAS:
    matches.extend(by_va.get(v, []))

A('R296 Card B result: PE RTTI COL chain and derived-vptr override at 0x7e5c24')
A('SCOPE=static evidence only; no runtime object identity, heap state, dynamic dispatch target or allocation inference')
A(f'SYM_PATH={SYM} SYM_SHA256={sym_sha} SYM_IMAGE_BASE={sym.get("image_base")} CLASS_COUNT={len(classes)}')
A('')

A('[1] SYMBOLS_JSON_CLASS_MATCHES')
A(f'MATCH_COUNT={len(matches)}')
for i, c in enumerate(matches, 1):
    v = pv(c.get('vtable_va'))
    name = str(c.get('name', ''))
    A(f'CLASS_{i} vtable_va={v:#x} name={name} kind={c.get("kind")} type_descriptor_va={c.get("type_descriptor_va")} col_va={c.get("col_va")} vfunc_count={c.get("vfunc_count")}')
    A(f'CLASS_{i}_BASES={c.get("bases")!r}')
    A(f'CLASS_{i}_VFUNCS={c.get("vfuncs")!r}')
    A(f'CLASS_{i}_HAS_DYNAMICVECTOR_SUBSTR={int("DynamicVectorClass@PAD" in name)} HAS_VECTOR_SUBSTR={int("VectorClass@PAD" in name)}')
    A(f'CLASS_{i}_JSON_RECORD={json.dumps(c, ensure_ascii=False, sort_keys=True)}')
for v in TARGET_VAS:
    A(f'PRESENT_VTABLE_{v:#x}={int(v in by_va)}')
name_match_024 = any(
    ('DynamicVectorClass@PAD' in str(c.get('name', ''))) or ('VectorClass@PAD' in str(c.get('name', '')))
    for c in by_va.get(0x7E5C24, [])
)
A(f'VTABLE_0x7e5c24_NAME_SUBSTR_MATCH={int(name_match_024)}')
A('')

# 2-4. PE header, bounded seeks, RTTI and vtable checks.
pe_sha_h = hashlib.sha256()
with PE.open('rb') as pf:
    for chunk in iter(lambda: pf.read(1 << 20), b''):
        pe_sha_h.update(chunk)
pe_sha = pe_sha_h.hexdigest()

chain_rows = []
chain_ok_base = False
plus_one_ok_base = False
slot0_024 = None
slot0_024_distinct = False
slots_024_plausible = False

with PE.open('rb') as pf:
    dos = pf.read(64)
    e_lfa = struct.unpack_from('<I', dos, 0x3C)[0]
    pf.seek(e_lfa)
    pehdr = pf.read(24)
    if len(pehdr) < 24 or pehdr[:4] != b'PE\0\0':
        raise ValueError('invalid PE signature')
    ns = struct.unpack_from('<H', pehdr, 6)[0]
    optsz = struct.unpack_from('<H', pehdr, 20)[0]
    if ns < 1 or optsz < 2:
        raise ValueError(f'invalid PE Optional Header: sections={ns} optsz={optsz}')
    pf.seek(e_lfa + 24)
    opt = pf.read(optsz)
    magic = struct.unpack_from('<H', opt, 0)[0]
    if magic == 0x10B:
        image_base = struct.unpack_from('<I', opt, 28)[0]
    elif magic == 0x20B:
        image_base = struct.unpack_from('<Q', opt, 24)[0]
    else:
        image_base = 0
    pf.seek(e_lfa + 24 + optsz)
    sec_raw = pf.read(ns * 40)
    secs = []
    for i in range(ns):
        o = i * 40
        sname = sec_raw[o:o + 8].rstrip(b'\0').decode('latin1')
        vs, va, rs, rp = struct.unpack_from('<IIII', sec_raw, o + 8)
        secs.append({'name': sname, 'vs': vs, 'va': va, 'rs': rs, 'rp': rp})

    def rva_to_off(rva):
        for s in secs:
            span = max(s['vs'], s['rs'])
            if s['va'] <= rva < s['va'] + span:
                return s['rp'] + (rva - s['va'])
        return None

    def va_to_off(va):
        if image_base and va >= image_base:
            return rva_to_off(va - image_base)
        return None

    def rd(va, n):
        off = va_to_off(va)
        if off is None:
            return b''
        pf.seek(off)
        return pf.read(n)

    text_sec = next((s for s in secs if s['name'] == '.text'), None)
    text_lo = image_base + text_sec['va'] if text_sec else 0
    text_hi = text_lo + text_sec['vs'] if text_sec else 0

    A(f'PE_PATH={PE} PE_SHA256={pe_sha} PE_MAGIC={magic:#x} PE_IMAGE_BASE={image_base:#x}')
    for s in secs:
        A(f'PE_SECTION name={s["name"]} rva={s["va"]:#x} vsize={s["vs"]:#x} raw_ptr={s["rp"]:#x} raw_size={s["rs"]:#x}')
    A(f'PE_TEXT_RANGE={text_lo:#x}..{text_hi:#x}')
    A('')

    A('[2-4] PE_RTTI_AND_VTABLE_EVIDENCE')
    for v in TARGET_VAS:
        for ci, c in enumerate(by_va.get(v, []), 1):
            name = str(c.get('name', ''))
            col = pv(c.get('col_va'))
            td = pv(c.get('type_descriptor_va'))
            cb = rd(col, 32)
            if len(cb) >= 16:
                c0, c1, c2, c3 = struct.unpack_from('<IIII', cb, 0)
            else:
                c0 = c1 = c2 = c3 = 0
            sig_ok = (c0 == 0)
            col_td_ok = (c3 == td)
            A(f'RTTI vtable_va={v:#x} class={name} col_va={col:#x} col_bytes={cb.hex()}')
            A(f'COL_FIRST_TWO_LE32=d0={c0:#x},d1={c1:#x} COL_D2_PLUS8={c2:#x} COL_D3_PLUS12={c3:#x}')
            A(f'COL_SIGNATURE_ZERO={int(sig_ok)} COL_TD_PTR_PLUS12_EQUALS_JSON={int(col_td_ok)} EXPECTED_TD={td:#x}')
            A(f'COL_SECOND_DWORD_EQUALS_TD={int(c1 == td)} NOTE=x86_MSVC_COL_places_pTypeDescriptor_at_plus12')

            tb = rd(td, 32)
            if len(tb) >= 16:
                t0, t1, t2, t3 = struct.unpack_from('<IIII', tb, 0)
            else:
                t0 = t1 = t2 = t3 = 0
            inline = rd(td + 8, 64)
            inline_name = inline.split(b'\0', 1)[0].decode('latin1')
            inline_ok = name in inline_name
            A(f'TD type_descriptor_va={td:#x} td_bytes={tb.hex()}')
            A(f'TD_FIRST_TWO_LE32=d0={t0:#x},d1={t1:#x} SECOND_DWORD_NONZERO_NAME_PTR={int(t1 != 0)}')
            if t1:
                ptr_name = rd(t1, 64).split(b'\0', 1)[0].decode('latin1')
                A(f'TD_NAME_FROM_SECOND_DWORD_PTR={ptr_name} PTR_MATCHES_JSON={int(name in ptr_name)}')
            else:
                A('TD_NAME_FROM_SECOND_DWORD_PTR=NOT_APPLICABLE_SECOND_DWORD_IS_ZERO')
            A(f'TD_INLINE_NAME_PLUS8_HEX={inline.hex()}')
            A(f'TD_INLINE_NAME_PLUS8={inline_name} TD_INLINE_NAME_CONTAINS_JSON_NAME={int(inline_ok)}')

            vb = rd(v, 28)
            slots = struct.unpack_from('<7I', vb, 0) if len(vb) >= 28 else (0,) * 7
            json_slots = tuple(x for x in (pv(s) for s in c.get('vfuncs', [])) if x is not None)
            exact = slots == json_slots
            diff = next((i for i, (a, b) in enumerate(zip(slots, json_slots)) if a != b), None)
            all_text = all(text_lo <= s < text_hi for s in slots) if text_sec else False
            vb1 = rd(v + 1, 28)
            slots1 = struct.unpack_from('<7I', vb1, 0) if len(vb1) >= 28 else (0,) * 7
            plus_same = slots1 == slots
            A(f'VT vtable_va={v:#x} vt_bytes={vb.hex()} slots={[hex(s) for s in slots]}')
            A(f'VT_JSON_VFUNCS={[hex(s) for s in json_slots]} EXACT_MATCH={int(exact)} FIRST_DIFF_SLOT={diff if diff is not None else "NONE"} ALL_SLOTS_IN_TEXT={int(all_text)}')
            A(f'VT_PLUS_ONE va={v + 1:#x} bytes={vb1.hex()} slots={[hex(s) for s in slots1]} SAME_AS_CANONICAL={int(plus_same)} PLUS_ONE_CONTROL_PASS={int(not plus_same)}')
            A(f'VT_SLOT0={slots[0]:#x} VBASE_SLOT0={VBASE_SLOT0:#x} SLOT0_DIFFERS_FROM_VBASE={int(slots[0] != VBASE_SLOT0)}')

            if v == 0x7E5BC4:
                chain_ok_base = sig_ok and col_td_ok and inline_ok and exact and all_text
                plus_one_ok_base = not plus_same
            if v == 0x7E5C24:
                slot0_024 = slots[0]
                slot0_024_distinct = slots[0] != VBASE_SLOT0
                slots_024_plausible = all_text and exact

            chain_rows.append({
                'vtable_va': v,
                'class': name,
                'col_va': col,
                'td_va': td,
                'col_sig_zero': sig_ok,
                'col_td_plus12_match': col_td_ok,
                'td_inline_match': inline_ok,
                'slot0': slots[0],
                'slots_match': exact,
                'slots_in_text': all_text,
                'plus_one_differs': not plus_same,
            })
    A('')

# 5. Whole-TSV census: one streaming pass, operand-only exact substring matches.
hits = {k: [] for k in ANCHORS + FAKES}
tsv_h = hashlib.sha256()
rows = 0
cr_count = 0
bt_count = 0
with TSV.open('rb') as tf:
    for raw in tf:
        tsv_h.update(raw)
        rows += 1
        cr_count += raw.count(b'\r')
        bt_count += raw.count(bytes([96]))
        parts = raw.decode('utf-8', 'replace').rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        addr, bts, mnem, ops = parts[0], parts[1], parts[2], parts[3]
        for key in hits:
            if key in ops:
                hits[key].append((addr, bts, mnem, ops))
tsv_sha = tsv_h.hexdigest()

A('[5] WHOLE-TSV OPERAND CENSUS')
for key in ANCHORS + FAKES:
    A(f'CENSUS anchor={key} count={len(hits[key])}')
    for addr, bts, mnem, ops in hits[key]:
        A(f'HIT anchor={key} address=0x{addr} bytes={bts} mnemonic={mnem} operands={ops}')
    if not hits[key]:
        A(f'NO_HITS anchor={key}')
fake_zero = all(len(hits[k]) == 0 for k in FAKES)
A(f'FAKE_CONTROLS_ZERO={int(fake_zero)}')
pc = [h for h in hits['0x7e5c24'] if h[0] == '49ee16']
A(f'POS_CONTROL_49EE16_STORE_COUNT={len(pc)}')
for addr, bts, mnem, ops in pc:
    A(f'POS_CONTROL_49EE16_STORE address=0x{addr} bytes={bts} mnemonic={mnem} operands={ops}')
A('')

# Verdict strictly from emitted conditions.
conditions = {
    'symbols_7e5c24_present': 0x7E5C24 in by_va,
    'name_substring_derived_family': name_match_024,
    'vtable_7e5c24_slots_in_text': slots_024_plausible,
    'slot0_7e5c24_distinct_from_0x49ee10': slot0_024_distinct,
    'base_7e5bc4_rtti_chain_matches_json': chain_ok_base,
    'base_7e5bc4_plus_one_control_differs': plus_one_ok_base,
    'fake_tsv_controls_zero': fake_zero,
    'positive_control_0x49ee16_present': len(pc) == 1,
}
verdict = 'H1' if all(conditions.values()) else 'H2'
A('[6] VERDICT')
for k, val in conditions.items():
    A(f'CONDITION {k}={int(bool(val))}')
A(f'VERDICT={verdict}')
A(f'SLOT0_0x7e5c24={slot0_024:#x}' if slot0_024 is not None else 'SLOT0_0x7e5c24=NONE')
A(f'RTTI_CHAIN_TABLE rows={len(chain_rows)}')
for row in chain_rows:
    A(f'RTTI_ROW vtable={row["vtable_va"]:#x} class={row["class"]} col={row["col_va"]:#x} td={row["td_va"]:#x} sig0={int(row["col_sig_zero"])} td_ptr_plus12={int(row["col_td_plus12_match"])} inline_name={int(row["td_inline_match"])} slot0={row["slot0"]:#x} slots_match={int(row["slots_match"])} in_text={int(row["slots_in_text"])} plus_one_differs={int(row["plus_one_differs"])}')
A('')

# 6. Corpus, result and control statistics.
A('[7] HASHES_AND_COUNTS')
A(f'TSV_PATH={TSV} TSV_SHA256={tsv_sha} TSV_ROWS={rows}')
A(f'PE_SHA256={pe_sha} SYMBOLS_JSON_SHA256={sym_sha}')
A('RESULT_TEXT_HASH_NOTE=RESULT_BODY_SHA256 covers all lines before the hash lines; RESULT_CHAIN_SHA256 binds TSV, PE, JSON and body')

body_pre = render(L)
body_sha = hashlib.sha256(body_pre).hexdigest()
chain_material = (tsv_sha + '\n' + pe_sha + '\n' + sym_sha + '\n').encode('utf-8') + body_pre
chain_sha = hashlib.sha256(chain_material).hexdigest()
A(f'RESULT_TEXT_CR_COUNT={body_pre.count(bytes([13]))}')
A(f'RESULT_TEXT_BACKTICK_COUNT={body_pre.count(bytes([96]))}')
A(f'RESULT_BODY_SHA256={body_sha}')
A(f'RESULT_CHAIN_SHA256={chain_sha}')

final_result = render(L)
(OUT / 'result.txt').write_bytes(final_result)
result_file_sha = hashlib.sha256(final_result).hexdigest()

# SUMMARY_B.md: compact report from the same emitted evidence.
S = []
S2 = lambda s='': S.append(clean(s))
S2('R296 Card B SUMMARY')
S2(f'VERDICT={verdict}')
S2(f'REQUESTED_TURN_BUDGET=80 ACTUAL_TURN_COUNT={os.environ.get("R296_ACTUAL_TURNS", "UNKNOWN")}')
S2(f'TSV_SHA256={tsv_sha} TSV_ROWS={rows} TSV_CR_COUNT={cr_count} TSV_BACKTICK_COUNT={bt_count}')
S2(f'PE_SHA256={pe_sha} SYMBOLS_JSON_SHA256={sym_sha}')
S2(f'RESULT_FILE_SHA256={result_file_sha} RESULT_BODY_SHA256={body_sha} RESULT_CHAIN_SHA256={chain_sha}')
S2(f'RESULT_TEXT_CR_COUNT={final_result.count(bytes([13]))} RESULT_TEXT_BACKTICK_COUNT={final_result.count(bytes([96]))}')
S2(f'TSV_CENSUS 0x7e5c24={len(hits["0x7e5c24"])} 0x7ff560={len(hits["0x7ff560"])} 0x81f260={len(hits["0x81f260"])}')
S2(f'FAKE_CONTROLS 0x7e5c25={len(hits["0x7e5c25"])} 0x7ff561={len(hits["0x7ff561"])} 0x81f261={len(hits["0x81f261"])} ALL_ZERO={int(fake_zero)}')
S2(f'POS_CONTROL_0x49ee16_STORE_COUNT={len(pc)} SLOT0_0x7e5c24={slot0_024:#x} SLOT0_DISTINCT_FROM_0x49ee10={int(slot0_024_distinct)}')
S2('RTTI_CHAIN_TABLE')
for row in chain_rows:
    S2(f'vtable={row["vtable_va"]:#x} class={row["class"]} col={row["col_va"]:#x} td={row["td_va"]:#x} sig0={int(row["col_sig_zero"])} td_ptr_plus12={int(row["col_td_plus12_match"])} inline_name={int(row["td_inline_match"])} slot0={row["slot0"]:#x} slots_match={int(row["slots_match"])} in_text={int(row["slots_in_text"])} plus_one_differs={int(row["plus_one_differs"])}')
S2(f'PE_ANCHORS image_base={image_base:#x} text_range={text_lo:#x}..{text_hi:#x} sections={len(secs)}')
S2('VERDICT_CONDITIONS')
for k, val in conditions.items():
    S2(f'{k}={int(bool(val))}')
S2('SCOPE=static PE, JSON and TSV evidence only; no runtime object identity, dispatch target, heap state or allocation inference')
(OUT / 'SUMMARY_B.md').write_bytes(render(S))

print(f'VERDICT={verdict} TSV_ROWS={rows} TSV_SHA256={tsv_sha} PE_SHA256={pe_sha} SYM_SHA256={sym_sha}')
print(f'CENSUS_0x7e5c24={len(hits["0x7e5c24"])} FAKES_ZERO={int(fake_zero)} POS_49EE16={len(pc)} SLOT0_024={(hex(slot0_024) if slot0_024 is not None else "NONE")}')
print(f'RESULT_FILE_SHA256={result_file_sha} RESULT_CHAIN_SHA256={chain_sha}')
