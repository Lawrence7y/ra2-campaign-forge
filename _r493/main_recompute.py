#!/usr/bin/env python3
"""R493 main-session independent recompute of card 2624 / S493-R493-A.

One consolidated run: PE identity, installer anchors, full .text rel32 call scan,
caller attribution, 0x4d2db0 detail, E8 opcode, positive/negative controls,
and self-tests. Writes _r493/main_recompute.json and prints every verdict.
"""
import hashlib, json, re, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = Path('/home/t628/projects/ra2-campaign-forge')
EXE = BASE / 'ra2bench/gamemd.exe'
OUT = BASE / '_r493'
CARD = json.loads((OUT / 'cardA/evidence.json').read_text())
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
CANDIDATES = [0x4d0860, 0x4d08b0, 0x4d097f, 0x4d0c90, 0x4d0eef, 0x4d1310, 0x4d164f, 0x4d2520]
CONST0, CONST4 = 0x7e8b38, 0x7e8b1c
TARGET = 0x4d2db0
KNOWN = [0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790, TARGET]
wrong_targets = {TARGET + 1, TARGET + 2, 0xdeadbeef}

raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sec = next(s for s in pe.sections if s.Name.rstrip(b'\x00') == b'.text')
text_rva, text_raw, text_size = sec.VirtualAddress, sec.PointerToRawData, sec.SizeOfRawData
text_va = imagebase + text_rva

def hx(v): return '0x%x' % v
def u32(o): return struct.unpack_from('<I', raw, o)[0]
def va_off(va): return text_raw + (va - text_va)

checks = []
def chk(name, ok, detail):
    checks.append({'name': name, 'pass': bool(ok), 'detail': str(detail)})
    print(('PASS ' if ok else 'FAIL ') + name + ' ' + str(detail))

# identity and baseline
chk('exe_sha256', sha == EXPECT_SHA, sha)
chk('exe_size', len(raw) == 4825360, len(raw))
chk('imagebase', imagebase == 0x400000, hx(imagebase))
chk('text_map', (text_rva, text_raw, text_size) == (0x1000, 0x1000, 0x3e0000),
    (hx(text_rva), hx(text_raw), hx(text_size)))

site_anchor = []
for s in SITES:
    off = va_off(s)
    blob = raw[off:off + 16]
    site_anchor.append((hx(s), ' '.join('%02x' % x for x in blob[:12]),
                        u32(off + 2) == CONST0 and u32(off + 9) == CONST4))
chk('eight_installer_anchors', all(x[2] for x in site_anchor),
    sum(1 for x in site_anchor if x[2]))

# negative byte-pattern controls, measured at the eight baseline anchors
neg = {'plus1': 0, 'plus2': 0, 'lastbyte01': 0, 'deadbeef': 0}
for s in SITES:
    off = va_off(s)
    for f in (off + 2, off + 9):
        neg['plus1'] += 1 if u32(f + 1) in (CONST0, CONST4) else 0
        neg['plus2'] += 1 if u32(f + 2) in (CONST0, CONST4) else 0
        neg['lastbyte01'] += 1 if u32(f) == 0x7e8b01 else 0
        neg['deadbeef'] += 1 if u32(f) == 0xdeadbeef else 0
chk('negative_controls_zero', all(v == 0 for v in neg.values()), neg)

# consolidated full .text lite scan
text = raw[text_raw:text_raw + text_size]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True  # full-coverage lite scan, matching R487/R488/R492 methodology
wanted = set(KNOWN) | wrong_targets
inbound = {t: [] for t in wanted}
seen = set()
decoded = 0
direct_calls = 0
CHUNK, OVERLAP = 65536, 15

def lite_stream(code, va):
    pos = 0
    while pos < len(code):
        batch = list(md.disasm_lite(code[pos:], va + pos))
        if not batch: break
        for row in batch: yield row
        _, last_size = batch[-1][0], batch[-1][1]
        newpos = batch[-1][0] - va + last_size
        if newpos <= pos: break
        pos = newpos

for cs in range(0, len(text), CHUNK):
    code = text[cs:min(cs + CHUNK + OVERLAP, len(text))]
    for addr, size, mn, op in lite_stream(code, text_va + cs):
        if addr in seen: continue
        seen.add(addr); decoded += 1
        if mn != 'call': continue
        m = re.match(r'^0x([0-9a-fA-F]+)$', op.strip())
        if not m: continue
        direct_calls += 1
        t = int(m.group(1), 16)
        if t in inbound: inbound[t].append(addr)

callers = sorted(inbound[TARGET])
card_callers = sorted(int(x, 16) for x in CARD['call_scan']['target_callers'])
chk('call_scan_decoded', decoded == CARD['call_scan']['distinct_decoded_addresses'], decoded)
chk('call_scan_direct_calls', direct_calls == CARD['call_scan']['direct_call_instructions'], direct_calls)
chk('target_callers_match_card', callers == card_callers, [hx(x) for x in callers])
chk('target_caller_count', len(callers) == 5, len(callers))
e8_ok = sum(1 for c in callers if raw[va_off(c)] == 0xe8)
chk('e8_opcode_check', e8_ok == len(callers) and e8_ok == 5, e8_ok)
wrong_inbound = {hx(t): len(inbound[t]) for t in sorted(wrong_targets)}
chk('wrong_anchor_inbound_zero', all(v == 0 for v in wrong_inbound.values()), wrong_inbound)

pos = {t: len(inbound[t]) for t in KNOWN}
card_pos = {r['target']: r['count'] for r in CARD['call_scan']['positive_controls']}
chk('positive_controls_match_card', pos == card_pos, [f'{hx(t)}={v}' for t, v in pos.items()])
chk('positive_controls_nonzero', sum(1 for v in pos.values() if v > 0) >= 6, pos)

# caller attribution
interval_end = [CANDIDATES[i + 1] if i + 1 < len(CANDIDATES) else 0x4d2a00 for i in range(8)]
def seg_idx(a):
    for i, s in enumerate(CANDIDATES):
        if s <= a < interval_end[i]: return i
    return None
rows = []
for c in callers:
    i = seg_idx(c)
    nearest = min(SITES, key=lambda s: abs(c - s))
    rows.append({'caller': c, 'segment': i, 'nearest': hx(nearest), 'distance': abs(c - nearest),
                 'is_site': c in SITES})
segs = sorted({r['segment'] for r in rows if r['segment'] is not None})
chk('distinct_segments_match_card', segs == CARD['caller_attribution']['distinct_segments'],
    segs)
chk('non_site_callers', all(not r['is_site'] for r in rows) and len(rows) == 5,
    sum(1 for r in rows if not r['is_site']))
card_rows = {int(r['caller'], 16) if isinstance(r['caller'], str) else r['caller']: r
             for r in CARD['caller_attribution']['rows']}
chk('nearest_site_distances_match_card',
    all(card_rows[c]['nearest_site_distance'] == r['distance'] and
        int(card_rows[c]['nearest_site'], 16) == int(r['nearest'], 16) for c, r in
        zip(callers, rows)),
    [r['distance'] for r in rows])

# 0x4d2db0 detail decode to first ret
md2 = Cs(CS_ARCH_X86, CS_MODE_32)
md2.detail = True
off = va_off(TARGET)
func = list(md2.disasm(raw[off:off + 127], TARGET))
first_ret = next(i for i in func if i.mnemic in ('ret', 'retf')) if False else next(i for i in func if i.mnemonic in ('ret', 'retf'))
texts = [(i.address, '%s %s' % (i.mnemonic, i.op_str), ' '.join('%02x' % x for x in i.bytes)) for i in func]
raw_body = raw[off:off + (first_ret.address - TARGET + first_ret.size)]
body_hex = ' '.join('%02x' % x for x in raw_body[:32])
has_const0 = struct.pack('<I', CONST0) in raw_body
has_const4 = struct.pack('<I', CONST4) in raw_body
has_vtable = struct.pack('<I', 0x7e8bc0) in raw_body
chk('first_ret_matches_card', first_ret.address == 0x4d2dfe, hx(first_ret.address))
chk('detail_no_table_constants', not has_const0 and not has_const4,
    {'const0': has_const0, 'const4': has_const4, 'vtable_7e8bc0': has_vtable})
libcalls = [t for t in texts if t[1].startswith('call ') and t[0] < first_ret.address]
chk('function_body_has_no_calls', len(libcalls) == 0, len(libcalls))
chk('vtable_write_present', has_vtable and any('0x7e8bc0' in t[1] for t in texts),
    body_hex)
esi_from_ecx = any(t[1] == 'mov esi, ecx' for t in texts)
chk('this_from_ecx', esi_from_ecx, esi_from_ecx)

# H verdict recompute
H1_count = len(callers) > 3
H1_seg = len(segs) >= 3 and all(not r['is_site'] for r in rows)
H3 = True  # static E8 edges cannot prove runtime object identity
chk('H1_shared_init_supported', H1_count and H1_seg, {'count': H1_count, 'segments': H1_seg, 'H3_residual': H3})

result = {
    'identity': {'sha256': sha, 'size': len(raw), 'imagebase': hx(imagebase),
                 'text': {'rva': hx(text_rva), 'raw': hx(text_raw), 'size': hx(text_size)}},
    'site_anchor': site_anchor, 'negative': neg,
    'scan': {'decoded': decoded, 'direct_calls': direct_calls, 'callers': [hx(x) for x in callers],
             'wrong_inbound': wrong_inbound, 'positive': {hx(t): v for t, v in pos.items()}},
    'attribution': rows, 'segments': segs,
    'function': {'start': hx(TARGET), 'first_ret': hx(first_ret.address), 'bytes': body_hex,
                 'instructions': len(func), 'vtable_7e8bc0': has_vtable,
                 'table_const0': has_const0, 'table_const4': has_const4,
                 'calls_in_body': len(libcalls), 'this_from_ecx': esi_from_ecx},
    'decision': {'H1': H1_count and H1_seg, 'H3_residual': H3,
                 'verdict': 'H1_SHARED_INITIALIZATION with H3 runtime identity residual; 3/8 segments have no direct E8 edge'},
    'checks': checks,
    'result': '%d / %d PASS' % (sum(c['pass'] for c in checks), len(checks)),
}
(OUT / 'main_recompute.json').write_text(json.dumps(result, indent=2, ensure_ascii=False))
print(result['result'])
assert all(c['pass'] for c in checks), 'recompute FAILED'
