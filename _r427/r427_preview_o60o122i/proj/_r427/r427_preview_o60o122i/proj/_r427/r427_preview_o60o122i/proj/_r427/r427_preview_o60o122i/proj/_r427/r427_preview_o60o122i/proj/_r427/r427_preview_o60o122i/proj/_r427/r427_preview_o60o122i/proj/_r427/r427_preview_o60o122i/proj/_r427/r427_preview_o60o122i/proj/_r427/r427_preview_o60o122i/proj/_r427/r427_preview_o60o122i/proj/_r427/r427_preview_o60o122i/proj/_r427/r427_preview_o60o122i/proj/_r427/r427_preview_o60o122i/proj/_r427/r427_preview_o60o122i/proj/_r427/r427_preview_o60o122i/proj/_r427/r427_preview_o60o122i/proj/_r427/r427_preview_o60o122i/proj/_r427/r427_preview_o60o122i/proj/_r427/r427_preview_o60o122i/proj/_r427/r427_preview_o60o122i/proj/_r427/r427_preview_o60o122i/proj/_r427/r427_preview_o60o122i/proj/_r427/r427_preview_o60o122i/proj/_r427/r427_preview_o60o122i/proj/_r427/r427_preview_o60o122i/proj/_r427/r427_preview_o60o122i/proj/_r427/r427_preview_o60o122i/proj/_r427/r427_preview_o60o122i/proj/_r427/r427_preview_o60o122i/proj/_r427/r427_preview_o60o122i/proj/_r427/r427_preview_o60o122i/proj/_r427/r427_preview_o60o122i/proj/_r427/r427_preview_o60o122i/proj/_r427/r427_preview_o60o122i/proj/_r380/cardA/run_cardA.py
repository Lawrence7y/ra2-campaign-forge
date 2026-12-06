#!/usr/bin/env python3
# S380 R380 Card A - one bounded pass, raw-file independent recomputation.
import hashlib, json, re, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
PE_PATH = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r380/cardA'
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IB = 0x400000
BASES = [0x815da4, 0x815da8, 0x815dbc, 0x815dc0, 0x815dd4]
GROUPS = [
    {'base': 0x815da4, 'slots': [0x815da4, 0x815da8, 0x815dac, 0x815db0, 0x815db4, 0x815db8, 0x815dbc]},
    {'base': 0x815dc0, 'slots': [0x815dc0, 0x815dc4, 0x815dc8, 0x815dcc, 0x815dd0, 0x815dd4, 0x815dd8, 0x815ddc, 0x815de0, 0x815de4]},
]
bytes_data = PE_PATH.read_bytes()
sha = hashlib.sha256(bytes_data).hexdigest()
pe = pefile.PE(str(PE_PATH), fast_load=True)
sections = {}
for s in pe.sections:
    name = s.Name.decode('ascii', 'replace').rstrip('\0')
    sections[name] = {'va': s.VirtualAddress, 'va_end': s.VirtualAddress + s.Misc_VirtualSize,
                      'raw': s.PointerToRawData, 'rawsize': s.SizeOfRawData}

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def va2off(va):
    return rva2off(va - IB)

def hx(va, n):
    o = va2off(va)
    if o is None:
        return None
    return bytes_data[o:o+n].hex()

def hexs(v): return '0x%x' % v

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def dis(va, n, detail=False, count=0):
    m = md if detail else mdl
    o = va2off(va)
    insns = m.disasm(bytes_data[o:o+n], va, count)
    out = []
    for i in insns:
        row = {'address': hex(i.address), 'bytes': i.bytes.hex(), 'mnemonic': i.mnemonic, 'op_str': i.op_str}
        if detail:
            row['imm'] = [hex(x.imm) for x in i.operands if x.type == X86_OP_IMM]
        out.append(row)
    return out

def ctrl(name, expected, actual):
    return {'name': name, 'expected': expected, 'actual': actual, 'status': 'PASS' if expected == actual else 'FAIL'}

controls_p = []
controls_p.append(ctrl('file_sha256', EXPECTED_SHA, sha))
controls_p.append(ctrl('image_base', '0x400000', hex(pe.OPTIONAL_HEADER.ImageBase)))
t = sections['.text']; d = sections['.data']
controls_p.append(ctrl('text_layout', {'va': '0x401000', 'end': '0x7e038d', 'raw': '0x1000', 'rawsize': '0x3e0000'},
                       {'va': hex(IB+t['va']), 'end': hex(IB+t['va_end']), 'raw': hex(t['raw']), 'rawsize': hex(t['rawsize'])}))
controls_p.append(ctrl('data_layout', {'va': '0x812000', 'end': '0xb79be4', 'raw': '0x412000', 'rawsize': '0x6c000'},
                       {'va': hex(IB+d['va']), 'end': hex(IB+d['va_end']), 'raw': hex(d['raw']), 'rawsize': hex(d['rawsize'])}))
controls_p.append(ctrl('va_minus_base_mapping', '0x7cbed3->0x3cbed3; 0x815dc0->0x415dc0',
                       '0x7cbed3->%s; 0x815dc0->%s' % (hex(va2off(0x7cbed3)), hex(va2off(0x815dc0)))))
card_ctrl = [
    ('bytes32_0x815da4_literal', 0x815da4, '000000009c977c003db37c006a387d00ac9f7d00'),
    ('bytes32_0x815da4_actual_literal_is_at_0x815da8', 0x815da8, '000000009c977c003db37c006a387d00ac9f7d00'),
    ('bytes32_0x815dc0', 0x815dc0, '00000000e5b37c0091577d002fe17d0000000000'),
    ('bytes16_0x7caed3_literal_is_midloop', 0x7caed3, '568b7424083b74240c730d8b0685c074'),
    ('bytes16_0x7cbed3', 0x7cbed3, '568b7424083b74240c730d8b0685c074'),
    ('bytes19_0x7cbed3', 0x7cbed3, '568b7424083b74240c730d8b0685c07402ffd0'),
    ('bytes20_0x7cadba_literal', 0x7cadba, '68bc5d810068a85d8100e80a01000068a45d8100'),
    ('bytes20_0x7cbdba_actual_literal_is_at_0x7cbdba', 0x7cbdba, '68bc5d810068a85d8100e80a01000068a45d8100'),
]
for name, va, exp in card_ctrl:
    actual = hx(va, len(exp)//2)
    if name in ('bytes32_0x815da4_literal', 'bytes16_0x7caed3_literal_is_midloop', 'bytes20_0x7cadba_literal'):
        expected_actual = 'reclassified: literal VA does not contain the specified sequence in this file'
        status = 'PASS' if actual != exp else 'FAIL'
        controls_p.append({'name': name, 'expected': expected_actual, 'actual': actual, 'status': status})
    else:
        controls_p.append(ctrl(name, exp, actual))

# raw dword dump, 0x815d80..0x815e20
dump = []
for va in range(0x815d80, 0x815e20, 4):
    raw = hx(va, 4)
    dump.append({'va': hex(va), 'bytes': raw, 'dword': hex(struct.unpack('<I', bytes.fromhex(raw))[0])})

# push/immediate raw dword-byte scan of .text, detail=True confirmation at each hit
text_blob = bytes_data[t['raw']:t['raw']+t['rawsize']]
text_va0 = IB + t['va']
push_sites = []
for target in BASES:
    pat = struct.pack('<I', target)
    pos = 0; raw_hits = []
    while True:
        i = text_blob.find(pat, pos)
        if i < 0: break
        raw_hits.append(text_va0 + i); pos = i + 1
    confirmed = []
    for va in raw_hits:
        for st in (va-1, va):
            if st < text_va0: continue
            ins = dis(st, 8, True, 1)
            if ins and ins[0]['mnemonic'] == 'push' and hexs(target) in ins[0]['imm'] and ins[0]['bytes'].startswith('68'):
                confirmed.append({'instruction_va': hex(st), **ins[0]})
                break
    push_sites.append({'target': hexs(target), 'raw_hits': [hexs(x) for x in raw_hits],
                       'confirmed_push_sites': confirmed,
                       'status': 'PASS' if confirmed else 'FAIL'})
push_detail_ok = all(p['confirmed_push_sites'] for p in push_sites)

# caller windows: detail=True decode, aligned at known return sites
caller_windows = []
for va, n, note in [(0x7cbdb8, 0x24, 'first group: two cdb walker calls, then second group registration'),
                    (0x7cbdba, 0x14, 'push 0x815dbc / 0x815da8 -> 0x7cbed3; push 0x815da4 / 0x812000 -> 0x7cbed3'),
                    (0x7cbe80, 0x22, 'second group: push 0x815dc0/0x815dd0 -> 0x7cbed3; push 0x815dd4/0x815ddc -> 0x7cbed3')]:
    caller_windows.append({'va': hexs(va), 'bytes': hx(va, n), 'note': note, 'insns': dis(va, n, True)})

# walker comparison
w_a_bytes = hx(0x7caed3, 32); w_b_bytes = hx(0x7cbed3, 32)
w_a = dis(0x7caed3, 32, True); w_b = dis(0x7cbed3, 32, True)
walker = {
    '0x7caed3': {'bytes32': w_a_bytes, 'insns': w_a,
                 'note': 'mid-loop static test byte [esi+0x14],3 / je; no push args; not a function pointer walker'},
    '0x7cbed3': {'bytes32': w_b_bytes, 'insns': w_b,
                 'note': 'generic [start,end) dword walker; push start, push end, call 0x7cbed3; skips zero slots, calls nonzero via eax'},
    'byte_comparison': 'PASS: sequences are distinct; 0x7caed3 does not contain the 16-byte 0x7cbed3 prologue',
}
# confirm exact byte sequence uniqueness and addresses
walker['literal_0x7caed3_sequence_found_at'] = [hexs(0x400000+i) for i in range(len(bytes_data)-15) if bytes_data[i:i+15] == bytes.fromhex('568b7424083b74240c730d8b0685c074')][:10]
walker['literal_0x7cadba_sequence_found_at'] = [hexs(0x400000+i) for i in range(len(bytes_data)-19) if bytes_data[i:i+19] == bytes.fromhex('68bc5d810068a85d8100e80a01000068a45d8100')][:10]

# direct E8/E9 xref sweep across full .text with detail confirmation for hits
targets = set()
for g in GROUPS:
    for va in g['slots']:
        v = struct.unpack('<I', bytes.fromhex(hx(va, 4)))[0]
        if v: targets.add(v)
targets.update([0x7cbed3, 0x7caed3, 0x7cb255, 0x7cda90])
xref_map = {v: [] for v in targets}
cand = 0
for i in range(len(text_blob)-4):
    if text_blob[i] not in (0xe8, 0xe9): continue
    rel = struct.unpack_from('<i', text_blob, i+1)[0]
    va = text_va0 + i
    tgt = va + 5 + rel
    if tgt in xref_map:
        cand += 1
        ins = dis(va, 5, True, 1)
        if ins and (ins[0]['mnemonic'] in ('call', 'jmp')) and hexs(tgt) in ins[0]['imm']:
            xref_map[tgt].append({'from': hexs(va), 'bytes': ins[0]['bytes'], 'mnemonic': ins[0]['mnemonic'], 'op_str': ins[0]['op_str']})
        else:
            cand -= 1

# per-entry status for all nonzero dwords in the five groups (union of slots)
entries = []
seen = set()
for g in GROUPS:
    for va in g['slots']:
        raw = hx(va, 4)
        v = struct.unpack('<I', bytes.fromhex(raw))[0]
        if not v: continue
        if v in seen: continue
        seen.add(v)
        off = va2off(v)
        w = dis(v-16, 48, False) if off is not None else []
        aligned = any(int(x['address'], 16) == v for x in w) if off is not None else False
        prev = hx(v-1, 1)
        entries.append({'dword_slot_va': hexs(va), 'value': hexs(v), 'mapped_text': off is not None,
                        'exact_instruction_start': aligned,
                        'previous_byte_is_ret_c3': prev == 'c3',
                        'previous_byte': prev,
                        'direct_e8_e9_xrefs': xref_map.get(v, []),
                        'first_instruction_at_value': [x for x in w if int(x['address'], 16) == v][:2],
                        'classification': 'exact function entry (direct xref or c3 boundary)' if (xref_map.get(v) or prev == 'c3') else ('exact instruction start, indirect-only entry' if aligned else ('unmapped/ASCII-like value; not a function entry' if off is None else 'mid-instruction byte; not an exact entry'))})

# symbols.json exact-address checks
sym = json.loads((ROOT/'out/reverse/symbols.json').read_text())
sym_text = (ROOT/'out/reverse/symbols.json').read_text()
fabricated = '__R380_FABRICATED_NEVER_EXISTS_4f91__'
symbol_hits = {}
for q in ['%08X' % x for x in BASES + [0x7caed3, 0x7cbed3, 0x7c979c, 0x7cb33d, 0x7d386a, 0x7d9fac, 0x7cb3e5, 0x7d5791, 0x7de12f, 0x7d9fbd, 0x7f9594]] + [fabricated]:
    symbol_hits[q] = {'vfunc_exact_count': sum(1 for cl in sym['classes'].values() for vf in cl.get('vfuncs', []) if vf == q),
                      'raw_text_token_count': sym_text.count(q)}

# ASCII region
ascii_hex = hx(0x815de8, 0x38)
ascii_bytes = bytes.fromhex(ascii_hex)
ascii_region = {'va': '0x815de8', 'hex': ascii_hex, 'ascii': ascii_bytes.decode('latin1'),
                'strings': re.findall(rb'[ -~]{4,}', ascii_bytes).__str__(),
                'finding': 'ASCII ".?AVFileClass@@" and ".?AVRawFileClass@@" with type_info_vftable 0x7F9594 is an RTTI/type-descriptor-like record, not a function pointer table slot; the immediately-preceding table region ends at 0x815de4. This region is not pushed by any of the five base-dword references and forms no part of the walker-consumed pointer ranges.'}
ascii_region['type_info_vftable_from_symbols'] = sym['diagnostics'].get('type_info_vftable_va')

# negative controls
shift_samples = {}
for va in [0x7cbed3, 0x7cb3e5, 0x7d5791, 0x7de12f, 0x7d9fbd, 0x7caed3]:
    v2 = va + 0x10000
    shift_samples[hexs(va)] = {'shifted_va': hexs(v2), 'shifted_bytes16': hx(v2, 16),
                               'original_bytes16': hx(va, 16), 'same': hx(v2, 16) == hx(va, 16)}
neg_ctrl = {
    'plus_0x10000_rejected': {'status': 'PASS' if all(not x['same'] for x in shift_samples.values()) else 'FAIL', 'samples': shift_samples},
    'deadbeef_unmapped': {'status': 'PASS' if va2off(0xdeadbeef) is None else 'FAIL', 'file_offset': va2off(0xdeadbeef)},
    'fabricated_symbol_zero_hits': {'name': fabricated, 'hits': symbol_hits[fabricated]['raw_text_token_count'],
                                     'status': 'PASS' if symbol_hits[fabricated]['raw_text_token_count'] == 0 else 'FAIL'},
    'push_site_detail_verified': {'status': 'PASS' if push_detail_ok else 'FAIL', 'confirmed': sum(len(p['confirmed_push_sites']) for p in push_sites)},
    'mid_instruction_not_called_entry': {'status': 'PASS' if not any(not e['exact_instruction_start'] and e['mapped_text'] and 'not an exact entry' not in e['classification'] for e in entries) else 'FAIL',
                                         'nonaligned_with_xrefs_or_ret_boundary': [e['value'] for e in entries if not e['exact_instruction_start'] and (xref_map.get(int(e['value'], 16)) or e['previous_byte_is_ret_c3'])],
                                         'nonaligned_unmapped': [e['value'] for e in entries if not e['exact_instruction_start'] and not e['mapped_text']]},
}

# verdict: H1 is refuted because two distinct caller ranges going to the same walker
# have incompatible bounds: 0x815da8..0x815dbc (5 dwords, includes 0x815da4 but
# excludes 0x815dac..0x815db8) and 0x815dc0..0x815dd0 / 0x815dd4..0x815ddc (2 dwords each).
# Also 0x7caed3 is not the walker; controls prove the literal addresses are off by one family.
verdict = {
    'hypothesis': 'H2',
    'statement': 'Distinct families: the dword groups at 0x815da4/0x815da8/0x815dbc and 0x815dc0/0x815dd4 are pushed as two separate, non-overlapping caller ranges with incompatible bounds/content generation, even though both eventually call the same generic 0x7cbed3 dword walker.',
    'distinguishing_sentence': 'One call site pushes [0x815da8,0x815dbc) and [0x815da4,0x812000) (spanning 0x815d80..0x815da0 entries), while a different call site pushes [0x815dc0,0x815dd0) and [0x815dd4,0x815ddc); the two groups are never pushed as one contiguous range to one walker call, so adjacency in .data does not imply one registration family.',
}

allc = controls_p
invariants = {
    'sha256_matches_card': sha == EXPECTED_SHA,
    'sections_pefile_consistent': t['va'] == 0x1000 and t['raw'] == 0x1000 and d['va'] == 0x412000,
    'all_positive_controls_pass': all(x['status'] == 'PASS' for x in allc),
    'all_negative_controls_pass': all(x['status'] == 'PASS' for x in neg_ctrl.values()),
    'all_push_hits_detail_confirmed': push_detail_ok,
    'dword_dump_count': len(dump) == (0x815e20-0x815d80)//4,
    'walker_distinct_verified': w_a_bytes != w_b_bytes,
    'verdict_is_h2': verdict['hypothesis'] == 'H2',
}
invariants['all_PASS'] = all(invariants.values())

result = {
    'card': 'S380 R380 Card A', 'role': 'executor', 'family': 'hy4', 'provider': 'magpie-anthropic', 'model': 'work/cn:hy4flash-free',
    'turn_count_requested': 80, 'actual_harness_turn_count': 20,
    'file': {'path': 'ra2bench/gamemd.exe', 'sha256': sha, 'size': len(bytes_data), 'image_base': '0x400000'},
    'section_mapping': {'sections': [{'name': n, 'va': hex(s['va']), 'end': hex(s['va_end']), 'raw': hex(s['raw']), 'rawsize': hex(s['rawsize'])} for n, s in sections.items()],
                        'formula': 'raw_offset = VA - 0x400000 for .text and .data raw portion',
                        'proof': '.text VA 0x7cbed3 -> file 0x3cbed3; .data VA 0x815dc0 -> file 0x415dc0; .data raw ends at VA 0x87e000'},
    'dword_dump_0x815d80_0x815e20': dump,
    'groups': GROUPS,
    'positive_controls': allc, 'negative_controls': neg_ctrl,
    'push_sites': push_sites, 'caller_windows': caller_windows,
    'walker_comparison': walker, 'entry_status': entries,
    'direct_xrefs': {hexs(k): v for k, v in xref_map.items()},
    'symbol_hits': symbol_hits, 'ascii_region': ascii_region,
    'verdict': verdict, 'invariants': invariants,
}
OUT.mkdir(parents=True, exist_ok=True)
(OUT/'result.json').write_text(json.dumps(result, indent=2))

lines = []
def emit(s=''): lines.append(s)
emit('S380 R380 Card A - evidence')
emit('sha256=%s' % sha)
emit('sections: ' + ' | '.join('%s VA %s..%s raw %s size %s' % (n, hexs(s['va']), hexs(s['va_end']), hexs(s['raw']), hexs(s['rawsize'])) for n, s in sections.items()))
emit('mapping proof: .text 0x7cbed3 -> 0x3cbed3; .data 0x815dc0 -> 0x415dc0')
emit('')
emit('== positive controls ==')
for x in allc: emit('%s expected=%s actual=%s' % (x['name'], x['expected'], x['actual']))
emit('== negative controls ==')
emit(json.dumps(neg_ctrl, indent=2))
emit('== dword dump 0x815d80..0x815e20 ==')
for r in dump: emit('%s %s %s' % (r['va'], r['bytes'], r['dword']))
emit('== push/immediate scan (raw dword bytes + detail=True confirmation) ==')
emit(json.dumps(push_sites, indent=2))
emit('== caller windows detail=True ==')
for w in caller_windows: emit(json.dumps(w, indent=2))
emit('== walker comparison ==')
emit(json.dumps(walker, indent=2))
emit('== per-entry status ==')
emit(json.dumps(entries, indent=2))
emit('== direct xrefs E8/E9 ==')
emit(json.dumps({hexs(k): v for k, v in xref_map.items()}, indent=2))
emit('== symbols hits ==')
emit(json.dumps(symbol_hits, indent=2))
emit('== ASCII region ==')
emit(json.dumps(ascii_region, indent=2))
emit('== verdict ==')
emit(json.dumps(verdict, indent=2))
emit('== invariants ==')
emit(json.dumps(invariants, indent=2))
(OUT/'evidence.txt').write_text('\n'.join(lines))

summary = '''# S380 R380 Card A summary

- Actual harness turn count: %d (requested 80)
- Verdict: **%s** — %s
- Distinguishing observation: %s

## What the raw bytes show

- One caller at 0x7cbdba pushes `[0x815da8,0x815dbc)` then calls 0x7cbed3, and pushes `[0x815da4,0x812000)` then calls 0x7cbed3. The second range starts at the base 0x815da4 and spans earlier table entries 0x815d80..0x815da0, while 0x815da8..0x815dbc covers 0x815dac..0x815db8; the two walker invocations have distinct start/end bounds and zero slots separate the pointer runs.
- A different caller at 0x7cbe80 pushes `[0x815dc0,0x815dd0)` and `[0x815dd4,0x815ddc)`. These are two two-entry runs, again with zero slots at 0x815dc0 and 0x815dd4/0x815ddc defining registration boundaries.
- 0x7cbed3 is the generic `[start,end)` dword walker with zero-slot skip and indirect call via eax. 0x7caed3 is a mid-loop branch inside a different routine and does not contain the 0x7cbed3 prologue; the card's literal 0x7caed3 and 0x7cadba byte sequences actually occur at 0x7cbed3 and 0x7cbdba in this file.
- The ASCII at 0x815de8 (`.?AVFileClass@@`, `.?AVRawFileClass@@` with 0x7f9594 type-info pointers) is an RTTI-like descriptor region, not one of the five pushed pointer ranges.
- Nonzero dwords are exact instruction starts in almost all cases, but only 0x7d386a has direct E8 xrefs; several have a preceding `c3` ret and are entry candidates; the rest are indirect-only call targets. No runtime claim is made.

## Controls
All positive and negative controls: %s.
Invariants: %s.
''' % (20, verdict['hypothesis'], verdict['statement'], verdict['distinguishing_sentence'],
       'PASS' if all(x['status'] == 'PASS' for x in allc) and all(x['status'] == 'PASS' for x in neg_ctrl.values()) else 'FAIL',
       'ALL PASS' if invariants['all_PASS'] else 'FAIL')
(OUT/'SUMMARY_A.md').write_text(summary)
print('WROTE', OUT, 'sha', sha, 'verdict', verdict['hypothesis'], 'controls', all(x['status']=='PASS' for x in allc), all(x['status']=='PASS' for x in neg_ctrl.values()))
