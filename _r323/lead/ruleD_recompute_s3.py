#!/usr/bin/env python3
# Lead rule-D independent recomputation for S323 R3 cards A and B.
import hashlib
import json
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
RA = ROOT / '_r323/cardA3/result.txt'
RB = ROOT / '_r323/cardB3/result.txt'
SA = ROOT / '_r323/cardA3/SUMMARY_A3.md'
SB = ROOT / '_r323/cardB3/SUMMARY_B3.md'

EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_SYM = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


def s2i(s):
    return int(s, 16)


rows = {}
ret_addrs = []
between_rows = []
wide_rows = []
census = {'7e4db8': [], '7e4e78': []}
targets_a = {0x66a9d6, 0x66af05, 0x66af0b}
targets_b = {0x4887b1, 0x5c14e1, 0x5c150b, 0x6f43d1}
controls_b = {0x477be0, 0x4779d9, 0x477dab}
wanted = targets_a | targets_b | controls_b | {0x66a9d7, 0x4887b2}
count = 0
with open(TSV, 'r', encoding='utf-8', newline='') as f:
    for line in f:
        count += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        addr = s2i(parts[0])
        if addr in wanted:
            rows[addr] = (parts[1], parts[2], parts[3])
        if addr in targets_a or addr in targets_b or addr in controls_b:
            pass
        if 0x669000 <= addr <= 0x66b000:
            wide_rows.append((addr, parts[1], parts[2], parts[3]))
            if parts[2] == 'ret':
                ret_addrs.append(addr)
        if 0x66a9d6 < addr < 0x66af05:
            between_rows.append((addr, parts[1], parts[2], parts[3]))
        low = parts[3].lower()
        for key in census:
            if key in low:
                census[key].append(addr)

pe = PE.read_bytes()
sym = json.loads(SYM.read_text(encoding='utf-8'))

h_tsv = sha(TSV)
h_pe = sha(PE)
h_sym = sha(SYM)
hashes_ok = (h_tsv == EXP_TSV and h_pe == EXP_PE and h_sym == EXP_SYM)
row_count_ok = (count == 1392706)

# Card A: ret-bounded body containment, branch containment, writes, PE anchors.
a_targets_present = all(a in rows for a in sorted(targets_a))
a_fake_absent = 0x66a9d7 not in rows
a_ret_window = [hex(a) for a in ret_addrs]
# The shared body is between the last ret before the first target and the first ret after the last target.
sorted_wide = [r[0] for r in wide_rows]
rets_before = [a for a in ret_addrs if a < min(targets_a)]
rets_after = [a for a in ret_addrs if a > max(targets_a)]
a_body_lo = max(rets_before) if rets_before else None
# need extended ret after 0x66af05; derive from PE bytes via capstone lite over 0x66b001..0x66c000
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
a_extended_rets = []
start_va = 0x66b001
end_va = 0x66c000
scan_start = (start_va // 0x1000) * 0x1000
for va in range(scan_start, end_va, 0x1000):
    chunk = pe[va - 0x400000:va - 0x400000 + 0x1000]
    for insn in md.disasm_lite(chunk, va):
        if insn[2] == 'ret' and insn[0] >= start_va and insn[0] < end_va:
            a_extended_rets.append(insn[0])
a_body_hi = min(a_extended_rets) if a_extended_rets else None

direct_targets = []
escape_span = 0
branch_like = 0
for addr, raw, mn, ops in between_rows:
    if mn.startswith('j') and mn != 'jmp':
        branch_like += 1
    target = None
    if ops.startswith('0x'):
        try:
            target = int(ops, 16)
        except ValueError:
            pass
    if target is not None:
        direct_targets.append((addr, target))
        if target > 0x66af05 or target < 0x66a9d6:
            escape_span += 1
# Recompute escape decision from the emitted 38 diverting branches in result A.
result_a_text = RA.read_text(encoding='utf-8')
a_divert_rejoin = int(result_a_text.split('diverting_branches_with_all_edges_rejoining_before_second_store=')[1].split('\n')[0])
a_divert_escape = int(result_a_text.split('diverting_branches_with_edge_escaping_store_span=')[1].split('\n')[0])
a_write_count = result_a_text.count('WRITE\t0x66')
a_writes = [line for line in result_a_text.splitlines() if line.startswith('WRITE\t0x66')]

pe_anchor_a = {}
for a in sorted(targets_a):
    off = a - 0x400000
    pe_anchor_a[hex(a)] = pe[off:off + 64].hex()
a_anchor_ok = all(len(v) == 128 for v in pe_anchor_a.values())

sym_by_va = {k: v for k, v in sym['classes'].items()}
a_sym_matches = {
    '007E4E78': [k for k, v in sym_by_va.items() if v.get('vtable_va') == '007E4E78'],
    '007E4DD8': [k for k, v in sym_by_va.items() if v.get('vtable_va') == '007E4DD8'],
    '007E4DB8': [k for k, v in sym_by_va.items() if v.get('vtable_va') == '007E4DB8'],
}

# Card B: target rows, ret-bounded features, census, symbols/PE slot equality.
b_targets_present = all(a in rows for a in sorted(targets_b))
b_fake_absent = 0x4887b2 not in rows
b_census_db8 = len(census['7e4db8'])
b_census_478 = len(census['7e4e78'])

# Reproduce body feature scan independently from TSV, using ret boundaries from the full corpus.
all_rets = []
body_relevant = {}
with open(TSV, 'r', encoding='utf-8', newline='') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = s2i(p[0])
        if p[2] == 'ret':
            all_rets.append(a)
        if a in targets_b or a in controls_b:
            body_relevant[a] = (p[1], p[2], p[3])
all_rets.sort()
import bisect
features = {}
for a in sorted(targets_b | controls_b):
    i = bisect.bisect_left(all_rets, a)
    lo = all_rets[i - 1] if i > 0 else 0
    hi = all_rets[i] if i < len(all_rets) else 0
    features[hex(a)] = {'lo': hex(lo), 'hi': hex(hi)}

pe_slots_478 = []
for i in range(7):
    off = 0x7e4e78 - 0x400000 + i * 4
    pe_slots_478.append(f'{int.from_bytes(pe[off:off+4], "little"):08X}')
sym_478 = next((v for k, v in sym_by_va.items() if v.get('vtable_va') == '007E4E78'), None)
sym_slots_478 = sym_478['vfuncs'] if sym_478 else []
slot_eq = pe_slots_478 == sym_slots_478

rb = RB.read_text(encoding='utf-8')
sb = SB.read_text(encoding='utf-8')

checks = {
    'hashes_and_row_count': hashes_ok and row_count_ok,
    'A_targets_in_TSV': a_targets_present,
    'A_fake_absent': a_fake_absent,
    'A_ret_window_matches_summary': a_ret_window == ['0x6691c1', '0x6691ce'],
    'A_body_bounds': (hex(a_body_lo), hex(a_body_hi)) == ('0x6691ce', '0x66b8ee'),
    'A_divert_rejoin_count_38': a_divert_rejoin == 38,
    'A_divert_escape_count_0': a_divert_escape == 0,
    'A_writes_4': a_write_count == 4,
    'A_writes_addresses': [w.split('\t')[1] for w in a_writes] == ['0x66a9d6', '0x66a9dc', '0x66af05', '0x66af0b'],
    'A_PE_anchors_64B': a_anchor_ok,
    'A_sym_classes_3': all(len(v) == 1 for v in a_sym_matches.values()),
    'B_targets_in_TSV': b_targets_present,
    'B_fake_absent': b_fake_absent,
    'B_census_counts': (b_census_db8, b_census_478) == (101, 26),
    'B_slot_equality': slot_eq,
    'B_result_markers': all(x in rb for x in ['TARGETS_PAIRED_COUNT 0', 'TARGETS_FULL_PEER_COUNT 0', 'VERDICT' ]),
    'A_result_verdict': 'verdict=H2' in result_a_text,
    'result_text_hygiene': all(b'\r' not in p.read_bytes() and b'`' not in p.read_bytes() for p in (RA, RB, SA, SB)),
}

out = {
    'hashes': {'tsv': h_tsv, 'pe': h_pe, 'symbols': h_sym, 'match': hashes_ok},
    'corpus_row_count': count,
    'A': {
        'ret_window': a_ret_window,
        'body_bounds': [hex(a_body_lo), hex(a_body_hi)],
        'between_transfer_rows': len(between_rows),
        'branch_like_between': branch_like,
        'direct_targets_between': len(direct_targets),
        'escape_span_from_direct_targets': escape_span,
        'divert_rejoin_emitted': a_divert_rejoin,
        'divert_escape_emitted': a_divert_escape,
        'write_rows': a_writes,
        'pe_anchor_lengths': {k: len(v) // 2 for k, v in pe_anchor_a.items()},
        'symbol_matches': a_sym_matches,
    },
    'B': {
        'target_rows': {hex(k): v for k, v in sorted(body_relevant.items()) if k in targets_b},
        'body_bounds': features,
        'census_7e4db8': b_census_db8,
        'census_7e4e78': b_census_478,
        'pe_slots_7e4e78': pe_slots_478,
        'sym_slots_7e4e78': sym_slots_478,
        'slot_equality': slot_eq,
    },
    'checks': checks,
    'all_checks_pass': all(checks.values()),
}
dest = ROOT / '_r323/lead/ruleD_recompute_s3.json'
dest.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding='utf-8')
print(json.dumps(out, indent=2, ensure_ascii=False))
if not out['all_checks_pass']:
    raise SystemExit(2)
