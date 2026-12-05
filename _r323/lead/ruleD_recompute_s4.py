#!/usr/bin/env python3
# Lead rule-D independent streaming recomputation for S323 R4 cards A and B.
import hashlib
import json
import bisect
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
RA = ROOT / '_r323/cardA4/result.txt'
RB = ROOT / '_r323/cardB4/result.txt'
SA = ROOT / '_r323/cardA4/SUMMARY_A4.md'
SB = ROOT / '_r323/cardB4/SUMMARY_B4.md'
EXP = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

hashes = {'tsv': sha(TSV), 'pe': sha(PE), 'sym': sha(SYM)}
hashes_ok = all(hashes[k] == EXP[k] for k in EXP)

all_rets = []
rows_a_window = {}
rows_b_body = {}
callers_to_body = []
wanted_a = {0x477be0, 0x4779d9, 0x477dab, 0x7c8e17}
wanted_b = {0x66a9d6, 0x66a9dc, 0x66af05, 0x66af0b, 0x66a9b5, 0x66aee4, 0x66a9af, 0x66a9f9, 0x66aede, 0x66af28, 0x6691e0, 0x6691ef, 0x6691f6, 0x52d132, 0x668f56, 0x52d12b, 0x668f54, 0x52d131, 0x668f53, 0x477c15, 0x477a16, 0x477de4, 0x477be1, 0x66a9d7}
wanted = wanted_a | wanted_b
caller_rows = {}
row_count = 0
with open(TSV, 'r', encoding='utf-8', newline='') as f:
    for line in f:
        row_count += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        if p[2] == 'ret':
            all_rets.append(a)
        if 0x477000 <= a <= 0x479000 or a == 0x7c8e17:
            if a in wanted_a or (0x477be0 <= a <= 0x477c0e) or (0x4779d9 <= a <= 0x477a65) or (0x477dab <= a <= 0x477e0a) or (0x7c8e17 <= a <= 0x7c8e24):
                rows_a_window[a] = (p[1], p[2], p[3])
        if 0x6691ce <= a <= 0x66b8ee:
            rows_b_body[a] = (p[1], p[2], p[3])
        if p[2] == 'call' and p[3].startswith('0x'):
            try:
                t = int(p[3], 16)
            except ValueError:
                t = None
            if t is not None and 0x6691ce <= t <= 0x66b8ee:
                callers_to_body.append(a)
        if a in wanted:
            caller_rows[a] = (p[1], p[2], p[3])

all_rets.sort()
def body_bounds(a):
    i = bisect.bisect_left(all_rets, a)
    return (all_rets[i - 1] if i > 0 else None, all_rets[i] if i < len(all_rets) else None)

strict = {}
for a in sorted(wanted_a):
    lo, hi = body_bounds(a)
    strict[hex(a)] = {'lo': hex(lo) if lo else None, 'hi': hex(hi) if hi else None, 'present': a in rows_a_window or a in caller_rows}

def calls_in_body(a):
    lo, hi = body_bounds(a)
    return [hex(x) for x, v in rows_a_window.items() if lo < x < hi and v[1] == 'call' and v[2].startswith('0x')]

def vstores_in_body(a, key):
    lo, hi = body_bounds(a)
    out = []
    for x, v in rows_a_window.items():
        if lo < x < hi and key in v[2].lower():
            out.append(hex(x))
    return out

callee_bodies = {
    '0x7c8e17': {'calls': calls_in_body(0x7c8e17), 'db8': vstores_in_body(0x7c8e17, '7e4db8'), 'e78': vstores_in_body(0x7c8e17, '7e4e78')}
}
control_callees = {
    '0x477be0': calls_in_body(0x477be0),
    '0x4779d9': calls_in_body(0x4779d9),
    '0x477dab': calls_in_body(0x477dab),
}

pe = PE.read_bytes()
sym = json.loads(SYM.read_text(encoding='utf-8'))
classes = sym['classes']
sym_map = {}
for name, v in classes.items():
    va = v.get('vtable_va')
    if va in ('007E4E78', '007E4DD8', '007E4DB8'):
        sym_map[va] = {'name': name, 'vfunc_count': len(v.get('vfuncs', []))}

def pe_anchor(a):
    off = a - 0x400000
    return pe[off:off + 64].hex()

def call_target(addr):
    raw = pe[addr - 0x400000:addr - 0x400000 + 5]
    if raw[0] != 0xe8:
        return None
    rel = int.from_bytes(raw[1:5], 'little', signed=True)
    return addr + 5 + rel

pe_caller_targets = {hex(a): hex(call_target(a)) for a in (0x477c15, 0x477a16, 0x477de4, 0x52d132, 0x668f56)}
pe_call_verified = {
    '0x477c15': call_target(0x477c15) == 0x7c8e17,
    '0x477a16': call_target(0x477a16) == 0x7c8e17,
    '0x477de4': call_target(0x477de4) == 0x7c8e17,
    '0x52d132': call_target(0x52d132) == 0x6691e0,
    '0x668f56': call_target(0x668f56) == 0x6691e0,
}
anchors = {hex(a): pe_anchor(a) for a in sorted(wanted_a | wanted_b if False else (0x477be0, 0x4779d9, 0x477dab, 0x7c8e17, 0x66a9d6, 0x66a9dc, 0x66af05, 0x66af0b, 0x52d132, 0x668f56))}
anchor_ok = all(len(v) == 128 for v in anchors.values())

a_text = RA.read_text(encoding='utf-8')
b_text = RB.read_text(encoding='utf-8')
sa_text = SA.read_text(encoding='utf-8')
sb_text = SB.read_text(encoding='utf-8')

checks = {
    'hashes_match': hashes_ok,
    'row_count': row_count == 1392706,
    'A_targets_present': all(strict[hex(a)]['present'] for a in wanted_a),
    'A_fake_absent': 0x477be1 not in caller_rows,
    'A_477be0_strict_bounds': (strict['0x477be0']['lo'], strict['0x477be0']['hi']) == ('0x477bd9', '0x477c0e'),
    'A_477be0_zero_calls': control_callees['0x477be0'] == [],
    'A_controls_each_one_callee': control_callees['0x4779d9'] == ['0x477a16'] and control_callees['0x477dab'] == ['0x477de4'],
    'A_control_inline_e78': '0x477a5a' in vstores_in_body(0x4779d9, '7e4e78') and '0x477df3' in vstores_in_body(0x477dab, '7e4e78'),
    'A_callee_7c8e17_no_vstores': callee_bodies['0x7c8e17']['db8'] == [] and callee_bodies['0x7c8e17']['e78'] == [],
    'A_pe_call_targets': all(pe_call_verified[k] for k in ('0x477c15', '0x477a16', '0x477de4')),
    'A_result_verdict': 'VERDICT=H2' in a_text and 'verdict=H2' in sa_text,
    'B_body_rowcount': len(rows_b_body) == 2728,
    'B_store_base_ebx': all(caller_rows.get(a, ('', '', ''))[2] == 'dword ptr [ebx], 0x7e4e78' or caller_rows.get(a, ('', '', ''))[2] == 'dword ptr [ebx], 0x7e4dd8' for a in (0x66a9d6, 0x66a9dc, 0x66af05, 0x66af0b)),
    'B_store_base_from_esp': all(caller_rows.get(a, ('', '', ''))[2] == 'ebx, esp' for a in (0x66a9b5, 0x66aee4)),
    'B_slot_refs': [caller_rows[a][2] for a in (0x66a9af, 0x66a9f9, 0x66aede, 0x66af28)] == ['ebp, [esi + 0x6cc]'] * 2 + ['ebp, [esi + 0x734]'] * 2,
    'B_entry_copy': caller_rows.get(0x6691f6, ('', '', ''))[2] == 'esi, ecx' and caller_rows.get(0x6691ef, ('', '', ''))[2] == 'edi, dword ptr [esp + 0xd0]',
    'B_callers_two_to_6691e0': sorted(set(callers_to_body)) == [0x52d132, 0x668f56] and all(pe_call_verified[k] for k in ('0x52d132', '0x668f56')),
    'B_caller_base_markers': caller_rows[0x52d12b][2] == 'ecx, dword ptr [0x8871e0]' and caller_rows[0x52d12b][1] == 'mov' and caller_rows[0x52d131][2] == 'eax' and caller_rows[0x52d131][1] == 'push' and caller_rows[0x668f54][2] == 'ecx, edi' and caller_rows[0x668f54][1] == 'mov' and caller_rows[0x668f53][2] == 'esi' and caller_rows[0x668f53][1] == 'push',
    'B_caller_base_debug': [caller_rows.get(0x52d12b), caller_rows.get(0x52d131), caller_rows.get(0x668f54), caller_rows.get(0x668f53)],
    'B_caller_base_expr': [caller_rows[0x52d12b][1] == 'mov', caller_rows[0x52d12b][2] == 'ecx, dword ptr [0x8871e0]', caller_rows[0x52d131][1] == 'push', caller_rows[0x52d131][2] == 'eax', caller_rows[0x668f54][1] == 'mov', caller_rows[0x668f54][2] == 'ecx, edi', caller_rows[0x668f53][1] == 'push', caller_rows[0x668f53][2] == 'esi'],
    'B_symbols_two_classes': sym_map.get('007E4E78', {}).get('name') == '?$DynamicVectorClass@H' and sym_map.get('007E4DD8', {}).get('name') == '?$TypeList@H',
    'B_result_verdict': 'Verdict: H2' in sb_text and 'VERDICT_INPUTS' in b_text,
    'anchors_64B': anchor_ok,
    'hygiene': all(b'\r' not in p.read_bytes() and b'`' not in p.read_bytes() for p in (RA, RB, SA, SB)),
}
out = {
    'hashes': hashes,
    'row_count': row_count,
    'A': {'strict_bodies': strict, 'calls_in_strict_body': control_callees, 'callee_7c8e17': callee_bodies['0x7c8e17'], 'pe_call_targets': pe_caller_targets, 'pe_call_verified': pe_call_verified},
    'B': {'body_row_count': len(rows_b_body), 'direct_callers': [hex(a) for a in sorted(callers_to_body)], 'caller_targets': {k: pe_caller_targets[k] for k in ('0x52d132', '0x668f56')}, 'store_base_origins': [hex(a) for a in (0x66a9b5, 0x66aee4)], 'slot_refs': [caller_rows[a][2] for a in (0x66a9af, 0x66a9f9, 0x66aede, 0x66af28)], 'symbols': sym_map},
    'anchor_lengths': {k: len(v) // 2 for k, v in anchors.items()},
    'checks': checks,
    'all_checks_pass': all(checks.values()),
}
dest = ROOT / '_r323/lead/ruleD_recompute_s4.json'
dest.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding='utf-8')
print(json.dumps(out, indent=2, ensure_ascii=False))
if not out['all_checks_pass']:
    raise SystemExit(2)
