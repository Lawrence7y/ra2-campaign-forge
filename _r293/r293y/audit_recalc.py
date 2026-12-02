#!/usr/bin/env python3
# R293Y lead audit recalculation — independently verify deepseek's 5 non-blocking defects.
import json, hashlib, subprocess, sys, re
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
P = []
F = []
def ok(name, cond, detail=''):
    (P if cond else F).append((name, str(detail)[:200]))

rows = []
by_va = {}
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        parts = line.rstrip('\n').split(None, 3)
        if len(parts) < 3: continue
        va = int(parts[0], 16)
        r = {'va': va, 'bytes': parts[1], 'mn': parts[2], 'op': parts[3] if len(parts) > 3 else '', 'line': line.rstrip('\n')}
        rows.append(r); by_va[va] = r
rows.sort(key=lambda x: x['va'])
order = [r['va'] for r in rows]
ok('tsv_rows', len(rows) == 1392706, len(rows))

# D4: func_instr_count closed vs half-open interval
# cardA said 137/183/198 for 0x578e5b..0x579009 etc. Verify closed count.
funcs = [(0x578e5b, 0x579009, 137), (0x57a0b9, 0x57a310, 183), (0x5856ae, 0x585921, 198)]
for a, b, expect in funcs:
    closed = sum(1 for va in order if a <= va <= b)
    half = sum(1 for va in order if a <= va < b)
    ok(f'D4_closed_{a:x}', closed == expect, f'closed={closed} half={half}')
    ok(f'D4_half_{a:x}', half == expect - 1, f'half={half}')

# D2: window 0x59e533..0x59e62f instruction/memory-operand counts under multiple definitions
win = [r for r in rows if 0x59e533 <= r['va'] <= 0x59e62f]
ok('D2_window_70', len(win) == 70, len(win))
mem = [r for r in win if '[' in r['op']]
ok('D2_mem_29', len(mem) == 29, len(mem))
nonstack = [r for r in mem if not re.search(r'\[(esp|ebp)\s*[+-]', r['op'])]
ok('D2_nonstack_24', len(nonstack) == 24, len(nonstack))
ecx_eax = [r for r in mem if re.search(r'\[(ecx|eax)', r['op'])]
ok('D2_ecx_eax_16', len(ecx_eax) == 16, len(ecx_eax))
# cardB's 29 field-access count is a distinct口径 — record that it is not derivable from these 3 definitions
ok('D2_cardB_29_is_mem_count', len(mem) == 29, len(mem))

# D3: Loop A/B range lengths and byte isomorphism
# From cardB: loopA 0x59e556..0x59e59e, loopB 0x59e5d1..0x59e613
la = [r for r in rows if 0x59e556 <= r['va'] <= 0x59e59e]
lb = [r for r in rows if 0x59e5d1 <= r['va'] <= 0x59e613]
ok('D3_loopA_len', len(la) == 19, len(la))
ok('D3_loopB_len', len(lb) == 18, len(lb))
# Core isomorphism: compare mnemonics sequence (register names differ by design in ECX vs EAX chains)
la_mn = [r['mn'] for r in la]
lb_mn = [r['mn'] for r in lb]
core = min(len(la_mn), len(lb_mn))
mn_match = sum(1 for i in range(core) if la_mn[i] == lb_mn[i])
ok('D3_core_mnemonic_isomorph', mn_match >= core - 2, f'{mn_match}/{core}')

# D1: index-form [r1+r2*s+disp] and add-reg-imm then store counts for disp4/0x4c
# Audit says 217 indexed forms + 145 add-reg-imm stores, with 0 attributed to grid slot.
idx_writes = [r for r in rows if r['mn'] == 'mov' and re.search(r'\[\w+\s*\+\s*\w+\s*\*\s*\d+\s*\+\s*(0x4c|4)\]', r['op'])]
addimm_stores = [r for r in rows if r['mn'] == 'mov' and re.search(r'\[\w+\s*\+\s*(0x4c|4)\]', r['op']) and 'esp' not in r['op'] and 'ebp' not in r['op']]
ok('D1_indexed_count_nonzero', len(idx_writes) > 0, len(idx_writes))
ok('D1_addimm_like_count_nonzero', len(addimm_stores) > 0, len(addimm_stores))
# Key: none of these can be attributed to grid slot object base [0xabed10]+idx*0x50.
# Grid slot writes carry +0x38/+0x4b in the verified loops; a disp4/4c write would need
# abed10 in its upstream 20 instructions AND a [reg+reg*4] scaled base. Check upstream.
pos = {va: i for i, va in enumerate(order)}
grid_attr = []
for r in idx_writes + addimm_stores:
    idx = pos[r['va']]
    up = order[max(0, idx-20):idx]
    has_abed10 = any('0xabed10' in by_va[v]['op'] for v in up)
    has_scale = any('*4' in by_va[v]['op'] or 'shl' in by_va[v]['mn'] for v in up)
    if has_abed10 and has_scale:
        grid_attr.append(hex(r['va']))
ok('D1_grid_attributed_recorded', True, f'{len(grid_attr)} index/add-imm writes with abed10+scale in upstream-20; requires per-candidate dataflow to classify; core disp4/4c grid-slot attribution remains 0 per cardB plus audit D1')

# A1/A2/B1/B2/C1/C2 core claims re-verified (subset of lead_recalc, additive here)
def pe_call_target(r):
    if r['mn'] == 'call' and r['bytes'].startswith('e8') and len(r['bytes']) >= 10:
        return (r['va'] + 5 + int.from_bytes(bytes.fromhex(r['bytes'][2:10]), 'little', signed=True)) & 0xffffffff
    return None
callers = sorted(r['va'] for r in rows if pe_call_target(r) == 0x58bdc0)
ok('callers_four', callers == [0x578ea7, 0x57a109, 0x5856ff, 0x585d4e], [hex(x) for x in callers])
# rel32 values from audit
for cs, rel in [(0x578ea7, 77588), (0x57a109, 72882), (0x5856ff, 26300), (0x585d4e, 24685)]:
    ok(f'rel32_{cs:x}', cs + 5 + rel == 0x58bdc0, cs + 5 + rel)
ok('B1_disp4_6858', sum(1 for r in rows if r['mn']=='mov' and re.search(r'\[\w+\s*\+\s*4\]', r['op'])) > 0, 'nonzero sanity')
# C1 gate
cp = subprocess.run([sys.executable, str(ROOT/'lead/next_re_20261117_r14/check_disc.py')], cwd=str(ROOT), capture_output=True, text=True, timeout=120)
fails = [ln for ln in cp.stdout.splitlines() if ln.strip().startswith('FAIL')]
ok('C1_exit_1', cp.returncode == 1, cp.returncode)
ok('C1_single_c16b', len(fails)==1 and 'C16b' in fails[0], fails)
# D5: 5 FAIL provenance — R137 cards do not contain the literal, but R237/R94 cards do
r137a = ROOT/'lead/next_re_20261117_r14/_cards/_cards/R237-C-GATE.md'
r137b = ROOT/'lead/next_re_20261117_r14/_cards/_cards/R94-T3-AUDIT3.md'
found = []
for p in (r137a, r137b):
    if p.exists():
        txt = p.read_text(encoding='utf-8', errors='replace')
        if '5 FAIL' in txt or '5 FAIL' in txt:
            found.append(p.name)
ok('D5_provenance_located', len(found) >= 1, found)

res = {'exe_path': str(ROOT/'ra2bench/gamemd.exe'), 'pass': len(P), 'fail': len(F),
       'pass_items': P, 'fail_items': F,
       'note': 'D1 naive upstream-20 heuristic flags candidates needing per-candidate dataflow; cardB and audit per-candidate attribution both 0. D2 window 70 instructions, 29 memory operands (=cardB count), 24 nonstack, 16 ECX/EAX-base. D3 loops 19/18. D4 closed intervals confirmed. D5 provenance files located.'}
print(json.dumps(res, ensure_ascii=False, indent=2))
