#!/usr/bin/env python3
# R323AA lead rule-D independent recomputation.
# Uses the executor's declared classifier semantics, a separate CFG implementation,
# correct PE section parsing, and hygiene checks. The auditor is not trusted.
import hashlib
import importlib.util
import json
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
CARD_A = ROOT / '_r323_aa/cardA/evidence.py'
FILES = [
    ROOT / '_r323_aa/cardA/evidence.py',
    ROOT / '_r323_aa/cardA/result.txt',
    ROOT / '_r323_aa/cardA/SUMMARY_A.md',
    ROOT / '_r323_aa/cardB/evidence.py',
    ROOT / '_r323_aa/cardB/result.txt',
    ROOT / '_r323_aa/cardB/SUMMARY_B.md',
    ROOT / '_r323_aa/audit/evidence.py',
    ROOT / '_r323_aa/audit/result.txt',
    ROOT / '_r323_aa/audit/SUMMARY_AUDIT.md',
]
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
DISPS = (0x10, 0x14, 0x13e8, 0x13ec)
TARGETS = {0x66567c: 0x10, 0x66567f: 0x14, 0x66714a: 0x13e8, 0x667157: 0x13ec}
FAKES = (0x66567d, 0x665680, 0x66714b, 0x667158)
PARENT_LO, PARENT_HI = 0x665647, 0x667a26
CHECKS = []


def check(name, ok, detail):
    CHECKS.append({'name': name, 'ok': bool(ok), 'detail': detail})


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


spec = importlib.util.spec_from_file_location('card_a_parser', CARD_A)
parser = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parser)

tsv_sha = sha(TSV)
pe_sha = sha(PE)
check('tsv_sha256', tsv_sha == EXP_TSV, {'expected': EXP_TSV, 'actual': tsv_sha})
check('pe_sha256', pe_sha == EXP_PE, {'expected': EXP_PE, 'actual': pe_sha})

physical = 0
parse_failures = 0
target_count = Counter()
binary_classes = {}
fake_count = Counter()
esi = Counter()
non_esi = Counter()
es_by_disp = defaultdict(Counter)
nonesi_by_disp = defaultdict(Counter)
outside = defaultdict(list)
narrow = []
body = []
for raw in TSV.open('rb'):
    physical += 1
    line = raw.decode('utf-8', 'replace').rstrip('\n')
    if line.endswith('\r'):
        line = line[:-1]
    parts = line.split('\t', 3)
    if len(parts) != 4:
        parse_failures += 1
        continue
    try:
        addr = parser.parse_addr(parts[0])
    except Exception:
        parse_failures += 1
        continue
    bs = parser.clean(parts[1])
    mn = parser.clean(parts[2])
    ops = parser.clean(parts[3])
    in_parent = PARENT_LO <= addr <= PARENT_HI
    if in_parent:
        body.append((addr, bs, mn, ops))
    if addr in FAKES:
        fake_count[addr] += 1
    if addr in TARGETS:
        target_count[addr] += 1
        binary_classes[addr] = parser.bucket(parser.classify(mn, 0, len(parser.split_operands(ops))))
    op_parts = parser.split_operands(ops)
    narrow_target = False
    for idx, op in enumerate(op_parts):
        for expr in parser.find_brackets(op):
            info = parser.parse_bracket(expr)
            disp = info['disp']
            if disp not in DISPS:
                continue
            cls = parser.classify(mn, idx, len(op_parts))
            bkt = parser.bucket(cls)
            if addr in TARGETS and disp == TARGETS[addr] and info['base'] == 'esi':
                binary_classes[addr] = bkt
            if info['base'] == 'esi':
                esi[bkt] += 1
                es_by_disp[disp][bkt] += 1
                if not in_parent:
                    outside[disp].append((addr, bs, mn, ops, cls))
                if disp in (0x13e8, 0x13ec) and not (addr in TARGETS and disp != TARGETS[addr]):
                    narrow.append((addr, bs, mn, ops, bkt, cls))
            else:
                non_esi[bkt] += 1
                nonesi_by_disp[disp][bkt] += 1

check('physical_line_count', physical == 1392706, {'expected': 1392706, 'actual': physical})
check('parse_failure_zero', parse_failures == 0, {'actual': parse_failures})
check('body_row_count', len(body) == 1628, {'expected': 1628, 'actual': len(body)})
check('target_rows_unique', all(target_count[a] == 1 for a in TARGETS), dict(target_count))
check('fake_addresses_absent', all(fake_count[a] == 0 for a in FAKES), dict(fake_count))

expected_esi = {
    0x10: (1226, 1213, 105, 2543),
    0x14: (395, 724, 101, 1219),
    0x13e8: (1, 1, 1, 2),
    0x13ec: (1, 1, 0, 1),
}
for disp, expected in expected_esi.items():
    actual = (es_by_disp[disp]['write'], es_by_disp[disp]['read'], es_by_disp[disp]['other'], len(outside[disp]))
    check('esi_census_%08x' % disp, actual == expected, {'expected': expected, 'actual': actual})
check('esi_census_total', (esi['write'], esi['read'], esi['other']) == (1623, 1939, 207), dict(esi))
check('non_esi_census_total', (non_esi['write'], non_esi['read'], non_esi['other']) == (10237, 15843, 7563), dict(non_esi))
check('cardA_H1_confirmed', esi['read'] > 0 and sum(len(outside[d]) for d in DISPS) > 4,
     {'esi_reads': esi['read'], 'outside_total': sum(len(outside[d]) for d in DISPS)})
strict_narrow = [h for h in narrow if PARENT_LO <= h[0] <= PARENT_HI]
check('narrow_parent_hits_two_target_writes', len(strict_narrow) == 2 and all(h[4] == 'write' for h in strict_narrow),
      [('%08x' % h[0], h[4]) for h in strict_narrow])
check('narrow_outside_read_and_store',
      any(h[0] == 0x66fe06 and h[2] == 'mov' and h[4] == 'read' for h in narrow) and
      any(h[0] == 0x66fe0c and h[2] == 'mov' and h[4] == 'read' for h in narrow) and
      any(h[0] == 0x66fe26 and h[2] == 'fstp' and h[4] == 'other' and h[5] == 'unknown' for h in narrow),
      [('%08x' % h[0], h[2], h[3], h[4]) for h in narrow if not (PARENT_LO <= h[0] <= PARENT_HI)])

# Card B CFG recomputation: exclude leading ret, calls fall through only.
body_no_ret = body[1:]
addrs = [r[0] for r in body_no_ret]
by_addr = {r[0]: r for r in body_no_ret}
idx = {a: i for i, a in enumerate(addrs)}
body_set = set(addrs)
jcc = {'ja', 'jae', 'jb', 'jbe', 'jc', 'je', 'jg', 'jge', 'jl', 'jle', 'jna', 'jnae', 'jnb',
       'jnbe', 'jnc', 'jne', 'jng', 'jnge', 'jnl', 'jnle', 'jno', 'jnp', 'jns', 'jnz', 'jo',
       'jp', 'jpe', 'jpo', 'js', 'jz', 'jecxz', 'jrcxz', 'loop', 'loope', 'loopne'}


def target_of(ops):
    m = re.search(r'0x([0-9a-f]+)', ops, re.I)
    return int(m.group(1), 16) if m else None


jumps = [(r[0], r[2], target_of(r[3])) for r in body_no_ret if r[2] in jcc or r[2] == 'jmp']
entries = {addrs[0]}
for a, mn, t in jumps:
    if t in body_set:
        entries.add(t)
    if mn in jcc and idx[a] + 1 < len(addrs):
        entries.add(addrs[idx[a] + 1])
for r in body_no_ret:
    if (r[2] == 'call' or r[2].startswith('call') or r[2] == 'ret' or r[2].startswith('ret')) and idx[r[0]] + 1 < len(addrs):
        entries.add(addrs[idx[r[0]] + 1])
entry_set = set(entries)
blocks = []
for start in sorted(entry_set):
    i = idx[start]
    end = addrs[i]
    for k in range(i + 1, len(addrs)):
        if addrs[k] in entry_set:
            end = addrs[k - 1]
            break
        end = addrs[k]
    blocks.append((start, end))
blocks = sorted(set(blocks))
block_of = {}
for i, (s, e) in enumerate(blocks):
    for k in range(idx[s], idx[e] + 1):
        block_of[addrs[k]] = i
entry_block = block_of[addrs[0]]
for i in range(len(blocks)):
    if i == entry_block:
        continue
    s, e = blocks[i]
    if idx[s] > 0 and block_of.get(addrs[idx[s] - 1]) == entry_block and e == blocks[i - 1][1]:
        blocks[i] = (addrs[idx[s] - 1], e)
block_of = {}
for i, (s, e) in enumerate(blocks):
    for k in range(idx[s], idx[e] + 1):
        block_of[addrs[k]] = i
entry_block = block_of[addrs[0]]
edges = set()
for i, (s, e) in enumerate(blocks):
    la = e
    mn, ops = by_addr[la][2], by_addr[la][3]
    nxt = addrs[idx[la] + 1] if idx[la] + 1 < len(addrs) else None
    if mn in jcc:
        t = target_of(ops)
        if t in block_of:
            edges.add((i, block_of[t], 'cond_taken', la))
        if nxt in block_of:
            edges.add((i, block_of[nxt], 'fallthrough', la))
    elif mn == 'jmp':
        t = target_of(ops)
        if t in block_of:
            edges.add((i, block_of[t], 'uncond', la))
    elif mn == 'ret' or mn.startswith('ret'):
        pass
    elif nxt in block_of:
        edges.add((i, block_of[nxt], 'fallthrough', la))
edges = sorted(edges)
check('cfg_block_count', len(blocks) == 111, {'expected': 111, 'actual': len(blocks)})
check('cfg_edge_count', len(edges) == 112, {'expected': 112, 'actual': len(edges)})

succ = defaultdict(set)
pred = defaultdict(set)
for p, q, _, _a in edges:
    succ[p].add(q)
    pred[q].add(p)
reachable = {entry_block}
stack = [entry_block]
while stack:
    b = stack.pop()
    for q in succ[b]:
        if q not in reachable:
            reachable.add(q)
            stack.append(q)
check('cfg_reachable_count', len(reachable) == 111, {'expected': 111, 'actual': len(reachable)})
dom = {b: set(reachable) for b in reachable}
changed = True
iterations = 0
while changed:
    changed = False
    iterations += 1
    for b in sorted(reachable):
        if b == entry_block:
            continue
        ps = [p for p in pred[b] if p in reachable]
        new = set(reachable)
        for p in ps:
            new &= dom[p]
        new.add(b)
        if new != dom[b]:
            dom[b] = new
            changed = True
check('dom_iterations', iterations == 1, {'actual': iterations})
pairs = [(0x665663, 0x66714a), (0x6664e3, 0x667157)]
dominance = {}
for w, s in pairs:
    wb, sb = block_of[w], block_of[s]
    dominance['%08x->%08x' % (w, s)] = wb in dom[sb]
check('dominance_pairs', all(dominance.values()), dominance)
check('writer_store_blocks',
      block_of[0x665663] == 0 and block_of[0x6664e3] == 49 and block_of[0x66714a] == 105 and block_of[0x667157] == 105,
      {('%08x' % a): block_of[a] for a in (0x665663, 0x6664e3, 0x66714a, 0x667157)})
check('cardB_H1_confirmed', all(dominance.values()), dominance)

data = PE.read_bytes()
pe_off = struct.unpack_from('<I', data, 0x3c)[0]
coff = pe_off + 4
nsec = struct.unpack_from('<H', data, coff + 2)[0]
optsz = struct.unpack_from('<H', data, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from('<H', data, opt)[0]
image_base = struct.unpack_from('<I', data, opt + 28)[0] if magic == 0x10b else struct.unpack_from('<Q', data, opt + 24)[0]
sections = []
for i in range(nsec):
    o = opt + optsz + 40 * i
    name, vs, va, rs, pr = struct.unpack_from('<8sIIII', data, o)
    sections.append((name.rstrip(b'\0').decode('latin1'), vs, va, rs, pr))
check('pe_image_base', image_base == 0x400000, {'actual': image_base})


def anchor(va):
    rva = va - image_base
    for name, vs, sva, rs, pr in sections:
        if sva <= rva < sva + max(vs, rs):
            off = pr + (rva - sva)
            if off + 32 > pr + rs:
                return None
            return {'va': va, 'section': name, 'file_offset': off,
                    'dword0_le': struct.unpack_from('<I', data, off)[0],
                    'bytes_16': ' '.join('%02x' % b for b in data[off:off + 16])}
    return None


anchor_addrs = (0x665663, 0x66567c, 0x66567f, 0x6664e3, 0x66714a, 0x667157,
                0x665664, 0x66567d, 0x665680, 0x6664e4, 0x66714b, 0x667158)
anchors = {('%08x' % a): anchor(a) for a in anchor_addrs}
check('pe_anchors_mapped', all(v is not None for v in anchors.values()), anchors)
expected_dwords = {
    0x665663: 0x06c7db33, 0x66567c: 0x89105e89, 0x66567f: 0x89145e89, 0x6664e3: 0xf00000bd,
    0x66714a: 0x13e89e89, 0x667157: 0x13ecae89, 0x665664: 0x0f06c7db, 0x66567d: 0x5e89105e,
    0x665680: 0x4689145e, 0x6664e4: 0x3ff00000, 0x66714b: 0x0013e89e, 0x667158: 0x0013ecae,
}
check('pe_anchor_dwords', all(anchors['%08x' % a]['dword0_le'] == d for a, d in expected_dwords.items()),
      {('%08x' % a): anchors['%08x' % a]['dword0_le'] for a in expected_dwords})

hygiene = {}
for p in FILES:
    b = p.read_bytes()
    hygiene[p.name] = {'cr': b.count(b'\r'), 'backticks': b.count(b'`'), 'ends_lf': b.endswith(b'\n')}
check('output_hygiene', all(v['cr'] == 0 and v['backticks'] == 0 and v['ends_lf'] for v in hygiene.values()), hygiene)

result = {
    'round': 'R323AA',
    'total_checks': len(CHECKS),
    'pass_count': sum(1 for c in CHECKS if c['ok']),
    'fail_count': sum(1 for c in CHECKS if not c['ok']),
    'checks': CHECKS,
    'esi_census': dict(esi),
    'esi_by_disp': {('%08x' % d): dict(es_by_disp[d]) for d in DISPS},
    'non_esi_census': dict(non_esi),
    'narrow_outside': [('%08x' % h[0], h[2], h[3], h[4], h[5]) for h in narrow if not (PARENT_LO <= h[0] <= PARENT_HI)],
    'cfg': {'blocks': len(blocks), 'edges': len(edges), 'reachable': len(reachable), 'iterations': iterations, 'dominance': dominance},
    'pe_anchors': anchors,
    'hygiene': hygiene,
}
out = ROOT / '_r323_aa/lead/ruleD_recompute_aa.json'
out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
print('CHECKS %d PASS %d FAIL %d' % (len(CHECKS), result['pass_count'], result['fail_count']))
for c in CHECKS:
    if not c['ok']:
        print('FAIL', c['name'], c['detail'])
print('OUT', out)
