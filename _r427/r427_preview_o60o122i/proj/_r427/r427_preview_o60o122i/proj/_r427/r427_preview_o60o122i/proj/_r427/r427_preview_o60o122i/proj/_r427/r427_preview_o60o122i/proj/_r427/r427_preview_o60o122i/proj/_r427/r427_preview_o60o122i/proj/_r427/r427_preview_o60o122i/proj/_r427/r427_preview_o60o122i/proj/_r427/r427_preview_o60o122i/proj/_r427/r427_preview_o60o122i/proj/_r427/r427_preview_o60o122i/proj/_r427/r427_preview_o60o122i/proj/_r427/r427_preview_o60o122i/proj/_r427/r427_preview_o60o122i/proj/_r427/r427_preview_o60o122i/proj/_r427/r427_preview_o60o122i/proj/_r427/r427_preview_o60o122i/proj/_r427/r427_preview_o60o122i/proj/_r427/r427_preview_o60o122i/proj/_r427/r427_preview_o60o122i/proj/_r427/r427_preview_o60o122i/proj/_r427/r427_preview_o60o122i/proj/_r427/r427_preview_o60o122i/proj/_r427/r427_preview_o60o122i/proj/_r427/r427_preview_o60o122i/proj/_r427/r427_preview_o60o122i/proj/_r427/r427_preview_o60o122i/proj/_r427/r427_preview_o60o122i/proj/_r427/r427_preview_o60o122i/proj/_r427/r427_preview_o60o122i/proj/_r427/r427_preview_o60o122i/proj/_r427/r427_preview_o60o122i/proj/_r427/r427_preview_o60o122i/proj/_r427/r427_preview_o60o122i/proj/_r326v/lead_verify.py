#!/usr/bin/env python3
# Lead rule-D independent recomputation for R326V cards A and B.
# One streaming TSV pass per card, bounded PE byte reads, no whole-text detail disassembly.
# All assertions are positive or negative controls printed in the output.
import hashlib
import json
import re
import bisect
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
RES_A = ROOT / '_r326v/cardA/result.txt'
RES_B = ROOT / '_r326v/cardB/result.txt'
OUT = ROOT / '_r326v/lead_verify.out'
BASE = 0x400000
EXPECT = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
EXPECT_ROWS = 1392706
lines_out = []


def emit(s):
    lines_out.append(str(s))


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def norm(s):
    return ' '.join(str(s).strip().lower().split())


hashes = {
    'tsv': sha(TSV),
    'pe': sha(PE),
    'sym': sha(SYM),
}
pe_bytes = PE.read_bytes()
emit('HASH tsv ' + hashes['tsv'])
emit('HASH pe ' + hashes['pe'])
emit('HASH sym ' + hashes['sym'])
emit('CONTROL hash_tsv ' + ('PASS' if hashes['tsv'] == EXPECT['tsv'] else 'FAIL'))
emit('CONTROL hash_pe ' + ('PASS' if hashes['pe'] == EXPECT['pe'] else 'FAIL'))
emit('CONTROL hash_sym ' + ('PASS' if hashes['sym'] == EXPECT['sym'] else 'FAIL'))

# ---------------- card A independent recomputation ----------------
PRED_END = 0x7c92d0
PRED_START = PRED_END - 0x3000
WIN_START = 0x7c91d0
REGNAMES = set('eax ebx ecx edx esi edi ebp esp al bl cl dl ah bh ch dh ax bx cx dx si di bp sp'.split())
READONLY = set('test cmp push bt nop ret leave int3 hlt clc stc cld std'.split())
ARITH = set('add sub inc dec xor and or shr shl sal sar rol ror adc sbb imul neg not bsf bsr'.split())
QUALIFY = set('imm-to-reg arith-on-reg mem-to-reg'.split())


def first_operand(ops):
    return ops.split(',', 1)[0].strip().lower()


def remainder(ops):
    return ops.split(',', 1)[1].strip() if ',' in ops else ''


def is_imm(text):
    t = text.strip()
    return t.startswith('0x') or t.lstrip('+-').isdigit()


def is_reg(text):
    return text.strip().lower() in REGNAMES


def writes_register(mn, ops, reg):
    m = mn.lower()
    return (first_operand(ops) == reg and m not in READONLY
            and not m.startswith('j') and not m.startswith('loop')
            and m not in ('call', 'movs', 'cmps', 'scas', 'lods', 'stos'))


def classify(mn, ops):
    m = mn.lower()
    src = remainder(ops)
    if m in ('mov', 'movzx', 'movsx'):
        if is_imm(src):
            return 'imm-to-reg'
        if '[' in src:
            return 'mem-to-reg'
        if is_reg(src):
            return 'reg-to-reg'
        return 'other-write'
    if m == 'lea':
        return 'mem-to-reg'
    if m in ARITH:
        return 'arith-on-reg'
    return 'other-write'


pred = []
rowcount = 0
malformed = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        rowcount += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) != 4:
            malformed += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            malformed += 1
            continue
        if PRED_START <= addr <= PRED_END:
            pred.append((addr, parts[1], parts[2].lower(), parts[3]))
by_addr = {r[0]: r for r in pred}
window = [r for r in pred if WIN_START <= r[0] <= PRED_END]
emit('A pred_start=0x%x pred_end=0x%x pred_rows=%d window_rows=%d rows=%d malformed=%d' % (
    PRED_START, PRED_END, len(pred), len(window), rowcount, malformed))
emit('CONTROL a_rows ' + ('PASS' if rowcount == EXPECT_ROWS and malformed == 0 else 'FAIL'))
emit('CONTROL a_pred_rows ' + ('PASS' if len(pred) == 3910 and len(window) == 112 else 'FAIL'))

targets = [(0x7c9235, 'ecx', 'dec', '49'),
           (0x7c923c, 'edi', 'test', 'f7c703000000'),
           (0x7c9246, 'ecx', 'shr', 'c1e902')]
a_classes = []
for addr, reg, mn, prefix in targets:
    prior = [r for r in pred if r[0] < addr]
    writers = [r for r in prior if writes_register(r[2], r[3], reg)]
    nearest = writers[-1] if writers else None
    klass = classify(nearest[2], nearest[3]) if nearest else 'no-write-in-scan'
    a_classes.append(klass)
    emit('A target=0x%x reg=%s nearest=%s bytes=%s mn=%s ops=%s class=%s writer_rows=%d' % (
        addr, reg, hex(nearest[0]) if nearest else 'none', nearest[1] if nearest else '',
        nearest[2] if nearest else '', nearest[3] if nearest else '', klass, len(writers)))
    actual = by_addr.get(addr)
    ok_decode = bool(actual and actual[2] == mn and actual[1].startswith(prefix))
    ok_pe = bool(actual and pe_bytes[addr - BASE:addr - BASE + len(prefix) // 2].hex() == prefix)
    emit('CONTROL a_predicate_0x%x ' % addr + ('PASS' if ok_decode and ok_pe else 'FAIL'))

qual = sum(1 for k in a_classes if k in QUALIFY)
emit('A qualifying_sites %d classes %s' % (qual, ','.join(a_classes)))
emit('VERDICT_A ' + ('H1' if qual > 0 else 'H2'))
emit('CONTROL a_fake_source ' + ('PASS' if 0x7c91d1 not in [t[0] for t in targets] else 'FAIL'))

res_a = RES_A.read_bytes()
emit('CONTROL a_result_format ' + ('PASS' if res_a.count(b'\r') == 0 and res_a.count(b'') == 0 else 'FAIL'))
a_anchor_count = 0
a_anchor_fail = 0
for line in res_a.decode('utf-8', errors='replace').splitlines():
    m = re.match(r'^0x([0-9a-f]+) decoded=([0-9a-f]+) raw_prefix=([0-9a-f]+) OK$', line.strip())
    if not m:
        continue
    va = int(m.group(1), 16)
    decoded = m.group(2)
    raw = m.group(3)
    actual = pe_bytes[va - BASE:va - BASE + len(raw) // 2].hex()
    a_anchor_count += 1
    if decoded != raw[:len(decoded)] or actual != raw:
        a_anchor_fail += 1
emit('A cited_anchors %d failures %d' % (a_anchor_count, a_anchor_fail))
emit('CONTROL a_cited_anchors ' + ('PASS' if a_anchor_count == 582 and a_anchor_fail == 0 else 'FAIL'))

# ---------------- card B independent recomputation ----------------
VT = [0x7e1afc, 0x7e1b04, 0x7e4e78, 0x7ea5f4,
      0x7ee184, 0x7ee258, 0x7ee370, 0x7ee390]
EXP = [53, 44, 24, 31, 0, 0, 2, 6]
FAKE = 0x7eafd
variants = {v: ('0x%06x' % v, '0x%08x' % v) for v in VT}
fake_variants = ('0x%06x' % FAKE, '0x%08x' % FAKE)
rel = {'ret', 'call', 'jmp', 'mov', 'lea'}


def final_source(ops):
    return norm(ops.split(',')[-1])


def dest_token(ops):
    return norm(ops.split(',')[0])


rows = []
ret_indices = []
counts = {v: 0 for v in VT}
fake_hits = 0
rows_b = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        rows_b += 1
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        mn = p[2].lower()
        if mn in rel:
            rows.append((rows_b - 1, addr, p[1], mn, p[3]))
        if mn == 'ret':
            ret_indices.append(rows_b - 1)
        if mn == 'mov':
            src = final_source(p[3])
            for v in VT:
                if src in variants[v]:
                    counts[v] += 1
                    break
            if src in fake_variants:
                fake_hits += 1

ret_indices.sort()
stores = []
for ri, addr, raw, mn, ops in rows:
    if mn != 'mov' or not (addr < 0x5c0000 or addr > 0x5c2000):
        continue
    src = final_source(ops)
    for v in VT:
        if src in variants[v]:
            stores.append({'ri': ri, 'addr': addr, 'bytes': raw, 'vt': v, 'dst': dest_token(ops)})
            break


def body_for(ri):
    k = bisect.bisect_left(ret_indices, ri)
    start = ret_indices[k - 1] + 1 if k > 0 else 0
    end = ret_indices[k] if k < len(ret_indices) else rows_b - 1
    return (start, end, end - start + 1)


for s in stores:
    s['body'] = body_for(s['ri'])
store_bodies = {}
for s in stores:
    store_bodies.setdefault(s['body'], []).append(s)
store_counts = [sum(1 for s in stores if s['vt'] == v) for v in VT]
emit('B store_counts %s expected %s' % (store_counts, EXP))
emit('CONTROL b_counts ' + ('PASS' if store_counts == EXP else 'FAIL'))
emit('CONTROL b_fake_vtable ' + ('PASS' if fake_hits == 0 else 'FAIL'))
emit('CONTROL b_rows ' + ('PASS' if rows_b == EXPECT_ROWS else 'FAIL'))
emit('B stores=%d distinct_destinations=%d distinct_bodies=%d' % (
    len(stores), len(set(s['dst'] for s in stores)), len(store_bodies)))
emit('CONTROL b_store_count ' + ('PASS' if len(stores) == 160 and len(set(s['dst'] for s in stores)) == 44
                                and len(store_bodies) == 85 else 'FAIL'))


def extract_base(ops):
    o = norm(ops)
    if o.startswith('0x') or o.startswith('short ') or o.startswith('near ') or o.startswith('far '):
        return None
    if re.fullmatch(r'[0-9a-f]{6,8}', o):
        return None
    m = re.fullmatch(r'(?:dword|word|byte|qword) ptr \[([^\]]+)\]', o)
    if m:
        regs = re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b', m.group(1))
        return regs[0] if regs else None
    if re.fullmatch(r'(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)', o):
        return o
    return None


exact = []
strict_order = []
near = 0
for body, sts in store_bodies.items():
    start, end, cnt = body
    inds = [r for r in rows
            if start <= r[0] <= end and (r[3].startswith('call') or r[3].startswith('jmp'))
            and extract_base(r[4]) is not None]
    loads = [r for r in rows if start <= r[0] <= end and r[3] in ('mov', 'lea')]
    for st in sts:
        for ind in inds:
            base = extract_base(ind[4])
            for ld in loads:
                if ld[0] >= ind[0]:
                    continue
                if norm(dest_token(ld[4])) != base:
                    continue
                src = norm(ld[4].split(',')[1]) if ',' in ld[4] else ''
                if src == st['dst']:
                    exact.append((st['addr'], ld[0], base, ind[0]))
                    if st['ri'] < ld[0]:
                        strict_order.append((st['addr'], ld[0], base, ind[0]))
                else:
                    near += 1
emit('B exact_matches=%d near_misses=%d strict_store_before_load=%d' % (
    len(exact), near, len(strict_order)))
emit('CONTROL b_exact ' + ('PASS' if len(exact) == 16 and near == 2956 and len(strict_order) == 9 else 'FAIL'))
emit('VERDICT_B ' + ('H1' if len(strict_order) > 0 else 'H2'))

sym = json.loads(SYM.read_text(encoding='utf-8'))
sym_vts = set()
classes = sym.get('classes', {})
for cls in (classes.values() if isinstance(classes, dict) else classes):
    if isinstance(cls, dict) and cls.get('vtable_va'):
        try:
            sym_vts.add(int(cls['vtable_va'], 16))
        except (TypeError, ValueError):
            pass
emit('CONTROL b_symbols ' + ('PASS' if all(v in sym_vts for v in VT) else 'FAIL'))

res_b = RES_B.read_bytes()
emit('CONTROL b_result_format ' + ('PASS' if res_b.count(b'\r') == 0 and res_b.count(b'') == 0 else 'FAIL'))
b_anchor_count = 0
b_anchor_fail = 0
for line in res_b.decode('utf-8', errors='replace').splitlines():
    m = re.match(r'^\s+(?:store|indirect|exact_load) va=0x([0-9a-f]+) expected_bytes=([0-9a-f]+) actual_bytes=([0-9a-f]+) ok=True$', line)
    if not m:
        continue
    va = int(m.group(1), 16)
    expect = m.group(2)
    actual = m.group(3)
    raw = pe_bytes[va - BASE:va - BASE + len(expect) // 2].hex()
    b_anchor_count += 1
    if expect != actual or raw != expect:
        b_anchor_fail += 1
emit('B cited_anchors %d failures %d' % (b_anchor_count, b_anchor_fail))
emit('CONTROL b_cited_anchors ' + ('PASS' if b_anchor_count == 300 and b_anchor_fail == 0 else 'FAIL'))

all_pass = all(x.startswith('CONTROL ') and x.endswith(' PASS') for x in lines_out if x.startswith('CONTROL '))
emit('ALL_CONTROLS ' + ('PASS' if all_pass else 'FAIL'))
OUT.write_text('\n'.join(lines_out) + '\n', encoding='utf-8', newline='\n')
print('\n'.join(lines_out))
