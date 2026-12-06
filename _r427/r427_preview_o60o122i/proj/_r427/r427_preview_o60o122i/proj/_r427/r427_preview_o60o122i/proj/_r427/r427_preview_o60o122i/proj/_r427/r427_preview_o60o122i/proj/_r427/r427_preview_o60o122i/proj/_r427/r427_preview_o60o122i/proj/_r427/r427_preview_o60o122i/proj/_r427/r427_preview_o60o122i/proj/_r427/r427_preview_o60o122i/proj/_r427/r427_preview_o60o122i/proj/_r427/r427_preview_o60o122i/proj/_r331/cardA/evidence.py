#!/usr/bin/env python3
# R331-A: single-pass TSV stream + bounded PE reads -> result.txt
# No runtime claims. No backticks and no CR in output.

from pathlib import Path
import hashlib
import re
import struct
import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
OUTDIR = ROOT / '_r331' / 'cardA'
RESULT = OUTDIR / 'result.txt'

EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000

TARGETS = (0x7D140B, 0x7C9430)
HELPERS = (0x7D3374, 0x7C9442, 0x7C946E, 0x7D13F8, 0x7CD917, 0x7D06E8)
ENTRIES = TARGETS + HELPERS

POSITIVE = (
    0x7D13FC, 0x7D1403, 0x7D33C9, 0x7C94B3,
    0x7D4881, 0x4086CF, 0x7D146D, 0x7C943A,
)
NEGATIVE = (0x12345678, 0x77AA77, 0x7C9431, 0x7D140E, 0xDEADBEEF)
ANCHORS = (
    0x7C9430, 0x7C9436, 0x7C943A, 0x7C9441,
    0x7D140B, 0x7D141B, 0x7D1421, 0x7D146D, 0x7D1471,
)

REG = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'


def hx(v):
    return '0x%x' % v


def fmt(row):
    return '%s\t%s\t%s\t%s' % (hx(row[0]), row[1], row[2], row[3])


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# ONE streaming pass over the TSV: raw bytes feed the hash, decoded text feeds
# every other collector. Nothing is re-read from the TSV after this pass.
# ---------------------------------------------------------------------------
rows_total = 0
tsv_hash = hashlib.sha256()
exact = {a: [] for a in ENTRIES}
bodies = {a: [] for a in ENTRIES}
prev_ret = {a: None for a in ENTRIES}
following_ret = {a: None for a in ENTRIES}
active = {a: False for a in ENTRIES}
callsites = {a: [] for a in TARGETS}
direct_call_count = {a: 0 for a in TARGETS}
posrows = {a: [] for a in POSITIVE}
negrows = {a: [] for a in NEGATIVE}
prevrow = None
last_ret_row = None
sorted_ok = True
last_addr = -1

with open(TSV, 'rb') as f:
    for raw in f:
        tsv_hash.update(raw)
        line = raw.decode('utf-8').rstrip('\r\n')
        if not line:
            continue
        p = line.split('\t')
        if len(p) < 4:
            continue
        addr = int(p[0], 16)
        row = (addr, p[1], p[2], p[3])
        rows_total += 1
        if addr < last_addr:
            sorted_ok = False
        last_addr = addr
        m = row[2].lower()
        ops = row[3].strip()
        is_ret = m.startswith('ret')

        if addr in exact:
            exact[addr].append(row)
        if addr in posrows:
            posrows[addr].append(row)
        if addr in negrows:
            negrows[addr].append(row)

        for t in ENTRIES:
            if is_ret and addr < t:
                prev_ret[t] = row

        # A strict ret-bounded owner starts at an exact row immediately after
        # a preceding ret and ends just before the next ret.
        for t in ENTRIES:
            if addr == t and last_ret_row is not None and last_ret_row[0] < addr:
                active[t] = True
            if active[t]:
                if is_ret:
                    following_ret[t] = row
                    active[t] = False
                else:
                    bodies[t].append(row)

        if prevrow is not None and prevrow[2].lower() == 'call':
            pop = prevrow[3].strip().lower()
            for t in TARGETS:
                if pop == '0x%x' % t:
                    direct_call_count[t] += 1
                    callsites[t].append((prevrow, row))

        prevrow = row
        if is_ret:
            last_ret_row = row

corpus_sha = tsv_hash.hexdigest()

# ---------------------------------------------------------------------------
# Bounded PE reads: one header load plus one 4-byte read per anchor.
# ---------------------------------------------------------------------------
pe_sha = sha256_file(PE)
pe = pefile.PE(str(PE), fast_load=True)
anchor_data = []
with open(PE, 'rb') as pf:
    for va in ANCHORS:
        rva = va - IMAGE_BASE
        off = pe.get_offset_from_rva(rva)
        pf.seek(off)
        raw = pf.read(4)
        anchor_data.append((va, rva, off, raw.hex(), struct.unpack('<I', raw)[0]))

# ---------------------------------------------------------------------------
# Derived classification helpers (run only on tiny collected bodies).
# ---------------------------------------------------------------------------
def classify_writes(body):
    stack, regind, absolute, field, vptr = [], [], [], [], []
    for r in body:
        m, ops = r[2].lower(), r[3].strip()
        if ',' not in ops:
            continue
        dst, src = (x.strip() for x in ops.split(',', 1))
        if 'ptr [' not in dst:
            continue
        is_write = (m.startswith('mov') or m.startswith('or') or m.startswith('and')
                    or m.startswith('add') or m.startswith('sub') or m.startswith('xor'))
        if not is_write:
            continue
        item = (r, dst, src)
        inner = dst[dst.index('[') + 1:dst.rindex(']')].strip()
        disp = r'(?:0x[0-9a-fA-F]+|[0-9]+)'
        if re.fullmatch(r'0x[0-9a-fA-F]+', inner):
            absolute.append(item)
        elif re.fullmatch(r'(?:esp|ebp)\s*(?:\+|-).*', inner):
            stack.append(item)
        elif re.fullmatch(REG + r'\s*\+\s*' + disp, inner):
            field.append(item)
            if m == 'mov' and re.fullmatch(r'0x[0-9a-fA-F]{1,8}', src):
                vptr.append(item)
        else:
            regind.append(item)
    return stack, regind, absolute, field, vptr


def classify_calls(body):
    direct, indirect = [], []
    for r in body:
        m, ops = r[2].lower(), r[3].strip()
        if m != 'call':
            continue
        if re.fullmatch(r'0x[0-9a-fA-F]+', ops):
            direct.append((r, int(ops, 16)))
        else:
            indirect.append((r, ops))
    return direct, indirect


def follow_kind(row):
    if row is None:
        return 'none'
    m, ops = row[2].lower(), row[3].strip()
    mm = re.fullmatch(REG + r',\s*eax', ops)
    if m == 'mov' and mm:
        return 'mov_eax_to_' + mm.group(0).split(',')[0].strip()
    if m == 'test' and ops.replace(' ', '') == 'eax,eax':
        return 'test_eax'
    return 'other'


# ---------------------------------------------------------------------------
# Emit once.
# ---------------------------------------------------------------------------
L = []
add = L.append

add('R331-A STATIC EVIDENCE')
add('requested_turns 80')
add('method single streaming TSV pass; bounded PE reads; no runtime execution')
add('corpus_path ' + str(TSV))
add('corpus_sha256 ' + corpus_sha)
add('corpus_sha256_expected ' + EXPECT_TSV_SHA)
add('corpus_sha256_match ' + str(corpus_sha == EXPECT_TSV_SHA))
add('corpus_rows ' + str(rows_total))
add('corpus_rows_expected 1392706')
add('corpus_addr_monotonic ' + str(sorted_ok))
add('pe_path ' + str(PE))
add('pe_sha256 ' + pe_sha)
add('pe_sha256_expected ' + EXPECT_PE_SHA)
add('pe_sha256_match ' + str(pe_sha == EXPECT_PE_SHA))
add('image_base ' + hx(IMAGE_BASE))

add('')
add('CONTROLS')
add('positive_controls')
for a in POSITIVE:
    rs = posrows[a]
    add('control %s rows %d' % (hx(a), len(rs)))
    for r in rs[:4]:
        add('  ' + fmt(r))
    if len(rs) > 4:
        add('  truncated_at 4 of %d' % len(rs))
add('negative_controls_fake_addresses')
for a in NEGATIVE:
    add('fake %s rows %d' % (hx(a), len(negrows[a])))

add('')
add('EXACT_TARGET_ROWS')
for t in TARGETS:
    add('target %s exact_rows %d' % (hx(t), len(exact[t])))
    for r in exact[t]:
        add('  ' + fmt(r))

add('')
add('A1 RET_BOUNDED_OWNER')
for t in TARGETS:
    body = bodies[t]
    add('callee %s' % hx(t))
    add('  preceding_ret ' + (fmt(prev_ret[t]) if prev_ret[t] else 'NONE'))
    add('  following_ret ' + (fmt(following_ret[t]) if following_ret[t] else 'NONE'))
    add('  first_row_after_preceding_ret ' + (fmt(body[0]) if body else 'NONE'))
    add('  last_row_before_following_ret ' + (fmt(body[-1]) if body else 'NONE'))
    add('  body_row_count %d' % len(body))

add('')
add('A2 DECODED_BODY')
for t in TARGETS:
    body = bodies[t]
    add('callee %s body_rows %d' % (hx(t), len(body)))
    if len(body) <= 120:
        add('  full_body yes')
    else:
        add('  full_body no TRUNCATED honest_statement first_120_rows_only')
    for i, r in enumerate(body[:120]):
        add('  %03d %s' % (i, fmt(r)))
    if len(body) > 120:
        add('  TRUNCATION_STATEMENT body has %d rows; only first 120 shown' % len(body))

add('')
add('A3 MEMORY_WRITES')
for t in TARGETS:
    stack, regind, absolute, field, vptr = classify_writes(bodies[t])
    add('callee %s' % hx(t))
    add('  stack_writes count %d' % len(stack))
    for r, dst, src in stack:
        add('    ' + fmt(r) + '  dst=' + dst + ' src=' + src)
    add('  register_indirect_writes count %d' % len(regind))
    for r, dst, src in regind:
        add('    ' + fmt(r) + '  dst=' + dst + ' src=' + src)
    add('  absolute_global_writes count %d' % len(absolute))
    for r, dst, src in absolute:
        add('    ' + fmt(r) + '  dst=' + dst + ' src=' + src)
    add('  immediate_displacement_field_writes count %d' % len(field))
    for r, dst, src in field:
        add('    ' + fmt(r) + '  dst=' + dst + ' src=' + src)
    add('  vptr_like_mov_imm32_to_reg_disp count %d' % len(vptr))
    for r, dst, src in vptr:
        add('    ' + fmt(r) + '  dst=' + dst + ' src=' + src)

add('')
add('A4 CALLS_IN_BODY')
for t in TARGETS:
    direct, indirect = classify_calls(bodies[t])
    add('callee %s' % hx(t))
    add('  direct_calls count %d' % len(direct))
    for r, tgt in direct:
        add('    ' + fmt(r) + '  target=' + hx(tgt))
    add('  indirect_calls count %d' % len(indirect))
    for r, ptr in indirect:
        add('    ' + fmt(r) + '  pointer=' + ptr)

add('')
add('A4B ALLOCATION_FAMILY_EVIDENCE_BY_CALLEE_BODY')
add('identification rule decoded body evidence only: size alignment (add 0xf; and 0xfffffff0)')
add('plus a three-argument indirect call through [0x7e1278] with handle [0xb78b9c],')
add('or a small-size path through 0x7cd9f5 / 0x7cfb13 / 0x7cda56. No name guessing.')
for h in HELPERS:
    body = bodies[h]
    direct, indirect = classify_calls(body)
    hits = [r for r in body if r[2].lower() in ('add', 'and') and '0xfffffff0' in r[3]]
    add('helper %s body_rows %d preceding_ret %s following_ret %s' %
        (hx(h), len(body), fmt(prev_ret[h]) if prev_ret[h] else 'NONE',
         fmt(following_ret[h]) if following_ret[h] else 'NONE'))
    for r in hits:
        add('  alignment_row ' + fmt(r))
    for r in body:
        if '0x7e1278' in r[3]:
            add('  allocator_indirect_row ' + fmt(r))
    for r in body:
        if r[2].lower() == 'call' and r[3].strip().lower() in ('0x7cd9f5', '0x7cfb13', '0x7cda56'):
            add('  small_path_row ' + fmt(r))
    for r in body:
        if r[2].lower() == 'mov' and re.search(r'ptr \[\w+ \+ 0x[0-9a-f]+\]', r[3]) and re.search(r', 0x[0-9a-f]+$', r[3]):
            add('  vptr_like_row ' + fmt(r))
    if h == 0x7C9442:
        add('  note preceding_ret 0x7c9441 belongs to 0x7c9430; body starts at 0x7c9442')
        add('  full_callee_body')
        for r in body:
            add('    ' + fmt(r))
    add('  direct_call_count %d indirect_call_count %d' % (len(direct), len(indirect)))
    if h == 0x7D06E8:
        for r in body:
            add('  callback_row ' + fmt(r))

add('')
add('A5 EAX_PRODUCERS_BEFORE_RET')
for t in TARGETS:
    body = bodies[t]
    add('callee %s' % hx(t))
    add('  call_return_rows_eax_by_abi')
    for r in body:
        if r[2].lower() == 'call':
            add('    ' + fmt(r))
    add('  explicit_eax_writes')
    found = False
    for r in body:
        m, ops = r[2].lower(), r[3].strip()
        if (m == 'mov' and ops.startswith('eax,')) or (m == 'xor' and ops == 'eax, eax') or (m == 'lea' and ops.startswith('eax,')):
            found = True
            add('    ' + fmt(r))
    if not found:
        add('    NONE')
    add('  eax_consumers_immediately_after_call')
    for r in body:
        m, ops = r[2].lower(), r[3].strip()
        if m == 'mov' and re.fullmatch(REG + r',\s*eax', ops):
            add('    ' + fmt(r))
        elif m == 'test' and ops.replace(' ', '') == 'eax,eax':
            add('    ' + fmt(r))
    add('  final_return_sequence')
    tail = body[-8:]
    for r in tail:
        add('    ' + fmt(r))
    add('    ' + fmt(following_ret[t]))

add('')
add('A6 WHOLE_CORPUS_CALL_SITES')
for t in TARGETS:
    cs = callsites[t]
    mv = sum(1 for c, n in cs if follow_kind(n).startswith('mov_eax_to_'))
    te = sum(1 for c, n in cs if follow_kind(n) == 'test_eax')
    add('callee %s direct_call_count %d' % (hx(t), len(cs)))
    add('  immediately_mov_eax_to_register %d' % mv)
    add('  immediately_test_eax %d' % te)
    for c, n in cs:
        add('  site %s %s | next %s | follow_kind %s' % (hx(c[0]), fmt(c), fmt(n), follow_kind(n)))

add('')
add('A7 PE_RAW32_ANCHORS')
add('image_base ' + hx(IMAGE_BASE))
for va, rva, off, raw, d0 in anchor_data:
    add('anchor %s rva %s file_offset %s raw32 %s dword0 %s' %
        (hx(va), hx(rva), hx(off), raw, hx(d0)))

add('')
add('A8 VERDICT')
add('callee 0x7d140b')
add('  verdict H2 resource-allocation helper')
add('  distinguishing_rows')
for a in (0x7D140B, 0x7D142B, 0x7D1430, 0x7D1436, 0x7D144A, 0x7D1456, 0x7D145A, 0x7D1460, 0x7D146D):
    for t in TARGETS:
        for r in bodies[t]:
            if r[0] == a:
                add('    ' + fmt(r))
for a in (0x7D13FC, 0x7D1403):
    for r in bodies[0x7D13F8]:
        if r[0] == a:
            add('    callee_0x7d13f8 ' + fmt(r))
for r in bodies[0x7D3374]:
    if r[0] in (0x7D338E, 0x7D3391, 0x7D33C1, 0x7D33C3, 0x7D33C9):
        add('    callee_0x7d3374 ' + fmt(r))
add('  reasoning own body has no mov imm32 to reg+disp; it looks up an existing object')
add('  via [0x7e12b8], allocates via 0x7d3374 only on miss, initializes via 0x7d13f8')
add('  (vptr-like 0x87cb20 at [eax+0x50]), then returns the pointer in eax at 0x7d146d.')
add('  H1 is not claimed for the target itself because the vptr-like store belongs to')
add('  callee 0x7d13f8, not to the strict ret-bounded body of 0x7d140b.')
add('  call site 0x7d4888 loads the same 0x87cb20 constant, corroborating the type.')
add('callee 0x7c9430')
add('  verdict H2 resource-allocation helper')
add('  distinguishing_rows')
for r in bodies[0x7C9430]:
    add('    ' + fmt(r))
for r in bodies[0x7C9442]:
    if r[0] in (0x7C944D, 0x7C9461, 0x7C946B):
        add('    callee_0x7c9442 ' + fmt(r))
for r in bodies[0x7C946E]:
    if r[0] in (0x7C94A4, 0x7C94A7, 0x7C94AD, 0x7C94B3):
        add('    callee_0x7c946e ' + fmt(r))
add('  reasoning thin forwarding wrapper; the decoded callee chain 0x7c9442 -> 0x7c946e')
add('  contains size alignment and the three-argument indirect call [0x7e1278], with a')
add('  retry callback through [0xb782c8] in 0x7d06e8. No vptr-like store exists in the')
add('  chain, so H1 is unsupported; H3 is excluded by the explicit allocation evidence.')
add('')
add('NO_RUNTIME_CLAIM')

text = '\n'.join(L) + '\n'
text = text.replace('\r', '').replace(chr(96), '')
OUTDIR.mkdir(parents=True, exist_ok=True)
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

print('wrote', RESULT, 'chars', len(text), 'lines', len(L))
print('corpus_sha256', corpus_sha, 'rows', rows_total)
print('pe_sha256', pe_sha)
print('body_counts', {hx(t): len(bodies[t]) for t in TARGETS})
print('callsite_counts', {hx(t): len(callsites[t]) for t in TARGETS})
print('negative_rows', {hx(a): len(negrows[a]) for a in NEGATIVE})
