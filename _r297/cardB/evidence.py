#!/usr/bin/env python3
"""R297 Card B: independent static ebx-preservation check (one streaming pass)."""
import hashlib
import os
import re
import sys

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
OUTDIR = BASE + '/_r297/cardB'
RESULT = OUTDIR + '/result.txt'
IMAGE_BASE = 0x400000
TEXT_RVA = 0x1000
TEXT_FILE_OFF = 0x1000
EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_TSV_ROWS = 1392706
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
S3_START = 0x7d3394
S3_END = 0x7d33e9

lines = []
def emit(s=''):
    lines.append(str(s))

def sha_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def parse_target(op):
    op = op.strip()
    mm = re.match(r'^0[xX]([0-9a-fA-F]+)$', op)
    if mm:
        return int(mm.group(1), 16)
    try:
        return int(op, 16)
    except ValueError:
        return None

def is_ebx_write(mnemonic, operands):
    """Write to the EBX register itself; memory writes through [ebx] do not count."""
    m = mnemonic.lower()
    o = operands.lower().strip()
    if m == 'push':
        return False
    if m == 'pop':
        return bool(re.search(r'\bebx\b', o))
    if m == 'xchg':
        return bool(re.search(r'\bebx\b', o))
    if m in ('cmp', 'test'):
        return False
    first = re.split(r'\s*,\s*', o, maxsplit=1)[0].strip()
    # Destination operand must be exactly EBX, not memory through [ebx].
    if first == 'ebx':
        return True
    if m in ('inc', 'dec', 'neg', 'not') and o == 'ebx':
        return True
    return False

def is_ebx_save(m, o):
    if m in ('push', 'pushf', 'pushfd', 'pushad'):
        return m == 'push' and bool(re.search(r'\bebx\b', o.lower()))
    if m in ('mov', 'xchg'):
        parts = [x.strip().lower() for x in o.split(',')]
        if len(parts) == 2 and re.search(r'\bebx\b', parts[1]):
            return True
        if m == 'xchg' and len(parts) == 2 and re.search(r'\bebx\b', parts[0]):
            return True
    return False

def is_ebx_restore(m, o):
    if m in ('pop', 'popf', 'popfd', 'popad'):
        return m == 'pop' and bool(re.search(r'\bebx\b', o.lower()))
    if m in ('mov', 'xchg', 'lea'):
        parts = [x.strip().lower() for x in o.split(',')]
        if len(parts) == 2 and re.search(r'\bebx\b', parts[0]) and not re.search(r'\bebx\b', parts[1]):
            return True
        if m == 'xchg' and len(parts) == 2 and re.search(r'\bebx\b', parts[1]) and not re.search(r'\bebx\b', parts[0]):
            return True
    return False

def is_ret(m):
    return m.lower() in ('ret', 'retn', 'retf', 'iret', 'iretd', 'sysret')

def is_call(m):
    return m.lower() in ('call', 'callf')

# One streaming pass over the corpus: retain only needed address-index rows.
rows = []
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
        rows.append((a, p[1], p[2], p[3]))
emit('=== STREAMING PASS ===')
emit('tsv_rows_read=%d' % row_count)
emit('tsv_rows_parsed=%d' % len(rows))

by_addr = {}
for i, r in enumerate(rows):
    by_addr.setdefault(r[0], i)

# Choose the shortest backward-branch loop whose body writes EBX and has no ret.
POS_START = None
POS_END = None
POS_INFO = 'NOT_FOUND'
for i, (a, b, m, o) in enumerate(rows):
    if not m.startswith('jmp'):
        continue
    t = parse_target(o)
    if t is None or t >= a:
        continue
    j = by_addr.get(t)
    if j is None or not (5 <= i - j <= 120):
        continue
    body = rows[j:i + 1]
    if any(x[2].startswith('ret') for x in body):
        continue
    ws = [x for x in body if is_ebx_write(x[2], x[3]) and not x[2].startswith('pop')]
    if ws:
        POS_START, POS_END = t, a
        POS_INFO = 'start=%s end=%s length=%d writes=%d write_instr=%s' % (hex(t), hex(a), len(body), len(ws), hex(ws[0][0]))
        break

def indexed_range(start, end):
    i = by_addr.get(start)
    j = by_addr.get(end)
    if i is None or j is None or j < i:
        emit('range_error start=%s end=%s i=%s j=%s' % (hex(start), hex(end), i, j))
        return []
    return rows[i:j + 1]

def enumerate_loop(start, end, label):
    body = indexed_range(start, end)
    emit('--- %s range %s..%s instruction_count=%d ---' % (label, hex(start), hex(end), len(body)))
    for a, b, m, o in body:
        emit('%08x\t%s\t%s\t%s' % (a, b, m, o))
    writes = [(a, m, o) for a, b, m, o in body if is_ebx_write(m, o)]
    calls = [(a, b, m, o, parse_target(o) if is_call(m) else None) for a, b, m, o in body if is_call(m)]
    emit('%s ebx_write_count=%d' % (label, len(writes)))
    for a, m, o in writes:
        emit('%s ebx_write %08x %s %s' % (label, a, m, o))
    emit('%s call_count=%d' % (label, len(calls)))
    for a, b, m, o, t in calls:
        emit('%s call %08x %s %s direct_target=%s' % (label, a, b, o, hex(t) if t is not None else 'INDIRECT'))
    return body, writes, calls

s3_body, s3_writes, s3_calls = enumerate_loop(S3_START, S3_END, 'S3')

# Callee analysis from corpus: up to 256 instructions from each direct call target.
emit('=== DIRECT CALLEE ANALYSIS ===')
direct_calls = []
for a, b, m, o, t in s3_calls:
    if t is not None:
        direct_calls.append((a, t))
        i = by_addr.get(t)
        callee = rows[i:i + 256] if i is not None else []
        emit('--- callee_of_call_%08x target=%s indexed=%d emitted=%d ---' % (a, hex(t), i is not None, len(callee)))
        for ca, cb, cm, co in callee:
            emit('%08x\t%s\t%s\t%s' % (ca, cb, cm, co))
        segments = []
        cur = []
        for row in callee:
            cur.append(row)
            if is_ret(row[2]):
                segments.append(cur)
                cur = []
        if cur:
            segments.append(cur)
        emit('callee_%s segments=%d' % (hex(t), len(segments)))
        for segno, seg in enumerate(segments):
            entry = seg[0][0]
            save_before = None
            writes = []
            ret_restores = []
            for idx, (ca, cb, cm, co) in enumerate(seg):
                if save_before is None and is_ebx_save(cm, co):
                    save_before = (ca, cm, co)
                if is_ebx_write(cm, co):
                    writes.append((ca, cm, co, save_before))
                if is_ebx_restore(cm, co):
                    ret_restores.append((ca, True, 'restore'))
                if is_ret(cm):
                    win = seg[max(0, idx - 4):idx + 1]
                    restored = any(is_ebx_restore(x[2], x[3]) for x in win)
                    ret_restores.append((ca, restored, 'ret'))
            emit('callee_%s segment=%d entry=%08x instructions=%d ebx_write_count=%d first_save_before_write=%s' % (hex(t), segno, entry, len(seg), len(writes), save_before[0] if save_before else 'NONE'))
            for ca, cm, co, sv in writes:
                emit('callee_%s seg=%d ebx_write %08x %s %s save_before=%s' % (hex(t), segno, ca, cm, co, hex(sv[0]) if sv else 'NONE'))
            last_restore = None
            for ca, restored, kind in ret_restores:
                if kind == 'restore':
                    last_restore = ca
                else:
                    emit('callee_%s seg=%d ret %08x restore_in_last_5=%s last_restore_before_ret=%s' % (hex(t), segno, ca, restored, hex(last_restore) if last_restore else 'NONE'))
    else:
        emit('--- indirect_call_%08x %s ---' % (a, o))
        emit('INDIRECT_UNRESOLVED static resolution requires Card A slot-write analysis; this card bounds direct-call portion only')

emit('=== POSITIVE CONTROL ===')
emit('POS selection=%s' % POS_INFO)
if POS_START is None:
    emit('POS detected_nonzero=NO missing_evidence=no_ret_loop_with_ebx_register_write_found')
else:
    pos_body, pos_writes, pos_calls = enumerate_loop(POS_START, POS_END, 'POS')
    emit('POS detected_nonzero=%s' % ('YES' if pos_writes else 'NO'))

# PE 16-byte anchors plus one extra byte at each direct call target.
emit('=== PE ANCHORS ===')
pe_sha = sha_file(PE)
pe_size = os.path.getsize(PE)
emit('pe_sha256=%s' % pe_sha)
emit('pe_size=%d' % pe_size)
for a, t in direct_calls:
    off = t - IMAGE_BASE + (TEXT_FILE_OFF - TEXT_RVA)
    with open(PE, 'rb') as f:
        f.seek(off)
        b17 = f.read(17)
    emit('anchor_call_%08x_target_%08x_file_off=%08x bytes16=%s extra1=%s' % (a, t, off, b17[:16].hex(), b17[16:].hex()))

emit('=== CONTROLS ===')
tsv_sha = sha_file(TSV)
emit('tsv_sha256=%s expected=%s match=%s' % (tsv_sha, EXPECT_TSV_SHA, tsv_sha == EXPECT_TSV_SHA))
emit('tsv_rows=%d expected=%d match=%s' % (row_count, EXPECT_TSV_ROWS, row_count == EXPECT_TSV_ROWS))
emit('pe_sha256=%s expected=%s match=%s' % (pe_sha, EXPECT_PE_SHA, pe_sha == EXPECT_PE_SHA))
emit('s3_instruction_count=%d expected=30 match=%s' % (len(s3_body), len(s3_body) == 30))
emit('s3_ebx_write_count=%d expected=0 match=%s' % (len(s3_writes), len(s3_writes) == 0))
emit('positive_control_ebx_write_count=%d expected_nonzero=%s' % (len(pos_writes), bool(pos_writes)))
seen_windows = {}
for a, t in direct_calls:
    off = t - IMAGE_BASE + (TEXT_FILE_OFF - TEXT_RVA)
    with open(PE, 'rb') as f:
        f.seek(off)
        w = f.read(16)
    emit('negative_control_target_%08x_window16=%s duplicate=%s' % (t, w.hex(), w in seen_windows))
    seen_windows[w] = t
emit('sha256_of_all_emitted_lines_placeholder')

payload = '\n'.join(lines[:lines.index('sha256_of_all_emitted_lines_placeholder')]) + '\n'
final_hash = hashlib.sha256(payload.encode('utf-8')).hexdigest()
lines[lines.index('sha256_of_all_emitted_lines_placeholder')] = 'sha256_of_all_emitted_lines=%s' % final_hash
text = '\n'.join(lines) + '\n'
if '\r' in text or chr(96) in text:
    sys.stderr.write('ERROR: CR or backtick in output\n')
    sys.exit(2)
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print(text)
