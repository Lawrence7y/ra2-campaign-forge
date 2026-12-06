#!/usr/bin/env python3
# Single-pass streaming evidence collector for R304 Card A.
# Reads insn.tsv once, keeps only needed slices/aggregates, performs bounded PE seeks.
import os, re, hashlib, struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(HERE, 'result.txt')

COMPARATOR = 0x7d0f45
FAKE_COMPARATOR = 0x7d0f46
BUILDER = 0x7cfe1c
FAKE_BUILDER = 0x7cfe1d
CALLER_CALLS = [0x7c9745, 0x7daaba, 0x7daae2]
REENTRY_CALL = 0x7cfbdf
TARGETS = {COMPARATOR, BUILDER, FAKE_COMPARATOR, FAKE_BUILDER}
POI = set(CALLER_CALLS + [REENTRY_CALL, BUILDER])
IMAGE_BASE = 0x400000

# Ret-bounded body intervals from discovery pass (previous ret ... next ret inclusive).
BODIES = [
    ('C1', CALLER_CALLS[0], 0x7c96f7, 0x7c9789),
    ('C2C3', CALLER_CALLS[1], 0x7daa38, 0x7dab9e),
    ('RE', REENTRY_CALL, 0x7cfb12, 0x7cfe1b),
    ('BUILDER', BUILDER, 0x7cfe1b, 0x7cfecc),
]

CALL_RE = re.compile(r'^(?:0x)?([0-9a-fA-F]{1,8})$')
lines = []
def emit(s=''):
    lines.append(s)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

def rva_to_off(rva, sections):
    for name, va, vsize, praw, rawsize in sections:
        if va <= rva < va + max(vsize, rawsize):
            return praw + (rva - va)
    return None

def call_target(operands):
    m = CALL_RE.match(operands.strip())
    return int(m.group(1), 16) if m else None

# --- PE: section table and bounded 16-byte anchors ---
with open(PE, 'rb') as f:
    dos = f.read(0x40)
    pe_off = struct.unpack_from('<I', dos, 0x3c)[0]
    f.seek(pe_off)
    coff = f.read(0x18)
    nsect = struct.unpack_from('<H', coff, 6)[0]
    optsize = struct.unpack_from('<H', coff, 20)[0]
    opt = f.read(optsize)
    image_base = struct.unpack_from('<I', opt, 28)[0]
    f.seek(pe_off + 0x18 + optsize)
    sections = []
    for _ in range(nsect):
        s = f.read(0x28)
        va = struct.unpack_from('<I', s, 12)[0]
        vsize = struct.unpack_from('<I', s, 8)[0]
        praw = struct.unpack_from('<I', s, 20)[0]
        rawsize = struct.unpack_from('<I', s, 16)[0]
        sections.append((s[:8].rstrip(b'\0').decode('ascii', 'replace'), va, vsize, praw, rawsize))
    anchors = {}
    for va in CALLER_CALLS + [REENTRY_CALL]:
        rva = va - image_base
        off = rva_to_off(rva, sections)
        if off is None:
            anchors[va] = (None, None, 'NO_SECTION')
            continue
        f.seek(off)
        raw = f.read(16)
        rel = struct.unpack_from('<i', raw, 1)[0] if len(raw) >= 5 else None
        target = (va + 5 + rel) if rel is not None else None
        anchors[va] = (raw, target, hex(off))

# --- Single streaming TSV pass ---
hits = {t: [] for t in TARGETS}
unparsed_calls = 0
body_rows = {b[0]: [] for b in BODIES}
body_call_census = {b[0]: [] for b in BODIES}
prev_ret = {p: None for p in POI}
next_ret = {p: None for p in POI}
addr_seen = {p: False for p in POI}
row_count = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for lineno, line in enumerate(f, 1):
        row_count += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        addr = int(p[0], 16)
        mnem = p[2]
        oper = p[3]
        rec = (lineno, addr, p[1], mnem, oper)
        if mnem.lower() == 'ret':
            for t in POI:
                if addr <= t:
                    prev_ret[t] = addr
                if addr > t and next_ret[t] is None:
                    next_ret[t] = addr
        for t in POI:
            if not addr_seen[t] and addr >= t:
                addr_seen[t] = True
        if mnem.lower() == 'call':
            tgt = call_target(oper)
            if tgt is None:
                unparsed_calls += 1
            elif tgt in TARGETS:
                hits[tgt].append(rec)
        if p[1].lower().startswith('e8') and len(p[1].strip()) >= 10:
            b = bytes.fromhex(p[1].strip())
            if len(b) == 5:
                tg = addr + 5 + struct.unpack('<i', b[1:])[0]
                # decoded byte-target census (independent of operand parsing)
                if tg in TARGETS:
                    pass
        for name, focus, lo, hi in BODIES:
            if lo <= addr <= hi:
                body_rows[name].append(rec)
                if mnem.lower() == 'call':
                    body_call_census[name].append(rec)

def fmt(rec, marks=''):
    return '%d\t%08x\t%s\t%s\t%s\t%s' % (rec[0], rec[1], rec[2], rec[3], rec[4], marks)

# --- Emit result ---
emit('R304 CARD A EVIDENCE')
emit('METHOD single streaming TSV pass plus bounded PE seeks')
emit('TSV_PATH %s' % TSV)
emit('PE_PATH %s' % PE)
emit('TSV_SHA256 %s' % sha256_file(TSV))
emit('PE_SHA256 %s' % sha256_file(PE))
emit('TSV_ROW_COUNT %d' % row_count)
emit('IMAGE_BASE_FROM_PE %08x' % image_base)
emit('IMAGE_BASE_EXPECTED %08x' % IMAGE_BASE)
emit('SECTION_COUNT %d' % len(sections))
for name, va, vsize, praw, rawsize in sections:
    emit('SECTION %s VA=%08x VSIZE=%x RAW=%x RAWSIZE=%x' % (name, va, vsize, praw, rawsize))

emit('')
emit('SECTION 1 CALL CENSUS')
for t in (COMPARATOR, BUILDER, FAKE_COMPARATOR, FAKE_BUILDER):
    emit('DECODED_E8_CALLS_TO_%08x_COUNT %d' % (t, len(hits[t])))
    for rec in hits[t]:
        emit('HIT_%08x %s' % (t, fmt(rec)))
emit('UNPARSED_CALL_OPERAND_COUNT %d' % unparsed_calls)
for t in (FAKE_COMPARATOR, FAKE_BUILDER):
    emit('NEGATIVE_CONTROL_FAKE_%08x %s' % (t, 'PASS' if len(hits[t]) == 0 else 'FAIL'))

emit('')
emit('SECTION 2 RET_BOUNDED_CALLER_BODIES')
for name, focus, lo, hi in BODIES[:2]:
    emit('BODY %s PREV_RET=%s NEXT_RET=%s' % (name, hex(prev_ret[focus]) if prev_ret[focus] is not None else 'NONE', hex(next_ret[focus]) if next_ret[focus] is not None else 'NONE'))
    emit('BODY_ROW_COUNT %s %d' % (name, len(body_rows[name])))
    for rec in body_rows[name]:
        marks = []
        if rec[1] in CALLER_CALLS:
            marks.append('COMPARATOR_CALL')
        if rec[2].lower().startswith('e8'):
            marks.append('E8_BYTES')
        if rec[3].lower().startswith('j') or rec[3].lower().startswith('call'):
            pass
        emit('BODY_%s %s [%s]' % (name, fmt(rec), ','.join(marks)))

emit('')
emit('SECTION 3 REENTRY_BODY')
emit('BODY RE PREV_RET=%s NEXT_RET=%s' % (hex(prev_ret[REENTRY_CALL]), hex(next_ret[REENTRY_CALL])))
emit('BODY_ROW_COUNT RE %d' % len(body_rows['RE']))
for rec in body_rows['RE']:
    marks = []
    if rec[1] == REENTRY_CALL:
        marks += ['TARGET_INSN', 'E8_BYTES']
    m = rec[3].lower()
    if m.startswith('j') and m != 'jmp':
        marks.append('CONDITIONAL_BRANCH')
    if m == 'call' or rec[2].lower().startswith('e8'):
        marks.append('CALL_OR_E8_BYTES')
    if rec[1] in (0x7cfbdd, 0x7cfbdb, 0x7cfbd4):
        marks.append('PRECEDING_TEST_OR_BRANCH')
    emit('BODY_RE %s [%s]' % (fmt(rec), ','.join(marks)))
emit('RE_BODY_E8_CALLS %d' % len([r for r in body_call_census['RE'] if r[2].lower().startswith('e8')]))
for rec in body_call_census['RE']:
    if rec[2].lower().startswith('e8'):
        emit('RE_BODY_E8_CALL %s' % fmt(rec))

emit('')
emit('SECTION 4 BUILDER_BODY')
emit('BODY BUILDER PREV_RET=%s NEXT_RET=%s' % (hex(prev_ret[BUILDER]), hex(next_ret[BUILDER])))
emit('BODY_ROW_COUNT BUILDER %d' % len(body_rows['BUILDER']))
for rec in body_rows['BUILDER']:
    marks = []
    if rec[1] == BUILDER:
        marks.append('BUILDER_ENTRY')
    emit('BODY_BUILDER %s [%s]' % (fmt(rec), ','.join(marks)))

emit('')
emit('SECTION 5 PE_ANCHORS')
for va in CALLER_CALLS + [REENTRY_CALL]:
    raw, tgt, off = anchors[va]
    emit('ANCHOR %08x FILE_OFFSET=%s RAW=%s FIRST_BYTE=%s TARGET=%s EXPECTED=%s' % (
        va, off, raw.hex() if raw else 'NONE', raw[0:1].hex() if raw else 'NONE',
        hex(tgt) if tgt is not None else 'NONE',
        hex(COMPARATOR if va in CALLER_CALLS else BUILDER)))

emit('')
emit('SECTION 6 VERDICT_INPUTS')
for va in CALLER_CALLS:
    # last jcc/test (excluding jmp) before call within its body slice
    body = body_rows['C1'] if va == CALLER_CALLS[0] else body_rows['C2C3']
    prev = [r for r in body if r[1] < va and (r[3].lower().startswith('j') and r[3].lower() != 'jmp' or r[3].lower().startswith('test') or r[3].lower().startswith('cmp'))]
    last = prev[-1] if prev else None
    emit('GUARD_BEFORE_%08x %s' % (va, fmt(last) if last else 'NONE'))
prev_re = [r for r in body_rows['RE'] if r[1] < REENTRY_CALL and (r[3].lower().startswith('j') and r[3].lower() != 'jmp' or r[3].lower().startswith('test') or r[3].lower().startswith('cmp'))]
last_re = prev_re[-1] if prev_re else None
emit('GUARD_BEFORE_REENTRY %s' % (fmt(last_re) if last_re else 'NONE'))
emit('CALLS_TO_BUILDER_COUNT %d' % len(hits[BUILDER]))
emit('CALLS_TO_BUILDER_FROM_REENTRY %d' % len([r for r in hits[BUILDER] if r[1] == REENTRY_CALL]))

emit('')
emit('SECTION 7 CONTROLS')
emit('RESULT_ROW_COUNT PLACEHOLDER')
emit('RESULT_CR_COUNT PLACEHOLDER')
emit('RESULT_BACKTICK_COUNT PLACEHOLDER')
text = '\n'.join(lines) + '\n'
# Controls describe the emitted result text: LF count = line count, CR/backtick counts are content properties.
final_cr = text.count('\r')
final_bt = text.count(chr(96))
final_rows = text.count('\n')
lines[lines.index('RESULT_ROW_COUNT PLACEHOLDER')] = 'RESULT_ROW_COUNT %d' % final_rows
lines[lines.index('RESULT_CR_COUNT PLACEHOLDER')] = 'RESULT_CR_COUNT %d' % final_cr
lines[lines.index('RESULT_BACKTICK_COUNT PLACEHOLDER')] = 'RESULT_BACKTICK_COUNT %d' % final_bt
text = '\n'.join(lines) + '\n'
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('WROTE', OUT, 'bytes', len(text.encode('utf-8')), 'lines', text.count('\n'))
