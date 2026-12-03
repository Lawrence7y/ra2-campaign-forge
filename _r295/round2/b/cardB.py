#!/usr/bin/env python3
# R295 round-two card B: four-global container caller semantics + callback consumer.
# Static only. One synchronous run emits all evidence, controls, assertions and conclusion.
import hashlib
import re
import bisect
from pathlib import Path
import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
PE_PATH = ROOT / 'ra2bench/gamemd.exe'
CORPUS = ROOT / '_r281_lead/insn.tsv'
OUT = ROOT / '_r295/round2/b/cardB.txt'

PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CORPUS_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CORPUS_LINES_EXPECT = 1392706

TARGETS = ('0x5d7e50', '0x5d7590')
GLOBALS = ('abfda0', 'abfda4', 'abfdb0', 'abfdb4')
FAKE_GLOBAL = 'abfdfc'
FAKE_VA = '12345678'
CALLBACK = '0x5d5b20'
CALLBACK_TEXT = '005d5b20'
CALLBACK_LE = '205b5d00'

GLOB_MEM_RE = re.compile(r'dword ptr \[0x(' + '|'.join(GLOBALS) + r')\]')
EDGE_BYTES_RE = re.compile(r'(?:e8|e9)[0-9a-f]+', re.I)
SETUP_RE = re.compile(r'\b0x(' + '|'.join(GLOBALS) + r')\b', re.I)

out = []
def emit(s=''):
    out.append(str(s))

# ---------- 1. hashes, corpus size, sections ----------
pe_bytes = PE_PATH.read_bytes()
corpus_bytes = CORPUS.read_bytes()
pe_sha = hashlib.sha256(pe_bytes).hexdigest()
corpus_sha = hashlib.sha256(corpus_bytes).hexdigest()
emit('=== 1 BASELINE ===')
emit('PE_SHA256 ' + pe_sha)
emit('CORPUS_SHA256 ' + corpus_sha)
emit('CORPUS_BYTES ' + str(len(corpus_bytes)))
pe = pefile.PE(str(PE_PATH), fast_load=True)
emit('IMAGE_BASE ' + hex(pe.OPTIONAL_HEADER.ImageBase))
emit('SECTIONS name va vsize rawptr rawsize')
for s in pe.sections:
    emit('  %-9s %08x %08x %08x %08x' % (s.Name.decode('latin1').rstrip('\0'),
         s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

# ---------- pass 1: linear scan, retain only small evidence sets ----------
edges = []           # (line_no, va, hex, mnem, ops, operand)
indirect = []        # (va, mnem, ops, hex)
indirect_fake = []   # fabricated global operand sites
cb_text = []         # VAs: literal 005d5b20 anywhere on line
cb_le = []           # VAs: LE byte form 205b5d00 in hex column
push_cb = []         # (va, hex, ops) push 0x5d5b20
rets = []            # ret VAs
glob_writes = []     # (va, ops) mov dword ptr [global], ...
region = []          # (va, hex, mnem, ops) inside 0x5d7590..0x5d8000
fake_lines = 0
total = 0
with CORPUS.open('r', encoding='utf-8', errors='replace') as fh:
    for ln, raw in enumerate(fh, 1):
        total = ln
        low = raw.lower()
        if FAKE_VA in low:
            fake_lines += 1
        parts = raw.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        va_s, hx, mn, ops = parts[0], parts[1], parts[2], parts[3]
        try:
            va = int(va_s, 16)
        except ValueError:
            continue
        m = mn.lower()
        o = ops.strip().lower()
        if m in ('call', 'jmp') and EDGE_BYTES_RE.fullmatch(hx.strip()):
            if o in TARGETS:
                edges.append((ln, va, hx, mn, ops, o))
        if m in ('call', 'jmp'):
            if GLOB_MEM_RE.search(o):
                indirect.append((va, mn, ops, hx))
            if FAKE_GLOBAL in o:
                indirect_fake.append((va, mn, ops, hx))
        if CALLBACK_TEXT in low:
            cb_text.append(va)
        if CALLBACK_LE in hx.lower():
            cb_le.append(va)
        if m == 'push' and CALLBACK in o:
            push_cb.append((va, hx, ops))
        if m.startswith('ret'):
            rets.append(va)
        if m == 'mov' and GLOB_MEM_RE.search(o):
            glob_writes.append((va, ops))
        if 0x5d7590 <= va < 0x5d8000:
            region.append((va, hx, mn, ops))

emit('CORPUS_LINES ' + str(total))
emit('FAKE_VA_LINES ' + FAKE_VA + ' ' + str(fake_lines))

# ---------- pass 2: bounded windows around each edge ----------
wanted = set()
for e in edges:
    wanted.update(range(e[0] - 16, e[0] + 17))
windows = {}
with CORPUS.open('r', encoding='utf-8', errors='replace') as fh:
    for ln, raw in enumerate(fh, 1):
        if ln in wanted:
            p = raw.rstrip('\n').split('\t')
            if len(p) >= 4:
                windows[ln] = (p[0], p[1], p[2], p[3])

emit()
emit('=== 2 DIRECT E8/E9 EDGES TO PROVEN ENTRIES ===')
by_target = {t: [] for t in TARGETS}
for e in edges:
    by_target[e[5]].append(e)
for t in TARGETS:
    es = by_target[t]
    emit('TARGET %s edge_count %d distinct_callers %d' %
         (t, len(es), len(set(e[1] for e in es))))
    for ln, va, hx, mn, ops, o in es:
        emit('  EDGE line=%d caller=%08x bytes=%s %s %s' % (ln, va, hx, mn, ops))
        for j in range(ln - 16, ln + 17):
            if j in windows:
                v, h, m, op = windows[j]
                mark = ' <<<' if j == ln else ''
                emit('    %8d %s\t%s\t%s\t%s%s' % (j, v, h, m, op, mark))

# ---------- 3. argument setup in the 16 preceding instructions ----------
emit()
emit('=== 3 CALLER ARGUMENT SETUP (16 preceding instructions) ===')
setup_report = []
for t in TARGETS:
    for ln, va, hx, mn, ops, o in by_target[t]:
        hits = []
        cb_hits = []
        for j in range(ln - 16, ln):
            if j not in windows:
                continue
            v, h, m, op = windows[j]
            ml = m.lower()
            if ml in ('push', 'mov') and SETUP_RE.search(op) and 'dword ptr' not in op.lower():
                hits.append(v)
            if ml == 'push' and CALLBACK in op.lower():
                cb_hits.append(v)
        setup_report.append((va, t, hits, cb_hits))
        emit('  caller=%08x target=%s global_setup=%s callback_push=%s' %
             (va, t, ','.join('0x' + x for x in hits) if hits else 'NONE',
              ','.join('0x' + x for x in cb_hits) if cb_hits else 'NONE'))

# ---------- 4. indirect consumption + callback literal counts ----------
emit()
emit('=== 4 INDIRECT CONSUMPTION AND CALLBACK LITERAL ===')
emit('INDIRECT_SITES_COUNT %d' % len(indirect))
for va, mn, ops, hx in indirect:
    emit('  INDIRECT %08x bytes=%s %s %s' % (va, hx, mn, ops))
emit('FAKE_GLOBAL_INDIRECT_COUNT %s %d' % (FAKE_GLOBAL, len(indirect_fake)))
for va, mn, ops, hx in indirect_fake:
    emit('  FAKE_INDIRECT %08x %s %s' % (va, mn, ops))
emit('CALLBACK_TEXT_LITERAL_%s_COUNT %d' % (CALLBACK_TEXT.upper(), len(cb_text)))
for v in cb_text:
    emit('  CALLBACK_TEXT %08x' % v)
emit('CALLBACK_LE_BYTES_%s_COUNT %d' % (CALLBACK_LE, len(cb_le)))
for v in cb_le:
    emit('  CALLBACK_LE %08x' % v)
emit('CALLBACK_PUSH_COUNT %d' % len(push_cb))
for v, h, o in push_cb:
    emit('  CALLBACK_PUSH %08x bytes=%s %s' % (v, h, o))

# ---------- 5. function windows around indirect sites ----------
emit()
emit('=== 5 INDIRECT SITE FUNCTION WINDOWS ===')
rets_sorted = sorted(rets)
for va, mn, ops, hx in indirect:
    i = bisect.bisect_left(rets_sorted, va)
    prev = rets_sorted[i - 1] if i > 0 else None
    nxt = rets_sorted[i] if i < len(rets_sorted) else None
    inside = [g for g, _ in glob_writes
              if (prev is None or g > prev) and (nxt is None or g < nxt)]
    emit('  SITE %08x prev_ret=%s next_ret=%s global_writes_in_window=%d %s' %
         (va, ('%08x' % prev) if prev is not None else 'NONE',
          ('%08x' % nxt) if nxt is not None else 'NONE', len(inside),
          ','.join('0x%08x' % g for g in inside)))
if not indirect:
    emit('  NO_INDIRECT_SITES: window test vacuous, 0 sites x 0 four-global-write co-location')

# ---------- 6. positive and negative controls ----------
emit()
emit('=== 6 CONTROLS ===')
def body_match(target):
    ins = [x for x in region if x[0] >= target][:24]
    ok = 0
    detail = []
    for va, hx, mn, ops in ins:
        want = bytes.fromhex(hx)
        try:
            got = pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, len(want))
        except Exception:
            got = b''
        good = (got == want)
        ok += int(good)
        detail.append('%08x:%s' % (va, 'OK' if good else 'BAD'))
    return ok, len(ins), detail

body = {}
for t in ('0x5d7e50', '0x5d7590'):
    ok, n, detail = body_match(int(t, 16))
    body[t] = (ok, n)
    emit('BODY_MATCH %s %d/%d %s' % (t, ok, n, ' '.join(detail)))
callers_e = [e[1] for e in by_target['0x5d7e50']]
emit('KNOWN_CALLER_0x6be0eb present=%s all_0x5d7e50_callers=%s' %
     (0x6be0eb in callers_e, ','.join('0x%08x' % c for c in callers_e)))
emit('PUSH_0x5d7d0d literal=%s lines=%s' %
     (any(v == 0x5d7d0d for v, _, _ in push_cb),
      ','.join('%08x' % v for v, _, _ in push_cb)))

fake_le = bytes.fromhex('78563412')
align_hits = sum(1 for i in range(0, len(pe_bytes) - 3, 4) if pe_bytes[i:i + 4] == fake_le)
any_hits = pe_bytes.count(fake_le)
emit('FAKE_VA_PE_DWORD_ALIGNED_HITS %d ANY_OFFSET_HITS %d' % (align_hits, any_hits))
fake_byte_pattern = b'\xfc\xfd\xab\x00'
emit('FAKE_GLOBAL_PE_FF15_BYTE_PATTERN_HITS %d' % pe_bytes.count(fake_byte_pattern))

# ---------- 7. assertions ----------
emit()
emit('=== 7 ASSERTIONS ===')
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))

check('A1_HASHES_AND_LINES',
      pe_sha == PE_SHA_EXPECT and corpus_sha == CORPUS_SHA_EXPECT and total == CORPUS_LINES_EXPECT)
check('A2_CALLER_ENUMERATION',
      len(by_target['0x5d7e50']) == 1 and len(by_target['0x5d7590']) == 6
      and 0x6be0eb in callers_e and len(edges) == 7
      and all(e[3].lower() in ('call', 'jmp') for e in edges))
check('A3_ARGUMENT_SETUP_RECORDED',
      len(setup_report) == len(edges) and all(isinstance(r[2], list) for r in setup_report))
check('A4_INDIRECT_CONSUMPTION_COUNTS',
      len(indirect) == 0 and len(indirect_fake) == 0 and len(cb_text) == 0)
check('A5_POSITIVE_CONTROLS',
      body['0x5d7e50'][0] >= 24 and body['0x5d7590'][0] >= 24
      and 0x6be0eb in callers_e and any(v == 0x5d7d0d for v, _, _ in push_cb))
check('A6_NEGATIVE_CONTROLS',
      fake_lines == 0 and align_hits == 0 and len(indirect_fake) == 0)
check('A7_H1_H2_DISCRIMINATION',
      not (len(by_target['0x5d7e50']) >= 2 and len(by_target['0x5d7590']) >= 2 and len(indirect) >= 1)
      and len(indirect) == 0 and len(cb_text) == 0)
for name, ok in checks:
    emit('%s %s' % (name, 'PASS' if ok else 'FAIL'))
emit('ASSERTIONS %d PASS %d FAIL %d' % (len(checks), sum(1 for _, c in checks if c),
                                        sum(1 for _, c in checks if not c)))

# ---------- conclusion ----------
emit()
emit('=== CONCLUSION ===')
emit('Measured: PE SHA256 %s; corpus SHA256 %s; %d lines; direct E8/E9 edges to 0x5d7e50 = %d '
     '(caller %s), to 0x5d7590 = %d (callers %s); distinct callers = %d and %d; '
     'indirect call/jmp operands on the four globals = %d; indirect operands on fabricated 0xabfdfc = %d; '
     'literal 005d5b20 lines = %d; LE byte-form 205b5d00 lines = %d; push 0x5d5b20 sites = %d; '
     'global-immediate setup found for %d of %d callers; four-global mov writes recorded = %d; '
     'body byte-match = %d/24 and %d/24; fabricated 0x12345678 corpus lines = %d, aligned PE dwords = %d; '
     'H2 requires two multi-caller entries plus at least one four-global indirect dispatch to 0x5d5b20: '
     'measured dispatch = 0, so H2 is refuted; the H1 consumption clause holds with 0 indirect sites '
     'while its one-caller clause holds for only 1 of 2 entries.' %
     (pe_sha, corpus_sha, total,
      len(by_target['0x5d7e50']), ','.join('0x%08x' % c for c in callers_e),
      len(by_target['0x5d7590']), ','.join('0x%08x' % e[1] for e in by_target['0x5d7590']),
      len(set(e[1] for e in by_target['0x5d7e50'])), len(set(e[1] for e in by_target['0x5d7590'])),
      len(indirect), len(indirect_fake), len(cb_text), len(cb_le), len(push_cb),
      sum(1 for r in setup_report if r[2]), len(setup_report), len(glob_writes),
      body['0x5d7e50'][0], body['0x5d7590'][0], fake_lines, align_hits))
emit('DONE')

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open('w', encoding='utf-8', newline='\n') as fh:
    fh.write('\n'.join(out) + '\n')
for line in out:
    print(line)
