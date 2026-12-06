#!/usr/bin/env python3
"""R297AP Card A: exact decoded E8 in-edges into three vptr writer bodies.

One streaming pass over insn.tsv. No capstone detail on the whole text
section; only short 256-byte PE windows at exact E8 source boundaries.
Self contained: only pefile and capstone are imported.
"""
import os
import re
import sys
import bisect
import hashlib
import collections

import pefile
import capstone

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
EXE = ROOT + '/ra2bench/gamemd.exe'
OUTDIR = ROOT + '/_r297ap/cardA'
RESULT = OUTDIR + '/result.txt'
SUMMARY = OUTDIR + '/SUMMARY_A.md'

TARGETS = (0x5bda40, 0x5bdf70, 0x692290)
FAKE = 0x5bda41
CTRL_SRC = 0x692293
CTRL_TGT = 0x6cfe20
TEXT_LO, TEXT_HI = 0x401000, 0x401000 + 0x3df38d

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
DATA = open(EXE, 'rb').read()
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    SECS.append((nm, IB + s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))


def rd(va, n):
    for nm, va0, vs, raw, rawsz in SECS:
        if va0 <= va < va0 + vs:
            off = raw + (va - va0)
            if off >= raw and off + n <= raw + rawsz:
                return DATA[off:off + n]
            return None
    return None


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = False
MD.skipdata = True

PASS_N = 0
FAIL_N = 0


def check(cond, label):
    global PASS_N, FAIL_N
    if cond:
        PASS_N += 1
        print('PASS', label)
    else:
        FAIL_N += 1
        print('FAIL', label)


def sval(s):
    """Deterministic string hash (Python hash() is salted per process)."""
    h = 0
    for ch in s:
        h = (h * 131 + ord(ch)) & 0xffffffff
    return h


def hx(v):
    return '0x%x' % v


def tags(mn, op):
    out = []
    if mn == 'call':
        out.append('CALL')
    if mn in ('push', 'pop', 'pushad', 'popad', 'pushfd', 'popfd', 'leave') or \
       (mn in ('sub', 'add') and op.startswith('esp,')):
        out.append('STACK')
    if (mn == 'mov' and re.search(r',\s*ecx$', op)) or \
       (mn == 'lea' and re.match(r'^ecx,\s*\[', op)):
        out.append('THIS')
    if mn in ('ret', 'retf', 'iret', 'iretd'):
        out.append('RET')
    return '|'.join(out) if out else '-'


def fmt_row(row):
    va, rb, mn, op = row
    return '%s\t%s\t%s\t%s\t[%s]' % (hx(va), rb, mn, op, tags(mn, op))


# ---------------------------------------------------------------------------
# Single streaming pass.
# ---------------------------------------------------------------------------
body_starts = [TEXT_LO]
body_ends = {}
body_meta = {}
cur_start = TEXT_LO
body_meta[cur_start] = {
    'n': 0, 'last': TEXT_LO, 'first': TEXT_LO, 'first_mn': [],
    'push': 0, 'pop': 0, 'call': 0, 'ret': 0,
    'sub_esp': 0, 'add_esp': 0, 'this': 0,
    'mhash': 0, 'bhash': 0,
}
ret_seen = False
ret_addr = None
prev = collections.deque(maxlen=8)

WATCH = set(TARGETS) | {FAKE, CTRL_TGT}
edges = collections.defaultdict(list)
token_hits = collections.defaultdict(list)
rows = 0
e8_rows = 0
first_bad = []

MULT = 1000003
MASK = (1 << 64) - 1

with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        va = int(p[0], 16)
        rb, mn, op = p[1], p[2], p[3]
        rows += 1

        # Ret-bounded body segmentation: first non-nop/int3 after a ret run
        # opens a new body; the ret itself terminates the preceding body.
        if ret_seen and mn not in ('nop', 'int3'):
            body_ends[cur_start] = ret_addr
            cur_start = va
            body_meta[cur_start] = {
                'n': 0, 'last': va, 'first': va, 'first_mn': [],
                'push': 0, 'pop': 0, 'call': 0, 'ret': 0,
                'sub_esp': 0, 'add_esp': 0, 'this': 0,
                'mhash': 0, 'bhash': 0,
            }
            ret_seen = False
            ret_addr = None

        m = body_meta[cur_start]
        m['n'] += 1
        m['last'] = va
        if len(m['first_mn']) < 8:
            m['first_mn'].append(mn)
        m['mhash'] = (m['mhash'] * MULT + sval(mn)) & MASK
        m['bhash'] = (m['bhash'] * MULT + sval(rb)) & MASK
        if mn == 'push':
            m['push'] += 1
        elif mn == 'pop':
            m['pop'] += 1
        elif mn == 'call':
            m['call'] += 1
        elif mn in ('ret', 'retf', 'iret', 'iretd'):
            m['ret'] += 1
        if mn == 'sub' and op.startswith('esp,'):
            m['sub_esp'] += 1
        if mn == 'add' and op.startswith('esp,'):
            m['add_esp'] += 1
        if tags(mn, op) == 'THIS':
            m['this'] += 1

        if mn in ('ret', 'retf', 'iret', 'iretd'):
            ret_seen = True
            ret_addr = va

        # Exact decoded E8 rel32 call target from instruction end + disp32.
        if mn == 'call' and len(rb) == 10 and rb.startswith('e8'):
            e8_rows += 1
            disp = int.from_bytes(bytes.fromhex(rb[2:]), 'little', signed=True)
            target = (va + 5 + disp) & 0xffffffff
            if target in WATCH:
                edges[target].append({
                    'src': va, 'bytes': rb, 'target': target,
                    'body': cur_start, 'before': list(prev),
                    'row': (va, rb, mn, op),
                })

        # Token-only comparison: literal operand mentions of watched values.
        opl = op.lower()
        for w in WATCH:
            if (('%x' % w) in opl) or (hx(w) in opl):
                token_hits[w].append((va, rb, mn, op))

        prev.append((va, rb, mn, op))

body_ends[cur_start] = ret_addr if ret_seen else body_meta[cur_start]['last']
body_starts = sorted(body_meta.keys())


def body_of(va):
    i = bisect.bisect_right(body_starts, va) - 1
    st = body_starts[i]
    return st, body_ends.get(st)


lines = []
def emit(s=''):
    lines.append(s)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(EXE)

emit('R297AP CARD A evidence')
emit('corpus %s' % TSV)
emit('binary %s image_base %s' % (EXE, hx(IB)))
emit('streamed_rows %d exact_E8_rows %d body_count %d' % (rows, e8_rows, len(body_starts)))
emit('')

emit('=== A. ret-bounded body boundaries for the three writers ===')
writer_bodies = {}
for t in TARGETS:
    st, en = body_of(t)
    writer_bodies[t] = (st, en)
    m = body_meta[st]
    emit('target %s body_start %s body_end %s ret_at %s insns %d first_mn %s' % (
        hx(t), hx(st), hx(en), hx(en) if en is not None else 'none',
        m['n'], ','.join(m['first_mn'])))
    check(st == t, 'writer %s is itself a ret-bounded body start' % hx(t))
emit('')

emit('=== B. exact decoded E8 edges ===')
emit('rule target = instruction_va + 5 + signed_int32_le(bytes[1:5]); operand tokens are not edges')
for t in TARGETS:
    es = edges.get(t, [])
    emit('target %s exact_edge_count %d operand_token_count %d' % (
        hx(t), len(es), len(token_hits.get(t, []))))
    for e in es:
        cst, cen = body_of(e['src'])
        cross = (cst != t)
        e['caller_body'] = cst
        e['caller_end'] = cen
        e['cross'] = cross
        emit('  src %s bytes %s decoded_target %s caller_body %s..%s cross_body %s' % (
            hx(e['src']), e['bytes'], hx(e['target']), hx(cst),
            hx(cen) if cen is not None else 'none', 'YES' if cross else 'NO'))
    for row in token_hits.get(t, [])[:12]:
        emit('  token_only_check %s\t%s\t%s\t%s' % row)

fake_edges = edges.get(FAKE, [])
emit('fake_target %s exact_edge_count %d operand_token_count %d' % (
    hx(FAKE), len(fake_edges), len(token_hits.get(FAKE, []))))
check(len(fake_edges) == 0, 'fake target 0x5bda41 gets zero exact edges')

ctrl_edges = [e for e in edges.get(CTRL_TGT, []) if e['src'] == CTRL_SRC]
emit('positive_control src %s -> target %s found %d' % (
    hx(CTRL_SRC), hx(CTRL_TGT), len(ctrl_edges)))
for e in ctrl_edges:
    emit('  src %s bytes %s decoded_target %s' % (hx(e['src']), e['bytes'], hx(e['target'])))
check(len(ctrl_edges) == 1 and ctrl_edges[0]['target'] == CTRL_TGT,
      'positive control 0x692293 -> 0x6cfe20 passes')
emit('')

emit('=== C. caller contexts: 8 decoded before + source + 4 decoded after ===')
all_callers = []
for t in TARGETS:
    for e in edges.get(t, []):
        if e['src'] not in [x['src'] for x in all_callers]:
            all_callers.append(e)
all_callers.sort(key=lambda e: e['src'])
for e in all_callers:
    src = e['src']
    cst, cen = e['caller_body'], e['caller_end']
    m = body_meta[cst]
    emit('--- caller %s edge_into %s source_body %s..%s body_insns %d body_first_mn %s' % (
        hx(src), hx(e['target']), hx(cst), hx(cen) if cen is not None else 'none',
        m['n'], ','.join(m['first_mn'])))
    buf = rd(src, 256)
    emit('PE_read_256_at_source %s' % (buf.hex() if buf is not None else 'NONE'))
    emit('8 decoded instructions before (from stream, tags mark CALL/STACK/THIS/RET):')
    for row in e['before']:
        emit('  B ' + fmt_row(row))
    emit('S ' + fmt_row(e['row']) + '  EXACT_TARGET %s' % hx(e['target']))
    after = []
    if buf is not None:
        for ins in MD.disasm(buf[:96], src):
            after.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    for row in after[1:5]:
        emit('  A ' + fmt_row(row))
    emit('source_surrounding_decoded_window %d instructions' % len(after))
emit('')

emit('=== D. caller body structural comparison ===')
bodies_seen = []
for e in all_callers:
    if e['caller_body'] not in bodies_seen:
        bodies_seen.append(e['caller_body'])
for st in sorted(bodies_seen):
    m = body_meta[st]
    emit('body %s..%s n %d push %d pop %d call %d ret %d sub_esp %d add_esp %d this_set %d mhash %016x bhash %016x first_mn %s' % (
        hx(st), hx(body_ends.get(st)), m['n'], m['push'], m['pop'], m['call'],
        m['ret'], m['sub_esp'], m['add_esp'], m['this'], m['mhash'], m['bhash'],
        ','.join(m['first_mn'])))
distinct_fp = set((body_meta[s]['n'], body_meta[s]['mhash'], body_meta[s]['bhash'])
                  for s in bodies_seen)
emit('distinct_caller_bodies %d distinct_structural_fingerprints %d' % (
    len(bodies_seen), len(distinct_fp)))
emit('')

emit('=== E. verdict ===')
cross_by_target = {}
for t in TARGETS:
    cross_by_target[t] = [e for e in edges.get(t, []) if e.get('cross', False)]
missing = [t for t in TARGETS if not cross_by_target[t]]
collapsed = (len(bodies_seen) == 1) or (len(distinct_fp) == 1) or \
            all(e['caller_body'] in TARGETS for e in all_callers)
if missing or collapsed:
    verdict = 'H2'
    reason = ('targets %s lack exact cross-body E8 in-edges' %
              ','.join(hx(x) for x in missing)) if missing else \
             ('callers collapse into one same-body structural pattern')
else:
    verdict = 'H1'
    reason = ('all three writers have exact decoded cross-body E8 in-edges from %d '
              'structurally distinct caller bodies' % len(distinct_fp))
emit('VERDICT %s' % verdict)
emit('REASON %s' % reason)
emit('target | edge_count | cross_body_edge_count | caller_sources | body_classification')
for t in TARGETS:
    es = edges.get(t, [])
    cs = [e['src'] for e in es]
    classification = 'writer_body %s..%s' % (hx(writer_bodies[t][0]),
                                             hx(writer_bodies[t][1]))
    emit('%s | %d | %d | %s | %s' % (
        hx(t), len(es), len(cross_by_target[t]),
        ','.join(hx(x) for x in cs) if cs else 'none', classification))
emit('')
emit('=== F. integrity ===')
emit('tsv_sha256 %s' % tsv_sha)
emit('pe_sha256 %s' % pe_sha)
emit('tsv_rows %d' % rows)
emit('PASS_count %d FAIL_count %d' % (PASS_N, FAIL_N))

os.makedirs(OUTDIR, exist_ok=True)
body_text = '\n'.join(lines) + '\n'
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(body_text)
res_sha = sha256_file(RESULT)
# Printed after writing, and also recorded in the summary, this is the sha256
# of the final result.txt bytes (a file cannot contain its own full-file hash).
print('result_sha256', res_sha)

# SUMMARY_A.md generated from the same verified observations.
s = []
s.append('# R297AP card A summary')
s.append('')
s.append('Verdict %s. %s.' % (verdict, reason))
s.append('')
s.append('Corpus sha256 %s, rows %d. PE sha256 %s, image base %s.' % (
    tsv_sha, rows, pe_sha, hx(IB)))
s.append('')
s.append('| target | exact E8 edges | cross-body edges | caller sources | body classification |')
s.append('|---|---:|---:|---|---|')
for t in TARGETS:
    es = edges.get(t, [])
    s.append('| %s | %d | %d | %s | writer body %s..%s |' % (
        hx(t), len(es), len(cross_by_target[t]),
        ','.join(hx(x) for x in (e['src'] for e in es)) if es else 'none',
        hx(writer_bodies[t][0]), hx(writer_bodies[t][1])))
s.append('')
s.append('Fake target 0x5bda41 exact edges %d. Positive control 0x692293 to 0x6cfe20 found %d.' % (
    len(fake_edges), len(ctrl_edges)))
s.append('Distinct caller bodies %d, distinct structural fingerprints %d.' % (
    len(bodies_seen), len(distinct_fp)))
s.append('Checks PASS %d FAIL %d.' % (PASS_N, FAIL_N))
s.append('Reproduce with: python3 %s/evidence.py' % OUTDIR)
s.append('result.txt sha256 %s' % res_sha)
s.append('')
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(s))

print('WROTE', RESULT)
print('WROTE', SUMMARY)
print('\n=== FINAL result.txt (verbatim) ===')
sys.stdout.write(body_text)
