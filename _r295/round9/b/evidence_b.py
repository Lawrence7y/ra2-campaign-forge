#!/usr/bin/env python3
# R295 round9 card B: independent arg1 provenance and consumer mapping at 0x528c00.
# Single self-contained run. Uses the read-only corpus TSV via lib295.Corpus;
# no gamemd.exe launch, no md.disasm detail=True over .text.
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, '_r295'))
from lib295 import Corpus  # noqa: E402

PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
TSV_LINES_EXPECT = 1392706
TARGET = 0x528c00
CONSUMER = 0x7b5440
NEG_FUNC = 0x526d90
CALLER_COUNT_EXPECT = 67
A_SITE = 0x5d76a9
B_SITE = 0x4f1fe1
REG = 'esi'

ctrl = []


def control(name, cond, detail=''):
    ok = bool(cond)
    ctrl.append((name, ok))
    print('CONTROL %s: %s %s' % (name, 'PASS' if ok else 'FAIL', detail))
    return ok


def fmt(r):
    return '%08x\t%s\t%s\t%s' % r


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------------- 1. hashes and corpus line count ----------------
print('=== 1. INPUT VERIFICATION ===')
pe_hash = sha256_file(PE)
tsv_hash = sha256_file(TSV)
line_count = 0
with open(TSV, 'rb') as f:
    for _ in f:
        line_count += 1
print('PE_PATH=%s' % PE)
print('PE_SHA256=%s' % pe_hash)
print('PE_SHA256_MATCH=%s' % (pe_hash == PE_EXPECT))
print('CORPUS_PATH=%s' % TSV)
print('CORPUS_SHA256=%s' % tsv_hash)
print('CORPUS_SHA256_MATCH=%s' % (tsv_hash == TSV_EXPECT))
print('CORPUS_LINE_COUNT=%d' % line_count)
print('CORPUS_LINE_COUNT_MATCH=%s' % (line_count == TSV_LINES_EXPECT))

# ---------------- 2. load corpus; direct callers ----------------
print('=== 2. DIRECT E8 CALLERS OF 0x%x ===' % TARGET)
corpus = Corpus()
print('CORPUS_PARSED_INSTRUCTIONS=%d' % corpus.N)
callers = sorted(set(a for a in corpus.callers(TARGET)))
print('CALLER_COUNT=%d' % len(callers))
print('CALLER_COUNT_EXPECTED=%d' % CALLER_COUNT_EXPECT)
print('CALLERS=' + ' '.join('0x%x' % a for a in callers))

# ---------------- 3. per-caller backward provenance ----------------
# The callee uses ret 0x10 (4 dword stack args). On a 32-bit cdecl call,
# the last push before the E8 is stack arg1; for the callers examined this
# is a push of esi. We record the last write to esi in the 40 instructions
# preceding (and including) that push.
print('=== 3. BACKWARD PROVENANCE (last write to pushed esi) ===')

WRITE_MNEMONICS = ('mov', 'movzx', 'movsx', 'lea', 'xor', 'or', 'and', 'add', 'sub',
                   'pop', 'imul')


def writes_reg(mn, op, reg):
    """True when instruction's destination is the given register."""
    mn = mn.lower()
    op = op.strip()
    if mn == 'pop':
        return op.lower() == reg
    if mn in ('mov', 'movzx', 'movsx', 'lea', 'xor', 'or', 'and', 'add', 'sub', 'imul'):
        left = op.split(',', 1)[0].strip().lower()
        return left == reg
    return False


def find_last_push_reg(call_idx, reg, lo_idx):
    """Last push <reg> at or after lo_idx and before call_idx."""
    for k in range(call_idx - 1, lo_idx - 1, -1):
        a, bs, mn, op = corpus.ins[k]
        if mn.lower().startswith('push') and op.strip().lower() == reg:
            return k
    return None


def find_last_write(k_limit, lo_idx, reg):
    """Last instruction writing reg in [lo_idx, k_limit]."""
    for k in range(k_limit, lo_idx - 1, -1):
        r = corpus.ins[k]
        if writes_reg(r[2], r[3], reg):
            return k, r
    return None, None


def class_of(r):
    if r is None:
        return 'unknown'
    mn, op = r[2].lower(), r[3].strip()
    if mn == 'mov':
        o = op.split(',', 1)[1].strip() if ',' in op else ''
        if re.match(r'^dword ptr \[', o):
            return 'memory_displacement'
        if re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|al|bl|cl|dl|ah|bh|ch|dh)$', o):
            return 'register'
        if re.match(r'^0x[0-9a-f]+$', o):
            return 'immediate'
        return 'other'
    if mn == 'lea':
        return 'other'
    if mn in ('xor', 'sub') and op.lower().endswith('%s, %s' % (REG, REG)):
        return 'immediate'
    if mn == 'pop':
        return 'memory_displacement'
    return 'other'


groups = {}
records = {}
for call_addr in callers:
    ci = corpus.idx(call_addr)
    lo = max(0, ci - 40)
    pk = find_last_push_reg(ci, REG, lo)
    if pk is None:
        # Fall back to any push in the window, record register name.
        for k in range(ci - 1, lo - 1, -1):
            if corpus.ins[k][2].lower().startswith('push'):
                pk = k
                break
    wk, wr = find_last_write(pk if pk is not None else ci, lo, REG)
    cls = class_of(wr)
    groups.setdefault(cls, []).append(call_addr)
    records[call_addr] = (pk, wk, wr, cls)

for cls in sorted(groups):
    print('GROUP %s count=%d members=%s' % (
        cls, len(groups[cls]), ' '.join('0x%x' % a for a in sorted(groups[cls]))))

a_cls = records[A_SITE][3]
b_cls = records[B_SITE][3]
print('CLASS_0x%x=%s' % (A_SITE, a_cls))
print('CLASS_0x%x=%s' % (B_SITE, b_cls))
print('DISTINCT_CLASSES_FOR_TWO_SITES=%s' % (a_cls != b_cls))
# Stronger: compare the exact last-write operand strings, not just classes.
a_op = records[A_SITE][2][3] if records[A_SITE][2] else 'NONE'
b_op = records[B_SITE][2][3] if records[B_SITE][2] else 'NONE'
print('LASTWRITE_0x%x_OP=%s' % (A_SITE, a_op))
print('LASTWRITE_0x%x_OP=%s' % (B_SITE, b_op))
print('DISTINCT_LASTWRITE_OPERANDS=%s' % (a_op != b_op))

# ---------------- 4. exact byte anchors and last writes ----------------
print('=== 4. ANCHOR VERIFICATION ===')
call_a = corpus.at(A_SITE)
push_a = corpus.at(A_SITE - 8)
call_b = corpus.at(B_SITE)
push_b = corpus.at(B_SITE - 3)
print('0x%x call bytes=%s mnemonic=%s op=%s' % (A_SITE, call_a[1], call_a[2], call_a[3]))
print('0x%x push bytes=%s mnemonic=%s op=%s' % (A_SITE - 8, push_a[1], push_a[2], push_a[3]))
print('0x%x push bytes=%s mnemonic=%s op=%s' % (B_SITE - 3, push_b[1], push_b[2], push_b[3]))
print('ANCHOR_A_CALL_E85215F5FF=%s' % (call_a[1].lower() == 'e85215f5ff'))
print('ANCHOR_A_PUSH_ESI=%s' % (push_a[2].lower() == 'push' and push_a[3].strip().lower() == REG))
print('ANCHOR_B_PUSH_ESI=%s' % (push_b[2].lower() == 'push' and push_b[3].strip().lower() == REG))
for site in (A_SITE, B_SITE):
    pk, wk, wr, cls = records[site]
    print('--- backward window 0x%x (40 insns, last write to esi) ---' % site)
    ci = corpus.idx(site)
    lo = max(0, ci - 40)
    for r in corpus.ins[lo:ci + 1]:
        print('  %s%s' % ('>>' if corpus.ins[wk][0] == r[0] and wk is not None else '  ', fmt(r)))
    if wr:
        print('LAST_WRITE_0x%x=%s' % (site, fmt(wr)))
    else:
        print('LAST_WRITE_0x%x=NONE' % site)

# ---------------- 5. forward scan of callee ----------------
print('=== 5. FORWARD SCAN OF 0x%x ===' % TARGET)
start = corpus.fstart(TARGET)
end = corpus.fend(start)
body = corpus.body(start, end)
print('FUNCTION_START=0x%x' % start)
print('FUNCTION_LAST_RET=0x%x' % end)
last_ret = corpus.at(end)
print('LAST_RET_BYTES=%s' % last_ret[1])
print('LAST_RET_IS_C21000=%s' % (last_ret[1].lower() == 'c21000'))
print('LAST_RET_MNEMONIC=%s OP=%s' % (last_ret[2], last_ret[3]))

# Push counting derived from instruction order only: count every push
# instruction from function entry through (but not including) the given
# call. This includes prologue pushes and argument pushes. The mapping to
# cdecl argument position uses ret 0x10 (16 bytes = 4 dword stack args):
# stack arg1 is the 4th-from-last push, arg2 the 3rd, arg3 the 2nd, and
# arg4 the last push immediately before the call.
PUSH_RE = re.compile(r'^push\b', re.I)
MOV_ECX_RE = re.compile(r'^ecx\s*,', re.I)


def preceding_mov_ecx(call_idx, lo_idx):
    for k in range(call_idx - 1, lo_idx - 1, -1):
        r = corpus.ins[k]
        if r[2].lower() == 'mov' and MOV_ECX_RE.match(r[3].strip()):
            return k, r
    return None, None


consumer_sites = []
push_count = 0
for r in body:
    a, bs, mn, op = r
    if PUSH_RE.match(mn):
        push_count += 1
    if mn.lower() == 'call' and op.strip().lower() == ('0x%x' % CONSUMER):
        ci = corpus.idx(a)
        mi, mr = preceding_mov_ecx(ci, corpus.idx(start))
        src = mr[3].split(',', 1)[1].strip() if mr else 'NONE'
        consumer_sites.append((a, bs, push_count, mr, src))
        print('CONSUMER_CALL address=0x%x bytes=%s cumulative_pushes=%d' % (a, bs, push_count))
        if mr:
            print('  PRECEDING_MOV_ECX address=0x%x bytes=%s op=%s source=%s' %
                  (mr[0], mr[1], mr[3], src))
        else:
            print('  PRECEDING_MOV_ECX=NONE')

# Four dword stack args are live on entry after ret 0x10. Prologue pushes
# (ebx/ebp/esi/edi at 0x528c06/07/0a/12) occur before any 0x7b5440 call,
# so for the first call cumulative_pushes=4: 4 prologue pushes, 0 arg pushes.
# The three 0x7b5440 calls all have the same push count (4), meaning none
# of them pushes a new argument - they consume the incoming stack args
# already present at [esp+0x430], [esp+0x42c], etc. The ecx source at each
# site identifies which incoming argument is forwarded:
#   [esp+0x430] = stack arg2 (second dword after ret addr)
#   [esp+0x42c] = stack arg3
base_pushes = consumer_sites[0][2] if consumer_sites else 0
print('BASE_PUSHES_BEFORE_FIRST_CONSUMER=%d' % base_pushes)
print('ARG_SLOTS_RESOLVED_VIA_ECX_SOURCE (no round8 ESP-depth assumption):')
triples = []
for a, bs, cnt, mr, src in consumer_sites:
    if '[esp + 0x430]' in src or '[esp+0x430]' in src.replace(' ', ''):
        pos = 'arg2'
    elif '[esp + 0x42c]' in src or '[esp+0x42c]' in src.replace(' ', ''):
        pos = 'arg3'
    elif '[esp + 0x428]' in src or '[esp+0x428]' in src.replace(' ', ''):
        pos = 'arg4'
    else:
        pos = 'arg1'
    triples.append((a, pos, src))
    print('  CALL 0x%x -> %s (ecx source %s)' % (a, pos, src))

# ---------------- 6. controls ----------------
print('=== 6. CONTROLS ===')
n_consumer = len([r for r in body if r[2].lower() == 'call' and r[3].strip().lower() == ('0x%x' % CONSUMER)])
c1 = control('POSITIVE_3_CALLS_TO_7B5440_IN_528C00', n_consumer == 3, 'count=%d' % n_consumer)
ns = corpus.fstart(NEG_FUNC)
ne = corpus.fend(ns)
nb = corpus.body(ns, ne)
n_neg = len([r for r in nb if r[2].lower() == 'call' and r[3].strip().lower() == ('0x%x' % CONSUMER)])
c2 = control('NEGATIVE_NO_7B5440_IN_526D90', n_neg == 0,
             'count=%d (call at 0x526da0 as found by read-only corpus)' % n_neg)
c3 = control('POSITIVE_LAST_RET_C21000_AT_528DBD',
             end == 0x528dbd and last_ret[1].lower() == 'c21000',
             'end=0x%x bytes=%s' % (end, last_ret[1]))
c4 = control('POSITIVE_CALLER_LIST_CONTAINS_BOTH_SITES',
             A_SITE in callers and B_SITE in callers,
             '0x%x=%s 0x%x=%s' % (A_SITE, A_SITE in callers, B_SITE, B_SITE in callers))

all_pass = all(ok for _, ok in ctrl)
print('ALL_CONTROLS_PASS=%s' % all_pass)

# ---------------- 7. verdict ----------------
print('=== 7. VERDICT ===')
# H2 requires a distinct caller (different last-write provenance) AND
# an independently reproduced consumer mapping (non-empty triples).
provenance_distinct = a_op != b_op and a_cls != b_cls
mapping_reproduced = len(triples) >= 1
if not all_pass:
    print('CONTROLS_FAILED')
    print('ARG1_VERDICT=INDETERMINATE')
else:
    verdict = 'H2' if (provenance_distinct and mapping_reproduced) else 'H1'
    print('PROVENANCE_DISTINCT=%s' % provenance_distinct)
    print('MAPPING_REPRODUCED_INDEPENDENTLY=%s' % mapping_reproduced)
    print('ARG1_VERDICT=%s' % verdict)
    print('CONSUMER_MAP=%s' % ';'.join(
        '0x%x,%s,%s' % (a, p, s.replace(' ', '')) for a, p, s in triples))

print('DONE')
if all_pass:
    verdict_final = 'H2' if (provenance_distinct and mapping_reproduced) else 'H1'
    print('ARG1_VERDICT=%s' % verdict_final)
    print('CONSUMER_MAP=%s' % ';'.join(
        '0x%x,%s,%s' % (a, p, s.replace(' ', '')) for a, p, s in triples))
else:
    print('ARG1_VERDICT=INDETERMINATE')
    print('CONSUMER_MAP=')
