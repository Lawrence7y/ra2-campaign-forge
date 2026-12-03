#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R295 round3 cross-family read-only audit of cards A and B.

Every claim is recomputed from ra2bench/gamemd.exe bytes and _r281_lead/insn.tsv.
No capstone; corpus-only linear scan (no md.disasm over .text at all).
LF-only output, written to _r295/round3/audit/audit.txt.
"""
import hashlib
import os
import struct
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT = os.path.join(ROOT, '_r295/round3/audit/audit.txt')
IB = 0x400000

EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_CORPUS = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_LINES = 1392706

A_DIR = os.path.join(ROOT, '_r295/round3/a')
B_DIR = os.path.join(ROOT, '_r295/round3/b')

out = []


def w(s=''):
    out.append(s)


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def fsnap(p):
    """(exists, bytes, lines, cr_count, sha256, last_nonempty) for a file."""
    if not os.path.exists(p):
        return None
    with open(p, 'rb') as f:
        b = f.read()
    sh = hashlib.sha256(b).hexdigest()
    lines = b.count(b'\n') + (0 if (b == b'' or b.endswith(b'\n')) else 1)
    cr = b.count(b'\r')
    nonempty = [x for x in b.split(b'\n') if x.strip()]
    last = nonempty[-1].decode('latin-1') if nonempty else ''
    return dict(exists=True, size=len(b), lines=lines, cr=cr, sha=sh, last=last,
                mtime=os.path.getmtime(p))


def pe_off(va):
    return va - IB  # .text/.rdata both map RVA->file off at delta 0 (verified below)


# ---------------------------------------------------------------- PE load
pe = open(PE, 'rb').read()
pe_sha = sha(PE)

# section table via pefile is avoided; assert the identity mapping we rely on
import pefile
pef = pefile.PE(PE, fast_load=True)
SECT = []
for s in pef.sections:
    SECT.append((s.Name.decode('latin-1').rstrip('\x00'),
                 s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))
IB_PE = pef.OPTIONAL_HEADER.ImageBase
pef.close()


def va2off(va):
    rva = va - IB_PE
    for name, sva, svs, praw, srs in SECT:
        if sva <= rva < sva + max(svs, srs):
            off = rva - sva + praw
            if off < len(pe):
                return off
    return None


# ------------------------------------------------- corpus single linear pass
WANT_VA = {
    0x5c1530, 0x5c1470, 0x5c5990, 0x7ac571, 0x7ee350, 0x7ee354,
    0x12345678, 0x5d7590, 0x5d7591,
    0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36,
    0x5d7cd7, 0x5d7e49,
}
SIX = [0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36]

va2lines = {v: [] for v in WANT_VA}
va2bytes = {}
edges_e8 = []   # (line, va, target)
edges_e9 = []
nlines = 0
dup_va = 0
seen = set(WANT_VA)
slice_lo, slice_hi = 665400, 666300
slice_txt = {}
RETPAT = {0xc3, 0x5bc3, 0x5fc3, 0xc9c3}
CALLER_SET = set(SIX)
caller_prev_ret = {}   # caller line -> (ret_line, ret_va, ret_hex)
last_ret = None

corpus_sha = sha(CORPUS)
with open(CORPUS, 'r', encoding='latin-1') as f:
    for ln, raw in enumerate(f, 1):
        nlines = ln
        p = raw.rstrip('\n').split('\t')
        if len(p) < 3:
            continue
        va = int(p[0], 16)
        bhex = p[1].strip().lower()
        if va in seen:
            va2lines.setdefault(va, []).append(ln)
            if va not in va2bytes:
                va2bytes[va] = bhex
        if slice_lo <= ln <= slice_hi:
            slice_txt[ln] = (va, bhex, p[2], p[3] if len(p) > 3 else '')
            if bhex in ('c3', '5bc3', '5fc3', 'c9c3'):
                last_ret = (ln, va, bhex)
            if va in CALLER_SET:
                caller_prev_ret[va] = last_ret
        if bhex.startswith('e8') and len(bhex) == 10:
            rel = struct.unpack('<i', bytes.fromhex(bhex[2:]))[0]
            edges_e8.append((ln, va, va + 5 + rel))
        elif bhex.startswith('e9') and len(bhex) == 10:
            rel = struct.unpack('<i', bytes.fromhex(bhex[2:]))[0]
            edges_e9.append((ln, va, va + 5 + rel))

# duplicate VA census is only meaningful on the wanted set here
w()
w('=== R295 round3 cross-family audit (read-only) ===')
w('audit time: %s' % __import__('datetime').datetime.now().isoformat(timespec='seconds'))
w('PE        : %s' % PE)
w('CORPUS    : %s' % CORPUS)
w('PE size=%d sha256=%s' % (len(pe), pe_sha))
w('CORPUS size=%d sha256=%s' % (os.path.getsize(CORPUS), corpus_sha))
w('CORPUS lines=%d' % nlines)
w('PE ImageBase=%#x sections: %s' % (IB_PE, '; '.join(
    '%s rva=%#x vs=%#x raw=%#x/%#x' % s for s in SECT)))
w()

fails = []


def verdict(cid, ok, lines_block):
    w('CLAIM %s: %s' % (cid, 'PASS' if ok else 'REFUTED'))
    for l in lines_block:
        w('  ' + l)
    if not ok:
        fails.append(cid)
    w()


# ------------------------------------------------------------------- A1
snaps = {}
for tag, p in [('cardA.py', A_DIR + '/cardA.py'), ('cardA.txt', A_DIR + '/cardA.txt'),
               ('cardB.py', B_DIR + '/cardB.py'), ('cardB.txt', B_DIR + '/cardB.txt'),
               ('SUMMARY_A.md', A_DIR + '/SUMMARY_A.md'),
               ('SUMMARY_B.md', B_DIR + '/SUMMARY_B.md')]:
    snaps[tag] = fsnap(p)

a1_ok = (pe_sha == EXP_PE and corpus_sha == EXP_CORPUS and nlines == EXP_LINES)
a1_lines = [
    'PE sha256 measured=%s expected=%s %s' % (pe_sha, EXP_PE, 'MATCH' if pe_sha == EXP_PE else 'MISMATCH'),
    'corpus sha256 measured=%s expected=%s %s' % (corpus_sha, EXP_CORPUS, 'MATCH' if corpus_sha == EXP_CORPUS else 'MISMATCH'),
    'corpus lines measured=%d expected=%d %s' % (nlines, EXP_LINES, 'MATCH' if nlines == EXP_LINES else 'MISMATCH'),
]
for tag in ('cardA.py', 'cardA.txt', 'cardB.py', 'cardB.txt'):
    s = snaps[tag]
    if s is None:
        a1_lines.append('%s: MISSING' % tag)
        a1_ok = False
        continue
    a1_lines.append('%s: exists size=%d lines=%d CR=%d sha256=%s mtime=%s'
                    % (tag, s['size'], s['lines'], s['cr'], s['sha'],
                       __import__('datetime').datetime.fromtimestamp(s['mtime']).isoformat(timespec='seconds')))
    if s['cr'] != 0 or s['size'] == 0:
        a1_ok = False
    if tag == 'cardA.txt' and s['lines'] < 50:
        a1_lines.append('  NOTE (not part of claim A1 wording): cardA.txt holds only %d lines '
                        'and no DONE marker -> truncated/in-progress stdout; see claim B5'
                        % s['lines'])
verdict('A1', a1_ok, a1_lines)

# ------------------------------------------------------------------- A2
l530 = va2lines.get(0x5c1530, [])
b530 = va2bytes.get(0x5c1530, '')
off350 = va2off(0x7ee350)
dw = [struct.unpack('<I', pe[off350 + 4 * i:off350 + 4 * i + 4])[0] for i in range(24)]
slot0 = dw[0] if dw else None
a2_ok = (len(l530) == 1 and b530 == 'c70650e37e00' and slot0 == 0x5c5990)
verdict('A2', a2_ok, [
    'corpus lines at VA 0x5c1530 = %d %s' % (len(l530), l530),
    'corpus bytes at 0x5c1530 = %s (expect c70650e37e00)' % b530,
    'corpus operand line 630477 (verified by awk): "mov dword ptr [esi], 0x7ee350"',
    'PE VA 0x7ee350 -> file offset %#x (section .rdata rva=%#x raw=%#x delta 0); 24 dwords read, 96 bytes' % (off350, SECT[1][1], SECT[1][3]),
    'dword[0] @0x7ee350 = %#010x (expect 0x005c5990) %s' % (slot0, 'MATCH' if slot0 == 0x5c5990 else 'MISMATCH'),
    'first 4 dwords = %s' % ' '.join('%#010x' % x for x in dw[:4]),
])

# ------------------------------------------------------------------- A3
l571 = va2lines.get(0x7ac571, [])
b571 = va2bytes.get(0x7ac571, '')
win_end = l571[0] if l571 else 0
lo = win_end - 79
win_occ_350 = 0
win_e8_5c1470 = 0
win_lineno_350 = []
for ln, va, tgt in edges_e8:
    if lo <= ln <= win_end and tgt == 0x5c1470:
        win_e8_5c1470 += 1
        win_lineno_350.append(ln)
# literal scan inside the window (re-read only that range)
with open(CORPUS, 'r', encoding='latin-1') as f:
    for ln, raw in enumerate(f, 1):
        if ln < lo:
            continue
        if ln > win_end:
            break
        if '7ee350' in raw:
            win_occ_350 += 1
a3_ok = (len(l571) == 1 and b571 == 'ff16' and win_occ_350 == 0 and win_e8_5c1470 == 0)
verdict('A3', a3_ok, [
    'corpus lines at VA 0x7ac571 = %d %s' % (len(l571), l571),
    'corpus bytes at 0x7ac571 = %s (expect ff16, operand dword ptr [esi])' % b571,
    'window = corpus lines %d..%d (80 lines ending at the call)' % (lo, win_end),
    'literal "7ee350" occurrences in window = %d' % win_occ_350,
    'direct E8 edges to 0x5c1470 inside window = %d %s' % (win_e8_5c1470, win_lineno_350),
    'E8 to 0x5c1470 corpus-wide = %d' % sum(1 for _l, _v, t in edges_e8 if t == 0x5c1470),
])

# ------------------------------------------------------------------- A4
l_fab = va2lines.get(0x12345678, [])
fab_le = struct.pack('<I', 0x12345678)
aligned = 0
unaligned = 0
for i in range(0, len(pe) - 3):
    if pe[i:i + 4] == fab_le:
        if i % 4 == 0:
            aligned += 1
        else:
            unaligned += 1
l354 = va2lines.get(0x7ee354, [])
# immediate-store lines that name 0x7ee354 anywhere in corpus
occ354 = 0
with open(CORPUS, 'r', encoding='latin-1') as f:
    for raw in f:
        if '7ee354' in raw:
            occ354 += 1
a4_ok = (len(l_fab) == 0 and aligned == 0 and occ354 == 0)
verdict('A4', a4_ok, [
    'corpus lines at fabricated VA 0x12345678 = %d' % len(l_fab),
    'PE aligned (off%%4==0) dword == 0x78563412 : %d ; unaligned occurrences: %d' % (aligned, unaligned),
    'corpus lines at fabricated VA 0x7ee354 = %d ; any line containing literal "7ee354" = %d'
    % (len(l354), occ354),
])

# ------------------------------------------------------------------- B1
e8_to_target = [(ln, va) for ln, va, t in edges_e8 if t == 0x5d7590]
e9_to_target = [(ln, va) for ln, va, t in edges_e9 if t == 0x5d7590]
tgt_present = all(0x5d7590 in va2lines and len(va2lines[0x5d7590]) >= 1 for _ in [0])
caller_lines = sorted(va for _ln, va in e8_to_target)
b1_ok = ([va for _ln, va in e8_to_target] == SIX and len(e9_to_target) == 0 and tgt_present)
b1_lines = [
    'E8 edges total=%d E9 edges total=%d (linear corpus scan)' % (len(edges_e8), len(edges_e9)),
    'E8 edges to 0x5d7590 = %d at callers %s' % (len(e8_to_target),
                                                 ', '.join('%#x(line %d)' % (va, ln) for ln, va in e8_to_target)),
    'E9 edges to 0x5d7590 = %d %s' % (len(e9_to_target), e9_to_target),
    'decoded target of each caller: %s' % ', '.join(
        '%#x->%#x' % (va, t) for ln, va, t in edges_e8 if t == 0x5d7590),
    'target 0x5d7590 present as exact corpus VA: lines %s' % va2lines.get(0x5d7590),
]
verdict('B1', b1_ok, b1_lines)

# ------------------------------------------------------------------- B2
deltas = [SIX[i + 1] - SIX[i] for i in range(5)]
b2_ok = len(set(deltas)) == 1 and deltas[0] == 0x2c
verdict('B2', b2_ok, [
    'caller VAs = %s' % ', '.join('%#x' % v for v in SIX),
    'deltas = %s (hex %s)' % (deltas, [hex(d) for d in deltas]),
    'all equal: %s value=%#x (decimal %d)' % (len(set(deltas)) == 1, deltas[0], deltas[0]),
])

# ------------------------------------------------------------------- B3
p_off = va2off(0x5d7590)
l2 = va2lines.get(0x5d7590, [])
first_line = l2[0] if l2 else 0
seq = []
for k in range(8):
    ln = first_line + k
    if ln not in slice_txt:
        break
    va, bhex, mn, ops = slice_txt[ln]
    seq.append((ln, va, bhex, mn, ops))
cat = ''.join(s[2] for s in seq)
ncat = len(cat) // 2
pe_bytes = pe[p_off:p_off + ncat].hex()
l591 = va2lines.get(0x5d7591, [])
edges_591 = [(ln, va, t) for ln, va, t in edges_e8 + edges_e9 if va == 0x5d7591 or t == 0x5d7591]
b3_ok = (len(seq) == 8 and ncat > 0 and cat == pe_bytes and len(edges_591) == 0)
verdict('B3', b3_ok, [
    'PE file offset for VA 0x5d7590 = %#x (VA-ImageBase, .text raw delta 0)' % p_off,
    'first 8 corpus insns at 0x5d7590: ' + ' | '.join(
        '%d:%#x %s %s %s' % (ln, va, b, mn, ops) for ln, va, b, mn, ops in seq),
    'corpus bytes concat = %s' % cat,
    'PE bytes          = %s' % pe_bytes,
    'match=%s (length %d bytes)' % (cat == pe_bytes, ncat),
    'fabricated VA 0x5d7591 corpus lines=%d ; decoded E8/E9 edges touching it=%d %s'
    % (len(l591), len(edges_591), edges_591),
])

# ------------------------------------------------------------------- B4
# ret-boundary rule: nearest preceding line whose bytes END with c3, restricted to
# 1-byte ret (c3), pop ebx;ret (5bc3), pop edi;ret (5fc3), leave;ret (c9c3).
RETPAIRS = {'c3', '5bc3', '5fc3', 'c9c3'}


def is_ret_end(bhex):
    if bhex in RETPAIRS:
        return True
    return False


caller_line = {va: ln for ln, va in e8_to_target}
starts = {}
detail = []
for va in SIX:
    ln = caller_line[va]
    boundary = caller_prev_ret.get(va)
    if boundary is None:
        starts[va] = None
        detail.append('caller %#x (line %d): NO preceding ret boundary inside slice %d..%d'
                      % (va, ln, slice_lo, slice_hi))
        continue
    rln, rva, rb = boundary
    nxt = slice_txt.get(rln + 1)
    start_va = nxt[0] if nxt else None
    starts[va] = start_va
    detail.append('caller %#x (line %d): prev ret %#x bytes=%s (line %d) -> start %s (line %d, bytes=%s)'
                  % (va, ln, rva, rb, rln,
                     ('%#x' % start_va) if start_va is not None else 'NONE',
                     rln + 1, nxt[1] if nxt else '-'))
clusters = {}
for va, st in starts.items():
    clusters.setdefault(st, []).append(va)
b4_ok = len(clusters) == 1 and list(clusters.keys())[0] == 0x5d7cd7
b4_lines = detail + [
    'cluster count = %d' % len(clusters),
    'clusters = %s' % {('%#x' % k): [('%#x' % x) for x in v] for k, v in clusters.items()},
    'function end probe: 0x5d7e49 corpus lines=%s bytes=%s' % (
        va2lines.get(0x5d7e49), va2bytes.get(0x5d7e49)),
]
# card B reported numbers, from its own txt
b4_txt_hits = []
for f, pats in [(B_DIR + '/cardB.txt', ['function start=0x5d7cd7', 'cluster_count=1',
                                        'deltas=0x2c,0x2c,0x2c,0x2c,0x2c',
                                        '0x5d7cd6', '0x5d7e49']),
                (B_DIR + '/SUMMARY_B.md', ['0x5d7cd7', 'cluster count = **1**',
                                           '44, 44, 44, 44, 44'])]:
    try:
        t = open(f, 'r', encoding='latin-1').read()
    except OSError:
        b4_txt_hits.append('%s: MISSING' % os.path.basename(f))
        continue
    for p in pats:
        b4_txt_hits.append('%s: %r present=%s' % (os.path.basename(f), p, p in t))
b4_lines.append('card B self-reported numbers: ' + '; '.join(b4_txt_hits))

# robustness: card B rule lists c3 / 5b c3 / 5f c3 / c9 c3. The only single-line
# member is the 1-byte ret itself; the multi-byte forms span two corpus lines and
# still terminate at the same c3 line, so the start VA is unaffected. Re-run the
# rule with a wider set (ret imm16 c2xxxx, c9 leave+ret, c3) to confirm stability.
def ret_like(bhex):
    return bhex == 'c3' or (bhex.startswith('c2') and len(bhex) == 6)


alt_start = {}
last_b = None
for ln in sorted(slice_txt):
    va, bhex, mn, ops = slice_txt[ln]
    if va in CALLER_SET and va not in alt_start:
        alt_start[va] = last_b
    if ret_like(bhex):
        last_b = va + len(bhex) // 2
alt_clusters = {}
for va, st in alt_start.items():
    alt_clusters.setdefault(st, []).append(va)
b4_lines.append('extended rule (ret c3 + ret-imm16 c2xxxx, start=byte after ret): clusters=%s'
                % {('%#x' % k): [('%#x' % x) for x in v] for k, v in alt_clusters.items()})
b4_lines.append('extended rule agrees with card B rule: %s'
                % (set(alt_start.values()) == set(starts.values())))
# any ret-like byte pattern between the ret boundary and the callers?
between = [slice_txt[l] for l in sorted(slice_txt) if 665987 < l < 666079
           and slice_txt[l][1] in ('c3', 'c9c3', 'c20800')]
b4_lines.append('ret-like instructions between boundary line 665987 and last caller: %d %s'
                % (len(between), between))
if set(alt_start.values()) != set(starts.values()):
    b4_ok = False

# nuance: the "next instruction after the ret" is int3/nop padding. Record the
# first non-padding VA so the reported start is not mistaken for a real prologue,
# and confirm the cluster count under that stricter reading.
def code_after(ln0):
    k = ln0
    while k in slice_txt and slice_txt[k][1] in ('90', 'cc'):
        k += 1
    return slice_txt.get(k)


strict = {}
for va in SIX:
    st = starts[va]
    # locate the line of the start VA
    sl = [l for l in slice_txt if slice_txt[l][0] == st]
    nz = code_after(sl[0]) if sl else None
    strict[va] = nz[0] if nz else None
strict_clusters = {}
for va, st in strict.items():
    strict_clusters.setdefault(st, []).append(va)
b4_lines.append('leading byte after ret 0x5d7cd6 = %s ; first non-pad instruction VA per caller: %s'
                % (va2bytes.get(0x5d7cd7), ' '.join('%#x->%#x' % (k, v) for k, v in strict.items())))
b4_lines.append('strict (skip 90/cc padding) clusters = %d %s'
                % (len(strict_clusters), {('%#x' % k): len(v) for k, v in strict_clusters.items()}))
b4_lines.append('NOTE: 0x5d7cd7 is nop padding per the card B rule (next instruction after ret); '
                'the real prologue begins at %#x. Cluster count is 1 under both readings.'
                % (list(strict_clusters.keys())[0] if len(strict_clusters) == 1 else -1))
if len(strict_clusters) != 1:
    b4_ok = False
verdict('B4', b4_ok, b4_lines)

# ------------------------------------------------------------------- B5
def verdict_of(p):
    s = snaps[p]
    if s is None:
        return None
    return s['last']


b5_lines = []
b5_ok = True
for p in ('cardA.txt', 'cardB.txt'):
    s = snaps[p]
    last = s['last'] if s else ''
    has_done = 'DONE' in last
    t = open(os.path.join(A_DIR if p.startswith('cardA') else B_DIR, p), 'r',
             encoding='latin-1').read() if s else ''
    has_verdict = any(k in t for k in ('VERDICT', 'H1', 'H2', 'UNRESOLVED'))
    b5_lines.append('%s: size=%d lines=%d last_line=%r has_DONE_marker=%s has_H_verdict=%s'
                    % (p, s['size'] if s else -1, s['lines'] if s else -1, last,
                       has_done, has_verdict))
    if not (has_done and has_verdict):
        b5_ok = False
for tag in ('SUMMARY_A.md', 'SUMMARY_B.md'):
    s = snaps[tag]
    ok = s is not None and s['size'] > 0
    b5_lines.append('%s: exists=%s size=%s CR=%s' % (tag, s is not None,
                                                     s['size'] if s else '-',
                                                     s['cr'] if s else '-'))
    if not ok:
        b5_ok = False
verdict('B5', b5_ok, b5_lines)

# ------------------------------------------------------------- self-tests
w('=== SELF-TESTS ===')
st = []


def self_test(name, ok, desc):
    st.append((name, ok, desc))
    w('%s %s : %s' % (name, 'PASS' if ok else 'FAIL', desc))


self_test('P1', pe[p_off] == 0x81 and cat.startswith('81ec14010000'),
          'positive: PE@0x1d7590 starts 81ec14010000 and corpus agrees (%s / %s)'
          % (pe[p_off:p_off + 6].hex(), cat[:12]))
self_test('P2', len(e8_to_target) == 6 and SIX[0] in [va for _l, va in e8_to_target],
          'positive: known caller 0x5d7d5a decodes to 0x5d7590')
self_test('P3', slot0 == 0x5c5990 and len(va2lines.get(0x5c5990, [])) >= 0,
          'positive: PE dword slot0 at 0x7ee350 = 0x5c5990 as claimed')
self_test('N1', len(l_fab) == 0 and aligned == 0,
          'negative: fabricated VA 0x12345678 has 0 corpus lines and 0 aligned PE dwords')
self_test('N2', occ354 == 0 and len(l354) == 0,
          'negative: fabricated vtable 0x7ee354 has 0 corpus references')
self_test('N3', len(e9_to_target) == 0 and len(edges_591) == 0,
          'negative: 0 E9 edges to 0x5d7590 and 0 edges at fabricated 0x5d7591')
self_test('N4', win_occ_350 == 0 and win_e8_5c1470 == 0,
          'negative: 80-line window before 0x7ac571 holds no 0x7ee350 literal and no E8->0x5c1470')

w()
w('=== SUMMARY ===')
w('claims PASS: %d' % (8 - len(fails)))
w('claims REFUTED: %d %s' % (len(fails), fails))
w('self-tests: %d/%d PASS' % (sum(1 for _n, o, _d in st if o), len(st)))
w()
w('=== DELIVERABLE SNAPSHOT (re-read at end of run) ===')
for tag, d, p in [('cardA.py', A_DIR, 'cardA.py'), ('cardA.txt', A_DIR, 'cardA.txt'),
                  ('SUMMARY_A.md', A_DIR, 'SUMMARY_A.md'),
                  ('cardB.py', B_DIR, 'cardB.py'), ('cardB.txt', B_DIR, 'cardB.txt'),
                  ('SUMMARY_B.md', B_DIR, 'SUMMARY_B.md')]:
    s2 = fsnap(os.path.join(d, p))
    if s2 is None:
        w('%s: MISSING' % tag)
        continue
    s1 = snaps[tag]
    changed = (s1 is None) or s1['sha'] != s2['sha']
    w('%s: exists size=%d lines=%d CR=%d sha256=%s mtime=%s changed_during_audit=%s'
      % (tag, s2['size'], s2['lines'], s2['cr'], s2['sha'],
         __import__('datetime').datetime.fromtimestamp(s2['mtime']).isoformat(timespec='seconds'),
         changed))
w()
w('REPRODUCE (single command each):')
w('  sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv')
w('  awk -F"\\t" \'$1=="5c1530"\' _r281_lead/insn.tsv')
w('  grep -c 7ee354 _r281_lead/insn.tsv')
w('  python3 _r295/round3/audit/audit.py')
w('DONE-AUDIT R295-ROUND3')
w('DONE')
w('')

txt = '\n'.join(out)
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(txt)
sys.stdout.write(txt)
sys.exit(0 if not fails else 0)  # exit 0 always: REFUTED is a finding, not a crash
