#!/usr/bin/env python3
# R270-A full analysis: A1-A7 + N1-N3, single pass.
import sys, os, random, collections, hashlib
from common import (ENTRIES, ENTRY_SET, func_insns, func_size, norm, abs_writes,
                    abs_reads, text_calls, disasm_text, TEXT_VA, TEXT_END,
                    DATA_LO, DATA_HI, sha256_file, SAMPLE, OUT)

R = []
def P(*a):
    line = ' '.join(str(x) for x in a)
    print(line)
    R.append(line)

P('SHA256', sha256_file(SAMPLE))
P('TOTAL_ENTRIES', len(ENTRIES))

# --- one-pass cache ---
class F:
    __slots__ = ('idx','entry','insns','key','key_nomask','writes','reads','calls','nins','fsize')
    def __init__(self, idx0, entry):
        self.idx = idx0  # 1-based index in table
        self.entry = entry
        self.insns = func_insns(entry)
        self.nins = len(self.insns)
        self.fsize = func_size(self.insns, entry)
        self.key = norm(self.insns, mask=True)
        self.key_nomask = norm(self.insns, mask=False)
        self.writes = abs_writes(self.insns)
        self.reads = abs_reads(self.insns)
        self.calls = text_calls(self.insns)

Fs = []
for i, e in enumerate(ENTRIES, 1):
    Fs.append(F(i, e))
P('CACHE_DONE', len(Fs), 'INSNS_TOTAL', sum(f.nins for f in Fs), 'MAX_INSNS', max(f.nins for f in Fs))

# --- A1 ---
cls = collections.defaultdict(list)
for f in Fs:
    cls[f.key].append(f)
clist = sorted(cls.values(), key=lambda x: (-len(x), x[0].idx))
P('A1_CLASS_COUNT', len(clist))
hist = collections.Counter(len(c) for c in clist)
P('A1_HIST', ' '.join('%d:%d' % (k,v) for k,v in sorted(hist.items())))
# 90% coverage min classes
cum = 0
min90 = 0
for c in clist:
    cum += len(c)
    min90 += 1
    if cum >= 0.9*len(Fs):
        break
P('A1_MIN_CLASSES_90PCT', min90, 'COVERED', cum, 'PCT', round(100.0*cum/len(Fs),2))
singles = sum(1 for c in clist if len(c)==1)
P('A1_SINGLETONS', singles)

# --- A2: top 11 classes ---
for rank, c in enumerate(clist[:11], 1):
    P('A2_CLASS', rank, 'SIZE', len(c), 'NINS', c[0].nins, 'FSIZE', c[0].fsize)
    idxs = [f.idx for f in c]
    if len(idxs) > 100:
        P('A2_IDXS_FIRST20', ' '.join(map(str, idxs[:20])))
        P('A2_IDXS_LAST5', ' '.join(map(str, idxs[-5:])))
        P('A2_IDXS_TOTAL', len(idxs))
    else:
        P('A2_IDXS_ALL', ' '.join(map(str, idxs)))
    # 3 distinct members disasm
    for f in c[:3]:
        P('A2_DISASM_MEMBER', f.idx, hex(f.entry))
        for ln in disasm_text(f.entry).splitlines():
            P('  ', ln)
        P('A2_DISASM_END', f.idx)

# --- A3: top 3 classes O2, 4 members each ---
for rank, c in enumerate(clist[:3], 1):
    P('A3_CLASS', rank, 'SIZE', len(c))
    m = c[:4]
    first = m[0]
    P('A3_FIRST_MEMBER', first.idx, hex(first.entry), 'WRITES', ','.join(hex(x) for x in first.writes))
    diffs = set()
    for f in m:
        P('A3_MEMBER', f.idx, hex(f.entry), 'WRITES', ','.join(hex(x) for x in f.writes))
        if f.writes and first.writes and len(f.writes)==len(first.writes):
            d = tuple(a-b for a,b in zip(f.writes, first.writes))
            diffs.add(d)
            P('A3_DIFF', f.idx, ','.join('%+x'%x for x in d))
    P('A3_DIFFSET_SIZE', len(diffs), 'DIFFS', sorted(diffs) if diffs else None)

# --- A4: largest class index step histogram ---
big = clist[0]
idxs = sorted(f.idx for f in big)
steps = collections.Counter(idxs[i+1]-idxs[i] for i in range(len(idxs)-1))
P('A4_BIG_SIZE', len(big), 'IDXS_ALL', ' '.join(map(str, idxs)))
P('A4_STEP_HIST', ' '.join('%d:%d'%(k,v) for k,v in sorted(steps.items(), key=lambda kv:-kv[1])))

# --- A5: indices 47..120 ---
for f in Fs[46:120]:
    P('A5', f.idx, hex(f.entry), 'SIZE', f.fsize, 'NINS', f.nins,
      'WRITES', ','.join(hex(x) for x in f.writes),
      'READS', ','.join(hex(x) for x in f.reads),
      'CALLS', ','.join(hex(x) for x in f.calls))

# --- A6: all writes, page aggregation ---
slots = set()
for f in Fs:
    for w in f.writes:
        slots.add(w)
pages = collections.defaultdict(list)
for s in slots:
    pages[s & ~0xff].append(s)
P('A6_DISTINCT_SLOTS', len(slots), 'PAGES', len(pages))
page_rows = []
for pg, ss in sorted(pages.items()):
    # member index range: indices of functions writing any slot in this page
    members = [f.idx for f in Fs if any((w & ~0xff)==pg for w in f.writes)]
    page_rows.append((pg, len(ss), min(members) if members else -1, max(members) if members else -1))
P('A6_PAGE_COUNT', len(page_rows))
if len(page_rows) > 120:
    filt = [r for r in page_rows if r[1]>=20]
    P('A6_PAGES_GE20', len(filt))
    for pg,n,mi,ma in filt:
        P('A6_PAGE', hex(pg), 'SLOTS', n, 'MEMBER_RANGE', mi, ma)
else:
    for pg,n,mi,ma in page_rows:
        P('A6_PAGE', hex(pg), 'SLOTS', n, 'MEMBER_RANGE', mi, ma)

# --- A7: key calls ---
TARGETS = {0x4cad50:'tan', 0x4cade0:'angletab', 0x7c5f00:'ftol'}
hits = []
for f in Fs:
    for c in f.calls:
        if c in TARGETS:
            hits.append((f.idx, hex(f.entry), hex(c), TARGETS[c]))
P('A7_HITS', len(hits))
for h in hits:
    P('A7_HIT', *h)

# --- N1: random 20 indices seed 270 ---
random.seed(270)
samp = random.sample(range(1, len(Fs)+1), 20)
for idx in samp:
    f = Fs[idx-1]
    size = len(cls[f.key])
    P('N1', idx, hex(f.entry), 'CLASS_SIZE', size)

# --- N2: no-mask equivalence classes ---
cls2 = collections.defaultdict(list)
for f in Fs:
    cls2[f.key_nomask].append(f)
P('N2_CLASS_COUNT_NOMASK', len(cls2), 'VS_MASK', len(clist))

# --- N3: random 20 .text addresses seed 271, not in table ---
random.seed(271)
rnd = []
while len(rnd) < 20:
    off = random.randrange(0, TEXT_END-TEXT_VA-16)
    va = TEXT_VA + off
    if va not in ENTRY_SET:
        ins = func_insns(va)
        if ins:
            rnd.append((va, norm(ins, mask=True)))
for va, k in rnd:
    P('N3', hex(va), 'IN_KNOWN_CLASS', k in cls, 'CLASS_SIZE_IF_KNOWN', len(cls[k]) if k in cls else 0)

# write raw output
with open(os.path.join(OUT,'FULL.txt'),'w') as fo:
    fo.write('\n'.join(R)+'\n')
P('DONE')
