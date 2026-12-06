#!/usr/bin/env python3
# R244-E1 独立复算：gamemd.exe 每类 vfptr 数量模型
# 只读；仅借用 _r237_r17/lib.py 的 DATA/SECS/FSIZE/TEXT 边界，rd32/cstr 自行 bisect 实现。
# 不开 capstone detail，不做任何全段反汇编。
import bisect
import collections
import datetime
import hashlib
import sys

BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, BASE + '/_r237_r17')
import lib

DATA = lib.DATA
SECS = lib.SECS
FSIZE = lib.FSIZE
PE_PATH = lib.PE_PATH
TEXT_LO, TEXT_HI = lib.TEXT_VA0, lib.TEXT_VA1

_SEC_BASES = sorted(s[5] for s in SECS)
_BY_BASE = {s[5]: s for s in SECS}


def _locate(va):
    i = bisect.bisect_right(_SEC_BASES, va) - 1
    return _BY_BASE[_SEC_BASES[i]] if i >= 0 else None


def rd32(va):
    s = _locate(va)
    if s is None:
        return None
    base, rs, raw = s[5], s[4], s[3]
    if va < base or va + 4 > base + rs:
        return None
    off = raw + (va - base)
    if off + 4 > FSIZE:
        return None
    return int.from_bytes(DATA[off:off + 4], 'little')


def cstr(va, maxlen=160):
    s = _locate(va)
    if s is None:
        return None
    base, rs, raw = s[5], s[4], s[3]
    if va < base or va >= base + rs:
        return None
    off = raw + (va - base)
    end = DATA.find(b'\x00', off, min(off + maxlen, FSIZE))
    return None if end < 0 else DATA[off:end]


def sec_name(va):
    s = _locate(va)
    if s is None:
        return None
    return s[0] if s[5] <= va < s[5] + max(s[2], s[4]) else None


def in_rdata_data(va):
    return sec_name(va) in ('.rdata', '.data')


def in_text(va):
    return TEXT_LO <= va < TEXT_HI


def s32(v):
    return (v - 0x100000000) if (v is not None and v & 0x80000000) else v


def dname(td):
    n = cstr(td + 8) if td is not None else None
    return n.decode('latin-1', 'replace') if n is not None else '<unreadable>'


def scan_positions(names):
    for s in SECS:
        if s[0] not in names:
            continue
        base, rs = s[5], s[4]
        p = base
        end = base + rs
        while p + 4 <= end:
            yield p
            p += 4


def h(va):
    return '0x%08x' % va if va is not None else 'None'


def line(tag, val):
    print('%s: %s' % (tag, val))


def hist_str(counter):
    return ' '.join('%s:%d' % (k, v) for k, v in sorted(counter.items(), key=lambda kv: kv[0]))


print('=== R244-E1 probe, self-computed from PE bytes ===')
print('utc=%s' % datetime.datetime.utcnow().isoformat())
line('pe', PE_PATH)
with open(PE_PATH, 'rb') as f:
    line('pe_sha256', hashlib.sha256(f.read()).hexdigest())
line('imagebase', h(lib.IMAGEBASE))
line('text_range', '%s..%s' % (h(TEXT_LO), h(TEXT_HI)))
for s in SECS:
    line('section', '%-8s va=%s vsz=0x%x raw=0x%x rsz=0x%x base=%s' % (s[0], h(s[1]), s[2], s[3], s[4], h(s[5])))

# ---- 1) COL 普查 ----
cols = []
colset = set()
for p in scan_positions(('.rdata', '.data')):
    if rd32(p) != 0:
        continue
    td = rd32(p + 0x0c)
    if td is None:
        continue
    n = cstr(td + 8)
    if n is None or not n.startswith(b'.?A'):
        continue
    chd = rd32(p + 0x10)
    if chd is None:
        continue
    nb = rd32(chd + 8)
    if nb is None or not (1 <= nb <= 64):
        continue
    bca = rd32(chd + 0x0c)
    if bca is None or not in_rdata_data(bca):
        continue
    rec = dict(p=p, td=td, chd=chd, nb=nb, bca=bca,
               mdisp=s32(rd32(p + 0x04)), name=n.decode('latin-1', 'replace'),
               sec=sec_name(p))
    cols.append(rec)
    colset.add(p)

print('\n--- 1) COL census ---')
line('COL_total', len(cols))
line('COL_pSelf_eq_p', sum(1 for r in cols if rd32(r['p'] + 0x14) == r['p']))
line('COL_by_section', hist_str(collections.Counter(r['sec'] for r in cols)))
line('CHD_distinct', len(set(r['chd'] for r in cols)))

# ---- 2) vtable 实址普查 ----
vslots = []
refcnt = collections.Counter()
for v in scan_positions(('.rdata', '.data')):
    prev = rd32(v - 4)
    if prev is None or prev not in colset:
        continue
    tgt = rd32(v)
    if tgt is None or not in_text(tgt):
        continue
    vslots.append((v, prev, tgt))
    refcnt[prev] += 1

print('\n--- 2) vtable slot census ---')
line('vtable_slot_total', len(vslots))
line('COL_referenced_distinct', len(refcnt))
line('COL_refcount_hist', hist_str(collections.Counter(refcnt.values())))
viol = [c for c in colset if refcnt[c] != 1]
line('COL_ref_ne_1_counterexamples', len(viol))
for c in sorted(viol)[:12]:
    line('  ref_ne_1', '%s refs=%d td=%s' % (h(c), refcnt[c], dname(rd32(c + 0x0c))))

# ---- 3) 按 td 聚合 COL ----
td_cols = collections.defaultdict(list)
for r in cols:
    td_cols[r['td']].append(r)

print('\n--- 3) aggregate by td ---')
line('class_count', len(td_cols))
line('COL_per_class_hist', hist_str(collections.Counter(len(v) for v in td_cols.values())))
line('multi_CHD_classes', sum(1 for v in td_cols.values() if len(set(r['chd'] for r in v)) > 1))

# ---- 4) 每类 BCA mdisp 集合与差额 ----
info = {}
for td, recs in td_cols.items():
    chd = recs[0]['chd']
    nb = recs[0]['nb']
    bca = recs[0]['bca']
    bca_recs = []
    for i in range(nb):
        bcd = rd32(bca + 4 * i)
        if bcd is None:
            continue
        pTD = rd32(bcd)
        bca_recs.append(dict(pTD=pTD, mdisp=s32(rd32(bcd + 0x08)), bcd=bcd))
    mdset = set(r['mdisp'] for r in bca_recs)
    mdset.add(0)
    col_md = set(r['mdisp'] for r in recs)
    info[td] = dict(name=recs[0]['name'], chd=chd, bca=bca, nb=nb,
                    bca_recs=bca_recs, mdset=mdset, col_md=col_md,
                    distinct=len(mdset), col_count=len(recs),
                    diff=len(recs) - len(mdset))

print('\n--- 4) BCA distinct mdisp vs COL count ---')
line('distinct_mdisp_hist', hist_str(collections.Counter(v['distinct'] for v in info.values())))
line('diff_COL_minus_distinct_hist', hist_str(collections.Counter(v['diff'] for v in info.values())))
line('diff_eq_-21', sum(1 for v in info.values() if v['diff'] == -21))
line('diff_eq_+21', sum(1 for v in info.values() if v['diff'] == 21))
neg = [(td, v) for td, v in info.items() if v['diff'] < 0]
line('diff_negative_class_count', len(neg))
print('diff_negative_classes (name | bca_recs | distinct_mdisp | col_count | diff):')
for td, v in sorted(neg, key=lambda kv: (kv[1]['diff'], kv[1]['name'])):
    print('  %s | %d | %d | %d | %d' % (v['name'], len(v['bca_recs']), v['distinct'], v['col_count'], v['diff']))

# ---- 5) 差值<0：无 COL 的 mdisp 及其 pTD 归属 ----
print('\n--- 5) missing mdisp and their BCA pTD (diff<0 classes) ---')
for td, v in sorted(neg, key=lambda kv: (kv[1]['diff'], kv[1]['name'])):
    missing = sorted(v['mdset'] - v['col_md'])
    line('CLASS', '%s | missing_count=%d | td=%s | chd=%s | bca=%s' %
         (v['name'], len(missing), h(td), h(v['chd']), h(v['bca'])))
    for md in missing:
        rows = [r for r in v['bca_recs'] if r['mdisp'] == md]
        tags = []
        for r in rows:
            pTD = r['pTD']
            own = pTD in td_cols
            zero = any(x['mdisp'] == 0 for x in td_cols.get(pTD, []))
            tags.append('%s(is_class=%s,has_mdisp0_COL=%s,cols=%d)' %
                        (dname(pTD), own, zero, len(td_cols.get(pTD, []))))
        line('  mdisp', '%d pTD_recs=%d %s' % (md, len(rows), ' ; '.join(tags)))

# ---- 6) 正反控 ----
print('\n--- 6) positive/negative controls ---')
ctrl_rdata = 0
for v in scan_positions(('.rdata', '.data')):
    prev = rd32(v - 4)
    if prev is None or prev not in colset:
        continue
    tgt = rd32(v)
    if tgt is not None and sec_name(tgt) == '.rdata':
        ctrl_rdata += 1
line('control_target_in_rdata', ctrl_rdata)

ctrl_nonzero = 0
for v in scan_positions(('.rdata', '.data')):
    prev = rd32(v - 4)
    if prev is None or prev == 0:
        continue
    tgt = rd32(v)
    if tgt is not None and in_text(tgt):
        ctrl_nonzero += 1
line('control_prev_any_nonzero_target_in_text', ctrl_nonzero)
line('DONE', 'ok')
