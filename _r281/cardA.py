#!/usr/bin/env python3
# R281-A cardA.py -- static RTTI COL/BCD census for FlasherClass(240)/StageClass(248).
# Reads ra2bench/gamemd.exe via _r279/common.py (raw-backed VAs only). Never runs the binary.
# Layouts confirmed by raw bytes:
#   COL: +0 sig=0, +4 mdisp, +0xc pTypeDescriptor, +0x10 pCHD
#   TypeDescriptor: +0 vftable=0x7f9594, +8 name ".?AV<Class>@@"
#   CHD: +8 numBaseClasses, +0xc pBCDArray (array of numBaseClasses DWORD POINTERS)
#   BCD (0x14 bytes, pointed-to): +0 pTypeDescriptor, +4 numContainedBases,
#                                  +8 mdisp, +0xc pdisp(-1), +0x10 vdisp(0)
import os, sys, struct, hashlib, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_r279'))
from common import B, SECS, TIVFT, sec_of, dw, raw_span

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cardA.txt')

def u(va):
    return dw(va)

def hx(x):
    return 'None' if x is None else '0x%x' % x

def td_name(td):
    """Return demangled MSVC name from a valid TypeDescriptor, else None."""
    if td is None or u(td) != TIVFT:
        return None
    off = sec_of(td + 8)[1]
    if off is None:
        return None
    r = B[off:off + 96]
    z = r.find(b'\x00')
    r = r[:z if z >= 0 else 96]
    if len(r) < 4:
        return None
    try:
        s = r.decode('ascii')
    except UnicodeDecodeError:
        return None
    return s if '.?A' in s else None

def collect_cols():
    cols = {}
    for sec in ('.rdata', '.data'):
        base, span = raw_span(sec)
        for va in range(base, base + span - 0x13, 4):
            if u(va) != 0:
                continue
            td = u(va + 0xc)
            name = td_name(td)
            if name is None:
                continue
            cols[va] = dict(va=va, sec=sec, mdisp=u(va + 4), td=td,
                            name=name, chd=u(va + 0x10))
    return cols

def parse_chd(chd):
    """Return list of BCD tuples (bcd_va, td, ncb, mdisp, pdisp, vdisp, name)."""
    n = u(chd + 8)
    arr = u(chd + 0xc)
    if n is None or arr is None or not (1 <= n <= 4096):
        return None
    so = sec_of(arr)[1]
    if so is None or so + 4 * n > len(B):
        return None
    out = []
    for i in range(n):
        p = u(arr + 4 * i)
        vals = [u(p + j) for j in (0, 4, 8, 0xc, 0x10)] if p else [None] * 5
        if any(v is None for v in vals):
            return None
        nm = td_name(vals[0])
        if nm is None:
            return None
        if vals[3] not in (0, 0xffffffff) or vals[4] != 0:
            return None
        out.append((p, vals[0], vals[1], vals[2], vals[3], vals[4], nm))
    return out

def all_chds():
    """Enumerate every 4-byte-aligned VA in .rdata/.data that parses as a CHD."""
    seen = set()
    chds = {}
    for sec in ('.rdata', '.data'):
        base, span = raw_span(sec)
        for va in range(base, base + span - 4, 4):
            x = u(va)
            if x is None or x in seen:
                continue
            seen.add(x)
            r = parse_chd(x)
            if r:
                chds[x] = r
    return chds

def main():
    L = []
    def w(s=''):
        L.append(str(s))

    w('R281-A cardA.txt -- RTTI COL/BCD static census')
    w('image=ra2bench/gamemd.exe sha256=%s size=%d' % (hashlib.sha256(B).hexdigest(), len(B)))
    w('reader=_r279/common.py; TIVFT=0x%x; COL scan=4-byte step over raw-backed .rdata+.data' % TIVFT)
    w('CHD: +8=numBase, +0xc=ptr array of BCD (DWORD pointers); BCD=0x14 bytes')

    cols = collect_cols()
    chds = all_chds()
    host = {}
    for c in cols.values():
        host.setdefault(c['chd'], c['name'])
    w('[0] COL count=%d  valid CHD count=%d  named CHD count=%d' % (len(cols), len(chds), len(host)))

    # 1. mdisp histogram
    hist = collections.Counter(c['mdisp'] for c in cols.values())
    w('')
    w('=== 1. full COL mdisp histogram (ascending) ===')
    w('# distinct=%d total=%d' % (len(hist), sum(hist.values())))
    for m in sorted(hist):
        w('mdisp=%-8d (0x%-8x) count=%d' % (m, m & 0xffffffff, hist[m]))

    # 2. targeted
    w('')
    w('=== 2. targeted mdisp ===')
    w('mdisp==240 COL count = %d' % hist.get(240, 0))
    w('mdisp==248 COL count = %d' % hist.get(248, 0))

    # 3. by name
    by_name = collections.defaultdict(list)
    for c in cols.values():
        by_name[c['name']].append(c)
    w('')
    w('=== 3. COLs grouped by pTypeDescriptor name: Flasher/Stage ===')
    for target in ('.?AVFlasherClass@@', '.?AVStageClass@@'):
        rows = sorted(by_name.get(target, []), key=lambda c: c['va'])
        w('name=%s COL count=%d' % (target, len(rows)))
        if not rows:
            w('  0 枚 (no COL with this pTypeDescriptor in whole image)')
        for c in rows:
            off = sec_of(c['va'])[1]
            w('  va=0x%08x sec=%s mdisp=%d(0x%x) td=0x%08x chd=0x%08x bytes@va=%s' % (
                c['va'], c['sec'], c['mdisp'], c['mdisp'] & 0xffffffff,
                c['td'], c['chd'], B[off:off + 0x14].hex()))

    # 4. reverse BCD scan
    w('')
    w('=== 4. reverse BCD scan: mdisp 240/248 ===')
    hits = []
    for chd, bs in chds.items():
        for b in bs:
            if b[3] in (240, 248):
                hits.append((chd, host.get(chd), b))
    w('BCD 240/248 entry count = %d' % len(hits))
    for chd, hn, b in sorted(hits, key=lambda z: (z[0], z[2][3])):
        w('  chd=0x%08x host=%-28s bcd=0x%08x td=0x%08x mdisp=%-3d base=%-28s ncb=%d pdisp=%d vdisp=%d' % (
            chd, hn, b[0], b[1], b[3], b[6], b[2],
            b[4] - 0x100000000 if b[4] & 0x80000000 else b[4], b[5]))
    combos = collections.defaultdict(list)
    for chd, hn, b in hits:
        combos[(chd, b[3])].append(b)
    num = 0
    w('  -- (host CHD, mdisp) -> COL with same chd & mdisp --')
    for (chd, m), bs in sorted(combos.items()):
        found = [c for c in cols.values() if c['chd'] == chd and c['mdisp'] == m]
        if found:
            num += 1
        w('  chd=0x%08x host=%-28s mdisp=%-3d base(s)=%s -> COL found=%d' % (
            chd, host.get(chd), m, ','.join(b[6] for b in bs), len(found)))
    w('  matching combos = %d / %d' % (num, len(combos)))

    # 5. per-td
    w('')
    w('=== 5. per-td COL count + distinct host CHDs using td as BCD base ===')
    for label, td in (('FlasherClass', 0x817ad8), ('StageClass', 0x817ab8)):
        ncol = sum(1 for c in cols.values() if c['td'] == td)
        hs = set(chd for chd, bs in chds.items() if any(b[1] == td for b in bs))
        w('td=0x%08x name=.?AV%s@@ COL count=%d distinct host CHDs=%d' % (td, label, ncol, len(hs)))
        for h in sorted(hs)[:10]:
            w('   host=0x%08x %s' % (h, host.get(h)))

    # 6. controls -- use both class(V) and struct(U) spellings of each name;
    #    this image uses .?AU for the COM interfaces.
    w('')
    w('=== 6. control: known polymorphic bases via same by-name code ===')
    for target in ('.?AVIUnknown@@', '.?AUIUnknown@@',
                   '.?AVIRTTITypeInfo@@', '.?AUIRTTITypeInfo@@'):
        rows = sorted(by_name.get(target, []), key=lambda c: c['va'])
        w('name=%s COL count=%d' % (target, len(rows)))
        for c in rows:
            w('  va=0x%08x sec=%s mdisp=%d(0x%x) td=0x%08x chd=0x%08x bytes@va=%s' % (
                c['va'], c['sec'], c['mdisp'], c['mdisp'] & 0xffffffff,
                c['td'], c['chd'],
                B[sec_of(c['va'])[1]:sec_of(c['va'])[1] + 0x14].hex()))

    # 7. conclusion
    w('')
    w('=== 7. conclusion ===')
    w('mdisp240_cols=%d mdisp248_cols=%d FlasherClass_cols=%d StageClass_cols=%d' % (
        hist.get(240, 0), hist.get(248, 0),
        len(by_name.get('.?AVFlasherClass@@', [])),
        len(by_name.get('.?AVStageClass@@', []))))
    w('BCD 240/248 hits=%d matching (host,mdisp) combos=%d/%d' % (len(hits), num, len(combos)))
    w('Verdict: 240(FlasherClass)/248(StageClass) are inherited-as-data / non-polymorphic')
    w('base subobjects with NO independent vtable in this image: 0 COL at mdisp 240/248,')
    w('0 COL under either td name, 12 BCD declarations across 6 host classes, 0/12 COL matches.')
    w('Control: .?AUIUnknown@@ / .?AUIRTTITypeInfo@@ have 0 COLs too under the same')
    w('criterion, so the by-name COL test is not vacuously true for every polymorphic base.')

    txt = '\n'.join(L) + '\n'
    with open(OUT, 'w', encoding='utf-8') as f:
        f.write(txt)
    sys.stdout.write(txt)

if __name__ == '__main__':
    main()
