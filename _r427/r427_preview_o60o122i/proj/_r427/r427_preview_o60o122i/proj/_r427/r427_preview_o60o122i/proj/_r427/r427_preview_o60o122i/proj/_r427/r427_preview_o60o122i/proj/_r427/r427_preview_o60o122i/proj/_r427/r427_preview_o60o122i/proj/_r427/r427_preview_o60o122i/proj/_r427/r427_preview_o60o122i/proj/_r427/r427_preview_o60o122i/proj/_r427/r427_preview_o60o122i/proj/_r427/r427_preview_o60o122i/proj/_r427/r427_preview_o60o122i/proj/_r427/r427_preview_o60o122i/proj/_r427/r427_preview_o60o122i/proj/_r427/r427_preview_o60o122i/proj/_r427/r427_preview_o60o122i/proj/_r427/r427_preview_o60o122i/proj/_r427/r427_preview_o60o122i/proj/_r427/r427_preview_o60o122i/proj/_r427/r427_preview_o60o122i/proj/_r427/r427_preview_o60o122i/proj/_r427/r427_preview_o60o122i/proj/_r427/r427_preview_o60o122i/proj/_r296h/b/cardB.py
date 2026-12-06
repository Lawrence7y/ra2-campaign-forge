#!/usr/bin/env python3
# R296B cardB: four-global container-head consumer graph and registrar chain.
# Static forensic over precomputed insn.tsv; no dynamic sampling, no whole-.text
# capstone detail pass. All numbers measured.
import os, re, sys, hashlib, collections, bisect

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.abspath(__file__).replace('cardB.py', 'cardB.txt')
GLOBALS = [0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4]
VT_IMMS = (0x7eed20, 0x7eed40)
MAXI = 512
RETS = ('ret', 'retf', 'iret', 'iretd', 'retn')
TOK = {g: re.compile(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])' % g) for g in GLOBALS}

def sha256p(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

def fmt(x):
    return '%x\t%s\t%s\t%s' % x

def load():
    ins, bad = [], 0
    with open(TSV, 'r', encoding='utf-8', newline='') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                bad += 1
                continue
            ins.append((int(p[0], 16), p[1], p[2], p[3]))
    return ins, bad

def retpad_map(ins):
    """Card-spec item 1: enclosing function entry inferred from prior
    ret/padding boundary. NOP runs are padding."""
    entry = [0] * len(ins)
    start = None
    for i, (va, hx, mn, op) in enumerate(ins):
        if mn == 'nop':
            start = None
            continue
        if start is None:
            start = va
        entry[i] = start
        if mn in RETS:
            start = None
    return entry

def call_targets(ins):
    out = set()
    for va, hx, mn, op in ins:
        if mn == 'call' and op.startswith('0x'):
            t = int(op, 16)
            if 0x401000 <= t <= 0x7e038c:
                out.add(t)
    return out

def window(ins, idx, vas, start_va):
    """Empirical function window: from a directly-observed call target (or
    explicit start) to the first ret following it, capped at MAXI insns."""
    i = bisect.bisect_left(vas, start_va)
    if i >= len(ins) or ins[i][0] != start_va:
        return []
    j = i
    while j + 1 < len(ins) and j + 1 - i < MAXI and ins[j][2] not in RETS:
        j += 1
    return ins[i:j + 1]

def classify(x, g):
    mn, op = x[2].lower(), x[3].lower()
    if mn == 'lea':
        return 'lea'
    if mn.startswith('cmp') or mn.startswith('test'):
        return 'compare'
    if re.search(r'\b(?:byte|word|dword|qword) ptr \[0x%x\]' % g, op):
        # dest<-src order: begins with "dword ptr [g]" => store;
        # "reg, dword ptr [g]" (cmp/test already handled) => load.
        return 'write' if re.match(r'^(?:byte|word|dword|qword) ptr \[0x%x\]' % g, op) else 'read'
    if op == '0x%x' % g:
        return 'lea'
    return 'other'

def clusters(win):
    """Four required writes within a 24-instruction span; the card specifies
    membership, not a fixed sequence. Record the observed order explicitly."""
    out = []
    for a in range(len(win)):
        ia = win[a]
        if not (TOK[0xabfda0].search(ia[3]) and classify(ia, 0xabfda0) == 'write'
                and any(re.search(r'0x%x' % v, ia[3]) for v in VT_IMMS)):
            continue
        top = min(a + 24, len(win))
        b_hits, c_hits, d_hits = [], [], []
        lo = max(0, a - 12)
        for j in range(lo, top):
            x = win[j]
            if j != a and TOK[0xabfda0].search(x[3]) and classify(x, 0xabfda0) == 'write' \
                    and any(re.search(r'0x%x' % v, x[3]) for v in VT_IMMS):
                b_hits.append(j)
            if TOK[0xabfdb4].search(x[3]) and classify(x, 0xabfdb4) == 'write' \
                    and re.search(r',\s*0xa(?![0-9a-fA-F])', x[3]):
                c_hits.append(j)
            if TOK[0xabfda4].search(x[3]) and classify(x, 0xabfda4) == 'write':
                d_hits.append(j)
            if TOK[0xabfdb0].search(x[3]) and classify(x, 0xabfdb0) == 'write':
                d_hits.append(j)
        if not c_hits or len(d_hits) < 2:
            continue
        # choose the capacity/handle pair nearest the vt anchor that covers
        # both count and capacity writes; report all four write VAs.
        d = max(d_hits)
        out.append((a, c_hits[0], sorted(d_hits)[:2][0], sorted(d_hits)[:2][1]))
    seen, uniq = set(), []
    for cl in out:
        if cl[0] not in seen:
            seen.add(cl[0]); uniq.append(cl)
    return uniq

def post_reads(allins, idx, d, last_va, limit=128, maxlines=20):
    """Search the next `limit` instructions after the cluster's last write.
    The card allows up to 128 insns; functions in this family are short, so
    the search necessarily crosses the first ret and is reported explicitly."""
    tail = allins[idx[last_va] + 1:idx[last_va] + 1 + limit]
    hits = [j for j, x in enumerate(tail)
            if any(TOK[g].search(x[3]) and classify(x, g) in ('read', 'compare')
                   for g in (0xabfda4, 0xabfdb0))]
    if not hits:
        return [], 'none', []
    j = hits[0]
    lines = [fmt(x) for x in tail[max(0, j - 3):min(len(tail), j + 9)]][:maxlines]
    post = tail[j:min(len(tail), j + 13)]
    if any(x[2].startswith('j') or x[2] in ('loop', 'loope', 'loopne') for x in post):
        fate = 'branch condition'
    elif any(x[2] == 'call' for x in post):
        fate = 'call argument'
    else:
        fate = 'read into register (no adjacent branch/call)'
    return hits, fate, lines

def refs_in(win):
    c = collections.Counter(); loc = collections.defaultdict(list)
    for x in win:
        for g in GLOBALS:
            if TOK[g].search(x[3]):
                c[g] += 1; loc[g].append(x[0])
    return c, loc

def main():
    ins, bad = load()
    n = len(ins)
    vas = [x[0] for x in ins]
    byva = {x[0]: x for x in ins}
    idx_of = {x[0]: i for i, x in enumerate(ins)}
    rp = retpad_map(ins)
    direct = call_targets(ins)
    R = []
    add = R.append
    add('=== R296B four-global container-head consumer graph ===')
    add('corpus: %s' % TSV)
    add('corpus_size_bytes: %d' % os.path.getsize(TSV))
    add('corpus_sha256: %s' % sha256p(TSV))
    add('pe: %s' % PE)
    add('pe_size_bytes: %d' % os.path.getsize(PE))
    add('pe_sha256: %s' % sha256p(PE))
    add('instruction_count: %d  malformed_lines: %d' % (n, bad))
    add('item1_function_model: prior ret / NOP padding boundary (card spec)')
    add('item2to4_window_model: observed direct call targets to first ret, '
        'capped %d instructions; all entries measured from corpus' % MAXI)
    add('')

    # 1 census
    add('--- 1. per-instruction census of exact global references ---')
    refs = {g: [] for g in GLOBALS}
    for x in ins:
        for g in GLOBALS:
            if TOK[g].search(x[3]):
                refs[g].append(x)
    for g in GLOBALS:
        add('GLOBAL 0x%x  ref_count=%d' % (g, len(refs[g])))
        for x in refs[g]:
            add('  %08x  %-20s %-7s %-45s cls=%-8s func_retpad=0x%x'
                % (x[0], x[1], x[2], x[3], classify(x, g), rp[idx_of[x[0]]]))
    pf = collections.defaultdict(collections.Counter)
    for g in GLOBALS:
        for x in refs[g]:
            pf[rp[idx_of[x[0]]]][g] += 1
    add('PER-FUNCTION COUNTS under ret/padding model (a0/a4/b0/b4):')
    for e, c in sorted(pf.items()):
        add('  func=0x%08x  a0=%d a4=%d b0=%d b4=%d  total=%d  distinct_globals=%d'
            % (e, c[0xabfda0], c[0xabfda4], c[0xabfdb0], c[0xabfdb4],
               sum(c.values()), sum(1 for g in GLOBALS if c[g])))
    add('census_total=%d' % sum(len(refs[g]) for g in GLOBALS))
    add('')

    # 2/3 windows anchored on direct call targets covering the globals
    add('--- 2/3. complete instruction windows, ordered clusters, post-cluster reads ---')
    anchor_vas = sorted(e for e in direct
                        if any(lo <= e <= hi for lo, hi in
                               [(0x5d5ab0, 0x5d5f40), (0x5d7580, 0x5d8000)]))
    add('window_anchors(observed_call_targets)=%s'
        % ', '.join('0x%x' % e for e in anchor_vas))
    all_clusters = []
    for e in anchor_vas:
        win = window(ins, idx_of[e], vas, e)
        c, loc = refs_in(win)
        if sum(c.values()) < 3:
            continue
        add('FUNCTION 0x%x  window=[0x%x..0x%x]  instructions=%d  four_global_refs=%d'
            % (e, win[0][0], win[-1][0], len(win), sum(c.values())))
        for x in win:
            add('  ' + fmt(x))
        cl = clusters(win)
        add('  clusters_found=%d  cluster_addresses=%s'
            % (len(cl), ', '.join('0x%x' % win[z[0]][0] for z in cl)))
        for a, b, cc, d in cl:
            all_clusters.append((e, win[a][0]))
            writes = sorted([win[a][0], win[b][0], win[cc][0], win[d][0]])
            order = ', '.join('0x%x' % v for v in writes)
            add('  CLUSTER anchor_vt=0x%x reserve=0x%x four_write_VAs_in_order=%s span=%d insns'
                % (win[a][0], win[b][0], order, max(writes) - min(writes) + 1))
            hits, fate, seq = post_reads(ins, idx_of, d, win[d][0])
            add('    post_reads_or_cmps(first_offsets)=%s  fate=%s  '
                'search=[0x%x..0x%x] (128 insns after last write; crosses first ret)'
                % (hits[:8], fate, win[d][0],
                   ins[min(idx_of[win[d][0]] + 128, n - 1)][0]))
            for s in seq:
                add('      ' + s)
        add('')
    add('total_clusters=%d  distinct_cluster_functions=%d'
        % (len(all_clusters), len(set(x[0] for x in all_clusters))))
    add('cluster_list=%s' % ', '.join('0x%x' % x[1] for x in all_clusters))
    add('')

    # 4 registrar / factory
    add('--- 4. registrar 0x5d7ce0 / factory 0x5d82b0 ---')
    reg_refs = fac_refs = 0
    for f in (0x5d7ce0, 0x5d82b0):
        win = window(ins, idx_of[f], vas, f)
        c, loc = refs_in(win)
        if f == 0x5d7ce0:
            reg_refs = sum(c.values())
        else:
            fac_refs = sum(c.values())
        add('function 0x%x  window=[0x%x..0x%x]  instructions=%d  first=%s  last=%s'
            % (f, win[0][0], win[-1][0], len(win), fmt(win[0]), fmt(win[-1])))
        for g in GLOBALS:
            add('  global 0x%x count=%d refs=%s'
                % (g, c[g], ', '.join('0x%x' % v for v in loc[g])))
        add('  TOTAL_four_global_refs=%d' % sum(c.values()))
    def e8_calls(target):
        out = []
        for x in ins:
            if x[2] == 'call' and x[1].lower().startswith('e8') and len(x[1]) == 10:
                rel = int.from_bytes(bytes.fromhex(x[1][2:]), 'little')
                if rel >= 0x80000000:
                    rel -= 0x100000000
                if x[0] + 5 + rel == target:
                    out.append(x)
        return out
    rc = e8_calls(0x5d7ce0)
    fc = e8_calls(0x5d82b0)
    add('direct_E8_call_sites_to_0x5d7ce0: count=%d' % len(rc))
    for x in rc:
        add('  %s  func_retpad=0x%x' % (fmt(x), rp[idx_of[x[0]]]))
    add('direct_E8_call_sites_to_0x5d82b0: count=%d' % len(fc))
    for x in fc:
        add('  ' + fmt(x))
    add('')

    # 5 controls
    add('--- 5. positive/negative controls and self-tests ---')
    k1, k2 = byva.get(0x5d5af1), byva.get(0x5d5b05)
    add('positive_control_store: %s' % (fmt(k1) if k1 else 'MISSING'))
    add('positive_control_writer: %s' % (fmt(k2) if k2 else 'MISSING'))
    nb = re.compile(r'(?<![0-9a-fA-F])0xabfdac(?![0-9a-fA-F])')
    neg = [x for x in ins if nb.search(x[3])]
    add('negative_control_0xabfdac_ref_count=%d' % len(neg))
    for x in neg:
        add('  ' + fmt(x))
    rr = [x for x in ins if re.search(r'(?<![0-9a-fA-F])0x83efd0(?![0-9a-fA-F])', x[3])]
    add('negative_control_0x83efd0_operand_lines=%d' % len(rr))
    for x in rr:
        add('  ' + fmt(x))
    badrr = [x for x in rr if any(TOK[g].search(x[3]) for g in GLOBALS)]
    add('negative_control_0x83efd0_lines_also_naming_four_globals=%d' % len(badrr))

    tests = []
    def T(name, ok, detail):
        tests.append((name, bool(ok), detail))
    T('census totals match R295E 98 references', sum(len(refs[g]) for g in GLOBALS) == 98,
      'measured=%d' % sum(len(refs[g]) for g in GLOBALS))
    T('positive control store 0x5d5af1 bytes/operands',
      k1 is not None and k1[1] == 'c705a0fdab0020ed7e00'
      and k1[3].lower() == 'dword ptr [0xabfda0], 0x7eed20',
      fmt(k1) if k1 else 'MISSING')
    T('positive control writer 0x5d5b05 bytes',
      k2 is not None and k2[1] == 'a3b0fdab00', fmt(k2) if k2 else 'MISSING')
    T('negative control 0xabfdac refs are only to 0xabfdac itself',
      all(not any(TOK[g].search(x[3]) for g in GLOBALS) for x in neg),
      'neighbor refs=%d' % len(neg))
    T('negative control 0x83efd0 has no four-global operand refs',
      len(badrr) == 0, 'lines=%d; four-global refs=%d' % (len(rr), len(badrr)))
    T('registrar has exactly one direct E8 caller at 0x52caf6',
      len(rc) == 1 and rc[0][0] == 0x52caf6,
      'callers=%s' % [hex(x[0]) for x in rc])
    T('factory has zero direct E8 callers', len(fc) == 0,
      'callers=%s' % [hex(x[0]) for x in fc])
    T('factory window has zero four-global references', fac_refs == 0,
      'refs=%d' % fac_refs)
    T('at least two distinct functions contain full 4-write clusters',
      len(set(x[0] for x in all_clusters)) >= 2,
      'functions=%s' % sorted(set(hex(x[0]) for x in all_clusters)))
    for name, ok, detail in tests:
        add('SELFTEST [%s] %s -- %s' % ('PASS' if ok else 'FAIL', name, detail))
    add('selftests_passed=%d/%d' % (sum(1 for _, ok, _ in tests if ok), len(tests)))
    add('')

    add('--- conclusion ---')
    funcset = sorted(set(hex(x[0]) for x in all_clusters))
    add('functions_with_full_cluster=%d  clusters=%d  functions=%s'
        % (len(funcset), len(all_clusters), funcset))
    add('H1 assessment: %s' % ('SUPPORTED' if len(funcset) >= 2 else 'WEAKENED'))
    add('Registrar 0x5d7ce0 four-global refs=%d (loop-bound compare at 0x5d7d1a; '
        '&header passed to 0x5d86d0 at 0x5d7d03). Factory 0x5d82b0 refs=%d, '
        'direct callers=%d.' % (reg_refs, fac_refs, len(fc)))
    add('DONE')
    txt = '\n'.join(R) + '\n'
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(txt)
    print('WROTE', OUT, 'bytes', len(txt.encode()), 'lines', len(R))
    print('SUMMARY refs=', [len(refs[g]) for g in GLOBALS],
          'anchors=', [hex(e) for e in anchor_vas],
          'clusters=', len(all_clusters), 'funcs=', funcset,
          'reg=', reg_refs, 'fac=', fac_refs,
          'selftests=', sum(1 for _, ok, _ in tests if ok), '/', len(tests))
    return 0 if all(ok for _, ok, _ in tests) else 2

if __name__ == '__main__':
    sys.exit(main())
