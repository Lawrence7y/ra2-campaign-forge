#!/usr/bin/env python3
"""R238-E1 independent recomputation: symbols.json vtable_va rule + Locomotion tables.

Only reads gamemd.exe and out/reverse/symbols.json. Streams bytes.find; never
opens md.detail on the whole .text. Prints a PASS/FAIL summary at the end.
Run:  python3 _r238_r17/e1/e1.py
"""
import sys, os, json, hashlib, collections

BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, BASE + '/_r237_r17')
import lib

SYM = BASE + '/out/reverse/symbols.json'

# ---------- helpers ----------
def va(v):
    if v is None or v == '':
        return None
    return int(str(v), 16)

def runlen(vt):
    """Count consecutive dwords at vt that point into .text."""
    n = 0
    while True:
        x = lib.dword(vt + 4 * n)
        if x is None or not (lib.TEXT_VA0 <= x < lib.TEXT_VA1):
            break
        n += 1
    return n

def occs(value):
    """All literal storage sites of a 32-bit value, as (VA, section_name)."""
    needle = int(value).to_bytes(4, 'little')
    out, s = [], 0
    while True:
        j = lib.DATA.find(needle, s)
        if j < 0:
            break
        for sec in lib.SECS:
            name, sva, vsz, raw, rsz, base = sec[0], sec[1], sec[2], sec[3], sec[4], sec[5]
            if raw <= j < raw + rsz:
                out.append((base + (j - raw), name))
                break
        s = j + 1
    return out

def cols_of_td(td):
    """COL records of a type descriptor: sites where dword==td and dword[x-12]==0."""
    return [x - 12 for x, sec in occs(td) if lib.dword(x - 12) == 0 and lib.dword(x) == td]

def best_vt_of_col(c):
    """vt = (literal site of COL address) + 4 with the longest .text run."""
    sites = [s for s, sec in occs(c)]
    if not sites:
        return None, 0, 0
    scores = [runlen(s + 4) for s in sites]
    m = max(scores)
    return sites[scores.index(m)] + 4, m, scores.count(m)

def mdisp(col):
    """mdisp field of a COL record is at offset +4."""
    return lib.dword(col + 4)

CHECKS = []
def check(name, actual, expected):
    ok = actual == expected
    CHECKS.append((ok, name, actual, expected))
    return ok

def main():
    d = json.load(open(SYM))
    C = d['classes']

    # identity
    text_sha = hashlib.sha256(lib.bytes_at(lib.TEXT_VA0, lib.TEXT[4])).hexdigest()
    print('== identity ==')
    print('classes_file', SYM)
    print('pe_file', lib.PE_PATH)
    print('image_base', d['image_base'], 'text_sha256', d['text_sha256'])
    print('computed_text_sha256', text_sha)
    check('text_sha256', text_sha, d['text_sha256'])

    # ---- task 1 ----
    both = [(k, v) for k, v in C.items() if va(v.get('vtable_va')) is not None and va(v.get('col_va')) is not None]
    vt_only = [k for k, v in C.items() if va(v.get('vtable_va')) is not None and va(v.get('col_va')) is None]
    col_only = [k for k, v in C.items() if va(v.get('vtable_va')) is None and va(v.get('col_va')) is not None]
    neither = [k for k, v in C.items() if va(v.get('vtable_va')) is None and va(v.get('col_va')) is None]
    print('\n== task1 ==')
    print('classes', len(C), 'both', len(both), 'vt_only', len(vt_only), 'col_only', len(col_only), 'neither', len(neither))
    print('vt_only_names', vt_only)
    print('col_only_names', col_only)
    print('neither_names', neither)
    check('classes_count', len(C), 988)
    check('both_count', len(both), 954)
    check('vt_only_count', len(vt_only), 0)
    check('col_only_count', len(col_only), 0)

    # ---- task 2 ----
    hits2, mism2, hist2, ties = 0, [], collections.Counter(), 0
    for k, v in both:
        td, sym_vt = va(v['type_descriptor_va']), va(v['vtable_va'])
        cols = cols_of_td(td)
        sites = []
        for c in cols:
            sites += [s for s, sec in occs(c)]
        scores = [runlen(s + 4) for s in sites]
        if not sites:
            best_vt, m = None, 0
        else:
            m = max(scores)
            ties += scores.count(m) > 1
            best_vt = sites[scores.index(m)] + 4
        if best_vt == sym_vt:
            hits2 += 1
            hist2[m] += 1
        else:
            mism2.append((k, hex(sym_vt), hex(best_vt), m))
    print('\n== task2 ==')
    print('longest_run_hits', hits2, '/', len(both), 'mismatches', len(mism2), 'tie_classes', ties)
    for x in mism2:
        print('MISMATCH', x)
    print('hit_runlen_hist_top12', hist2.most_common(12))
    check('longest_run_hits', hits2, 954)
    check('longest_run_mismatches', len(mism2), 0)

    # ---- task 3 ----
    hits3, mism3 = 0, []
    for k, v in both:
        cv = va(v['col_va'])
        cols = cols_of_td(va(v['type_descriptor_va']))
        if cols and min(cols) == cv:
            hits3 += 1
        else:
            mism3.append((k, hex(cv), [hex(x) for x in cols]))
    print('\n== task3 ==')
    print('col_min_hits', hits3, '/', len(both), 'mismatches', len(mism3))
    for x in mism3:
        print('MISMATCH', x)
    check('col_min_hits', hits3, 954)

    # ---- task 4 ----
    neq, mhist = 0, collections.Counter()
    for k, v in both:
        vt, cv = va(v['vtable_va']), va(v['col_va'])
        dw = lib.dword(vt - 4)
        if dw != cv:
            neq += 1
            mhist[(mdisp(cv), mdisp(dw))] += 1
    print('\n== task4 ==')
    print('dword(vt-4)!=col_va', neq)
    print('(mdisp(col_va),mdisp(dword(vt-4))) histogram', sorted(mhist.items()))
    dw_zero = sum(n for (a, b), n in mhist.items() if b == 0)
    dw_four = sum(n for (a, b), n in mhist.items() if b == 4)
    print('dword(vt-4) mdisp==0', dw_zero, 'mdisp==4', dw_four)
    check('neq_count', neq, 88)
    check('dword_vt4_mdisp0', dw_zero, 82)
    check('dword_vt4_mdisp4', dw_four, 6)

    # ---- task 5 ----
    loco = sorted([(k, v) for k, v in C.items()
                   if k.endswith('LocomotionClass') and 'TClassFactory' not in k])
    primary, ilo = [], []
    print('\n== task5 ==')
    print('loco_count', len(loco))
    for k, v in loco:
        td, sym_vt = va(v['type_descriptor_va']), va(v['vtable_va'])
        cols = cols_of_td(td)
        col_md = [(c, mdisp(c)) for c in cols]
        zero = [c for c, m in col_md if m == 0]
        four = [c for c, m in col_md if m == 4]
        spvt, srl, _ = best_vt_of_col(zero[0]) if zero else (None, 0, 0)
        ivt, irl, _ = best_vt_of_col(four[0]) if four else (None, 0, 0)
        print(k, 'sym_vt', hex(sym_vt), 'sym_rl', runlen(sym_vt),
              '| mdisp0_col', hex(zero[0]) if zero else None, 'vt', hex(spvt) if spvt else None, 'rl', srl,
              '| mdisp4_col', hex(four[0]) if four else None, 'vt', hex(ivt) if ivt else None, 'rl', irl,
              '| ncol', len(cols), 'cols', [(hex(c), m) for c, m in col_md])
        if spvt is not None:
            primary.append((k, spvt, lib.dword(spvt)))
        if ivt is not None:
            ilo.append((k, ivt, lib.dword(ivt)))
    pset = sorted(set(s for k, t, s in primary))
    iset = sorted(set(s for k, t, s in ilo))
    print('primary_slot0_set', [hex(x) for x in pset], 'dedup', len(pset))
    print('ilo_slot0_set', [hex(x) for x in iset], 'dedup', len(iset))
    for k, t, s in ilo:
        print('ILO', k, 'vt', hex(t), 'slot0', hex(s), 'bytes6', lib.bytes_at(t, 6).hex())
    check('loco_count', len(loco), 12)
    check('primary_slot0_dedup', len(pset), 7)
    check('ilo_slot0_dedup', len(iset), 7)

    # ---- task 6 ----
    print('\n== task6 ==')
    sites_found = 0
    for k, v in loco:
        td = va(v['type_descriptor_va'])
        cols = cols_of_td(td)
        pv = iv = None
        for c in cols:
            t, _, _ = best_vt_of_col(c)
            if mdisp(c) == 0:
                pv = t
            elif mdisp(c) == 4:
                iv = t
        if pv is None or iv is None:
            print(k, 'NO_TABLES')
            continue
        p_imm = [s for s, sec in occs(pv) if sec == '.text' and lib.bytes_at(s - 2, 2) == b'\xc7\x06']
        i_imm = [s for s, sec in occs(iv) if sec == '.text'
                 and lib.bytes_at(s - 3, 3) in (b'\xc7\x46\x04', b'\xc7\x40\x04', b'\xc7\x41\x04',
                                               b'\xc7\x42\x04', b'\xc7\x43\x04', b'\xc7\x44\x04',
                                               b'\xc7\x45\x04', b'\xc7\x47\x04', b'\xc7\x48\x04',
                                               b'\xc7\x49\x04', b'\xc7\x4a\x04', b'\xc7\x4b\x04',
                                               b'\xc7\x4c\x04', b'\xc7\x4d\x04', b'\xc7\x4e\x04',
                                               b'\xc7\x4f\x04')]
        pairs = [(p, i) for p in p_imm for i in i_imm if 0 < i - p <= 64]
        if not pairs:
            print(k, 'NO_SITE', 'p_imm', [hex(x) for x in p_imm], 'i_imm', [hex(x) for x in i_imm])
            continue
        p, i = min(pairs, key=lambda t: t[1] - t[0])
        sites_found += 1
        # instruction sites = opcode start; 8 bytes each from there
        print(k, 'p_imm', hex(p), 'i_imm', hex(i), 'imm_gap', i - p,
              '| p_insn', hex(p - 2), lib.bytes_at(p - 2, 8).hex(),
              '| i_insn', hex(i - 3), lib.bytes_at(i - 3, 8).hex())
    check('loco_store_sites', sites_found, 12)

    # ---- summary ----
    print('\n== SUMMARY ==')
    npass = sum(1 for ok, *_ in CHECKS if ok)
    nfail = len(CHECKS) - npass
    for ok, name, actual, expected in CHECKS:
        print(('PASS' if ok else 'FAIL'), name, 'actual=', actual, 'expected=', expected)
    print('TOTAL', len(CHECKS), 'PASS', npass, 'FAIL', nfail)
    print('OVERALL', 'PASS' if nfail == 0 else 'FAIL')

if __name__ == '__main__':
    main()
