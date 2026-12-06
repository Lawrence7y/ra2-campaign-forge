#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R209 s16 executor m170: first-ret truncation impact, full-family recount.
Single-shot: produces _r209/m170.json, _r209/m170_bodies.txt and prints report.
"""
import sys, os, json, re, hashlib
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
from pe185 import RAW, B, r2o, dw, cstr, sec_of  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_32  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_INVALID  # noqa: E402

TEXT_LO, TEXT_HI = 0x401000, 0x7e1000
RDATA_LO, RDATA_HI = 0x7e1000, 0x812000
DATA_LO, DATA_HI = 0x812000, 0x87e000
HRES = (0x80004002, 0x80004003)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def file_ok(va):
    return va is not None and r2o(va) is not None

def in_rdata(v):
    return RDATA_LO <= v < RDATA_HI and file_ok(v)

def in_data_or_rdata(v):
    return file_ok(v) and ((DATA_LO <= v < DATA_HI) or (RDATA_LO <= v < RDATA_HI))

def ret_imm_of(opstr):
    m = re.search(r'0x[0-9a-fA-F]+', opstr or '')
    return int(m.group(0), 16) if m else 0

def decode(entry, first_ret_only=False, maxins=600):
    """Streaming linear decode; never keeps more than maxins instruction records."""
    off = r2o(entry)
    if off is None:
        return None
    code = RAW[off:off + maxins * 15 + 16]
    out, targets = [], set()
    last_ret_idx = None
    last_jmp_idx = None
    nop_run = 0
    stop = ('eof', None)
    truncated = False
    expected = entry
    for ins in md.disasm(code, entry):
        if ins.address != expected:       # invalid byte / capstone resync: stop, do not speculate
            stop = ('invalid', ins.address)
            break
        expected = ins.address + ins.size
        rec = {
            'a': ins.address, 'sz': ins.size, 'b': ins.bytes.hex(),
            'mn': ins.mnemonic, 'op': ins.op_str,
            'is_ret': ins.mnemonic.startswith('ret'),
            'ret_imm': ret_imm_of(ins.op_str) if ins.mnemonic.startswith('ret') else None,
            'is_jmp': ins.mnemonic == 'jmp',
            'is_nop': ins.bytes == b'\x90' and ins.mnemonic == 'nop',
            'is_int3': ins.mnemonic == 'int3' or ins.bytes == b'\xcc',
        }
        if rec['is_jmp']:
            last_jmp_idx = len(out)
        if (ins.mnemonic.startswith('j') or ins.mnemonic.startswith('loop')) and ins.operands \
                and ins.operands[0].type == X86_OP_IMM:
            targets.add(ins.operands[0].imm)
        rec['hres'] = tuple(sorted({o.imm for o in ins.operands
                                    if o.type == X86_OP_IMM and o.imm in HRES}))
        vptr = ()
        if ins.mnemonic == 'mov' and len(ins.operands) == 2:
            o0, o1 = ins.operands
            if (o0.type == X86_OP_MEM and o0.size == 4 and o0.mem.base != X86_REG_INVALID
                    and o0.mem.index == X86_REG_INVALID
                    and o1.type == X86_OP_IMM and RDATA_LO <= o1.imm < RDATA_HI):
                vptr = (o1.imm,)
        rec['vptr'] = vptr
        # rule (a): a run of 0x90 whose following address is not an internal branch target
        if rec['is_nop']:
            nop_run += 1
        else:
            if nop_run > 0 and ins.address not in targets:
                stop = ('nop', ins.address)
                break
            nop_run = 0
        out.append(rec)
        if rec['is_ret']:
            last_ret_idx = len(out) - 1
            if first_ret_only:
                stop = ('first_ret', expected)
                break
        if rec['is_int3']:
            stop = ('int3', ins.address)
            break
        if len(out) >= maxins:
            truncated = True
            stop = ('cap', expected)
            break
    if last_ret_idx is not None:
        body = out[:last_ret_idx + 1]
    elif last_jmp_idx is not None:
        body = out[:last_jmp_idx + 1]
    else:
        body = out
    end = (body[-1]['a'] + body[-1]['sz']) if body else entry
    return {
        'entry': entry, 'body': body, 'body_len': len(body), 'body_bytes': end - entry,
        'end': end, 'decoded': len(out), 'stop': stop, 'truncated': truncated,
        'last_ret_idx': last_ret_idx,
    }

def classify(res):
    if not res or not res['body']:
        return 'OTHER_empty'
    last = res['body'][-1]
    m = last['mn']
    if m.startswith('ret'):
        imm = last['ret_imm'] or 0
        if imm == 12:
            return 'Q'
        if imm in (0, 4, 8):
            return 'D'
        return 'OTHER_ret%d' % imm
    if m == 'jmp':
        return 'J'
    return 'OTHER_' + m

def feats(res):
    hs, vs = set(), set()
    if not res:
        return hs, vs
    for r in res['body']:
        hs.update(r['hres'])
        vs.update(r['vptr'])
    return hs, vs

def self_tests():
    tests = []
    a = decode(0x414290)
    rets414 = [(r['a'], r['mn'], r['ret_imm']) for r in a['body'] if r['is_ret']]
    ok1 = (a['body_len'] == 43 and a['body_bytes'] == 95 and
           rets414[-1][0] == 0x4142ec and rets414[-1][2] == 12 and len(rets414) == 2)
    tests.append(('T1a 414290 43ins/95B/last ret 0xc @4142ec', ok1,
                  {'insns': a['body_len'], 'bytes': a['body_bytes'], 'rets': rets414,
                   'stop': a['stop']}))
    b = decode(0x410260)
    rets410 = [r['a'] for r in b['body'] if r['is_ret']]
    tail = RAW[r2o(0x4102fb):r2o(0x4102fb) + 5].hex()
    ok2 = (b['entry'] == 0x410260 and rets410 == [0x41026f, 0x4102ec, 0x4102f8]
           and b['end'] == 0x4102fb and tail == '9090909090')
    tests.append(('T1b 410260 3rets last-byte@4102fa end(excl)@4102fb +5x90', ok2,
                  {'rets': [hex(x) for x in rets410], 'end_exclusive': hex(b['end']),
                   'last_body_byte': hex(b['end'] - 1), 'tail5': tail,
                   'stop': b['stop'], 'insns': b['body_len']}))
    # negative control: the historical first-ret rule on the same function
    aneg = decode(0x414290, first_ret_only=True)
    tests.append(('CTRL-NEG first-ret on 414290 must be shorter AND miss 2nd ret',
                  aneg['body_len'] == 32 and aneg['body_bytes'] == 74
                  and not any(r['a'] == 0x4142ec for r in aneg['body']),
                  {'insns': aneg['body_len'], 'bytes': aneg['body_bytes'],
                   'last_ret': hex(aneg['body'][-1]['a']) if aneg['body'] else None}))
    cA = decode(0x4caf20, first_ret_only=True)
    cB = decode(0x4caf20)
    tests.append(('T1c 4caf20 reb_sqrt A vs B same count',
                  cA['body_len'] == cB['body_len'],
                  {'A': cA['body_len'], 'B': cB['body_len'], 'delta': cB['body_len'] - cA['body_len'],
                   'B_rets': [hex(r['a']) for r in cB['body'] if r['is_ret']], 'stop': cB['stop']}))
    return tests

def col_scan(m):
    cols, slots = set(), 0
    for a in range(RDATA_LO, RDATA_HI - 24, 4):
        v = dw(a)
        if v is None or not (RDATA_LO <= v < RDATA_HI - 24):
            continue
        p1, p2 = dw(v + 12), dw(v + 16)
        if not in_data_or_rdata(p1) or not in_rdata(p2):
            continue
        s = cstr(p1 + 8, m)
        if s is not None and s.startswith((b'.?A', b'.?V', b'.?U')):
            cols.add(v)
            slots += 1
    return cols, slots

def main():
    report = {}
    report['sha256_binary'] = hashlib.sha256(RAW).hexdigest()
    st = self_tests()
    report['selftest'] = [{'name': n, 'ok': bool(ok), 'detail': d} for n, ok, d in st]
    print('=== T1 SELFTESTS ===')
    for n, ok, d in st:
        print('%s %s | %s' % ('PASS' if ok else 'FAIL', n, json.dumps(d, sort_keys=True)))
    n_pass = sum(1 for _, ok, _ in st if ok)
    n_fail = len(st) - n_pass

    print('=== T2 COL WINDOW SENSITIVITY ===')
    sens = {}
    for m in (64, 96, 120, 128, 160, 256):
        cols, slots = col_scan(m)
        sens[m] = {'unique_col': len(cols), 'matching_slots': slots}
        print('m=%-3d unique_col=%-6d matching_slots=%d' % (m, len(cols), slots))
    report['col_window_sensitivity'] = sens
    cols = col_scan(256)[0]
    report['col_256_unique'] = len(cols)

    vts, slot0, all_slots = [], set(), set()
    for a in range(RDATA_LO, RDATA_HI - 4, 4):
        v = dw(a)
        if v is not None and v in cols:
            vts.append(a + 4)
    for vt in vts:
        a = vt
        while a + 4 <= RDATA_HI:
            v = dw(a)
            if v is None or v in cols or not (TEXT_LO <= v < TEXT_HI) or not file_ok(v):
                break
            all_slots.add(v)
            a += 4
    # rebuild per-table slot0 explicitly
    slot0 = set()
    for vt in vts:
        v = dw(vt)
        if v is not None and v in cols:
            continue
        if v is not None and TEXT_LO <= v < TEXT_HI and file_ok(v):
            slot0.add(v)
    report['vtable_count'] = len(vts)
    report['slot0_unique'] = len(slot0)
    print('vtable_count=%d slot0_unique=%d all_slots_seen=%d' % (len(vts), len(slot0), len(all_slots)))

    recs = []
    for addr in sorted(slot0):
        ra, rb = decode(addr, first_ret_only=True), decode(addr)
        if rb is None:
            continue
        ca, cb = classify(ra), classify(rb)
        ha, va = feats(ra)
        hb, vb = feats(rb)
        fam = 'Q' if cb == 'Q' else ('D' if cb == 'D' else ('J' if cb == 'J' else cb))
        if not ra['body']:
            ra_body_end = addr
        else:
            ra_body_end = ra['body'][-1]['a'] + ra['body'][-1]['sz']
        recs.append({'addr': addr, 'fam': fam, 'famA': ca, 'famB': cb,
                     'swallowed_next_vfunc': ra_body_end in all_slots,
                     'A': {'cls': ca, 'h': sorted(ha), 'v': sorted(va),
                           'len': ra['body_len'] if ra else 0,
                           'bytes': ra['body_bytes'] if ra else 0},
                     'B': {'cls': cb, 'h': sorted(hb), 'v': sorted(vb),
                           'len': rb['body_len'], 'bytes': rb['body_bytes'],
                           'stop': rb['stop'], 'truncated': rb['truncated']}})
    # a "conclusion flip" = presence/absence of any HRESULT or vptr-reset constant differs
    for r in recs:
        ha_set = set(r['A']['h']) | set(r['A']['v'])
        hb_set = set(r['B']['h']) | set(r['B']['v'])
        r['flip'] = sorted(ha_set ^ hb_set)
    nontrunc = [r for r in recs if not r['B']['truncated']]
    report['total_unique'] = len(recs)
    report['nontrunc_count'] = len(nontrunc)
    report['truncated_count'] = len(recs) - len(nontrunc)

    print('=== T3.1 SLOT0 END-INSTRUCTION CLASSIFICATION (A=first-ret, B=reliable) ===')
    for tag, key in (('A', 'famA'), ('B', 'famB')):
        pool = [r for r in nontrunc] if tag == 'B' else [r for r in recs if not r['B']['truncated']]
        c = {}
        for r in pool:
            c[r[key]] = c.get(r[key], 0) + 1
        report['class_' + tag] = c
        print('%s: total=%d D=%d Q=%d J=%d OTHER=%s' % (
            tag, len(pool), c.get('D', 0), c.get('Q', 0), c.get('J', 0),
            json.dumps({k: v for k, v in c.items() if k not in ('D', 'Q', 'J')}, sort_keys=True)))

    print('=== T3.2/3/4 FEATURE COUNTS (family from B classification) ===')
    fam_map = {'Q': [r for r in nontrunc if r['fam'] == 'Q'],
               'D': [r for r in nontrunc if r['fam'] == 'D']}
    fc = {}
    for f in ('Q', 'D'):
        for tag in ('A', 'B'):
            n_h = sum(1 for r in fam_map[f] if r[tag]['h'])
            n_v = sum(1 for r in fam_map[f] if r[tag]['v'])
            fc['%s_%s_hres' % (f, tag)] = n_h
            fc['%s_%s_vptr' % (f, tag)] = n_v
            print('%s %s: HRESULT=%d VPTR_RESET=%d (family size=%d)' % (
                f, tag, n_h, n_v, len(fam_map[f])))
    report['feature_counts'] = fc

    flips = [r for r in nontrunc if r['flip']]
    confounded = [r for r in flips if r['swallowed_next_vfunc']]
    clean_flips = [r for r in flips if not r['swallowed_next_vfunc']]
    print('=== T3.5 A/B FLIPS ===')
    print('flip_total=%d  confounded_by_adjacent_vfunc=%d  clean=%d' %
          (len(flips), len(confounded), len(clean_flips)))
    report['flip_total'] = len(flips)
    report['flip_confounded_by_adjacent_vfunc'] = len(confounded)
    report['flip_clean'] = len(clean_flips)
    fl = []
    for r in clean_flips + confounded[:max(0, 40 - len(clean_flips))]:
        gain = sorted(set(r['B']['h'] + r['B']['v']) - set(r['A']['h'] + r['A']['v']))
        loss = sorted(set(r['A']['h'] + r['A']['v']) - set(r['B']['h'] + r['B']['v']))
        item = {'addr': hex(r['addr']), 'family_B': r['fam'], 'family_A': r['famA'],
                'gain_B': [hex(x) for x in gain], 'loss_B': [hex(x) for x in loss],
                'confounded_by_adjacent_vfunc': r['swallowed_next_vfunc']}
        fl.append(item)
        print('%s fam=%s/%s +B=%s -B=%s confounded=%s' % (item['addr'], r['fam'], r['famA'],
                                                          item['gain_B'], item['loss_B'],
                                                          item['confounded_by_adjacent_vfunc']))
    report['flips_first40'] = fl
    print('=== T3.6 TRUNCATED (600-ins cap, no natural boundary) ===')
    print('truncated=%d' % report['truncated_count'])

    # sample both flip classes (Q/HRESULT and D/vptr), short bodies for manual auditing
    q = sorted([r for r in clean_flips if r['fam'] == 'Q' and r['B']['h'] != r['A']['h']
                and r['B']['len'] <= 200], key=lambda r: (r['B']['len'], r['addr']))[:3]
    dv = sorted([r for r in clean_flips if r['fam'] != 'Q' and r['B']['v'] != r['A']['v']
                 and r['B']['len'] <= 200], key=lambda r: (r['B']['len'], r['addr']))[:2]
    picks = q + dv
    with open(ROOT + '/_r209/m170_bodies.txt', 'w') as fh:
        fh.write('T4 cross-validation: full reliable-delimiter bodies for 5 flip functions\n')
        fh.write('marker "--- A CUTOFF ---" = end of historical first-ret body\n\n')
        for r in picks:
            rb = decode(r['addr'])
            ra = decode(r['addr'], first_ret_only=True)
            a_end = ra['body'][-1]['a'] + ra['body'][-1]['sz'] if ra['body'] else r['addr']
            fh.write('===== %#x familyB=%s stop=%s A_cutoff=%#x B_end=%#x =====\n' %
                     (r['addr'], r['fam'], rb['stop'], a_end, rb['end']))
            for ins in rb['body']:
                fh.write('%08x  %-20s %-9s %s\n' % (ins['a'], ins['b'], ins['mn'], ins['op']))
                if ins['a'] + ins['sz'] == a_end:
                    fh.write('--- A CUTOFF ---\n')
            fh.write('\n')
    report['t4_picks'] = [hex(r['addr']) for r in picks]
    print('=== T4 PICKS ===')
    print(json.dumps(report['t4_picks']))

    with open(ROOT + '/_r209/m170.json', 'w') as fh:
        json.dump(report, fh, indent=1, sort_keys=True)
    print('DONE m170 PASS=%d FAIL=%d' % (n_pass, n_fail))

main()
