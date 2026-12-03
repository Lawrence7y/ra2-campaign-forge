#!/usr/bin/env python3
# R297DA cardA: byte-level field-write and vptr-install comparison of six mode ctors.
# Single-shot script: T1..T5, positive/negative controls, self-test.
# No backticks in script or report.

import collections
import hashlib
import json
import os
import random
import re
import sys

BASE = '/home/t628/projects/ra2-campaign-forge'
INSN = os.path.join(BASE, '_r281_lead', 'insn.tsv')
BIN = os.path.join(BASE, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(BASE, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.join(BASE, '_r297', 'r297da')
REPORT = os.path.join(OUTDIR, 'cardA.txt')

CTORS = {
    0x5c0dd0: 'Battle',
    0x5c6150: 'ManBattle',
    0x5ca630: 'Siege',
    0x5cb3a0: 'UnholyAlliance',
    0x5c5ce0: 'FreeForAll',
    0x5c1470: 'MPCooperative',
}
FACTORIES = {
    0x5d8170: 'BattleFactory',
    0x5d81b0: 'ManBattleFactory',
    0x5d81f0: 'SiegeFactory',
    0x5d8230: 'UnholyAllianceFactory',
    0x5d8270: 'FreeForAllFactory',
    0x5d82b0: 'MPCooperativeFactory',
}
MAIN_VT = {0x7ee184, 0x7ee50c, 0x7ee6fc, 0x7ee814, 0x7ee424}
DERIVED_VT = {0x7eeebc, 0x7eeb0, 0x7eea4, 0x7ee98, 0x7ee8c, 0x7ee80}

WRITE_MNEMONICS = {
    'mov', 'movzx', 'movsx', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec',
    'neg', 'not', 'shl', 'shr', 'sar', 'adc', 'sbb', 'xchg', 'cmpxchg',
    'bts', 'btr', 'btc', 'pop',
}


def hx(v):
    return '0x%x' % v


def parse_int(s):
    s = s.strip().lower()
    try:
        if s.startswith('0x'):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        return None


def norm_target(first_operand):
    first = first_operand.split(',', 1)[0].strip()
    if '[' not in first or ']' not in first:
        return None
    inner = first[first.index('[') + 1:first.rindex(']')].replace(' ', '')
    regs, idx, disp = [], [], None
    for tok in re.split(r'\+', inner):
        if not tok:
            continue
        sign = 1
        if tok.startswith('-'):
            sign, tok = -1, tok[1:]
        if re.fullmatch(r'0x[0-9a-fA-F]+', tok):
            v = sign * int(tok, 16)
            disp = v if disp is None else disp + v
        elif re.fullmatch(r'[0-9]+', tok):
            v = sign * int(tok, 10)
            disp = v if disp is None else disp + v
        elif '*' in tok:
            idx.append(tok)
        else:
            regs.append(tok)
    off = hx(disp if disp is not None else 0)
    parts = regs + idx
    if disp is not None and disp != 0:
        parts.append(off)
    if not parts:
        parts.append(off)
    return {'target': '+'.join(parts), 'offset': off}


def parse_value(ops):
    if ',' not in ops:
        return 'none'
    v = ops.split(',', 1)[1].strip()
    n = parse_int(v)
    if n is not None:
        return hx(n)
    return 'reg:' + v.lower()


def classify_writes(entries):
    writes = []
    for addr, raw, mnem, ops in entries:
        m = mnem.lower()
        if m not in WRITE_MNEMONICS:
            continue
        tgt = norm_target(ops)
        if tgt is None:
            continue
        writes.append({
            'addr': addr, 'bytes': raw, 'insn': mnem + ' ' + ops,
            'target': tgt['target'], 'offset': tgt['offset'],
            'value': parse_value(ops),
        })
    return writes


def summarize(entry, name, entries):
    writes = classify_writes(entries)
    off_counter = collections.Counter(w['offset'] for w in writes)
    tgt_counter = collections.Counter(w['target'] for w in writes)
    direct = collections.Counter()
    indirect = 0
    rets = []
    for addr, raw, mnem, ops in entries:
        m = mnem.lower()
        if m == 'call':
            if ops.startswith('0x'):
                n = parse_int(ops)
                if n is not None:
                    direct[n] += 1
            else:
                indirect += 1
        if m.startswith('ret'):
            rets.append(addr)
    main_hits, derived_hits = [], []
    for w in writes:
        n = parse_int(w['value'])
        if n in MAIN_VT:
            main_hits.append((w['addr'], w['bytes'], w['value']))
        if n in DERIVED_VT:
            derived_hits.append((w['addr'], w['bytes'], w['value']))
    return {
        'entry': entry, 'name': name, 'count': len(entries),
        'first_ret': rets[0] if rets else None,
        'ret_addrs': rets, 'writes': writes,
        'off_counter': off_counter, 'tgt_counter': tgt_counter,
        'direct': direct, 'indirect': indirect,
        'main_hits': main_hits, 'derived_hits': derived_hits,
    }


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def load_symbols():
    d = json.load(open(SYM, 'r', encoding='utf-8'))
    addr_to_classes = collections.defaultdict(list)
    generic_hex = set()
    classes = d.get('classes', {})
    for name, c in classes.items():
        if not isinstance(c, dict):
            continue
        vals = []
        for k in ('vtable_va', 'type_descriptor_va', 'col_va'):
            x = c.get(k)
            if isinstance(x, str):
                vals.append(x)
        for x in c.get('vfuncs', []) or []:
            if isinstance(x, str):
                vals.append(x)
        for x in vals:
            s = x.strip().upper()
            if re.fullmatch(r'[0-9A-F]{8}', s):
                generic_hex.add(s)
                addr_to_classes[int(s, 16)].append(name)
    return d, addr_to_classes, generic_hex


def sym_name(addr, addr_to_classes, generic_hex):
    names = sorted(set(addr_to_classes.get(addr, [])))
    if names:
        return '类符号=' + ','.join(names)
    if hx(addr).upper()[2:] in generic_hex:
        return '符号表值匹配(非函数名)'
    return '未命名'


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    lines = []
    def emit(s=''):
        lines.append(str(s))

    sym_sha = sha256(SYM)
    bin_sha = sha256(BIN)
    insn_sha = sha256(INSN)

    # ---- Pass 1: capture 12 bodies + collect direct-call target candidates ----
    targets = dict(CTORS)
    targets.update(FACTORIES)
    active = {t: False for t in targets}
    done = {t: False for t in targets}
    bodies = {t: [] for t in targets}
    call_candidates = set()
    nlines = 0
    with open(INSN, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            nlines += 1
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            raw, mnem, ops = parts[1].strip(), parts[2].strip(), parts[3].strip()
            m = mnem.lower()
            if m == 'call' and ops.startswith('0x'):
                n = parse_int(ops)
                if n is not None and 0x400000 <= n < 0x80000000:
                    call_candidates.add(n)
            entry = (addr, raw, mnem, ops)
            for t in targets:
                if addr == t:
                    active[t] = True
                if active[t] and not done[t]:
                    bodies[t].append(entry)
                    if m.startswith('ret'):
                        done[t] = True
            if all(done.values()) and nlines > 1000000:
                pass

    summaries = {t: summarize(t, targets[t], bodies[t]) for t in targets}

    # ---- Pass 2: reservoir sample five random 20-instruction negative controls ----
    cand = sorted(x for x in call_candidates if x not in targets)
    cand_set = set(cand)
    rng = random.Random(297)
    reservoir = []
    seen = 0
    active_neg = {}
    neg_entries = {}
    with open(INSN, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            raw, mnem, ops = parts[1].strip(), parts[2].strip(), parts[3].strip()
            if addr in cand_set and addr not in active_neg:
                active_neg[addr] = True
                neg_entries[addr] = []
            finished = []
            for a in list(active_neg.keys()):
                neg_entries[a].append((addr, raw, mnem, ops))
                if mnem.lower().startswith('ret'):
                    finished.append(a)
            for a in finished:
                ent = neg_entries.pop(a)
                del active_neg[a]
                if len(ent) != 20:
                    continue
                s = summarize(a, 'NEG', ent)
                seen += 1
                if len(reservoir) < 5:
                    reservoir.append(s)
                else:
                    j = rng.randint(0, seen - 1)
                    if j < 5:
                        reservoir[j] = s
    # cand_set defined before pass 2
    negs = sorted(reservoir, key=lambda s: s['entry'])

    # ---- T4: PE raw byte and capstone cross-check ----
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL
    pe = pefile.PE(BIN)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.syntax = CS_OPT_SYNTAX_INTEL
    md.detail = True

    def norm_ops(s):
        return re.sub(r'\s+', ' ', s.strip().lower())

    t4 = []
    for t in sorted(CTORS):
        rva = t - image_base
        rawbytes = pe.get_data(rva, 32)
        hexstr = rawbytes.hex()
        first6 = bodies[t][:6]
        tsvbytes = ''.join(e[1] for e in first6)
        cap = []
        for insn in md.disasm(rawbytes, t):
            cap.append((insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str))
            if len(cap) >= 6:
                break
        cmp_rows = []
        for i in range(6):
            e = first6[i] if i < len(first6) else None
            c = cap[i] if i < len(cap) else None
            byte_ok = bool(e and c and e[1].lower() == c[1])
            mnem_ok = bool(e and c and e[2].lower() == c[2].lower())
            ops_ok = bool(e and c and norm_ops(e[3]) == norm_ops(c[3]))
            cmp_rows.append({
                'i': i, 'tsv': (hx(e[0]), e[1], e[2], e[3]) if e else None,
                'cap': (hx(c[0]), c[1], c[2], c[3]) if c else None,
                'byte_ok': byte_ok, 'mnem_ok': mnem_ok, 'ops_ok': ops_ok,
            })
        t4.append({'entry': t, 'hex': hexstr, 'tsv_bytes': tsvbytes,
                   'prefix_bytes_match': tsvbytes.lower() == hexstr[:len(tsvbytes)].lower(),
                   'rows': cmp_rows})

    # ---- Report ----
    emit('R297DA CARDA REPORT')
    emit('INPUTS')
    emit('insn.tsv sha256 ' + insn_sha + ' lines ' + str(nlines))
    emit('symbols.json sha256 ' + sym_sha)
    emit('gamemd.exe sha256 ' + bin_sha)
    emit('image_base ' + hx(image_base))
    emit('')
    emit('T1 BODIES AND WRITES')
    for t in sorted(CTORS):
        s = summaries[t]
        emit('BODY ' + hx(t) + ' ' + s['name'])
        emit('  instructions ' + str(s['count']) + ' entry ' + hx(s['entry']) +
             ' first_ret ' + hx(s['first_ret']) + ' ret_addrs ' +
             ','.join(hx(x) for x in s['ret_addrs']))
        emit('  writes ' + str(len(s['writes'])))
        for w in s['writes']:
            emit('    WRITE ' + hx(w['addr']) + ' bytes=' + w['bytes'] +
                 ' insn=' + w['insn'] + ' target=' + w['target'] +
                 ' offset=' + w['offset'] + ' value=' + w['value'])
        emit('  offset_multiset ' + ','.join(k + 'x' + str(v)
             for k, v in sorted(s['off_counter'].items(), key=lambda kv: int(kv[0], 16))))
        emit('  offset_set ' + ','.join(sorted(s['off_counter'].keys(), key=lambda x: int(x, 16))))
        emit('  target_set ' + ','.join(sorted(s['tgt_counter'].keys())))
        emit('  direct_calls ' + ','.join(hx(k) + 'x' + str(v) for k, v in
             sorted(s['direct'].items())))
        emit('  direct_call_set ' + ','.join(hx(k) for k in sorted(s['direct'])))
        emit('  indirect_calls ' + str(s['indirect']) + ' ret_count ' + str(len(s['ret_addrs'])))
    emit('')
    emit('T1 FACTORY SHELLS CONTEXT')
    for t in sorted(FACTORIES):
        s = summaries[t]
        emit('FACTORY ' + hx(t) + ' ' + s['name'] + ' insns ' + str(s['count']) +
             ' first_ret ' + hx(s['first_ret']) + ' writes ' + str(len(s['writes'])) +
             ' direct ' + ','.join(hx(k) + 'x' + str(v) for k, v in sorted(s['direct'].items())))
    emit('')
    emit('T1 POSITIVE CONTROL')
    mp = summaries[0x5c1470]
    emit('MPCooperative write_count ' + str(len(mp['writes'])) +
         ' PASS ' + str(len(mp['writes']) >= 1))
    emit('')
    emit('T1 NEGATIVE CONTROLS')
    emit('candidate_call_targets ' + str(len(cand)) + ' sampled_20insn_bodies ' + str(seen))
    for s in negs:
        same = [hx(t) for t in sorted(CTORS)
                if summaries[t]['off_counter'] == s['off_counter'] and
                   summaries[t]['direct'] == s['direct']]
        emit('NEG ' + hx(s['entry']) + ' insns ' + str(s['count']) +
             ' offsets ' + ','.join(sorted(s['off_counter'], key=lambda x: int(x, 16))) +
             ' direct ' + ','.join(hx(k) for k in sorted(s['direct'])) +
             ' writes ' + str(len(s['writes'])) +
             ' identical_to_mode ' + (','.join(same) if same else 'none'))
    neg_identical = any(
        any(summaries[t]['off_counter'] == s['off_counter'] and
            summaries[t]['direct'] == s['direct'] for t in sorted(CTORS))
        for s in negs)
    emit('negative_all_identical_to_mode ' + str(neg_identical))

    emit('')
    emit('T2 VPTR WRITE SITES')
    for t in sorted(CTORS):
        s = summaries[t]
        emit('BODY ' + hx(t) + ' ' + s['name'])
        emit('  main_vptr_writes ' + str(len(s['main_hits'])))
        for addr, raw, val in s['main_hits']:
            emit('    MAIN ' + hx(addr) + ' bytes=' + raw + ' value=' + val)
        emit('  derived_vptr_writes ' + str(len(s['derived_hits'])))
        for addr, raw, val in s['derived_hits']:
            emit('    DERIVED ' + hx(addr) + ' bytes=' + raw + ' value=' + val)
    emit('DERIVED_VT_VALUES ' + ','.join(hx(x) for x in sorted(DERIVED_VT)))
    emit('derived_vt_present_anywhere ' +
         str(any(summaries[t]['derived_hits'] for t in sorted(CTORS))))

    emit('')
    emit('T3 CALL TARGET SYMBOL LOOKUP')
    d, addr_to_classes, generic_hex = load_symbols()
    emit('symbols_classes ' + str(len(d.get('classes', {}))))
    for t in sorted(CTORS):
        s = summaries[t]
        total = sum(s['direct'].values()) + s['indirect']
        emit('BODY ' + hx(t) + ' ' + s['name'] + ' direct_occurrences ' +
             str(sum(s['direct'].values())) + ' indirect ' + str(s['indirect']) +
             ' total_calls ' + str(total))
        for k in sorted(s['direct']):
            emit('  CALL ' + hx(k) + ' count ' + str(s['direct'][k]) +
                 ' name ' + sym_name(k, addr_to_classes, generic_hex))
    emit('FACTORY DIRECT CALLS')
    for t in sorted(FACTORIES):
        s = summaries[t]
        for k in sorted(s['direct']):
            emit('  FACTORY ' + hx(t) + ' CALL ' + hx(k) + ' count ' + str(s['direct'][k]) +
                 ' name ' + sym_name(k, addr_to_classes, generic_hex))

    emit('')
    emit('T4 PE RAW BYTES AND CAPSTONE VERIFICATION')
    for r in t4:
        emit('ENTRY ' + hx(r['entry']) + ' pe_32bytes ' + r['hex'])
        emit('  tsv_first6_bytes ' + r['tsv_bytes'] +
             ' prefix_match ' + str(r['prefix_bytes_match']))
        for row in r['rows']:
            emit('  INS ' + str(row['i']) + ' tsv=' + str(row['tsv']) +
                 ' cap=' + str(row['cap']) + ' byte=' + str(row['byte_ok']) +
                 ' mnem=' + str(row['mnem_ok']) + ' ops=' + str(row['ops_ok']))

    emit('')
    emit('T5 VERDICT')
    SORT_KEY = lambda t: [0x5c0dd0, 0x5c6150, 0x5ca630, 0x5cb3a0, 0x5c5ce0, 0x5c1470].index(t)
    five = [t for t in sorted(CTORS, key=SORT_KEY) if t != 0x5c1470]
    mp_off = set(mp['off_counter'])
    mp_calls = set(mp['direct'])
    emit('MP ' + hx(0x5c1470) + ' offsets ' + ','.join(sorted(mp_off, key=lambda x: int(x, 16))))
    emit('MP ' + hx(0x5c1470) + ' direct_calls ' + ','.join(hx(x) for x in sorted(mp_calls)))
    all_diff = True
    for t in five:
        s = summaries[t]
        emit('DIFF ' + hx(t) + ' off_minus_mp ' +
             ','.join(sorted(set(s['off_counter']) - mp_off, key=lambda x: int(x, 16))) +
             ' mp_minus_off ' +
             ','.join(sorted(mp_off - set(s['off_counter']), key=lambda x: int(x, 16))) +
             ' calls_minus_mp ' +
             ','.join(hx(x) for x in sorted(set(s['direct']) - mp_calls)) +
             ' mp_minus_calls ' +
             ','.join(hx(x) for x in sorted(mp_calls - set(s['direct']))))
        if set(s['off_counter']) == mp_off and set(s['direct']) == mp_calls:
            all_diff = False
    emit('MP_differs_from_all_five ' + str(all_diff))
    emit('VERDICT H2' if all_diff else 'VERDICT H1')
    emit('NOTE static addresses only; no runtime object identity claimed')

    emit('')
    emit('SELF TEST')
    tests = []
    def check(name, ok):
        tests.append((name, bool(ok)))
        emit('TEST ' + name + ' ' + str(bool(ok)))
    check('insn_line_count_1392706', nlines == 1392706)
    check('sym_sha_4446f4f6', sym_sha.startswith('4446f4f6'))
    check('six_body_counts_20_20_20_20_20_159',
          [summaries[t]['count'] for t in sorted(CTORS, key=SORT_KEY)] == [20, 20, 20, 20, 20, 159])
    check('mp_positive_control_writes_ge1', len(mp['writes']) >= 1)
    check('negative_controls_not_all_identical', not neg_identical)
    check('all_pe_prefix_bytes_match', all(r['prefix_bytes_match'] for r in t4))
    check('all_capstone_mnem_match',
          all(row['mnem_ok'] for r in t4 for row in r['rows']))
    check('mp_calls_12_direct_3_indirect_15_total',
          sum(mp['direct'].values()) == 12 and mp['indirect'] == 3)
    check('mp_writes_26', len(mp['writes']) == 26)
    check('verdict_h2', all_diff)
    emit('SELF_TEST_ALL_PASS ' + str(all(ok for _, ok in tests)))

    with open(REPORT, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    print('WROTE', REPORT, 'LINES', len(lines))
    for name, ok in tests:
        print('TEST', name, ok)
    print('VERDICT', 'H2' if all_diff else 'H1')


if __name__ == '__main__':
    main()
