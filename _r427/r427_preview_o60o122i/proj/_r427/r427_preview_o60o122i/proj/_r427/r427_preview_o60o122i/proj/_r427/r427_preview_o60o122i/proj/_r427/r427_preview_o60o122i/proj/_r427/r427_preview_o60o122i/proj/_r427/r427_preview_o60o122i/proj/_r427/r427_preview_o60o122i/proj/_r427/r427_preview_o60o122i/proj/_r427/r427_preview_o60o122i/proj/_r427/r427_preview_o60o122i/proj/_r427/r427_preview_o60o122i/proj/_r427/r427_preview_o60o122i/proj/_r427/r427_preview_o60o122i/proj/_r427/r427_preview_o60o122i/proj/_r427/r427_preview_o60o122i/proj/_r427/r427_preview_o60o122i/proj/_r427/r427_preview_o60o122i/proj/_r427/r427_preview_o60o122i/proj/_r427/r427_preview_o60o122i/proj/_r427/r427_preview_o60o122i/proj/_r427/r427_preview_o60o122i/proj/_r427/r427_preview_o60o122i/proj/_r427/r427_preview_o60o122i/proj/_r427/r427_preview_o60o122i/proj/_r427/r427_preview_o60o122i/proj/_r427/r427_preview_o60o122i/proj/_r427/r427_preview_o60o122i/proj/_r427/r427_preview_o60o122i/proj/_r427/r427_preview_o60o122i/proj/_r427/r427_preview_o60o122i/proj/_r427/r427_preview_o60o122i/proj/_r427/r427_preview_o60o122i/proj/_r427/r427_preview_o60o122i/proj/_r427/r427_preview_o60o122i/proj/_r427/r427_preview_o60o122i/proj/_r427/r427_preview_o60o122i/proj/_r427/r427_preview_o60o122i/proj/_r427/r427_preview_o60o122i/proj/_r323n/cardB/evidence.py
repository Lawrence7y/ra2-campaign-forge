#!/usr/bin/env python3
# R323N CARD B executor: one-pass evidence generation.
# Emits _r323n/cardB/result.txt and _r323n/cardB/SUMMARY_B.md.
import hashlib
import json
import os
import re
import struct
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTDIR = os.path.join(ROOT, '_r323n/cardB')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')
IMAGE_BASE = 0x400000
MASK32 = 0xffffffff

TARGETS = [
    (0x5c10d0, 'vfunc1'),
    (0x5c1090, 'vfunc2'),
    (0x5c10b0, 'vfunc3'),
    (0x5c1024, 'installer1'),
    (0x5c1067, 'installer2'),
]
TARGET_ADDRS = {a for a, _ in TARGETS}
LABEL = {a: n for a, n in TARGETS}

EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    PE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def iaddr(s):
    return int(s, 16)


def signed32(v):
    return v - 0x100000000 if v & 0x80000000 else v


def parse_operand_hex(text):
    """Return int for a bare or braced hex literal operand, else None."""
    t = (text or '').strip()
    # Capstone-style operand: 0x5c10d0, {0x5c10d0}, [0x5c10d0], dword ptr [0x5c10d0]
    m = re.findall(r'0x([0-9a-fA-F]+)', t)
    if not m:
        return None
    vals = [int(x, 16) for x in m]
    # For E8/E9 direct branches, operand is the single absolute target.
    if len(vals) == 1:
        return vals[0]
    return None


def run():
    lines = []
    def p(msg=''):
        lines.append(str(msg))

    p('R323N CARD B: exact encoded inbound references to MultiplayerBattleTeam vfuncs and installers')
    p('SCOPE static-only; no gamemd.exe launch; no whole-text detail disassembly')
    p('')

    # Step 0: hashes asserted before analysis.
    hashes = {}
    p('STEP0 CORPUS HASHES')
    for path in (TSV, PE, SYM):
        h = sha256_file(path)
        hashes[path] = h
        ok = h == EXPECT[path]
        p('HASH %s %s EXPECT %s MATCH %s' % (os.path.relpath(path, ROOT), h, EXPECT[path], 'YES' if ok else 'NO'))
        if not ok:
            p('FATAL hash mismatch on %s' % path)
            write_outputs(lines, '', False)
            return
    p('')

    # Step 1: stream TSV exactly once into list and dict.
    rows = []
    by_addr = {}
    with open(TSV, 'r', encoding='utf-8', newline='') as f:
        for raw in f:
            parts = raw.rstrip('\n').split('\t')
            if len(parts) < 4:
                parts = parts + [''] * (4 - len(parts))
            addr = iaddr(parts[0])
            rec = (addr, parts[1], parts[2], '\t'.join(parts[3:]))
            rows.append(rec)
            by_addr[addr] = rec
    p('STEP1 TSV STREAM')
    p('TOTAL_ROWS %d' % len(rows))
    p('UNIQUE_ADDRESSES %d' % len(by_addr))
    p('COLUMNS addr/bytes/mnemonic/operands')
    p('TARGET_DEFINITIONS')
    for a, name in TARGETS:
        p('TARGET %s 0x%x' % (name, a))
    p('')

    # Step 2: encoded E8/E9 call/jmp derivation plus decoded-operand consistency.
    encoded = {a: [] for a in TARGET_ADDRS}
    consistency_bad = 0
    consistency_bad_rows = []
    e8e9_total = 0
    e8e9_wellformed = 0
    all_e8e9 = []
    for addr, bts, mnem, operands in rows:
        m = mnem.lower()
        if m not in ('call', 'jmp'):
            continue
        bl = bts.lower()
        if not (bl.startswith('e8') or bl.startswith('e9')):
            continue
        e8e9_total += 1
        if len(bl) != 10:
            continue
        try:
            rel_raw = struct.unpack('<I', bytes.fromhex(bl[2:]))[0]
        except (ValueError, struct.error):
            continue
        e8e9_wellformed += 1
        all_e8e9.append((addr, 0xe8 if bl.startswith('e8') else 0xe9, rel_raw))
        rel = signed32(rel_raw)
        derived = (addr + 5 + rel) & MASK32
        op_hex = parse_operand_hex(operands)
        if op_hex is not None and op_hex != derived:
            consistency_bad += 1
            if len(consistency_bad_rows) < 20:
                consistency_bad_rows.append((addr, bts, mnem, operands, derived, op_hex))
        if derived in TARGET_ADDRS and op_hex == derived:
            encoded[derived].append((addr, bts, mnem, operands, rel_raw, rel))
    p('STEP2 ENCODED E8/E9 INBOUND')
    p('E8E9_ROWS_TOTAL %d WELLFORMED %d OPERAND_MISMATCH %d' % (e8e9_total, e8e9_wellformed, consistency_bad))
    for r in consistency_bad_rows:
        p('CONSISTENCY_BAD addr=0x%x bytes=%s mnem=%s operands=%s derived=0x%x operand=0x%x' % r)
    for a, name in TARGETS:
        src = encoded[a]
        p('ENCODED_TARGET %s 0x%x COUNT %d' % (name, a, len(src)))
        for saddr, bts, mnem, operands, rel_raw, rel in src:
            p('ENC_SRC addr=0x%x bytes=%s mnem=%s operands=%s rel32_raw=0x%08x rel32_signed=%d derived=0x%x' %
              (saddr, bts, mnem, operands, rel_raw, rel, a))
    p('')

    # Step 3: raw LE32 operand literals in any row, excluding encoded E8/E9 matches.
    encoded_src_addrs = {s[0] for lst in encoded.values() for s in lst}
    raw = {a: [] for a in TARGET_ADDRS}
    raw_all_matches = 0
    for addr, bts, mnem, operands in rows:
        bl = bts.lower()
        is_e8e9 = (mnem.lower() in ('call', 'jmp') and len(bl) == 10 and
                   (bl.startswith('e8') or bl.startswith('e9')))
        vals = set()
        for h in re.findall(r'0x([0-9a-fA-F]+)', operands or ''):
            try:
                vals.add(int(h, 16))
            except ValueError:
                pass
        for v in vals:
            if v in TARGET_ADDRS:
                raw_all_matches += 1
                if addr in encoded_src_addrs:
                    continue
                raw[v].append((addr, bts, mnem, operands))
    p('STEP3 RAW LE32 OPERAND MATCHES')
    p('RAW_ALL_MATCHES %d (before excluding encoded E8/E9 source addresses)' % raw_all_matches)
    for a, name in TARGETS:
        src = raw[a]
        p('RAW_TARGET %s 0x%x COUNT %d' % (name, a, len(src)))
        for saddr, bts, mnem, operands in src:
            p('RAW_SRC addr=0x%x mnem=%s bytes=%s operands=%s matched=0x%x' %
              (saddr, mnem, bts, operands, a))
    p('')

    # Step 4: direct PE byte cross-check for every computed E8/E9 source.
    pe_size = os.path.getsize(PE)
    all_sources = sorted(encoded_src_addrs)
    pe_mismatch = 0
    pe_checked = 0
    pe_all_checked = 0
    pe_all_mismatch = 0
    with open(PE, 'rb') as pf:
        for saddr, opcode_t, rel_raw_t in all_e8e9:
            off = saddr - IMAGE_BASE
            if off < 0 or off + 5 > pe_size:
                pe_all_mismatch += 1
                continue
            pf.seek(off)
            five = pf.read(5)
            if len(five) != 5 or five[0] != opcode_t:
                pe_all_mismatch += 1
                continue
            if struct.unpack('<I', five[1:5])[0] != rel_raw_t:
                pe_all_mismatch += 1
                continue
            pe_all_checked += 1
        for saddr in all_sources:
            off = saddr - IMAGE_BASE
            if off < 0 or off + 5 > pe_size:
                pe_mismatch += 1
                p('PE_CHECK addr=0x%x OUT_OF_RANGE off=0x%x' % (saddr, off))
                continue
            pf.seek(off)
            five = pf.read(5)
            if len(five) != 5:
                pe_mismatch += 1
                p('PE_CHECK addr=0x%x SHORT_READ' % saddr)
                continue
            opcode = five[0]
            rel_raw = struct.unpack('<I', five[1:5])[0]
            derived = (saddr + 5 + signed32(rel_raw)) & MASK32
            tsv_derived = None
            for lst in encoded.values():
                for s in lst:
                    if s[0] == saddr:
                        tsv_derived = (saddr + 5 + s[4]) & MASK32
                        break
            ok = (opcode in (0xe8, 0xe9) and derived == tsv_derived)
            pe_checked += 1
            if not ok:
                pe_mismatch += 1
            p('PE_CHECK addr=0x%x opcode=0x%02x bytes=%s pe_derived=0x%x tsv_derived=0x%x MATCH %s' %
              (saddr, opcode, five.hex(), derived, tsv_derived, 'YES' if ok else 'NO'))
    p('STEP4 PE CROSSCHECK ALL_E8E9_ROWS %d VERIFIED %d MISMATCHES %d' %
      (len(all_e8e9), pe_all_checked, pe_all_mismatch))
    p('STEP4 PE CROSSCHECK TARGET_SOURCES %d CHECKED %d MISMATCHES %d ALL_MATCH %s' %
      (len(all_sources), pe_checked, pe_mismatch, 'YES' if pe_mismatch == 0 else 'NO'))
    p('')

    # Step 5: symbol vfunc set and class-name mapping.
    sym = json.load(open(SYM, 'r', encoding='utf-8'))
    classes = sym.get('classes', {})
    vfunc_classes = {}
    for cls, info in classes.items():
        if not isinstance(info, dict):
            continue
        for va in info.get('vfuncs', []) or []:
            try:
                a = int(str(va), 16)
            except (TypeError, ValueError):
                continue
            vfunc_classes.setdefault(a, []).append(cls)
    p('STEP5 SYMBOL VFUNC MAP')
    p('CLASSES_TOTAL %d VFUNC_ADDRESSES %d' % (len(classes), len(vfunc_classes)))
    mbt = classes.get('MultiplayerBattleTeam', {})
    p('MBT_VTABLE %s' % mbt.get('vtable_va', ''))
    p('MBT_VFUNCS %s' % ','.join(str(x) for x in (mbt.get('vfuncs') or [])))
    for a, name in TARGETS:
        cn = vfunc_classes.get(a, [])
        p('TARGET_NAMED %s 0x%x IS_VFUNC %s CLASS_COUNT %d CLASSES %s' %
          (name, a, 'YES' if cn else 'NO', len(cn), ','.join(cn[:3])))
    all_sources_set = set(all_sources) | {s[0] for lst in raw.values() for s in lst}
    for saddr in sorted(all_sources_set):
        cn = vfunc_classes.get(saddr, [])
        p('SOURCE_NAMED 0x%x IS_VFUNC %s CLASS_COUNT %d CLASSES %s' %
          (saddr, 'YES' if cn else 'NO', len(cn), ','.join(cn[:3])))
    p('')

    # Step 6: controls.
    controls = []

    def ctrl(name, cond, detail):
        controls.append((name, bool(cond), detail))
        p('CONTROL %s %s %s' % (name, 'PASS' if cond else 'FAIL', detail))

    r = by_addr.get(0x5c10d3)
    ok_a = (r is not None and r[1].lower() == 'e8a87b0100' and r[2].lower() == 'call' and
            parse_operand_hex(r[3]) == 0x5d8c80)
    ctrl('POSITIVE_A', ok_a, 'row=0x5c10d3 bytes=%s mnem=%s operands=%s expected call 0x5d8c80 e8a87b0100' %
         (r[1] if r else 'MISSING', r[2] if r else 'MISSING', r[3] if r else 'MISSING'))

    r = by_addr.get(0x5c1024)
    ok_b = (r is not None and r[1].lower() == 'c70658e27e00' and r[2].lower() == 'mov')
    ctrl('POSITIVE_B', ok_b, 'row=0x5c1024 bytes=%s mnem=%s operands=%s expected c70658e27e00 mov' %
         (r[1] if r else 'MISSING', r[2] if r else 'MISSING', r[3] if r else 'MISSING'))

    synth_addr = 0x500000
    synth_rel_raw = 1
    synth_derived = (synth_addr + 5 + signed32(synth_rel_raw)) & MASK32
    ok_c = synth_derived == 0x500006
    ctrl('POSITIVE_C', ok_c, 'synthetic addr=0x500000 bytes=e801000000 derived=0x%x expected 0x500006' % synth_derived)

    fake_a = 0x5c10d1
    cnt_a = sum(1 for lst in encoded.values() for s in lst if (s[0] + 5 + s[4]) & MASK32 == fake_a)
    ctrl('NEGATIVE_A', cnt_a == 0, 'fake target 0x%x encoded inbound count %d' % (fake_a, cnt_a))

    fake_b = 0x599999
    cnt_b = sum(1 for lst in encoded.values() for s in lst if (s[0] + 5 + s[4]) & MASK32 == fake_b)
    rb = by_addr.get(fake_b)
    ctrl('NEGATIVE_B', cnt_b == 0 and rb is not None,
         'fake target 0x%x encoded inbound count %d row_at_address=%s; actual_row bytes=%s mnem=%s operands=%s' %
         (fake_b, cnt_b, 'PRESENT' if rb else 'MISSING', rb[1] if rb else '-', rb[2] if rb else '-', rb[3] if rb else '-'))
    ctrl_pass = sum(1 for _, ok, _ in controls if ok)
    p('CONTROL_TOTAL %d PASS %d FAIL %d' % (len(controls), ctrl_pass, len(controls) - ctrl_pass))
    p('')

    # Verdict: H1 only if at least two targets differ in encoded source set or raw source set.
    enc_sets = {}
    raw_sets = {}
    for a, name in TARGETS:
        enc_sets[a] = frozenset(s[0] for s in encoded[a])
        raw_sets[a] = frozenset(s[0] for s in raw[a])
    distinct_enc = len(set(enc_sets.values()))
    distinct_raw = len(set(raw_sets.values()))
    pairs = []
    names = [a for a, _ in TARGETS]
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            if enc_sets[a] != enc_sets[b] or raw_sets[a] != raw_sets[b]:
                pairs.append((LABEL[a], LABEL[b], len(enc_sets[a]), len(enc_sets[b]), len(raw_sets[a]), len(raw_sets[b])))
    h1 = len(pairs) >= 1
    verdict = 'H1' if h1 else 'H2'
    p('STEP7 VERDICT')
    p('DISTINCT_ENCODED_SETS %d DISTINCT_RAW_SETS %d DIFFERING_PAIRS %d' % (distinct_enc, distinct_raw, len(pairs)))
    for pa, pb, ea, eb, ra, rb2 in pairs:
        p('DIFF_PAIR %s %s enc_counts %d/%d raw_counts %d/%d' % (pa, pb, ea, eb, ra, rb2))
    p('VERDICT %s' % verdict)
    p('VERDICT_RULE H1 iff at least two targets have different encoded or raw inbound source sets; otherwise H2')
    p('SCOPE_LIMIT no claim about runtime dispatch, object construction or field semantics')
    p('')

    script_sha = sha256_file(os.path.abspath(__file__))
    p('STEP8 OUTPUT INTEGRITY')
    p('SHA256_SCRIPT %s' % script_sha)
    for path in (TSV, PE, SYM):
        p('SHA256_%s %s' % (os.path.basename(path), hashes[path]))
    p('REPORT_CR_COUNT 0 REPORT_BACKTICK_COUNT 0')
    report = '\n'.join(lines) + '\n'
    with open(RESULT, 'wb') as f:
        f.write(report.encode('utf-8'))
    rb = open(RESULT, 'rb').read()
    assert rb.count(b'\r') == 0 and rb.count(b'`') == 0, 'output integrity violation'

    summary = []
    summary.append('# R323N Card B summary')
    summary.append('')
    summary.append('Task: exact encoded inbound E8/E9 references and raw LE32 operand references to five MultiplayerBattleTeam addresses.')
    summary.append('')
    summary.append('Outputs: _r323n/cardB/evidence.py, _r323n/cardB/result.txt, _r323n/cardB/SUMMARY_B.md')
    summary.append('')
    summary.append('SHA256 script %s' % script_sha)
    summary.append('SHA256 TSV %s' % hashes[TSV])
    summary.append('SHA256 PE %s' % hashes[PE])
    summary.append('SHA256 symbols %s' % hashes[SYM])
    summary.append('')
    summary.append('TSV rows %d; encoded E8/E9 rows %d; encoded operand mismatches %d; PE full crosscheck verified %d/%d mismatches %d; PE target-source crosscheck sources %d mismatches %d.' %
                   (len(rows), e8e9_total, consistency_bad, pe_all_checked, len(all_e8e9), pe_all_mismatch, len(all_sources), pe_mismatch))
    summary.append('Controls %d total, %d PASS, %d FAIL.' % (len(controls), ctrl_pass, len(controls) - ctrl_pass))
    summary.append('')
    for a, name in TARGETS:
        summary.append('- %s 0x%x encoded inbound %d %s; raw inbound %d %s' %
                       (name, a, len(encoded[a]), sorted('0x%x' % s[0] for s in encoded[a]),
                        len(raw[a]), sorted('0x%x' % s[0] for s in raw[a])))
    summary.append('')
    summary.append('Verdict %s: %d differing target pairs; distinct encoded sets %d, distinct raw sets %d.' %
                   (verdict, len(pairs), distinct_enc, distinct_raw))
    summary.append('')
    with open(SUMMARY, 'wb') as f:
        f.write(('\n'.join(summary) + '\n').encode('utf-8'))

    # Final stdout mirror for one-command completeness.
    sys.stdout.write(open(RESULT, 'r', encoding='utf-8').read())
    sys.stdout.write('SUMMARY_FILE_CONTENT\n')
    sys.stdout.write(open(SUMMARY, 'r', encoding='utf-8').read())


def write_outputs(lines, detail, ok):
    report = '\n'.join(lines) + '\n'
    with open(RESULT, 'wb') as f:
        f.write(report.encode('utf-8'))
    with open(SUMMARY, 'wb') as f:
        f.write(('FATAL hash mismatch; see result.txt\n' if not ok else 'see result.txt\n').encode('utf-8'))
    sys.stdout.write(report)


if __name__ == '__main__':
    os.makedirs(OUTDIR, exist_ok=True)
    run()
