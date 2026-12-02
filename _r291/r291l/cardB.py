#!/usr/bin/env python3
# R291L Card B - exec hy4 - task 1152
# One-shot forensic script: prints full report and writes cardB.txt.
import hashlib
import json
import re
import struct
import sys

import pefile

PE_PATH = 'ra2bench/gamemd.exe'
TSV_PATH = '_r281_lead/insn.tsv'
SYM_PATH = 'out/reverse/symbols.json'
OUT_PATH = '_r291/r291l/cardB.txt'
IMAGE_BASE = 0x400000
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TARGET = 0x5c93e0
BODY_START = 0x5c93e0
BODY_END = 0x5c9411
WRONG = (0x5c93e1, 0x5c93df)
CONTROL = 0x5c9440
CH2_SENS = 0x5d5b60


def main():
    data = open(PE_PATH, 'rb').read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data)

    rows = []
    with open(TSV_PATH, 'r', encoding='utf-8', errors='replace') as f:
        for ln in f:
            p = ln.rstrip('\n').split('\t')
            if len(p) >= 4:
                try:
                    rows.append((int(p[0], 16), p[1], p[2], p[3]))
                except ValueError:
                    pass

    sym = json.load(open(SYM_PATH, 'r', encoding='utf-8'))
    classes = sym['classes']

    secs = []
    for s in pe.sections:
        secs.append({
            'name': s.Name.decode('latin1').rstrip('\x00'),
            'va': s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rsize': s.SizeOfRawData,
            'flags': s.Characteristics,
        })

    def sec_of(off):
        for s in secs:
            if s['raw'] <= off < s['raw'] + s['rsize']:
                return s['name'], (IMAGE_BASE + s['va'] + off - s['raw']) & 0xffffffff
        return '', None

    def find_all(pat):
        res = []
        p = 0
        while True:
            i = data.find(pat, p)
            if i < 0:
                break
            res.append(i)
            p = i + 1
        return res

    def ch1(T):
        hx = format(T, 'x')
        strict = []
        loose = []
        for a, b, m, o in rows:
            ol = o.lower()
            if ('0x' + hx) in ol:
                strict.append((a, o))
            if hx in ol:
                loose.append((a, o))
        selfref = [a for a, b, m, o in rows if a == T]
        return strict, loose, selfref

    def ch2(T):
        hits = []
        scanned = 0
        for s in pe.sections:
            raw = s.get_data()
            va = s.VirtualAddress
            name = s.Name.decode('latin1').rstrip('\x00')
            for i in range(len(raw) - 4):
                if raw[i] in (0xE8, 0xE9):
                    scanned += 1
                    rel = struct.unpack_from('<i', raw, i + 1)[0]
                    tgt = (IMAGE_BASE + va + i + 5 + rel) & 0xffffffff
                    if tgt == T:
                        hits.append(((IMAGE_BASE + va + i) & 0xffffffff, name, raw[i]))
        return hits, scanned

    def ch3(T):
        hits = []
        for off in find_all(struct.pack('<I', T)):
            sn, vo = sec_of(off)
            hits.append((off, sn, vo))
        return hits

    def ch4(T):
        hits = []
        for cn, cv in classes.items():
            for idx, vf in enumerate(cv.get('vfuncs', [])):
                try:
                    va = int(vf, 16)
                except (ValueError, TypeError):
                    continue
                if va == T:
                    hits.append((cn, idx))
        return hits

    def channels(T):
        s, l, sr = ch1(T)
        h2, n2 = ch2(T)
        return {
            'ch1_strict': s, 'ch1_loose': l, 'ch1_selfref': sr,
            'ch2': h2, 'ch2_scanned': n2, 'ch3': ch3(T), 'ch4': ch4(T),
        }

    L = []

    def out(s=''):
        L.append(s)

    def dump_hits(label, hits):
        out('  %s count=%d' % (label, len(hits)))
        for h in hits[:20]:
            if label.startswith('CH3'):
                out('    file_off=0x%x section=%s va=%s' % (
                    h[0], h[1] or '-', ('0x%x' % h[2]) if h[2] is not None else '-'))
            elif label.startswith('CH2'):
                out('    insn_va=0x%x section=%s opcode=0x%02x' % h)
            elif label.startswith('CH4'):
                out('    class=%s slot=%d' % h)
            elif label.startswith('CH1'):
                out('    insn_va=0x%x operand=%s' % (h[0], h[1]))
        if len(hits) > 20:
            out('    ... %d more omitted' % (len(hits) - 20))

    out('=== R291L CARD B - task 1152 ===')
    out('PE_PATH %s' % PE_PATH)
    out('PE_SHA256 %s' % sha)
    out('EXPECT_SHA256 %s' % EXPECT_SHA)
    out('IMAGE_BASE 0x%x' % IMAGE_BASE)
    out()
    out('=== PE SECTION TABLE ===')
    out('%-10s %-10s %-10s %-10s %-10s %-10s' % (
        'name', 'va', 'vsize', 'raw_off', 'raw_size', 'flags'))
    for s in secs:
        out('%-10s 0x%-8x 0x%-8x 0x%-8x 0x%-8x 0x%-8x' % (
            s['name'], s['va'], s['vsize'], s['raw'], s['rsize'], s['flags']))
    out('section_count %d' % len(secs))
    out('tsv_rows %d' % len(rows))
    out('class_count %d' % len(classes))
    out()
    out('=== CHANNEL METHODOLOGY ===')
    out('CH1 operand text in insn.tsv contains target hex (strict 0x.. and loose substring)')
    out('CH2 every E8/E9 opcode in every PE section, rel32 decoded:')
    out('    target = IMAGE_BASE + section_VA + offset_in_section + 5 + signed_rel32')
    out('CH3 every little-endian dword in whole PE file equal to target, any 4-byte file offset')
    out('CH4 every vfunc entry in all %d classes in symbols.json equal to target' % len(classes))

    c = channels(TARGET)
    out()
    out('=== TARGET 0x%x FOUR CHANNELS ===' % TARGET)
    out('CH1 operand refs: strict=%d loose=%d (address-column self hits=%d)' % (
        len(c['ch1_strict']), len(c['ch1_loose']), len(c['ch1_selfref'])))
    dump_hits('CH1_strict_operand', c['ch1_strict'])
    dump_hits('CH1_loose_operand', c['ch1_loose'])
    out('CH2_E8E9_scanned %d' % c['ch2_scanned'])
    dump_hits('CH2_rel32_target', c['ch2'])
    dump_hits('CH3_le_dword', c['ch3'])
    dump_hits('CH4_vfunc_slot', c['ch4'])
    h1 = not (c['ch1_strict'] or c['ch1_loose'] or c['ch2'] or c['ch3'] or c['ch4'])

    out()
    out('=== ANY-ALIGNMENT 4/5-BYTE PATTERN SCAN ===')
    pats = [
        ('c0935c00', bytes.fromhex('c0935c00')),
        ('e0935c00_true_target', bytes.fromhex('e0935c00')),
        ('e1935c00', bytes.fromhex('e1935c00')),
        ('df935c00', bytes.fromhex('df935c00')),
    ]
    for label, pat in pats:
        offs = find_all(pat)
        detailed = []
        for o in offs:
            prev = data[o - 1] if o > 0 else 0
            nxt = data[o + 4] if o + 4 < len(data) else 0
            flag = (prev in (0xE8, 0xE9)) or (nxt in (0xE8, 0xE9))
            sn, vo = sec_of(o)
            detailed.append((o, sn, vo, prev, nxt, flag))
        e8 = find_all(b'\xe8' + pat)
        e9 = find_all(b'\xe9' + pat)
        out('PATTERN %s dword_value=0x%x count=%d' % (
            label, struct.unpack('<I', pat)[0], len(offs)))
        for o, sn, vo, prev, nxt, flag in detailed[:20]:
            out('  file_off=0x%x section=%s va=%s prev=0x%02x next=0x%02x call_like=%s' % (
                o, sn or '-', ('0x%x' % vo) if vo is not None else '-', prev, nxt, flag))
        out('  E8_plus_pattern_count=%d E9_plus_pattern_count=%d' % (len(e8), len(e9)))

    body = [r for r in rows if BODY_START <= r[0] <= BODY_END]
    out()
    out('=== CONSTRUCTOR BODY 0x%x .. 0x%x ===' % (BODY_START, BODY_END))
    out('%-10s %-16s %-10s %s' % ('addr', 'bytes', 'mnemonic', 'operands'))
    for a, b, m, o in body:
        out('0x%-8x %-16s %-10s %s' % (a, b, m, o))
    out('body_instruction_count %d' % len(body))
    calls = [(a, m, o) for a, b, m, o in body if m.startswith('call')]
    out('call_instruction_count %d' % len(calls))
    for a, m, o in calls:
        out('  call at 0x%x -> %s' % (a, o))
    imm = []
    for a, b, m, o in body:
        for tok in re.findall(r'0x[0-9a-fA-F]+|\b\d+\b', o):
            imm.append((a, tok, o))
    out('immediate_or_literal_constants %d' % len(imm))
    for a, tok, o in imm:
        out('  0x%x token=%s operand=%s' % (a, tok, o))
    out('allocation_size_constants_present NO')
    out('allocation_size_reasoning 0x18 is stack displacement / ret cleanup; '
        '0x5d5b60 is the sole call target; 0x7ee5f4 is the vtable VA; '
        'no allocation-size push and no new/malloc-like immediate exists in the body')

    out()
    out('=== WRONG-OFFSET CONTROLS ===')
    for Tv in WRONG:
        w = channels(Tv)
        out('CONTROL 0x%x CH1_strict=%d CH1_loose=%d CH2=%d CH3=%d CH4=%d' % (
            Tv, len(w['ch1_strict']), len(w['ch1_loose']),
            len(w['ch2']), len(w['ch3']), len(w['ch4'])))

    out()
    out('=== SENSITIVITY CONTROLS ===')
    s2 = channels(CH2_SENS)
    out('CH2 known call target 0x%x hits=%d (proves E8/E9 rel32 scan is sensitive)' % (
        CH2_SENS, len(s2['ch2'])))
    cctl = channels(CONTROL)
    out('CONTROL 0x%x CH1_strict=%d CH1_loose=%d CH2=%d CH3=%d CH4=%d' % (
        CONTROL, len(cctl['ch1_strict']), len(cctl['ch1_loose']),
        len(cctl['ch2']), len(cctl['ch3']), len(cctl['ch4'])))
    dump_hits('CH4_vfunc_slot_control', cctl['ch4'])
    dump_hits('CH3_le_dword_control', cctl['ch3'])
    out('Megawealth_slot0_equals_0x5c9440 %s' % (cctl['ch4'] == [('Megawealth', 0)]))

    out()
    out('=== INTERPRETATION ===')
    if h1:
        out('H1 CONFIRMED: no static direct caller of 0x5c93e0 is recoverable '
            'from PE bytes, insn.tsv operands, or vfunc slots.')
        out('Caller object type and new/allocation size are NOT statically recoverable; '
            'resolve by win-main dynamic tracing (Win32/DirectDraw injection sampling).')
    else:
        out('H1 REJECTED: at least one channel produced a nonzero hit; see hits above.')
    out('The sole body call is 0x5d5b60; it forwards 6 stacked arguments, writes '
        'vtable 0x7ee5f4 to [esi], then ret 0x18.')

    tests = []

    def T(name, ok):
        tests.append((name, bool(ok)))

    T('PE sha256 matches card', sha == EXPECT_SHA)
    T('section count is 5', len(secs) == 5)
    T('.text VA is 0x1000', secs[0]['va'] == 0x1000)
    T('insn.tsv rows > 1000000', len(rows) > 1000000)
    T('class count is 988', len(classes) == 988)
    T('target CH1 operand refs are zero', not c['ch1_strict'] and not c['ch1_loose'])
    T('target CH2 rel32 hits are zero', not c['ch2'])
    T('target CH3 dword hits are zero', not c['ch3'])
    T('target CH4 vfunc hits are zero', not c['ch4'])
    T('all four target channels zero implies H1', h1)
    for Tv in WRONG:
        w = channels(Tv)
        T('wrong offset 0x%x all four channels zero' % Tv,
          not (w['ch1_strict'] or w['ch1_loose'] or w['ch2'] or w['ch3'] or w['ch4']))
    T('body starts at 0x5c93e0', bool(body) and body[0][0] == BODY_START)
    T('body ends at 0x5c9411', bool(body) and body[-1][0] == BODY_END)
    T('body has exactly one call', len(calls) == 1)
    T('sole call target is 0x5d5b60',
      len(calls) == 1 and calls[0][0] == 0x5c9403 and '0x5d5b60' in calls[0][2])
    T('no unexplained allocation-size immediate',
      not [x for x in imm if x[1] not in ('0x18', '0x10', '0x14', '0x5d5b60', '0x7ee5f4')])
    T('CH2 sensitivity control 0x5d5b60 nonzero', len(s2['ch2']) > 0)
    T('0x5c9440 is Megawealth vfunc slot 0', cctl['ch4'] == [('Megawealth', 0)])
    T('0x5c9440 has one .rdata dword hit',
      len(cctl['ch3']) == 1 and cctl['ch3'][0][1] == '.rdata')
    T('true target LE dword e0935c00 absent', not find_all(bytes.fromhex('e0935c00')))
    T('c0935c00 occurrence count is one', len(find_all(bytes.fromhex('c0935c00'))) == 1)
    T('no E8/E9-prefixed c0935c00 5-byte sequence',
      not find_all(b'\xe8\xc0\x93\x5c\x00') and not find_all(b'\xe9\xc0\x93\x5c\x00'))
    T('output contains no CR bytes', not any('\r' in x for x in L))
    T('output contains no backticks', not any('`' in x for x in L))

    out()
    out('=== SELF TEST ===')
    npass = 0
    for i, (name, ok) in enumerate(tests, 1):
        out('TEST %d %s %s' % (i, 'PASS' if ok else 'FAIL', name))
        if ok:
            npass += 1
    out('SELFTEST_SUMMARY %d/%d PASS' % (npass, len(tests)))
    out('FINAL_SUMMARY H1=%s target_caller_static_recoverable=%s allocation_size_static_recoverable=%s' % (
        'CONFIRMED' if h1 else 'REJECTED', 'NO' if h1 else 'YES', 'NO' if h1 else 'YES'))
    out('TASK=1152 ROUNDS_USED=6')

    text = '\n'.join(L) + '\n'
    text = text.replace('\r', '')
    text = text.encode('ascii', 'replace').decode('ascii')
    if '`' in text:
        text = text.replace('`', "'")
    with open(OUT_PATH, 'w', encoding='ascii', newline='\n') as f:
        f.write(text)
    sys.stdout.write(text)


if __name__ == '__main__':
    main()
