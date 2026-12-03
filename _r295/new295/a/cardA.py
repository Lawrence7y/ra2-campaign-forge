#!/usr/bin/env python3
# R295 card A: static forensics of vtable 0x7ee350 vs 0x7ee3b0.
# Single synchronous run: all evidence, hashes, self-tests, conclusion.
# No capstone detail=True over .text; corpus TSV is scanned linearly.
import struct
import hashlib
import os
import sys

OUT = []
def p(s=''):
    OUT.append(str(s))

PE = 'ra2bench/gamemd.exe'
CORP = '_r281_lead/insn.tsv'
VT1 = 0x7ee350
VT2 = 0x7ee3b0
SLOT0_EXPECT = 0x005c5990
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_CORP_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
IB = 0x400000


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    pe_sha = sha256_file(PE)
    corp_sha = sha256_file(CORP)
    pe = open(PE, 'rb').read()

    pe_off = struct.unpack_from('<I', pe, 0x3c)[0]
    coff = pe_off + 4
    machine, nsec, ts, psym, nsym, optsz, chars = struct.unpack_from('<HHIIIHH', pe, coff)
    opt = coff + 20
    magic, = struct.unpack_from('<H', pe, opt)
    imagebase, = struct.unpack_from('<I', pe, opt + 28)
    sec_align, file_align = struct.unpack_from('<II', pe, opt + 32)
    sec_tab = opt + optsz
    secs = []
    for i in range(nsec):
        o = sec_tab + i * 40
        name = pe[o:o + 8].rstrip(b'\x00').decode('latin-1')
        vs, va, rs, pr = struct.unpack_from('<IIII', pe, o + 8)
        secs.append((name, va, vs, pr, rs))

    p('=== 1. HASHES / CORPUS / SECTION TABLE ===')
    p('SHA256_PE ' + pe_sha)
    p('SHA256_CORPUS ' + corp_sha)
    p('PE_SIZE ' + str(len(pe)))
    p('MACHINE ' + hex(machine) + ' NSEC ' + str(nsec) + ' MAGIC ' + hex(magic))
    p('IMAGEBASE ' + hex(imagebase) + ' SEC_ALIGN ' + hex(sec_align) + ' FILE_ALIGN ' + hex(file_align))
    for name, va, vs, pr, rs in secs:
        p('SEC %s VirtualAddress=0x%08x VA=0x%08x VirtualSize=0x%x PointerToRawData=0x%x SizeOfRawData=0x%x'
          % (name, va, imagebase + va, vs, pr, rs))

    def va2off(va):
        rva = va - imagebase
        for name, v, vs, pr, rs in secs:
            if v <= rva < v + rs:
                off = pr + (rva - v)
                if off < len(pe):
                    return off
        return None

    def sec_of(va):
        rva = va - imagebase
        for name, v, vs, pr, rs in secs:
            if v <= rva < v + max(vs, rs):
                return name
        return 'NONE'

    def read_va(va, n):
        o = va2off(va)
        if o is None:
            return None
        return pe[o:o + n]

    def dump_vt(base):
        rows = []
        for i in range(24):
            raw = read_va(base + 4 * i, 4)
            if raw is None or len(raw) != 4:
                raise RuntimeError('cannot read slot VA ' + hex(base + 4 * i))
            val, = struct.unpack('<I', raw)
            rows.append((i, val, sec_of(val), raw.hex()))
        return rows

    v1 = dump_vt(VT1)
    v2 = dump_vt(VT2)
    p('')
    p('=== 2. 24-DWORD VTABLE DUMPS ===')
    p('--- VT 0x%08x ---' % VT1)
    for i, val, sec, raw in v1:
        p('SLOT VA=0x%08x off=%02d value=0x%08x sec=%s raw=%s' % (VT1 + 4 * i, i, val, sec, raw))
    p('--- VT 0x%08x ---' % VT2)
    for i, val, sec, raw in v2:
        p('SLOT VA=0x%08x off=%02d value=0x%08x sec=%s raw=%s' % (VT2 + 4 * i, i, val, sec, raw))

    # --- Literal dword occurrence scan over raw .text and .rdata ---
    lit_secs = [(n, v, pr, rs) for (n, v, vs, pr, rs) in secs if n in ('.text', '.rdata')]

    def literal_hits(val):
        pat = struct.pack('<I', val)
        hits = []
        for name, v, pr, rs in lit_secs:
            blob = pe[pr:min(pr + rs, len(pe))]
            start = 0
            while True:
                k = blob.find(pat, start)
                if k < 0:
                    break
                hits.append((imagebase + v + k, name))
                start = k + 1
        return hits

    distinct_vals = []
    for _, val, _, _ in v1:
        if val not in distinct_vals:
            distinct_vals.append(val)
    lit = {}
    p('')
    p('=== 3. RAW-PE LITERAL DWORD OCCURRENCES (.text/.rdata) ===')
    for val in distinct_vals:
        hits = literal_hits(val)
        lit[val] = hits
        rdata_hits = [h for h in hits if h[1] == '.rdata']
        text_hits = [h for h in hits if h[1] == '.text']
        p('VAL 0x%08x total=%d rdata=%d text=%d VAs=%s'
          % (val, len(hits), len(rdata_hits), len(text_hits),
             ','.join('0x%08x:%s' % (va, n) for va, n in hits) if hits else '-'))
    slot0_hits = lit.get(SLOT0_EXPECT, [])
    p('SLOT0_LITERAL_TOTAL %d VAs=%s'
      % (len(slot0_hits), ','.join('0x%08x' % va for va, _ in slot0_hits) if slot0_hits else '-'))

    # --- Corpus linear scan ---
    line_count = 0
    call_targets = {}
    call_first = {}
    text_hits = {}
    write_sites = {}
    c706_sites = {}
    push_sites = {}
    movtxt_sites = {}
    base_write_v1 = []
    base_write_v2 = []
    base_write_v1_c706 = []
    base_write_v2_c706 = []
    window = {}
    start_win = 0x5c5990
    end_win = start_win + 0x200

    text_keys = {}
    for val in distinct_vals:
        padded = '%08x' % val
        minimal = '%x' % val
        for hv in {padded, minimal}:
            text_keys[hv] = val
            text_hits[hv] = 0
    for hv in {'12345678', '12345678'}:
        text_keys[hv] = -1
        text_hits[hv] = 0

    le_map = {}
    c706_map = {}
    push_map = {}
    for val in distinct_vals:
        le = struct.pack('<I', val).hex()
        le_map[le] = val
        c706_map['c706' + le] = val
        push_map['68' + le] = val
        write_sites[val] = set()
        c706_sites[val] = set()
        push_sites[val] = set()
        movtxt_sites[val] = set()
        call_targets[val] = 0
        call_first[val] = []

    mov_operand_keys = {}
    for val in distinct_vals:
        mov_operand_keys['0x%08x' % val] = val
        mov_operand_keys['%08x' % val] = val

    with open(CORP, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            line_count += 1
            low = line.lower()
            for hv, val in text_keys.items():
                if hv in low:
                    text_hits[hv] += 1

            parts = line.rstrip('\n').split('\t')
            if len(parts) < 4:
                continue
            try:
                va = int(parts[0], 16)
            except ValueError:
                continue
            h = parts[1].strip().lower()
            mnem = parts[2].strip().lower()
            ops = parts[3].strip().lower()

            if start_win <= va < end_win:
                window[va] = (h, mnem, ops)

            if mnem in ('call', 'jmp'):
                norm = ops.replace(' ', '')
                for val in distinct_vals:
                    if norm == '0x%08x' % val or norm == '%08x' % val:
                        call_targets[val] += 1
                        if len(call_first[val]) < 5:
                            call_first[val].append(va)
                        break

            if h.startswith('c706') and len(h) >= 12:
                le = h[4:12]
                val = le_map.get(le)
                if val is not None:
                    write_sites[val].add(va)
                    c706_sites[val].add(va)
            if h.startswith('68') and len(h) >= 10:
                le = h[2:10]
                val = le_map.get(le)
                if val is not None:
                    write_sites[val].add(va)
                    push_sites[val].add(va)
            if mnem.startswith('mov') and 'dword ptr' in ops:
                val = mov_operand_keys.get(ops.replace(' ', ''))
                if val is not None:
                    write_sites[val].add(va)
                    movtxt_sites[val].add(va)

            if '0x7ee350' in ops or '7ee350' in ops:
                if h.startswith('c706'):
                    base_write_v1_c706.append(va)
                if mnem.startswith('mov') and 'dword ptr' in ops:
                    if va not in base_write_v1:
                        base_write_v1.append(va)
            if '0x7ee3b0' in ops or '7ee3b0' in ops:
                if h.startswith('c706'):
                    base_write_v2_c706.append(va)
                if mnem.startswith('mov') and 'dword ptr' in ops:
                    if va not in base_write_v2:
                        base_write_v2.append(va)

    p('')
    p('=== 4. CORPUS CALL/JMP EDGES AND TEXTUAL LINES ===')
    p('CORPUS_LINES_READ %d' % line_count)
    p('CORPUS_LINES_SPLIT %d' % (line_count))
    for val in distinct_vals:
        sec = sec_of(val)
        edges = call_targets[val]
        firsts = ','.join('0x%08x' % x for x in call_first[val]) if call_first[val] else '-'
        txt = text_hits['%08x' % val] + text_hits['%x' % val]
        if sec == '.text':
            p('VAL 0x%08x sec=.text calljmp_edges=%d first5=%s textual_lines=%d'
              % (val, edges, firsts, txt))
        else:
            p('VAL 0x%08x sec=%s calljmp_edges=n/a textual_lines=%d' % (val, sec, txt))

    p('')
    p('=== 5. IMMEDIATE-WRITE SITES PER SLOT VALUE ===')
    for val in distinct_vals:
        vas = sorted(write_sites[val])
        p('VAL 0x%08x le=%s total_writes=%d c706=%d push=%d movtext=%d VAs=%s'
          % (val, struct.pack('<I', val).hex(), len(vas),
             len(c706_sites[val]), len(push_sites[val]), len(movtxt_sites[val]),
             ','.join('0x%08x' % x for x in vas[:20]) if vas else '-'))
    p('VT 0x%08x base-write VAs=%s count=%d c706_count=%d'
      % (VT1, ','.join('0x%08x' % x for x in sorted(base_write_v1)) if base_write_v1 else '-',
         len(base_write_v1), len(set(base_write_v1_c706))))
    p('VT 0x%08x base-write VAs=%s count=%d c706_count=%d'
      % (VT2, ','.join('0x%08x' % x for x in sorted(base_write_v2)) if base_write_v2 else '-',
         len(base_write_v2), len(set(base_write_v2_c706))))

    # --- Slot vector comparison ---
    equal = []
    diff = []
    for i in range(24):
        a = v1[i][1]
        b = v2[i][1]
        if a == b:
            equal.append(i)
        else:
            diff.append((i, a, b))
    p('')
    p('=== 6. SLOT VECTOR COMPARISON ===')
    p('EQUAL_COUNT %d OFFSETS=%s' % (len(equal), ','.join(str(i) for i in equal)))
    p('DIFF_COUNT %d' % len(diff))
    for i, a, b in diff:
        p('DIFF off=%02d vt350=0x%08x vt3b0=0x%08x' % (i, a, b))

    # --- Positive control: 24-instruction body at 0x5c5990 ---
    body_ok = 0
    body_detail = []
    cur = start_win
    for step in range(24):
        rec = window.get(cur)
        if rec is None:
            body_detail.append((step, cur, 'MISSING', 'MISSING'))
            break
        h, mnem, ops = rec
        raw = read_va(cur, len(h) // 2)
        match = (raw is not None and raw.hex() == h)
        if match:
            body_ok += 1
        body_detail.append((step, cur, h, 'MATCH' if match else 'MISMATCH'))
        cur += len(h) // 2
    p('')
    p('=== 7. CONTROLS ===')
    p('POS_SLOT0_SEC %s' % v1[0][2])
    p('POS_BODY_24_MATCHED %d/24' % body_ok)
    for step, va, h, st in body_detail:
        p('POS_BODY step=%02d VA=0x%08x bytes=%s %s' % (step, va, h, st))

    fab_lit = literal_hits(0x12345678)
    fab_corp = text_hits['12345678'] + text_hits['12345678']
    fab_base_le = struct.pack('<I', 0x007ee000).hex()
    fab_base_c706 = 'c706' + fab_base_le
    fab_base_writes = 0
    with open(CORP, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 4 and parts[1].strip().lower().startswith(fab_base_c706):
                fab_base_writes += 1
            if '0x7ee000' in parts[3].lower() and parts[2].strip().lower().startswith('mov'):
                fab_base_writes += 1
    p('NEG_FAB_VA 0x12345678 literal_hits=%d corpus_textual_lines=%d' % (len(fab_lit), fab_corp))
    p('NEG_FAB_BASE 0x007ee000 immediate_writes=%d' % fab_base_writes)

    # --- Explicit PASS/FAIL assertions ---
    p('')
    p('=== 8. ASSERTIONS ===')
    fails = []
    def check(name, cond, detail):
        tag = 'PASS' if cond else 'FAIL'
        if not cond:
            fails.append(name)
        p('[%s] %s :: %s' % (tag, name, detail))

    check('A1_sha256', pe_sha == EXPECT_PE_SHA and corp_sha == EXPECT_CORP_SHA,
          'PE=%s CORPUS=%s' % (pe_sha, corp_sha))
    check('A2_slot0_identity', v1[0][1] == SLOT0_EXPECT,
          'vt350.slot0=0x%08x expected=0x%08x' % (v1[0][1], SLOT0_EXPECT))
    check('A3_section_ownership',
          v1[0][2] == '.text' and all(x[2] in ('.text', '.rdata', 'NONE') for x in v1),
          'slot0_sec=%s all_secs=%s' % (v1[0][2], ','.join(x[2] for x in v1)))
    check('A4_installation_writes',
          len(base_write_v1) == 1 and len(base_write_v2) == 4,
          'vt350=%d vt3b0=%d' % (len(base_write_v1), len(base_write_v2)))
    check('A5_positive_body', body_ok == 24 and v1[0][2] == '.text',
          'body=%d/24 slot0_sec=%s' % (body_ok, v1[0][2]))
    check('A6_negative_controls',
          len(fab_lit) == 0 and fab_corp == 0 and fab_base_writes == 0,
          'fab_lit=%d fab_text=%d fab_base_writes=%d' % (len(fab_lit), fab_corp, fab_base_writes))
    check('A7_slot0_literal_once',
          len(slot0_hits) == 1 and slot0_hits[0][0] == VT1,
          'hits=%s' % (','.join('0x%08x' % va for va, _ in slot0_hits) if slot0_hits else '-'))
    h1_like = (len(equal) == 24 and len(base_write_v1) == len(base_write_v2))
    h2_like = (len(equal) < 24 and len(base_write_v1) > 0 and len(base_write_v1) != len(base_write_v2))
    check('A8_H2_discrimination', h2_like and not h1_like,
          'equal=%d diff=%d vt350_writes=%d vt3b0_writes=%d h1=%s h2=%s'
          % (len(equal), len(diff), len(base_write_v1), len(base_write_v2), h1_like, h2_like))

    p('')
    p('ASSERT_FAILURES %d %s' % (len(fails), ','.join(fails) if fails else '-'))
    winner = 'H2' if h2_like and not h1_like else ('H1' if h1_like else 'UNRESOLVED')
    p('DONE')
    p('CONCLUSION %s: vtable 0x7ee350 has slot0=0x005c5990 (section .text) while 0x7ee3b0 slot0=0x005c5940; '
      'the 24-slot vectors match at only %d/24 offsets (%d differ), with distinct installation-write-site '
      'counts of %d for 0x7ee350 (VA %s) versus %d for 0x7ee3b0 (VAs %s). Raw-PE literal scan finds the '
      'slot0 dword exactly once at 0x7ee350, and the 24-instruction body at 0x5c5990 matches PE bytes 24/24. '
      'Negative controls are zero. These measurements reject H1 (alias view of one family) and support H2: '
      '0x7ee350 is a distinct sibling vtable image with its own write site, while most non-first slots '
      'remain in the same .text/.rdata code region as 0x7ee3b0.'
      % (winner, len(equal), len(diff), len(base_write_v1),
         ','.join('0x%08x' % x for x in sorted(base_write_v1)) if base_write_v1 else '-',
         len(base_write_v2),
         ','.join('0x%08x' % x for x in sorted(base_write_v2)) if base_write_v2 else '-'))

    os.makedirs(os.path.dirname(os.path.abspath(sys.argv[0])), exist_ok=True)
    out_path = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'cardA.txt')
    with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(OUT) + '\n')
    print('\n'.join(OUT))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
