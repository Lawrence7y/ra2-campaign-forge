#!/usr/bin/env python3
# R291K card A executor: static body-terminator rescan of Megawealth vtable 0x7ee5f4
# One-shot: PE bytes + insn.tsv + symbols.json + sha256 + line counts + positive/negative controls.
# No capstone full disassembly; no md.detail=True; consumes insn.tsv text and PE raw bytes.
import os, sys, json, hashlib, bisect
from collections import Counter, defaultdict

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV  = os.path.join(ROOT, '_r281_lead/insn.tsv')
JS   = os.path.join(ROOT, 'out/reverse/symbols.json')
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE   = 0x400000
VTABLE_VA    = 0x7ee5f4
NSLOT        = 52
TERM = {'ret', 'retn', 'jmp', 'ud2', 'int3'}
CALLEE = '0x5d5d20'

def main():
    checks = []  # (name, bool)
    def chk(name, cond):
        checks.append((name, bool(cond)))
        return cond

    # ---------- 1. PE header + sha256 ----------
    raw = open(EXE, 'rb').read()
    sha = hashlib.sha256(raw).hexdigest()
    chk('sha256_match', sha == EXPECTED_SHA)
    try:
        import pefile
        pe = pefile.PE(EXE, fast_load=True)
        image_base = pe.OPTIONAL_HEADER.ImageBase
        sections = []
        for s in pe.sections:
            nm = s.Name.rstrip(b'\x00').decode('latin-1')
            vsz = getattr(s, 'Misc_VirtualSize', None)
            if vsz is None:
                misc = s.Misc
                vsz = misc if isinstance(misc, int) else misc.VirtualSize
            sections.append((nm, s.VirtualAddress, vsz,
                             s.PointerToRawData, s.SizeOfRawData, hex(s.Characteristics)))
    except Exception as e:
        image_base = None
        sections = []
        chk('pefile_parse', False)
        print('PEFILE_ERROR', repr(e))
    else:
        chk('pefile_parse', True)
    chk('image_base_0x400000', image_base == IMAGE_BASE)

    # ---------- JSON ----------
    d = json.load(open(JS, 'r', encoding='utf-8'))
    cls = d['classes']['Megawealth']
    json_vfuncs = [int(x, 16) for x in cls['vfuncs']]
    chk('json_vfunc_count_52', len(json_vfuncs) == NSLOT and cls['vfunc_count'] == NSLOT)
    chk('json_vtable_va', int(cls['vtable_va'], 16) == VTABLE_VA)

    # ---------- PE vtable dwords (RVA -> file offset via section table) ----------
    def rva_to_off(rva):
        for nm, va, vsz, praw, sraw, ch in sections:
            span = max(vsz, sraw)
            if va <= rva < va + span:
                return praw + (rva - va)
        return None
    pe_words = []
    for i in range(NSLOT):
        rva = VTABLE_VA - IMAGE_BASE + 4*i
        off = rva_to_off(rva)
        if off is None or off + 4 > len(raw):
            pe_words.append(None)
        else:
            pe_words.append(int.from_bytes(raw[off:off+4], 'little'))
    pe_eq = [(i, pe_words[i], json_vfuncs[i], pe_words[i] == json_vfuncs[i])
             for i in range(NSLOT)]
    n_eq = sum(1 for r in pe_eq if r[3])
    n_ne = NSLOT - n_eq
    chk('pe_json_52_equal', n_eq == NSLOT)
    chk('all_pe_words_nonnull', all(w is not None for w in pe_words))

    # ---------- insn.tsv load (addr sorted, one row per addr) ----------
    addrs = []
    rows = {}   # addr -> (addr_hex, raw_hex, mnemonic, operand)
    nonasc = 0
    prev = -1
    nlines = 0
    with open(TSV, 'r', encoding='utf-8') as f:
        for ln in f:
            p = ln.rstrip('\n').split('\t')
            if len(p) != 4:
                continue
            a = int(p[0], 16)
            nlines += 1
            if a <= prev and nlines > 1:
                nonasc += 1
            prev = a
            addrs.append(a)
            rows[a] = (p[0], p[1], p[2], p[3])
    chk('insn_tsv_ascending', nonasc == 0)

    def walk_body(va):
        """Starting at exact va, walk insn.tsv in address order until first terminator.
        Returns list of (addr, raw_hex, mnemonic, operand)."""
        out = []
        i = bisect.bisect_left(addrs, va)
        if i >= len(addrs) or addrs[i] != va:
            return out, False
        while i < len(addrs):
            a = addrs[i]
            r = rows[a]
            out.append(r)
            if r[2] in TERM:
                return out, True
            i += 1
        return out, False

    # ---------- 2. per-slot morphology table ----------
    bodies = []
    all_start_exact = True
    for i, va in enumerate(json_vfuncs):
        body, ok = walk_body(va)
        all_start_exact &= ok
        bodies.append(body)
    chk('all_slot_starts_exact_in_tsv', all_start_exact)

    shapes = []
    naive_order_overlap = 0   # consecutive-slot heuristic: non-monotonic vtable order inflates this
    for i in range(NSLOT):
        body = bodies[i]
        va = json_vfuncs[i]
        first = body[0] if body else ('?', '?', '?', '?')
        last = body[-1] if body else ('?', '?', '?', '?')
        cnt = len(body)
        nbytes = sum(len(r[1]) // 2 for r in body)
        call_5d = sum(1 for r in body if r[2] == 'call' and r[3].strip().lower() == CALLEE)
        ret4 = sum(1 for r in body if r[2] == 'ret' and r[3].strip() == '4')
        retp = sum(1 for r in body if r[2] == 'ret' and r[3].strip() != '4')
        term_mnem = last[2]
        end_addr = int(last[0], 16) if body else 0
        shapes.append(dict(idx=i, va=va, first=first, last=last, cnt=cnt,
                           nbytes=nbytes, call_5d=call_5d, ret4=ret4, retp=retp,
                           term=term_mnem, end=end_addr))
        if i + 1 < NSLOT and json_vfuncs[i+1] < end_addr:
            naive_order_overlap += 1

    # True overlap = two DISTINCT slot bodies sharing any instruction address.
    # Sort by start address; flag when any start falls inside a prior body's [start,end] range.
    intervals = sorted((s['va'], s['end'], s['idx']) for s in shapes)
    overlap_count = 0
    overlap_pairs = []
    for j in range(1, len(intervals)):
        pstart, pend, pidx = intervals[j-1]
        cstart, cend, cidx = intervals[j]
        if cstart <= pend:
            overlap_count += 1
            overlap_pairs.append((pidx, cidx))
    chk('no_memory_overlap', overlap_count == 0)

    # ---------- 3. statistics ----------
    cnt_dist = Counter(s['cnt'] for s in shapes)
    call_slots = [s['idx'] for s in shapes if s['call_5d'] > 0]
    ret4_slots = [s['idx'] for s in shapes if s['ret4'] > 0]
    ret_slots  = [s['idx'] for s in shapes if s['retp'] > 0]
    jmp_term   = [s['idx'] for s in shapes if s['term'] == 'jmp']
    uniq = len(set(json_vfuncs))
    chk('call_5d5d20_only_slot0', call_slots == [0])
    chk('slot0_call_count_1', shapes[0]['call_5d'] == 1)
    chk('slot1_cnt_2', shapes[1]['cnt'] == 2)
    chk('slot2_cnt_2', shapes[2]['cnt'] == 2)
    chk('slot3_cnt_2_ret4', shapes[3]['cnt'] == 2 and shapes[3]['ret4'] == 1)

    # ---------- 4. independent recompute: 988 classes VA -> (class,slot) ----------
    va_refs = defaultdict(list)
    for cn, cinfo in d['classes'].items():
        for si, vv in enumerate(cinfo.get('vfuncs', [])):
            va_refs[int(vv, 16)].append((cn, si))
    mega_refs_ok = all(len(va_refs[va]) >= 1 and
                       any(cn == 'Megawealth' for cn, si in va_refs[va])
                       for va in json_vfuncs)
    shared = sum(1 for va in json_vfuncs if len({cn for cn, si in va_refs[va]}) >= 2)
    chk('all_52_va_referenced_by_megawealth', mega_refs_ok)

    # ---------- 5. negative controls ----------
    # (a) misaligned vtable 0x7ee5f5: read 52 dwords from byte-shifted base,
    #     compare to JSON vfuncs -> expect all different.
    mis_words = []
    for i in range(NSLOT):
        rva = VTABLE_VA - IMAGE_BASE + 1 + 4*i
        off = rva_to_off(rva)
        mis_words.append(int.from_bytes(raw[off:off+4], 'little') if off is not None else None)
    mis_ne = sum(1 for i in range(NSLOT) if mis_words[i] != json_vfuncs[i])
    chk('neg_misaligned_all_differ', mis_ne == NSLOT)

    # (b) slot1 fixed 0x30 window vs terminator body.
    # Fixed window: count insn.tsv rows whose address in [0x5c0e30, 0x5c0e30+0x30).
    win_lo, win_hi = json_vfuncs[1], json_vfuncs[1] + 0x30
    wi = bisect.bisect_left(addrs, win_lo)
    fixed_cnt = 0
    while wi < len(addrs) and addrs[wi] < win_hi:
        fixed_cnt += 1
        wi += 1
    term_cnt = shapes[1]['cnt']
    diff = fixed_cnt - term_cnt
    crossed_0x5c0e40 = win_hi > 0x5c0e40 or any(win_lo <= 0x5c0e40 < win_hi for _ in [0])
    chk('neg_slot1_fixed_window_crosses', diff > 0 and crossed_0x5c0e40)
    chk('neg_slot1_terminator_no_cross', term_cnt == 2 and shapes[1]['end'] == 0x5c0e32)

    # (c) slot0 call=1, slots1..51 call=0
    chk('neg_slots1_51_no_call_5d5d20',
        all(shapes[i]['call_5d'] == 0 for i in range(1, NSLOT)))

    # ---------- OUTPUT ----------
    print('=== R291K CARD A: Megawealth vtable 0x7ee5f4 body-terminator rescan ===')
    print('EXE:', EXE)
    print('EXE_sha256:', sha)
    print('expected_sha256:', EXPECTED_SHA)
    print('ImageBase:', hex(image_base) if image_base is not None else 'None')
    print('insn.tsv_lines:', nlines, 'distinct_addrs:', len(addrs), 'non_ascending:', nonasc)
    print('symbols.json classes:', len(d['classes']), 'Megawealth vfunc_count:', cls['vfunc_count'])
    print()
    print('--- SECTION TABLE (name, VAddr, VSize, PtrRaw, RawSize, Characteristics) ---')
    for s in sections:
        print('  %-10s VA=%08x VSZ=%08x PRW=%08x RAW=%08x CH=%s' % s)
    print()
    print('--- PE VTABLE DWORDS @0x7ee5f4 (idx, VA, PE_dword, JSON_vfunc, EQ) ---')
    for i, pv, jv, eq in pe_eq:
        print('  %2d  %06x  %08x  %08x  %s' % (i, VTABLE_VA + 4*i, pv or 0, jv, eq))
    print()
    print('--- 52-SLOT MORPHOLOGY TABLE ---')
    print('idx VA       first_addr first_mnem first_oper          term_addr term_mnem  cnt bytes call5d ret4 retN')
    for s in shapes:
        f = s['first']; l = s['last']
        print('%2d  %06x  %s      %-6s %-20s %s      %-6s %3d %5d %6d %4d %4d' % (
            s['idx'], s['va'], f[0], f[2], f[3][:20], l[0], l[2],
            s['cnt'], s['nbytes'], s['call_5d'], s['ret4'], s['retp']))
    print()
    print('--- STATISTICS ---')
    print('pe_json_equal:', n_eq, 'pe_json_not_equal:', n_ne, 'unique_vfunk_va:', uniq)
    print('body_insn_count_distribution:', dict(sorted(cnt_dist.items())))
    print('call_5d5d20_slots:', call_slots)
    print('ret4_slots:', ret4_slots)
    print('ret_slots:', ret_slots)
    print('jmp_terminated_slots:', jmp_term)
    print('OVERLAP_count:', overlap_count, '(memory-range, distinct slot bodies)')
    print('naive_consecutive_order_overlap:', naive_order_overlap,
          '(vtable order is not address-monotonic; not a caliber error)')
    print('overlap_pairs:', overlap_pairs)
    print('shared_VA_classes_count:', shared)
    print('all_52_VA_referenced_by_Megawealth:', mega_refs_ok)
    print()
    print('--- NEGATIVE CONTROLS ---')
    print('misaligned_vtable_0x7ee5f5_ne_count:', mis_ne, '/', NSLOT)
    print('slot1_fixed_window_0x30_insn_count:', fixed_cnt,
          'terminator_insn_count:', term_cnt, 'diff:', diff,
          'window_crosses_0x5c0e40:', crossed_0x5c0e40)
    print('slot0_call_5d5d20:', shapes[0]['call_5d'],
          'slots1_51_call_5d5d20:', sum(s['call_5d'] for s in shapes[1:]))
    print()
    print('--- EVIDENCE CLASSIFICATION ---')
    print('DIRECT_BYTE_EVIDENCE: PE sha256, ImageBase, section table, 52 vtable dwords from raw file bytes,')
    print('  insn.tsv addresses/bytes/mnemonics/operands, terminator positions, call targets, ret operands.')
    print('STATIC_INFERENCE: body boundary = first ret/retn/jmp/ud2/int3 in address order;')
    print('  class VA->name mapping from symbols.json; shared-VA counts are static only, no runtime claim.')
    print()
    # ---------- 6. verdict ----------
    h1_conditions = [
        n_eq == NSLOT, uniq == NSLOT, nonasc == 0, overlap_count == 0,
        call_slots == [0], mis_ne == NSLOT, diff > 0,
        shapes[1]['cnt'] == 2, shapes[2]['cnt'] == 2,
        shapes[3]['cnt'] == 2 and shapes[3]['ret4'] == 1,
        all_start_exact, mega_refs_ok,
    ]
    verdict = 'H1' if all(h1_conditions) else ('H0' if n_ne > 0 or overlap_count > 0 else 'UNDETERMINED')
    print('VERDICT:', verdict)
    print('SUMMARY: pe_eq=%d/%d uniq=%d overlap=%d naive_order_overlap=%d call5d_slots=%s cnt_dist=%s neg_mis_ne=%d slot1_diff=%d verdict=%s' %
          (n_eq, NSLOT, uniq, overlap_count, naive_order_overlap, call_slots,
           dict(sorted(cnt_dist.items())), mis_ne, diff, verdict))
    passed = sum(1 for _, ok in checks if ok)
    failed = len(checks) - passed
    for name, ok in checks:
        print('CHECK %-40s %s' % (name, 'PASS' if ok else 'FAIL'))
    print('PASS_COUNT:', passed, 'FAIL_COUNT:', failed)
    print('FINAL SUMMARY: verdict=%s pe_eq=%d/%d uniq=%d overlap=%d call5d_slots=%s '
          'neg_mis_ne=%d slot1_diff=%d | PASS=%d FAIL=%d | %s' %
          (verdict, n_eq, NSLOT, uniq, overlap_count, call_slots, mis_ne, diff,
           passed, failed, 'ALL_PASS' if failed == 0 else 'HAS_FAILURE'))

if __name__ == '__main__':
    main()
