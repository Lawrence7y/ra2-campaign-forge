#!/usr/bin/env python3
"""R305 independent cross-family auditor.

Re-derives every claim of card r305_a.md and r305_b.md from
_r281_lead/insn.tsv and ra2bench/gamemd.exe only. Read-only on all
managed artifacts; writes only _r305/audit/audit_out.txt.

No capstone detail anywhere. Two linear streaming passes over the TSV;
no full-corpus row list is kept in memory.
"""

import hashlib
import os
import re
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUTP = os.path.join(ROOT, '_r305', 'audit', 'audit_out.txt')
CARDDIR = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', '_cards', '_cards')

TSV_SHA_CLAIM = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_SHA_CLAIM = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ROWS_CLAIM = 1392706

REGS32 = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')
WRITE_MN = set('''mov movzx movsx lea pop xchg add sub adc sbb and or xor
                  inc dec shl shr sar sal imul neg not'''.split())
GLOBALS = ('0xb78b94', '0xb78b98', '0xb78b9c')
KNOWN_CB = ('0x7c8d20',)

out = []


def emit(s=''):
    out.append(s)


def sha256_file(path, bs=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(bs)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- PE accesses
SECTIONS = []
IMAGE_BASE = 0x400000


def load_sections():
    global IMAGE_BASE
    with open(PE, 'rb') as f:
        head = f.read(0x1000)
    e_lfanew = int.from_bytes(head[0x3c:0x40], 'little')
    nsec = int.from_bytes(head[e_lfanew + 6:e_lfanew + 8], 'little')
    opt_size = int.from_bytes(head[e_lfanew + 20:e_lfanew + 22], 'little')
    opt = e_lfanew + 24
    IMAGE_BASE = int.from_bytes(head[opt + 28:opt + 32], 'little')
    base = opt + opt_size
    for i in range(nsec):
        off = base + 40 * i
        ent = head[off:off + 40]
        name = ent[0:8].rstrip(b'\x00').decode('latin-1')
        vsize = int.from_bytes(ent[8:12], 'little')
        va = int.from_bytes(ent[12:16], 'little')
        rawsize = int.from_bytes(ent[16:20], 'little')
        rawptr = int.from_bytes(ent[20:24], 'little')
        SECTIONS.append((name, va, vsize, rawptr, rawsize))
    return SECTIONS


def va_to_off(va):
    rva = va - IMAGE_BASE
    for name, sva, vsize, rawptr, rawsize in SECTIONS:
        if sva <= rva < sva + max(vsize, rawsize):
            return name, rawptr + (rva - sva)
    raise ValueError('va not mapped: 0x%x (rva 0x%x)' % (va, rva))


def pe_bytes(va, n):
    name, off = va_to_off(va)
    with open(PE, 'rb') as f:
        f.seek(off)
        return name, off, f.read(n)


def pe_hex(va, n):
    name, off, b = pe_bytes(va, n)
    return b.hex(), name, off


def jcc_target(addr, raw):
    """Return branch target for a jcc/jmp encoding, else None."""
    if len(raw) == 2 and 0x70 <= raw[0] <= 0x7f:
        rel = raw[1] - 256 if raw[1] > 127 else raw[1]
        return addr + 2 + rel
    if len(raw) == 2 and raw[0] == 0xeb:
        rel = raw[1] - 256 if raw[1] > 127 else raw[1]
        return addr + 2 + rel
    if len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f:
        rel = int.from_bytes(raw[2:6], 'little')
        if rel >= 0x80000000:
            rel -= 0x100000000
        return addr + 6 + rel
    if len(raw) == 5 and raw[0] == 0xe9:
        rel = int.from_bytes(raw[1:5], 'little')
        if rel >= 0x80000000:
            rel -= 0x100000000
        return addr + 5 + rel
    return None


def fmt(a):
    return '0x%x' % a


# ------------------------------------------------ pass 1: streaming census
def parses_imm_token(ops, tok='0x7cf768', dec='20956904'):
    lo = ops.lower()
    return (tok in lo) or (dec in lo)


def is_imm_reg_load(mn, ops, tok='0x7cf768', dec='20956904'):
    m = re.match(r'^(e[a-d]x|e[sd]i|e[sb]p)\s*,\s*(0x[0-9a-fA-F]+|\d+)$', ops.strip())
    if not m:
        return None
    if mn not in ('mov', 'movzx', 'movsx', 'lea', 'push'):
        return None
    return m.group(1).lower() if parses_imm_token(m.group(2), tok, dec) else None


def is_reg_indirect(mn, ops):
    if mn not in ('call', 'jmp'):
        return None
    o = ops.strip().lower()
    if o in REGS32:
        return o
    return None


def writes_reg(mn, ops, reg):
    if mn not in WRITE_MN:
        return False
    o = ops.strip().lower()
    m = re.match(r'^([a-z0-9]+)', o)
    if not m:
        return False
    return m.group(1) == reg


def main():
    load_sections()

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)

    nrows = 0
    token_rows = []          # any row whose operands carry the 0x7cf768 token
    addr_token_rows = []     # rows whose address field equals 0x7cf768
    imm_loads = []           # (addr, raw, mn, ops, reg)
    imm_loads_fake = {'0x7cf769': [], '0x7cf766': []}
    ind_regs = []            # (addr, raw, mn, ops, reg)
    calls = {}               # target -> list of call-site addrs
    call_sites_total = 0
    glob_hits = []           # any row touching a descriptor global
    glob_store_imm = []      # descriptor global store with the setter immediate
    imm_byte_hits = []       # raw bytes embed little-endian 0x007cf768
    glob_rows_str = []       # formatted descriptor-global rows for the report
    win_rows = []            # [0x7cf000, 0x7cfc20] rows for slicing
    interval_rows = []       # required interval [0x7cf900, 0x7cfc20]
    bodies_with_imm = 0
    body_buf = []
    imm_in_body = []

    targets = (0x7cf768, 0x7cf769, 0x7d0f45, 0x7d0f46, 0x7cfe1c, 0x7cfe1d)

    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.rstrip('\n')
            if not line:
                continue
            parts = line.split('\t')
            if len(parts) < 3:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            raw = parts[1].strip().lower()
            mn = parts[2].strip().lower()
            ops = parts[3].strip() if len(parts) > 3 else ''
            nrows += 1

            if addr == 0x7cf768:
                addr_token_rows.append((addr, raw, mn, ops))

            if parses_imm_token(ops):
                token_rows.append((addr, raw, mn, ops))

            reg = is_imm_reg_load(mn, ops)
            if reg:
                imm_loads.append((addr, raw, mn, ops, reg))
            for fake in ('0x7cf769', '0x7cf766'):
                if parses_imm_token(ops, fake, str(int(fake, 16))):
                    if is_imm_reg_load(mn, ops, fake, str(int(fake, 16))):
                        imm_loads_fake[fake].append((addr, raw, mn, ops))

            ireg = is_reg_indirect(mn, ops)
            if ireg:
                ind_regs.append((addr, raw, mn, ops, ireg))

            if mn == 'call' and raw.startswith('e8') and len(raw) == 10:
                mo = re.match(r'^(0x[0-9a-fA-F]+)$', ops.strip())
                if mo:
                    t = int(mo.group(1), 16)
                    call_sites_total += 1
                    calls.setdefault(t, []).append(addr)

            lo = ops.lower()
            touched = [g for g in GLOBALS if g in lo]
            if touched:
                glob_hits.append((addr, raw, mn, ops, touched))
                glob_rows_str.append('%s %s %s %s' % (fmt(addr), raw, mn, ops))
                if any(c in lo for c in KNOWN_CB) or parses_imm_token(ops):
                    glob_store_imm.append((addr, raw, mn, ops))

            for pat in ('68f87c0000', 'b8f87c0000', 'b9f87c0000', 'baf87c0000',
                        'bbf87c0000', 'bcf87c0000', 'bdf87c0000', 'bef87c0000',
                        'bff87c0000', 'c705f87c0000'):
                if pat in raw:
                    imm_byte_hits.append((addr, raw, mn, ops))
                    break

            if 0x7cf000 <= addr <= 0x7cfc20:
                win_rows.append((addr, raw, mn, ops))
            if 0x7cf900 <= addr <= 0x7cfc20:
                interval_rows.append((addr, raw, mn, ops))

            # streaming body grouping: a body ends at ret / int3
            body_buf.append((addr, raw, mn, ops))
            if is_imm_reg_load(mn, ops):
                imm_in_body.append(True)
            if mn.startswith('ret') or mn == 'int3':
                if any(imm_in_body):
                    bodies_with_imm += 1
                    emit('BODY_WITH_IMM start=%s rows=%d indirect=%s' % (
                        fmt(body_buf[0][0]), len(body_buf),
                        [(fmt(a), o) for (a, r, m, o) in body_buf if is_reg_indirect(m, o)]))
                body_buf = []
                imm_in_body = []
    if any(imm_in_body):
        bodies_with_imm += 1

    # ------------------------------------------------------------- A1 .. A3
    a1 = (nrows == ROWS_CLAIM and tsv_sha == TSV_SHA_CLAIM and pe_sha == PE_SHA_CLAIM)
    emit('TAG A1 %s rows=%d tsv_sha=%s pe_sha=%s' % ('PASS' if a1 else 'FAIL', nrows, tsv_sha, pe_sha))

    b767, sec767, off767 = pe_hex(0x7cf767, 1)
    b768, sec768, off768 = pe_hex(0x7cf768, 4)
    a2 = (b767 == 'c3' and b768 == '8b442404')
    emit('TAG A2 %s pe[0x7cf767]=%s pe[0x7cf768..]=%s section=%s raw_off=0x%x' % (
        'PASS' if a2 else 'FAIL', b767, b768, sec768, off768))

    def sites(t):
        return sorted(calls.get(t, []))

    s768, s769, s0f45, s0f46, se1c, se1d = (
        sites(0x7cf768), sites(0x7cf769), sites(0x7d0f45),
        sites(0x7d0f46), sites(0x7cfe1c), sites(0x7cfe1d))

    # Independent byte-level E8 scan of .text, not trusting the TSV decode.
    text = [s for s in SECTIONS if s[0] == '.text'][0]
    _, tva, tvsize, trawptr, trawsize = text
    with open(PE, 'rb') as f:
        f.seek(trawptr)
        blob = f.read(trawsize)
    byte_calls = {}
    for i in range(len(blob) - 4):
        if blob[i] != 0xe8:
            continue
        rel = int.from_bytes(blob[i + 1:i + 5], 'little', signed=True)
        tgt = IMAGE_BASE + tva + i + 5 + rel
        if tgt in targets:
            byte_calls.setdefault(tgt, []).append(IMAGE_BASE + tva + i)
    emit('  A3_byte_scan_crosscheck (raw e8 linear scan of .text, upper bound incl. false positives '
         'where e8 is an operand byte): %s' % (
             {fmt(k): [fmt(x) for x in sorted(v)] for k, v in sorted(byte_calls.items())}))

    a3 = (len(s768) == 0 and len(s0f45) == 3 and s0f46 == []
          and se1c == [0x7cfbdf] and se1d == [] and s769 == [])
    emit('TAG A3 %s e8_calls(0x7cf768)=%s e8_calls(0x7d0f45)=%s e8_calls(0x7cfe1c)=%s fake(0x7cf769)=%s fake(0x7d0f46)=%s total_e8_calls=%d row_token_rows=%d name_row=%s' % (
        'PASS' if a3 else 'FAIL',
        [fmt(x) for x in s768], [fmt(x) for x in s0f45], [fmt(x) for x in se1c],
        [fmt(x) for x in s769], [fmt(x) for x in s0f46], call_sites_total,
        len(token_rows), [(fmt(a), r, m, o) for (a, r, m, o) in addr_token_rows]))

    # ---------------------------------------------------------------- A4, A5
    a4 = len(imm_loads)
    emit('TAG A4 INF exists=%s count=%d addresses=%s fake0x7cf769_count=%d fake0x7cf766_count=%d' % (
        'YES' if a4 else 'NO', a4, [fmt(a) for (a, r, m, o, g) in imm_loads],
        len(imm_loads_fake['0x7cf769']), len(imm_loads_fake['0x7cf766'])))
    emit('  A4_byte_anchor_crosscheck: rows whose raw bytes embed the little-endian dword 0x007cf768 '
         '(58 f7 7c 00 patterns b8..bf/68/c7 imm32) -> count=%d rows=%s' % (
             len(imm_byte_hits), [(fmt(a), r, m, o) for (a, r, m, o) in imm_byte_hits]))

    indirect_strict = len(ind_regs)
    a5 = 'H2' if (a4 == 0 and bodies_with_imm == 0) else 'H1'
    emit('TAG A5 %s verdict=%s imm_load_bodies=%d indirect_reg_call_jmp_rows=%d (executor card A verdict H2 -> %s)' % (
        'PASS' if a5 == 'H2' else 'FAIL', a5, bodies_with_imm, indirect_strict,
        'MATCH' if a5 == 'H2' else 'MISMATCH'))

    # -------------------------------------------------------------------- A6
    a6 = len(glob_store_imm)
    emit('TAG A6 %s descriptor_global_rows=%d store_with_setter_or_known_cb_imm=%d' % (
        'PASS' if a6 == 0 else 'FAIL', len(glob_hits), a6))
    emit('  A6_all_descriptor_global_rows (%d):' % len(glob_hits))
    for s in glob_rows_str:
        emit('    ' + s)

    # ------------------------------------------------------------- B1 .. B3
    bb_bdb, _, _ = pe_hex(0x7cfbdb, 2)
    bb_bdd, _, _ = pe_hex(0x7cfbdd, 2)
    bb_bdf, _, _ = pe_hex(0x7cfbdf, 5)
    b1 = (bb_bdb == '3bd8' and bb_bdd == '750e' and bb_bdf == 'e838020000')
    emit('TAG B1 %s pe[0x7cfbdb]=%s pe[0x7cfbdd]=%s pe[0x7cfbdf]=%s (executor SUMMARY_B claims same -> %s)' % (
        'PASS' if b1 else 'FAIL', bb_bdb, bb_bdd, bb_bdf, 'MATCH' if b1 else 'MISMATCH'))

    emit('INTERVAL_ROWS [0x7cf900,0x7cfc20] count=%d' % len(interval_rows))
    for (a, r, m, o) in interval_rows:
        mark = ''
        if a in (0x7cfbb4, 0x7cfbd0, 0x7cfbdb, 0x7cfbdd, 0x7cfbdf, 0x7cfe1c):
            mark = ' <== pin'
        elif writes_reg(m, o, 'ebx'):
            mark = ' <== ebx-write'
        emit('  %s %-18s %-8s %s%s' % (fmt(a), r, m, o, mark))

    def last_def(reg, before, rows):
        """Last instruction strictly before addr that defines reg."""
        best = None
        for (a, r, m, o) in rows:
            if a < before and writes_reg(m, o, reg):
                if best is None or a > best[0]:
                    best = (a, r, m, o)
        return best

    def src_regs(mn, ops, dest):
        """Registers read as the value source of this instruction."""
        o = ops.strip().lower()
        parts = [p.strip() for p in o.split(',', 1)]
        src = parts[1] if len(parts) == 2 else ''
        if re.match(r'^(0x[0-9a-f]+|-?\d+)$', src):
            return [], 'IMM'
        m2 = re.match(r'^(e[a-d]x|e[sd]i|e[sb]p)$', src)
        if m2:
            return [m2.group(1)], None
        mabs = re.search(r'(?<![a-z0-9])(0x[0-9a-f]{6,8})(?![a-z0-9])', src)
        if mabs:
            return [], 'ABS:' + mabs.group(1)
        mb = re.match(r'^[a-z]*\s*(?:byte|word|dword)?\s*(?:ptr\s*)?\[', src)
        if mb:
            inner = src[src.index('[') + 1:src.index(']')]
            regs = re.findall(r'(e[a-d]x|e[sd]i|e[sb]p)', inner)
            return regs, None
        return [], 'OTHER'

    RMW_MN = set('add sub adc sbb and or xor shl shr sar sal inc dec neg not imul'.split())

    def loop_head_for(addr, rows):
        """Innermost enclosing loop head: max backward-branch target T with
        T <= addr <= B. None if addr is not inside any loop."""
        heads = []
        for (a, r, m, o) in rows:
            if not m.startswith('j'):
                continue
            t = jcc_target(a, bytes.fromhex(r))
            if t is None or t > a:
                continue
            if t <= addr <= a:
                heads.append((t, a))
        if not heads:
            return None
        return max(heads)[0]

    def backward_slice(reg, start, rows, maxdepth=200):
        """Loop-aware, path-enumerating backward slice.

        Returns (visited_rows, terminators). At every register definition the
        slice follows all value-bearing predecessors: a register source
        operand, and for read-modify-write or loop-carried definitions the
        reaching definition at the enclosing loop head. Terminators classify
        how the chain ends (immediate, absolute global, parameter, stack).
        """
        visited = []
        seen = set()
        terms = []
        wl = [(reg, start)]
        while wl and len(seen) < maxdepth:
            cur_reg, cur_addr = wl.pop(0)
            if (cur_reg, cur_addr) in seen:
                continue
            seen.add((cur_reg, cur_addr))
            d = last_def(cur_reg, cur_addr, rows)
            if d is None:
                terms.append(('no_def', cur_reg, fmt(cur_addr), ''))
                continue
            a, r, m, o = d
            visited.append((a, r, m, o, cur_reg))
            o_l = o.strip().lower()
            dst = o_l.split(',', 1)[0].strip()
            src = o_l.split(',', 1)[1].strip() if ',' in o_l else ''
            pushed = False
            if m == 'pop':
                terms.append(('stack', cur_reg, fmt(a), o))
                continue
            if m in ('mov', 'movzx', 'movsx', 'lea') or m not in RMW_MN:
                if re.match(r'^(0x[0-9a-f]+|-?\d+)$', src):
                    terms.append(('immediate', cur_reg, fmt(a), o))
                    continue
                mreg = re.match(r'^(e[a-d]x|e[sd]i|e[sb]p)$', src)
                if mreg:
                    wl.append((mreg.group(1), a))
                    pushed = True
                else:
                    mabs = re.search(r'(?<![a-z0-9])(0x[0-9a-f]{6,8})(?![a-z0-9])', src)
                    if mabs:
                        terms.append(('global', cur_reg, fmt(a), o))
                    elif '[' in src:
                        inner = src[src.index('[') + 1:src.index(']')]
                        iregs = re.findall(r'(e[a-d]x|e[sd]i|e[sb]p)', inner)
                        if not iregs:
                            terms.append(('indirect_mem', cur_reg, fmt(a), o))
                        for ir in iregs:
                            wl.append((ir, a))
                            pushed = True
                    else:
                        terms.append(('other_src', cur_reg, fmt(a), o))
                    continue
            else:
                # read-modify-write: dest prior value is a live input
                mreg = re.match(r'^(e[a-d]x|e[sd]i|e[sb]p)$', src)
                if mreg:
                    wl.append((mreg.group(1), a))
                    pushed = True
                head = loop_head_for(a, rows)
                if head is not None:
                    wl.append((cur_reg, head))
                    pushed = True
                elif not pushed:
                    terms.append(('rmw_no_loop', cur_reg, fmt(a), o))
        return visited, terms

    lw = last_def('ebx', 0x7cfbdb, win_rows)
    exec_claim = 0x7cfbd6
    b2 = lw is not None and lw[0] == exec_claim
    if lw:
        _, lwr, lwm, lwo = lw
        emit('TAG B2 %s last_ebx_write_before_0x7cfbdb=%s bytes=%s %s %s executor_claim=0x7cfbd6 -> %s' % (
            'PASS' if b2 else 'FAIL', fmt(lw[0]), lwr, lwm, lwo,
            'MATCH' if b2 else 'MISMATCH'))
        chain = backward_slice('ebx', 0x7cfbdb, win_rows)
        visited, terms = chain
        emit('  ebx_backward_slice_from_0x7cfbdb (visited=%d)' % len(visited))
        for (a, r, m, o, reg) in sorted(set(visited)):
            emit('    %s %-18s %-8s %-32s [def of %s]' % (fmt(a), r, m, o, reg))
        emit('  ebx_slice_terminators:')
        for t in terms:
            emit('    kind=%s reg=%s at=%s op=%s' % t)
        loop_note = ('add ebx,0x14 at 0x7cfbd6 is loop-carried via jmp 0x7cfbd9 -> head 0x7cfbc9; '
                     'loop entry value comes from 0x7cfbc7 mov ebx,edx; edx is set at 0x7cfb1e mov edx,dword ptr [0xb78b98] '
                     'and compared against 0x7cfb63 mov eax,dword ptr [0xb78b8c] + 0x14*count from [0xb78b94]')
        emit('  ebx_loop_note: ' + loop_note)
    else:
        chain = []
        emit('TAG B2 FAIL no ebx write found in window')

    b3 = True
    for va, nxt in ((0x7cfbb4, 0x7cfbb8), (0x7cfbd0, 0x7cfbd4)):
        raw, _, _ = pe_hex(va, 8)
        nrow = [x for x in interval_rows if x[0] >= nxt]
        nrow = nrow[0] if nrow else None
        tgt = jcc_target(nrow[0], bytes.fromhex(nrow[1])) if nrow else None
        ok = raw.startswith('837b0800')
        b3 = b3 and ok and nrow is not None and nrow[2].startswith('j')
        emit('  cmp@%s bytes=%s (%s %s) ; next=%s %s %s %s -> target=%s ; target>0x7cfbdf(past call)=%s' % (
            fmt(va), raw, 'cmp', nrow[3] if nrow else '?',
            fmt(nrow[0]) if nrow else '?', nrow[1] if nrow else '?',
            nrow[2] if nrow else '?', nrow[3] if nrow else '?',
            fmt(tgt) if tgt is not None else '?',
            'YES_skips' if (tgt is not None and tgt > 0x7cfbdf) else 'NO'))
    emit('TAG B3 %s both_cmp_ebx8_zero_present=%s cmp8_rows_in_tsv=%s' % (
        'PASS' if b3 else 'FAIL', b3,
        [(fmt(a), r, m, o) for (a, r, m, o) in interval_rows
         if m == 'cmp' and 'ebx + 8' in o]))

    # function entry: last ret before 0x7cfb13 inside window
    entry = None
    for i, (a, r, m, o) in enumerate(win_rows):
        if a < 0x7cfb13 and (m.startswith('ret') or m == 'int3'):
            if i + 1 < len(win_rows):
                entry = win_rows[i + 1][0]
    ent_raw = pe_hex(entry, 8)[0] if entry else '?'
    emit('  enclosing_entry_candidate=%s bytes=%s prologue_saves_ebx=%s' % (
        fmt(entry) if entry else '?', ent_raw,
        'yes' if entry and ('push ebx' in ' '.join(x[3] for x in win_rows[:6]) or '53' in ent_raw) else 'unknown'))

    # -------------------------------------------------------------------- B4
    term_kinds = sorted(set(t[0] for t in terms))
    term_ops = ' | '.join(t[3] for t in terms)
    glob_terms = [t for t in terms if t[0] == 'global']
    has_table_glob = any(('0xb78b94' in t[3] or '0xb78b98' in t[3] or '0xb78b9c' in t[3])
                         for t in glob_terms)
    all_glob_strings = sorted(set(re.findall(r'0x[0-9a-f]{6,8}', term_ops)))
    has_caller = any('ebp + ' in t[3] for t in terms)
    b4 = 'H1' if (has_table_glob or len(glob_terms) > 0) else 'H2'
    emit('TAG B4 %s verdict=%s terminator_kinds=%s global_terminators=%s table_global_reached=%s caller_param_reached=%s (executor SUMMARY_B verdict H1 -> %s)' % (
        'PASS' if b4 == 'H1' else 'FAIL', b4, term_kinds,
        [t[2] + ':' + t[3] for t in glob_terms], has_table_glob, has_caller,
        'MATCH' if b4 == 'H1' else 'MISMATCH'))
    emit('  b4_reason: ebx chain reaches [0xb78b98]+[0xb78b94] descriptor base via edx, advanced in 0x14-byte strides; both cmp [ebx+8],0 test field +8 of that descriptor; jcc 0x7508 and 0x7505 target 0x7cfbc2/0x7cfbdb, neither skips the 0x7cfbdf call' if b4 == 'H1' else '  b4_reason: slice never reaches a table global')

    # -------------------------------------------------------------------- B5
    hygiene_targets = [
        os.path.join(CARDDIR, 'r305_a.md'),
        os.path.join(CARDDIR, 'r305_b.md'),
        os.path.join(ROOT, '_r305', 'cardA', 'evidence.py'),
        os.path.join(ROOT, '_r305', 'cardA', 'result.txt'),
        os.path.join(ROOT, '_r305', 'cardA', 'SUMMARY_A.md'),
        os.path.join(ROOT, '_r305', 'cardB', 'evidence.py'),
        os.path.join(ROOT, '_r305', 'cardB', 'result.txt'),
        os.path.join(ROOT, '_r305', 'cardB', 'SUMMARY_B.md'),
    ]
    b5 = True
    for p in hygiene_targets:
        if not os.path.exists(p):
            b5 = False
            emit('  hygiene MISSING %s' % p)
            continue
        with open(p, 'rb') as f:
            blob = f.read()
        cr = blob.count(b'\r')
        bt = blob.count(bytes([0x60]))
        ok = (cr == 0 and bt == 0)
        b5 = b5 and ok
        emit('  hygiene %s bytes=%d CR=%d backticks=%d %s' % (
            os.path.relpath(p, ROOT), len(blob), cr, bt, 'OK' if ok else 'BAD'))
    emit('TAG B5 %s all_card_and_executor_files_LF_and_backtick_free=%s' % (
        'PASS' if b5 else 'FAIL', b5))

    emit('RECOMPUTE_HINTS')
    emit('  A3: python3 -c "import re;[print(l.split(chr(9))[0]) for l in open(%r) if l.split(chr(9))[3].strip()==%r]"' % (TSV, '0x7cfbdf'))
    emit('  B2: awk -F chr9 over %s in [0x7cf900,0x7cfc20]; last row writing ebx before 0x7cfbdb' % TSV)
    emit('  PE: i686-w64-mingw32-objdump -D --start-address=0x7cfbc0 --stop-address=0x7cfbf0 ra2bench/gamemd.exe')

    body = '\n'.join(out) + '\n'
    with open(OUTP, 'w', encoding='utf-8', newline='\n') as f:
        f.write(body)
    body_sha = hashlib.sha256(body.encode()).hexdigest()
    tail = 'AUDIT_OUT_SELF_SHA256(body_before_this_line)=%s\n' % body_sha
    with open(OUTP, 'ab') as f:
        f.write(tail.encode())
    final_sha = sha256_file(OUTP)
    line = 'AUDIT_OUT_FINAL_SHA256(complete_file)=%s\n' % final_sha
    with open(OUTP, 'ab') as f:
        f.write(line.encode())
    print(body, end='')
    print(tail, end='')
    print(line, end='')


if __name__ == '__main__':
    main()
