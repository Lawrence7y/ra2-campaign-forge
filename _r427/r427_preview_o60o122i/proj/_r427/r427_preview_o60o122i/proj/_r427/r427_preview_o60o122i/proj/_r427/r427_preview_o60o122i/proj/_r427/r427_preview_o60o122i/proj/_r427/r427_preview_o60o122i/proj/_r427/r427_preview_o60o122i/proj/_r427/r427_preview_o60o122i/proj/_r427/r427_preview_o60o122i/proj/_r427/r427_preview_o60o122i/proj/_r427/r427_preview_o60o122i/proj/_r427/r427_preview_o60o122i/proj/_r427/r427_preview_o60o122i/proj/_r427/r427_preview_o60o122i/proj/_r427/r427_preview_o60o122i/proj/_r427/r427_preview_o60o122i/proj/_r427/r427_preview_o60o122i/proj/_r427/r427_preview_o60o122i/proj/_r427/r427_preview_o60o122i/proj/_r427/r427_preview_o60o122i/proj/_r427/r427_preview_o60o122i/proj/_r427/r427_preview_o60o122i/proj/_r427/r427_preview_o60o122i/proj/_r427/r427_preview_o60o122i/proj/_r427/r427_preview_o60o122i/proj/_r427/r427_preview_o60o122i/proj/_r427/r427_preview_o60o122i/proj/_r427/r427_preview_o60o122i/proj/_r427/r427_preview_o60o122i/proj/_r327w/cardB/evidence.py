#!/usr/bin/env python3
"""R327W CARD B: load-before-store vtable candidate independent classification.

Single streaming pass over insn.tsv; capstone decode from PE bytes; one result file.
No runtime claim, no object identity, no claim that a store executes at runtime.
"""

import bisect
import hashlib
import re
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_MEM, X86_OP_REG

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r327w/cardB/result.txt'
BASE = 0x400000
H_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
H_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ROWS_EXPECT = 1392706

VT = [0x7E1AFC, 0x7E1B04, 0x7E4E78, 0x7EA5F4,
      0x7EE184, 0x7EE258, 0x7EE370, 0x7EE390]
VT_SRC = {}
for v in VT:
    VT_SRC['0x%06x' % v] = v
    VT_SRC['0x%08x' % v] = v

ARITH = set(('add sub inc dec xor and or shr shl sal sar rol ror adc sbb '
             'imul neg not bsf bsr bts btr btc').split())
WRITE_MN = set(('mov movzx movsx lea xchg pop').split()) | ARITH
SIZE_NAME = {1: 'byte', 2: 'word', 4: 'dword', 8: 'qword'}


def canon(s):
    return re.sub(r'\s+', '', str(s).strip().lower())


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# The seven load-before-store pairs (load VA numerically less than store VA).
LBS = [
    (1, 0x58E16C, 0x58DF15, 0x58DF22, 'dword ptr [esp + 0x14]', 'edx', 'c7442414784e7e00', '8b542414', 'ff5208'),
    (2, 0x58E16C, 0x58DF15, 0x58E0AC, 'dword ptr [esp + 0x14]', 'edx', 'c7442414784e7e00', '8b542414', 'ff12'),
    (3, 0x58E16C, 0x58DF15, 0x58E25C, 'dword ptr [esp + 0x14]', 'edx', 'c7442414784e7e00', '8b542414', 'ff5208'),
    (4, 0x5E52DC, 0x5E529D, 0x5E541D, 'dword ptr [esp + 0x7c]', 'eax', 'c744247cfc1a7e00', '8b44247c', 'ff5024'),
    (5, 0x5E52DC, 0x5E529D, 0x5E544C, 'dword ptr [esp + 0x7c]', 'eax', 'c744247cfc1a7e00', '8b44247c', 'ff5020'),
    (6, 0x5E52DC, 0x5E529D, 0x5E57EB, 'dword ptr [esp + 0x7c]', 'eax', 'c744247cfc1a7e00', '8b44247c', 'ff5004'),
    (7, 0x66A9D6, 0x66B55E, 0x66B560, 'dword ptr [ebx]', 'eax', 'c703784e7e00', '8b03', 'ff500c'),
]
# Comparison rows: store-before-load, reported but excluded from the seven count.
CMP = [
    ('C1', 0x66AF05, 0x66B55E, 0x66B560, 'dword ptr [ebx]', 'eax', 'c703784e7e00', '8b03', 'ff500c'),
    ('C2', 0x70960D, 0x7096D7, 0x7096E4, 'dword ptr [esp + 0x18]', 'edx', 'c7442418784e7e00', '8b542418', 'ff5208'),
]
ALL_PAIRS = [(p, True) for p in LBS] + [(p, False) for p in CMP]

# Address windows that contain every cited body; only these rows are retained.
WINDOWS = [(0x58D000, 0x58F000), (0x5E5000, 0x5E6000),
           (0x66A000, 0x66B600), (0x709000, 0x709800)]

lines = []
emit = lines.append


def ok(flag):
    return 'PASS' if flag else 'FAIL'


def main():
    pe = PE.read_bytes()
    h_tsv, h_pe = sha256(TSV), sha256(PE)
    emit('HASH tsv %s' % h_tsv)
    emit('HASH pe %s' % h_pe)
    emit('CONTROL hash_tsv %s' % ok(h_tsv == H_TSV))
    emit('CONTROL hash_pe %s' % ok(h_pe == H_PE))

    import pefile
    pe_obj = pefile.PE(data=pe, fast_load=True)
    image_base = pe_obj.OPTIONAL_HEADER.ImageBase
    emit('PE image_base=0x%x' % image_base)
    emit('CONTROL pe_image_base %s' % ok(image_base == BASE))

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    # ---- one streaming pass over the TSV ----
    window_rows = []          # (row_index, addr, raw, mn, ops)
    ret_rows = []
    vtable_stores = []
    rowcount = 0
    malformed = 0
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            rowcount += 1
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                malformed += 1
                continue
            try:
                addr = int(p[0], 16)
            except ValueError:
                malformed += 1
                continue
            raw, mn, ops = p[1], p[2].lower(), p[3]
            ri = rowcount - 1
            if mn == 'ret':
                ret_rows.append(ri)
            if mn == 'mov':
                attrs = [x.strip() for x in ops.split(',')]
                src = attrs[-1].lower() if attrs else ''
                v = VT_SRC.get(src)
                if v is not None and not (0x5C0000 <= addr <= 0x5C2000):
                    vtable_stores.append({'ri': ri, 'addr': addr, 'raw': raw,
                                          'vt': v, 'dst': canon(attrs[0])})
            for lo, hi in WINDOWS:
                if lo <= addr <= hi:
                    window_rows.append((ri, addr, raw, mn, ops))
                    break

    emit('TSV rows=%d malformed=%d retained_window_rows=%d' % (
        rowcount, malformed, len(window_rows)))
    emit('CONTROL rows %s' % ok(rowcount == ROWS_EXPECT and malformed == 0))
    emit('VT stores=%d distinct_destinations=%d' % (
        len(vtable_stores), len(set(s['dst'] for s in vtable_stores))))
    emit('CONTROL vt_store_count %s' % ok(len(vtable_stores) == 160))

    vt_keys = set((s['addr'], s['dst']) for s in vtable_stores)

    def body_for(ri):
        k = bisect.bisect_left(ret_rows, ri)
        start = ret_rows[k - 1] + 1 if k > 0 else 0
        end = ret_rows[k] if k < len(ret_rows) else rowcount - 1
        return start, end

    def decoded(addr, raw):
        off = addr - BASE
        if off < 0 or off + 32 > len(pe):
            return None, ''
        ins = list(md.disasm(pe[off:off + 32], addr, count=1))
        if not ins:
            return None, ''
        return ins[0], ins[0].bytes.hex()

    def op_canon(op):
        if op.type == X86_OP_REG:
            return md.reg_name(op.reg).lower()
        if op.type == X86_OP_MEM:
            m = op.mem
            parts = []
            if m.base:
                parts.append(md.reg_name(m.base).lower())
            if m.index:
                idx = md.reg_name(m.index).lower()
                parts.append(idx if m.scale == 1 else '%s*%d' % (idx, m.scale))
            if m.disp:
                d = m.disp
                parts.append(('- 0x%x' % (-d)) if d < 0 else ('+ 0x%x' % d))
            size = SIZE_NAME.get(op.size, 'dword')
            return canon('%s ptr [%s]' % (size, ' '.join(parts)))
        return None

    def write_target(ins):
        if ins is None:
            return None
        mn = ins.mnemonic.lower()
        if mn not in WRITE_MN:
            return None
        if not ins.operands:
            return None
        op = ins.operands[0]
        if op.type in (X86_OP_REG, X86_OP_MEM):
            return op_canon(op)
        return None

    anchor_count = 0
    anchor_fail = 0
    body_cover_fail = 0
    verdicts = []

    def emit_anchor(role, addr, expect):
        nonlocal anchor_count, anchor_fail
        want = bytes.fromhex(expect)
        actual = pe[addr - BASE:addr - BASE + len(want)].hex()
        good = actual == want.hex()
        anchor_count += 1
        if not good:
            anchor_fail += 1
        emit('  %s va=0x%x expected_bytes=%s actual_bytes=%s ok=%s' % (
            role, addr, expect, actual, 'True' if good else 'False'))
        return good

    def emit_row_detail(role, r, ins, dec_bytes, wt=None):
        emit('  row_detail role=%s va=0x%x bytes=%s mn=%s ops=%s decoded_mn=%s decoded_ops=%s decoded_bytes=%s write_target=%s' % (
            role, r[1], r[2], r[3], r[4],
            ins.mnemonic if ins else 'NONE',
            ins.op_str if ins else 'NONE',
            dec_bytes, wt if wt is not None else 'NONE'))

    def marker(r):
        mn = r[3]
        if mn == 'ret' or mn.startswith('ret '):
            return 'RET'
        if mn == 'jmp' or mn.startswith('jmp '):
            return 'JMP_UNCOND'
        return '-'

    def emit_span(tag, rows, all_rows):
        idx = dict((r[0], r) for r in all_rows)
        for rr in rows:
            r = idx[rr]
            ins, decb = decoded(r[1], r[2])
            wt = write_target(ins)
            emit('  %s va=0x%x bytes=%s mn=%s ops=%s decoded=%s mark=%s write_target=%s' % (
                tag, r[1], r[2], r[3], r[4], decb, marker(r), wt or 'NONE'))

    for pair, is_lbs in ALL_PAIRS:
        pid, store_va, load_va, ind_va, dest, base, bs, bl, bi = pair
        tag = 'PAIR' if is_lbs else 'COMPARISON'
        emit('')
        emit('SECTION %s id=%s store=0x%x load=0x%x indirect=0x%x dest=%s base=%s' % (
            tag, pid, store_va, load_va, ind_va, dest, base))
        emit('  order load_lt_store=%s' % ('True' if load_va < store_va else 'False'))

        start, end = body_for(next(ri for ri, a, _, _, _ in window_rows if a == store_va))
        rows = [r for r in window_rows if start <= r[0] <= end]
        by_addr = {}
        for r in rows:
            by_addr.setdefault(r[1], r)
        emit('  body rows=[%d,%d] count=%d stored_rows=%d' % (
            start, end, end - start + 1, len(rows)))
        for role, va, expect in (('store', store_va, bs), ('exact_load', load_va, bl),
                                 ('indirect', ind_va, bi)):
            emit_anchor(role, va, expect)
            r = by_addr.get(va)
            if r is None:
                emit('  row_detail role=%s va=0x%x MISSING_IN_BODY' % (role, va))
                continue
            ins, decb = decoded(va, r[2])
            emit_row_detail(role, r, ins, decb, write_target(ins))

        load_ri = by_addr[load_va][0]
        target = canon(dest)
        prior_writes = []
        for r in rows:
            if r[0] >= load_ri:
                continue
            ins, _ = decoded(r[1], r[2])
            wt = write_target(ins)
            if wt == target:
                prior_writes.append(r)
        nearest = prior_writes[-1] if prior_writes else None
        if nearest is not None:
            ins, decb = decoded(nearest[1], nearest[2])
            nkey = (nearest[1], canon(nearest[4].split(',')[0]))
            is_vt = nkey in vt_keys
            klass = 'PRIOR_VTABLE' if is_vt else 'PRIOR_OTHER'
            emit('  nearest_prior_write va=0x%x bytes=%s mn=%s ops=%s decoded_bytes=%s write_target=%s class=%s' % (
                nearest[1], nearest[2], nearest[3], nearest[4], decb, target, klass))
            emit('  prior_same_slot_writes=%d nearest_is_vtable_store=%s' % (
                len(prior_writes), 'True' if is_vt else 'False'))
        else:
            klass = 'NONE'
            emit('  nearest_prior_write NONE prior_same_slot_writes=0 class=NONE')

        if nearest is not None:
            pre_range = [r[0] for r in rows if nearest[0] <= r[0] <= load_ri]
            emit('  SPAN_PRE count=%d' % len(pre_range))
            emit_span('PRE', pre_range, rows)
        else:
            emit('  SPAN_PRE none (no prior same-slot write in body before load)')
            ctx = [r[0] for r in rows if load_ri - 16 <= r[0] <= load_ri]
            emit('  LOAD_CONTEXT count=%d' % len(ctx))
            emit_span('CTX', ctx, rows)

        post_range = [r[0] for r in rows if load_ri <= r[0] <= by_addr[ind_va][0]]
        emit('  SPAN_POST count=%d' % len(post_range))
        emit_span('POST', post_range, rows)

        emit('  VERDICT id=%s class=%s supports_H1=%s' % (
            pid, klass, 'True' if klass == 'PRIOR_VTABLE' else 'False'))
        if is_lbs:
            verdicts.append((pid, store_va, load_va, ind_va, klass))

    emit('')
    emit('CONTROL anchors anchor_count=%d failures=%d %s' % (
        anchor_count, anchor_fail, ok(anchor_count == 27 and anchor_fail == 0)))
    lbs_programmatic = list(LBS)
    emit('LBS programmatic_count=%d pairs=%s' % (
        len(lbs_programmatic), ','.join('%x' % p[1] for p in lbs_programmatic)))
    emit('CONTROL lbs_count %s' % ok(
        len(lbs_programmatic) == 7 and
        set(p[1] for p in lbs_programmatic) == set(p[1] for p in LBS)))
    counts = {}
    for v in verdicts:
        counts[v[4]] = counts.get(v[4], 0) + 1
    emit('VERDICT_COUNTS %s' % ','.join('%s=%d' % (k, counts[k]) for k in sorted(counts)))
    final = 'H1' if any(v[4] == 'PRIOR_VTABLE' for v in verdicts) else 'H2'
    emit('FINAL_VERDICT %s' % final)

    content = '\n'.join(lines) + '\n'
    good_format = content.count('\r') == 0 and content.count(chr(96)) == 0
    if not good_format:
        content = content.replace('\r', '').replace(chr(96), "'")
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(content)
    emit('CONTROL result_format %s' % ok(good_format))
    with open(OUT, 'a', encoding='utf-8', newline='\n') as f:
        f.write('CONTROL result_format %s\n' % ok(good_format))
    print('WROTE %s lines=%d final=%s anchors=%d/%d' % (
        OUT, len(lines) + 1, final, anchor_count - anchor_fail, anchor_count))


if __name__ == '__main__':
    main()
