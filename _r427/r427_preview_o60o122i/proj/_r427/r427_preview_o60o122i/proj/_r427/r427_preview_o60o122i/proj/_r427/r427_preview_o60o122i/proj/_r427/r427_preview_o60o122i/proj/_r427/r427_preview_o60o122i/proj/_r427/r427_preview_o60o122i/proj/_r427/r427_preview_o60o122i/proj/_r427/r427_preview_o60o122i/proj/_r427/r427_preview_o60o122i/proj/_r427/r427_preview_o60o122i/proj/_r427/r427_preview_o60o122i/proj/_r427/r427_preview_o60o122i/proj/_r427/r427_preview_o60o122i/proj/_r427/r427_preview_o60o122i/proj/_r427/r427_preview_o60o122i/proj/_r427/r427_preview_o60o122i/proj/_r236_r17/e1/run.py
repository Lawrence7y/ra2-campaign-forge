#!/usr/bin/env python3
"""R236/e1: one-shot evidence for the two bad vt slots. Streams only point decodes."""
import sys, bisect, collections, traceback
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

H = lambda v: '%08x' % v

def hd(va, n, st=16):
    for o in range(0, n, st):
        b = lib.bytes_at(va + o, min(st, n - o))
        if not b:
            print('  %08x  <NO BYTES>' % (va + o)); continue
        print('  %08x  %-47s %s' % (va + o, b.hex(' '),
              ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)))

def dec(va, n):
    for _ in range(n):
        i = lib.insn_at(va)
        if not i:
            print('  %08x  <INVALID>' % va); break
        a, sz, mn, op = i
        k = bisect.bisect_left(lib.EM_STARTS, a)
        auth = k < len(lib.EM_STARTS) and lib.EM_STARTS[k] == a
        print('  %s  %-24s %-8s %-32s auth=%s' % (
            H(a), lib.bytes_at(a, sz).hex(), mn, op, auth))
        va += sz

def main():
    print('=== META ===')
    print('text', H(lib.TEXT_VA0), H(lib.TEXT_VA1), 'starts', len(lib.EM_STARTS),
          'endmap_ok', lib.endmap_ok())

    print('=== Q1 dword table 0x4d8244 (0x100 bytes) ===')
    hd(0x4d8244, 0x100)
    vals = [lib.dword(0x4d8244 + 4 * k) for k in range(64)]
    for k, v in enumerate(vals):
        sec = lib.sec_of(v) if v is not None else None
        print('  [%02d] %08x -> %08x sec=%-6s %s' % (
            k, 0x4d8244 + 4 * k, (v or 0), sec,
            'HIT_4D82B0' if v == 0x4d82b0 else ''))
    run = 0
    while run < 64 and lib.sec_of(vals[run] or 0) == '.text':
        run += 1
    print('  contiguous .text-prefix entries =', run)
    print('  all_64_text =', all(lib.sec_of(v or 0) == '.text' for v in vals))
    print('  points_to_4d82b0 =', any(v == 0x4d82b0 for v in vals))
    print('=== Q1b byte table 0x3e before ===')
    hd(0x4d8244 - 0x3e, 0x40)

    print('=== Q2 jmp referencing table ===')
    pat = (0x4d8244).to_bytes(4, 'little')
    blob = lib.bytes_at(lib.TEXT_VA0, lib.TEXT_VA1 - lib.TEXT_VA0)
    pos, i = [], 0
    while True:
        j = blob.find(pat, i)
        if j < 0: break
        pos.append(lib.TEXT_VA0 + j); i = j + 1
    print('  disp32 occurrences', len(pos), [H(x) for x in pos[:30]])
    found = set()
    for p in pos:
        for k in range(0, 12):
            c = p - k
            ins = lib.insn_at(c)
            if ins and ins[0] + ins[1] > p and ins[2].startswith('jmp') and '4d8244' in ins[3].lower():
                found.add(ins)
    for ins in sorted(found):
        print('  JMP', lib.fmt(ins))
    if found:
        ja = sorted(found)[0][0]
        k = bisect.bisect_left(lib.EM_STARTS, ja)
        print('  authoritative?', k < len(lib.EM_STARTS) and lib.EM_STARTS[k] == ja, 'idx', k)
        print('--- preceding authoritative context ---')
        for a in lib.EM_STARTS[max(0, k - 80):k + 3]:
            ins = lib.insn_at(a)
            if ins: print('    ctx', lib.fmt(ins))
        # 从 jmp 往前找最近的、以 jmp/call 结尾的权威指令块作为函数入口；
        # 块内的 ret 是分支尾部，不能当作函数边界（否则会误断在 0x4d7ccc）。
        k = bisect.bisect_left(lib.EM_STARTS, ja)
        bound = ja
        for a in reversed(lib.EM_STARTS[max(0, k - 300):k + 1]):
            ins = lib.insn_at(a)
            if ins and ins[2].startswith('jmp'):
                bound = a
            elif ins and ins[2].startswith('call') and bound != a:
                break
        print('  jump_block_entry', H(bound), lib.fmt(lib.insn_at(bound)))
        ex = lib.extent(bound)
        if ex:
            lo, hi, cnt, ins = ex
            print('  extent', H(lo), H(hi), cnt,
                  'jmp_in_cfg', any(x[0] == ja for x in ins))
            print('    first')
            for x in ins[:5]: print('      ', lib.fmt(x))
            print('    last')
            for x in ins[-5:]: print('      ', lib.fmt(x))
        # 从 jmp 向后按权威起点线性扫描到 ret/int3（函数退出块）
        print('--- forward to function exit ---')
        for a in lib.EM_STARTS[k:k + 80]:
            ins = lib.insn_at(a)
            if ins:
                print('    ', lib.fmt(ins))
            if ins and (ins[2].startswith('ret') or ins[2] in ('int3', 'hlt')):
                break

    print('=== Q3 slot A 0x4d82b0 ===')
    hd(0x4d82b0 - 16, 32)
    dv = lib.dword(0x4d82b0)
    print('  dword@4d82b0 =', H(dv or 0), 'sec', lib.sec_of(dv or 0))
    print('  table_range', 0x4d8244 <= 0x4d82b0 < 0x4d8244 + 0x100,
          'idx', (0x4d82b0 - 0x4d8244) // 4)
    print('  forward decode 12')
    dec(0x4d82b0, 12)
    k = bisect.bisect_left(lib.EM_STARTS, 0x4d82b0)
    print('  nearest auth starts', [H(x) for x in lib.EM_STARTS[max(0, k - 5):k + 5]])
    print('  previous auth instructions')
    for a in lib.EM_STARTS[max(0, k - 6):k]:
        ins = lib.insn_at(a)
        if ins: print('    ', lib.fmt(ins))

    print('=== Q4 slot B 0x4155f0 ===')
    hd(0x4155f0 - 32, 64)
    print('  forward decode 12')
    dec(0x4155f0, 12)
    k = bisect.bisect_left(lib.EM_STARTS, 0x4155f0)
    print('  auth starts around')
    for a in lib.EM_STARTS[max(0, k - 6):k + 30]:
        ins = lib.insn_at(a)
        if ins: print('    ', lib.fmt(ins))

    print('=== Q5 4x90 baseline in .text ===')
    stset = set(lib.EM_STARTS)
    ends = {}
    for a, sz, mn, op in lib.stream():
        if mn.startswith('ret') or mn in ('jmp', 'int3', 'hlt'):
            ends[a + sz] = mn
    print('  ends ret/jmp/int3/hlt =', len(ends))
    raw = 0; runs = []; i = 0; n = len(blob)
    while True:
        j = blob.find(b'\x90\x90\x90\x90', i)
        if j < 0: break
        if j == 0 or blob[j - 1] != 0x90:
            ln = 4
            while j + ln < n and blob[j + ln] == 0x90: ln += 1
            runs.append((lib.TEXT_VA0 + j, ln))
        raw += 1; i = j + 1
    exact = [r for r in runs if r[1] == 4]
    aft = [r for r in runs if r[0] in ends and ends[r[0]].startswith(('ret', 'jmp'))]
    aft_raw = sum(1 for r in runs for q in range(r[1] - 3)
                  if r[0] + q in ends and ends[r[0] + q].startswith(('ret', 'jmp')))
    notauth = sum(1 for r in runs if r[0] not in stset)
    print('  raw4=%d maximal_runs=%d exactly4=%d after_ret_jmp_runs=%d '
          'after_ret_jmp_raw=%d runs_not_at_auth_start=%d' % (
              raw, len(runs), len(exact), len(aft), aft_raw, notauth))
    print('  examples after', [(H(a), l, ends.get(a)) for a, l in aft[:12]])
    print('  examples not-after', [(H(a), l, ends.get(a)) for a, l in runs[:12]])
    for target in (0x4d82b0, 0x4155f0):
        print('  slot', H(target), 'in runs?',
              [(H(a), l) for a, l in runs if a - 8 <= target <= a + l + 8])
    # 4 个 90 若只是数据指针数组的一部分，不能单独判定填充
    in_ptr_table = 0
    for a, l in runs:
        # 起点前若是连续 4 个合法 .text 指针，则这段 90 位于指针表尾部
        if lib.sec_of(lib.dword(a - 16) or 0) == '.text' and lib.sec_of(lib.dword(a - 12) or 0) == '.text':
            in_ptr_table += 1
    print('  maximal_runs_adjacent_to_text_ptr_table =', in_ptr_table)

    print('=== Q6 extra assertions ===')
    # (1) dword 表有效项是否恰好填满 [0x4d7de7,0x4d8237] 内的权威函数入口
    authset = set(lib.EM_STARTS)
    valid = [v for v in vals if v is not None and lib.sec_of(v) == '.text']
    print('  table entries in [0x4d7de7,0x4d8237) =',
          sum(0x4d7de7 <= v < 0x4d8237 for v in valid), 'of', len(valid))
    print('  valid entries all authoritative starts =', all(v in authset for v in valid))
    print('  valid entry addrs =', [H(v) for v in valid])
    # (2) 0x4d82b0 / 0x4155f0 是否权威入口
    for target in (0x4d82b0, 0x4155f0):
        k = bisect.bisect_left(lib.EM_STARTS, target)
        print('  ', H(target), 'auth_start =',
              k < len(lib.EM_STARTS) and lib.EM_STARTS[k] == target)
    # (3) 0x4d82b0,0x4155f0 前 8 字节是否处于权威指令中间（是否 misaligned）
    for target in (0x4d82b0, 0x4155f0):
        k = bisect.bisect_left(lib.EM_STARTS, target) - 1
        prev = lib.EM_STARTS[k] if k >= 0 else None
        pi = lib.insn_at(prev) if prev else None
        print('  ', H(target), 'prev_start', H(prev), 'prev_end',
              H(pi[0] + pi[1]) if pi else None, 'overlap',
              bool(pi and pi[0] + pi[1] > target))
    # (4) call sites for each slot
    for target in (0x4d82b0, 0x4155f0):
        csites = [H(s) for s, t in lib.e8_sites(lib.TEXT_VA0, lib.TEXT_VA1) if t == target]
        print('  direct call sites to', H(target), len(csites), csites[:20])

    print('=== Q6 xref / boundary cross-check ===')
    def xref32(target, label):
        pat = target.to_bytes(4, 'little'); hits = []; i = 0
        while True:
            j = blob.find(pat, i)
            if j < 0: break
            hits.append(lib.TEXT_VA0 + j); i = j + 1
        print(' ', label, 'disp32 occurrences', len(hits), [H(x) for x in hits[:40]])
    xref32(0x4d82b0, '4d82b0_value')
    xref32(0x4155f0, '4155f0_value')
    xref32(0x4d8270, 'byte_table_4d8270')
    print('  table-start 4d8244 is authoritative instruction start =', 0x4d8244 in set(lib.EM_STARTS))
    for target in (0x4d82b0, 0x4155f0):
        ex = lib.extent(target, limit=300)
        print('  cfg from', H(target), 'extent',
              (H(ex[0]), H(ex[1]), ex[2]) if ex else None,
              'first', lib.fmt(ex[3][0]) if ex else None)

if __name__ == '__main__':
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(2)
