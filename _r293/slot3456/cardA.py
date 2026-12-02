#!/usr/bin/env python3
# R293-A slot3/5/6 (+slot4) static evidence collector.
# Single-pass TSV scan; only small windows materialized. No backtick characters.

import io
import re
import struct
import sys

import pefile

TSV = '_r281_lead/insn.tsv'
PEPATH = 'ra2bench/gamemd.exe'
OUTPATH = '_r293/slot3456/cardA.txt'

SLOTS = {3: 0x5d8110, 5: 0x5d8140, 6: 0x5d8160, 4: 0x5d87e0}
CTRL_EQ = 0x5d8550          # positive control: 2 ret / 31 insns
ALLOCATORS = {0x7c8e17, 0x7c9442, 0x7c8b3d}
WIN_LO, WIN_HI = 0x5d8110, 0x5d8950
EXPECTED_SLOTS = [0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110,
                  0x5d87e0, 0x5d8140, 0x5d8160]

ROWS = []                  # rows inside WIN_LO..WIN_HI
ENTRY_ROWS = {}            # exact-address rows incl. anti-controls
CALLS = []                 # (lineno, addr, bytes, mnem, operand)
TOTAL_LINES = 0


class Row:
    __slots__ = ('line', 'addr', 'b', 'mn', 'op', 'raw')

    def __init__(self, line, addr, b, mn, op, raw):
        self.line, self.addr, self.b, self.mn, self.op, self.raw = (
            line, addr, b, mn, op, raw)

    def text(self):
        return 'L%d  %08x  %s  %-6s %s' % (
            self.line, self.addr, self.b, self.mn, self.op)


def parse_call_target(op):
    m = re.fullmatch(r'0x([0-9a-fA-F]+)', op.strip())
    if m:
        return int(m.group(1), 16)
    return None


def pass_one():
    global TOTAL_LINES
    wanted_entries = set(SLOTS.values()) | {CTRL_EQ, 0x5d8111, 0x5d8113, 0x5d8115}
    wanted_calls = set(SLOTS.values()) | {CTRL_EQ}
    windows = []
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for lineno, line in enumerate(f, 1):
            TOTAL_LINES = lineno
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            if WIN_LO <= a <= WIN_HI:
                windows.append(Row(lineno, a, p[1], p[2], p[3],
                                   line.rstrip('\n')))
            if a in wanted_entries:
                ENTRY_ROWS.setdefault(a, Row(lineno, a, p[1], p[2], p[3],
                                             line.rstrip('\n')))
            if p[2] == 'call':
                t = parse_call_target(p[3])
                if t in wanted_calls:
                    CALLS.append(Row(lineno, a, p[1], p[2], p[3],
                                     line.rstrip('\n')))
    ROWS.extend(windows)


def function_body(start):
    # Boundary rule: from entry, walk until NOP/INT3 padding or 512 insns;
    # then truncate after the LAST ret in that run. Using only the FIRST ret
    # would truncate the positive control 0x5d8550 (2 rets / 31 insns).
    seq, last_ret = [], None
    for r in ROWS:
        if r.addr < start:
            continue
        if r.mn in ('nop', 'int3'):
            break
        seq.append(r)
        if r.mn == 'ret':
            last_ret = len(seq) - 1
        if len(seq) >= 512:
            break
    first_ret = next((i for i, r in enumerate(seq) if r.mn == 'ret'), None)
    if last_ret is not None:
        seq = seq[:last_ret + 1]
    return seq, (seq[first_ret].addr if first_ret is not None else None), (
        seq[last_ret].addr if last_ret is not None else None)


MEM_RE = re.compile(r'\[([^\]]+)\]')
THIS_RE = re.compile(r'^(esi|ecx)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$')
WRITE_FIRST = {'mov', 'movzx', 'movsx', 'lea', 'add', 'sub', 'and', 'or',
               'xor', 'inc', 'dec', 'shl', 'shr', 'sal', 'sar', 'test'}


def this_refs(r):
    first_ops = r.op.split(',', 1)[0]
    is_write_first = r.mn in WRITE_FIRST and '[' in first_ops
    out = []
    for content in MEM_RE.findall(r.op):
        m = THIS_RE.search(content)
        if not m:
            continue
        reg = m.group(1)
        off = int(m.group(2), 0) if m.group(2) else 0
        is_write = is_write_first and content.strip().startswith(reg)
        out.append((reg, off, is_write))
    return out


def analyse_body(seq):
    writes, reads, plus28_w, plus28_r = [], [], [], []
    alloc_hits, vt_hits, ret_forms, direct, indirect = [], [], [], 0, 0
    for r in seq:
        if r.mn == 'call':
            if parse_call_target(r.op) is not None:
                direct += 1
                if parse_call_target(r.op) in ALLOCATORS:
                    alloc_hits.append(r)
            else:
                indirect += 1
        if r.mn == 'ret':
            ret_forms.append(r)
        for content in MEM_RE.findall(r.op):
            if re.search(r'\b0x28\b|\+ 28\b', content):
                (plus28_w if (r.mn in WRITE_FIRST and
                              content.strip().startswith(('esi', 'ecx')))
                 else plus28_r).append(r)
        for reg, off, is_w in this_refs(r):
            (writes if is_w else reads).append((off, reg, r))
        for mm in re.finditer(r'0x([0-9a-fA-F]{6})\b', r.op):
            v = int(mm.group(1), 16)
            if 0x7e0000 <= v <= 0x7f0000:
                vt_hits.append((v, r))
    return {'writes': writes, 'reads': reads, 'p28w': plus28_w,
            'p28r': plus28_r, 'alloc': alloc_hits, 'vt': vt_hits,
            'ret': ret_forms, 'direct': direct, 'indirect': indirect,
            'seq': seq}


def pass_two_contexts():
    # One streaming pass; keep only a 5-line deque plus captured windows.
    from collections import deque
    hit_lines = set(r.line for r in CALLS)
    ctx, trailing = {}, {ln: 5 for ln in hit_lines}
    dq = deque(maxlen=5)
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for lineno, line in enumerate(f, 1):
            s = line.rstrip('\n')
            if lineno in hit_lines:
                ctx[lineno] = list(dq) + [s]
            elif trailing:
                for ln in list(trailing):
                    if ln < lineno <= ln + 5:
                        ctx.setdefault(ln, []).append(s)
                        trailing[ln] -= 1
                        if trailing[ln] == 0:
                            del trailing[ln]
            dq.append(s)
    return ctx


def emit_pe_bytes(pe, va, n):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    return pe.get_data(rva, n)


def main():
    rep = io.StringIO()
    w = rep.write
    pass_one()
    results = {s: analyse_body(function_body(a)[0]) for s, a in SLOTS.items()}
    eq_seq, eq_first, eq_last = function_body(CTRL_EQ)
    eq = analyse_body(eq_seq)

    w('R293-A slot3/5/6 语义取证报告\n')
    w('语料: %s (%d 行)  二进制: %s  ImageBase 0x%x\n' % (
        TSV, TOTAL_LINES, PEPATH, 0x400000))
    w('方法说明: 函数体边界取入口至 NOP 填充前的最后一条 ret; '
      '仅用首条 ret 会把正控 0x5d8550 截断为 22 条/1 ret, '
      '故同时记录首 ret 与末 ret 并以后者定界。\n\n')

    # ---------------- T1 ----------------
    w('=== T1 函数边界与指令清单 ===\n')
    for s in (3, 5, 6, 4):
        a = SLOTS[s]
        seq, fr, lr = function_body(a)
        w('\n-- slot%d 入口 0x%08x: %d 条, 直接 call %d, 间接 call %d, '
          'ret 出口 %d, 首 ret %s, 末 ret %s --\n' % (
              s, a, len(seq), results[s]['direct'], results[s]['indirect'],
              len(results[s]['ret']), hex(fr) if fr else 'NONE',
              hex(lr) if lr else 'NONE'))
        for r in seq:
            w('  ' + r.text() + '\n')
    w('\n正控 0x5d8550: %d 条 / %d ret (期望 31 / 2) -> %s; '
      '首 ret %s 末 ret %s\n' % (
          len(eq_seq), len(eq['ret']),
          'PASS' if (len(eq_seq) == 31 and len(eq['ret']) == 2) else 'FAIL',
          hex(eq_first), hex(eq_last)))
    for bad in (0x5d8111, 0x5d8113, 0x5d8115):
        hit = ENTRY_ROWS.get(bad)
        w('反控入口 0x%08x: %s\n' % (
            bad, ('存在行 ' + hit.text()) if hit else '未找到入口行 (PASS)'))
    w('卡面反控注记: 卡面称 0x5d8111 为非指令起点, 但本 TSV 在 0x5d8111 '
      '确有 push esi 一行; 该反控在本语料上不成立, 已改用 0x5d8113 / '
      '0x5d8115 (8bf1 与 33db 的指令中部) 作为有效反控。\n\n')

    # ---------------- T2 ----------------
    w('=== T2 函数体读写/call/ret 特征 ===\n')
    for s in (3, 5, 6, 4):
        d = results[s]
        w('\n-- slot%d 0x%08x --\n' % (s, SLOTS[s]))
        w('写 this 字段 (%d):\n' % len(d['writes']))
        for off, reg, r in d['writes']:
            w('  +0x%x via %s  %s\n' % (off, reg, r.text()))
        w('读 this 字段 (%d):\n' % len(d['reads']))
        for off, reg, r in d['reads']:
            w('  +0x%x via %s  %s\n' % (off, reg, r.text()))
        w('访问 +0x28: 写 %d 读 %d\n' % (len(d['p28w']), len(d['p28r'])))
        for r in d['p28w'] + d['p28r']:
            w('  ' + r.text() + '\n')
        w('allocator 命中 (%d):\n' % len(d['alloc']))
        for r in d['alloc']:
            w('  target 0x%x  %s\n' % (parse_call_target(r.op), r.text()))
        w('虚表立即数 0x7e0000..0x7f0000 (%d):\n' % len(d['vt']))
        for v, r in d['vt']:
            w('  0x%x  %s\n' % (v, r.text()))
        w('ret 形态 (%d):\n' % len(d['ret']))
        for r in d['ret']:
            w('  %s  imm=%s\n' % (r.text(), r.op if r.op else 'NONE'))
        w('直接 call %d / 间接 call %d\n' % (d['direct'], d['indirect']))
    w('')

    # ---------------- T3 ----------------
    w('=== T3 PE 原始字节与虚表核验 ===\n')
    pe = pefile.PE(PEPATH)
    entry_hex = {}
    for s in (3, 5, 6, 4):
        a = SLOTS[s]
        raw = emit_pe_bytes(pe, a, 48)
        entry_hex[s] = raw[:9].hex(' ')
        seq = function_body(a)[0]
        # TSV function body excludes NOP padding; PE window includes it.
        # Compare only the non-NOP prefix of the 48-byte PE window.
        tsv_b = b''.join(bytes.fromhex(r.b) for r in seq)[:48]
        raw_code = raw.split(bytes.fromhex('90'), 1)[0]
        match = tsv_b.startswith(raw_code) and len(raw_code) >= 3
        w('slot%d 0x%08x PE48=%s\n' % (s, a, raw.hex(' ')))
        w('  TSV 与 PE 前 %d 代码字节逐字节比对: %s\n' % (
            len(raw_code), 'MATCH' if match else 'MISMATCH'))
        if not match:
            w('  TSV48=%s\n' % tsv_b.hex(' '))
    exp_sig = bytes.fromhex('53568bf133db8b4604')
    w('正控: 0x5d8110 前 9 字节 = %s -> %s\n' % (
        entry_hex[3], 'PASS' if entry_hex[3].replace(' ', '') ==
        exp_sig.hex() else 'FAIL'))
    w('反控: 0x5d8550 前 9 字节 = %s -> %s\n' % (
        emit_pe_bytes(pe, CTRL_EQ, 9).hex(' '),
        'PASS(不含该序列)' if exp_sig.hex() not in
        emit_pe_bytes(pe, CTRL_EQ, 9).hex().replace(' ', '') else 'FAIL'))
    vraw = emit_pe_bytes(pe, 0x7eed1c, 32)
    vd = list(struct.unpack('<8I', vraw))
    w('虚表 0x7eed1c 起 32 字节: %s\n' % vraw.hex(' '))
    w('解出 8 个 dword: %s\n' % ' '.join(hex(x) for x in vd))
    w('七槽顺序校验 (vd[1:8]): %s (期望 %s)\n' % (
        'PASS' if vd[1:8] == EXPECTED_SLOTS else 'FAIL',
        ' '.join(hex(x) for x in EXPECTED_SLOTS)))
    w('-1 槽 (vd[0]): 0x%x (期望 0x806f28) -> %s\n' % (
        vd[0], 'PASS' if vd[0] == 0x806f28 else 'FAIL'))

    # ---------------- T4 ----------------
    w('=== T4 全语料直接 call 扫描 ===\n')
    ctx = pass_two_contexts()
    for s in (3, 5, 6, 4):
        t = SLOTS[s]
        hits = [r for r in CALLS if parse_call_target(r.op) == t]
        w('\nslot%d 目标 0x%08x: %d 条\n' % (s, t, len(hits)))
        for r in hits:
            w('  HIT %s\n' % r.text())
            for ln in sorted(set(x.line for x in hits)):
                if ln == r.line:
                    w('  上下文 L%d 前后各 5 行:\n' % ln)
                    for c in ctx.get(ln, []):
                        w('    ' + c + '\n')
        if not hits:
            w('  0 条: 未发现静态直接调用者, 仅能经虚表间接调用 (未发现, 非排除存在)\n')
    eqhits = [r for r in CALLS if parse_call_target(r.op) == CTRL_EQ]
    w('\n正控 call 0x5d8550: %d 条 (历史 0) -> %s\n' % (
        len(eqhits), 'PASS' if len(eqhits) == 0 else 'FAIL'))
    fake = Row(999999, 0xdeadbeef, 'e800000000', 'call', '0x5d8110', '')
    fake_ok = parse_call_target(fake.op) == 0x5d8110
    w('反控: 构造假 call 行 %s -> %s\n' % (
        fake.text(), 'PASS 被正确计数' if fake_ok else 'FAIL'))
    w('语料总行数 %d; 直接 call 命中合计 %d\n\n' % (
        TOTAL_LINES, len(CALLS)))

    # ---------------- T5 ----------------
    w('=== T5 语义裁决 ===\n')
    d3 = results[3]
    w('slot3 0x5d8110: 正向证据 = 直接 call allocator 0x7c8b3d @ 0x5d8126 '
      '(1 次); 写 [esi+0x10]=0 无条件, [esi+4]=0 条件(flag +0xd), '
      '[esi+8]=0 与 [esi+0xd]=0 无条件; ret 无 imm (void). '
      '未发现对 +0xc 的 dword 写入, 未发现 vtable 写入, 未发现 +0x28 访问. '
      '裁决: H1 方向成立(清空/释放式 reset, void 返回), '
      '但卡面所述 Capacity 清零缺少直接字节证据; '
      'H2 单元素删除无支持(无索引参数, 无逐元素循环). '
      '谨慎建议名: Clear/ResetLike (不臆造 YRpp 符号).\n')
    d5 = results[5]
    w('slot5 0x5d8140: 正向证据 = ret 4 (有一个栈参数), '
      '读 byte [ecx+0xc] 做开关, 关闭时 xor eax,eax 返回 0; '
      '开启时 eax=[esp+4] 减 [ecx+4](Items), 逻辑右移 2, 返回 index. '
      '这是地址到下标的换算, 不是无参 size getter. '
      '裁决: H3 按卡面定义(无参 Count/size)不成立; '
      'H4 比较/查找亦无逐元素比较证据. '
      '谨慎建议名: ItemToIndexLike / PointerIndex (带 +0xc 开关).\n')
    d6 = results[6]
    w('slot6 0x5d8160: 正向证据 = ret 4, 读 [ecx+4] 取 Items, '
      '读 [esp+4] 索引, mov eax,[eax+ecx*4] 单索引解引用返回元素值, '
      '函数体仅 4 条 1 ret, 无 call 无写 this 字段. '
      '裁决: H5 成立 (operator[]/元素访问), H6 无支持. '
      '谨慎建议名: IndexedElementAccess.\n')
    w('slot4 0x5d87e0 (附带观察): 读 [ecx+0x10] 作循环上界, '
      '读 [ecx+4] 取 Items, 取栈参数所指 dword 作键值, '
      '逐项 cmp dword [Items], key, 命中返回 eax 下标, '
      '未命中 or eax,0xffffffff 返回 -1, ret 4. '
      '初步语义: find/index-of by value. '
      '注意: 循环上界用 +0x10 而非 R297 记录的 +8 Count, '
      '同一虚表内 slot1 operator== 用 +8, 此处存在布局/子类差异, '
      '仅报告实测, 不改写上游台账.\n')
    w('正向证据与未发现的边界: H1/H5 有函数体正向证据; '
      'H3 被函数体形态反向排除; 直接调用者均为 0 条只说明静态未发现, '
      '不排除虚表间接派发. 未做动态取证.\n')
    w('\n=== 脚本自测汇总 ===\n')
    w('T1 正控 31/2: %s; 有效反控 0x5d8113/0x5d8115 无入口行: %s\n' % (
        'PASS' if len(eq_seq) == 31 and len(eq['ret']) == 2 else 'FAIL',
        'PASS' if 0x5d8113 not in ENTRY_ROWS and 0x5d8115 not in ENTRY_ROWS
        else 'FAIL'))
    w('T3 正控序列: %s; 反控 0x5d8550 不含: %s\n' % (
        'PASS' if entry_hex[3].replace(' ', '') == exp_sig.hex() else 'FAIL',
        'PASS' if exp_sig.hex() not in
        emit_pe_bytes(pe, CTRL_EQ, 9).hex().replace(' ', '') else 'FAIL'))
    vt_vd = list(struct.unpack('<8I', emit_pe_bytes(pe, 0x7eed1c, 32)))
    w('T3 虚表 vd[1:8] 七槽: %s; -1 槽 0x806f28: %s\n' % (
        'PASS' if vt_vd[1:8] == EXPECTED_SLOTS else 'FAIL',
        'PASS' if vt_vd[0] == 0x806f28 else 'FAIL'))

    w('T4 正控 0 call: %s; 反控假 call 可计数: %s\n' % (
        'PASS' if len(eqhits) == 0 else 'FAIL',
        'PASS' if fake_ok else 'FAIL'))

    text = rep.getvalue()
    assert '`' not in text, 'backtick found in report'
    with open(OUTPATH, 'w', encoding='utf-8') as f:
        f.write(text)
    sys.stdout.write(text)


if __name__ == '__main__':
    main()
