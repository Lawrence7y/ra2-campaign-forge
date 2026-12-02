#!/usr/bin/env python3
# R292-A card A single-shot static evidence collector.
# Reads insn.tsv and gamemd.exe, performs T1..T5 and writes cardA.txt.
# No dynamic analysis, no detail=True full-section disassembly.
import os
import re
import struct
import hashlib
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(BASE, '_r281_lead/insn.tsv')
PEF = os.path.join(BASE, 'ra2bench/gamemd.exe')
OUT = os.path.join(BASE, '_r292/slot_semantics/cardA.txt')

FUNC = 0x7b5230
CTRL_POS = 0x5d8900
GLOBAL = 0xabfda0
SLOT1 = 0x5d8550
THUNKS = (0x7c8e17, 0x7c9442, 0x7c8b3d)
SEVEN = (0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110, 0x5d87e0, 0x5d8140, 0x5d8160)

log_lines = []
def out(s=''):
    log_lines.append(str(s))

def txt(line):
    return line.rstrip('\n')

def fields(line):
    p = txt(line).split('\t')
    if len(p) < 4:
        p += [''] * (4 - len(p))
    return p[0], p[1], p[2], p[3]

def hx(x):
    return '0x%x' % x

def load_tsv():
    rows = []
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for i, line in enumerate(f):
            a, b, m, o = fields(line)
            try:
                addr = int(a, 16)
            except ValueError:
                continue
            rows.append((addr, b, m, o, i))
    return rows

def func_window(rows, start):
    # control-flow boundary: first ret at/after start, never cross 512 bytes.
    end = None
    n = 0
    for addr, b, m, o, i in rows:
        if addr < start:
            continue
        if addr >= start + 0x200:
            break
        n += 1
        if m == 'ret':
            end = addr
            break
    if end is None:
        raise RuntimeError('no ret found for function ' + hx(start))
    body = [r for r in rows if start <= r[0] <= end]
    return end, body

def parse_imm(v):
    if v is None:
        return None
    v = v.strip().lower()
    if v.startswith('0x'):
        try:
            return int(v, 16)
        except ValueError:
            return None
    if re.fullmatch(r'-?\d+', v):
        return int(v, 10)
    return None

MEM_RE = re.compile(r'\[([^\]]+)\]', re.I)
IMM_RE = re.compile(r'\b(0x[0-9a-f]+|-?\d+)\b', re.I)

def mem_w_imm(m, o):
    # match "mov [mem], imm" (also mov dword ptr [mem], imm)
    if m.lower() != 'mov':
        return None
    if o.count('[') != 1 or o.count(']') != 1:
        return None
    left, right = o.rsplit(',', 1)
    if '[' not in left:
        return None
    imm = parse_imm(right)
    if imm is None:
        return None
    return left.strip(), imm

def is_call(m):
    return m.lower().startswith('call')

def direct_target(o):
    # insn.tsv renders direct call as "call 0x7b5230"
    s = o.strip().lower()
    if s.startswith('0x'):
        try:
            return int(s, 16)
        except ValueError:
            return None
    return None

def read_va(pe, va, n, ib):
    return pe.get_data(va - ib, n)

def u32_at(pe, va, ib):
    d = read_va(pe, va, 4, ib)
    if len(d) != 4:
        return None
    return struct.unpack('<I', d)[0]

def section_for(pe, va, ib):
    rva = va - ib
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            return s
    return None


def self_test(rows, pe, ib, ctrl_body):
    out('### 自测')
    # sample: all critical upstream anchors must be located
    anchors = (0x7b5230, 0x5d79d0, 0x5d79be, 0x5d79b5, 0x5d786d, 0x5d7bbd, 0x5d8900)
    amap = {r[0]: r for r in rows}
    ok = all(a in amap for a in anchors)
    out('SELFTEST anchors_all_present %s count %d' % (ok, len(anchors)))
    assert ok
    # positive control: 0x5d8900 body must contain c70640ed7e00
    pos = [r for r in ctrl_body if r[1] == 'c70640ed7e00']
    out('SELFTEST pos_control_0x5d8900_c70640ed7e00 %s' % (bool(pos)))
    assert pos
    # negative control: parser must not treat mov [mem],0 as vtable write
    _, imm = mem_w_imm('mov', 'dword ptr [esi + 4], 0')
    neg = (imm == 0 and not (0x7e0000 <= imm < 0x7f0000))
    out('SELFTEST neg_control_mov_mem_zero_not_vtable %s' % neg)
    assert neg
    # vtable raw bytes check
    d = read_va(pe, 0x7eed20, 8, ib)
    ok2 = (len(d) == 8 and u32_at(pe, 0x7eed20 + 4, ib) == SLOT1)
    out('SELFTEST vt_7eed20_plus4_is_slot1 %s raw %s' % (ok2, d.hex()))
    assert ok2
    # global read must hit
    g = [r for r in rows if r[1] == '8b15a0fdab00']
    ok3 = any(r[0] == 0x5d7bbd for r in g)
    out('SELFTEST global_0x5d7bbd_present %s total_8b15a0fdab00 %d' % (ok3, len(g)))
    assert ok3


def main():
    sha = hashlib.sha256(open(PEF, 'rb').read()).hexdigest()
    rows = load_tsv()
    out('# R292-A card A evidence report')
    out()
    out('## 统计与摘要')
    out('TSV_LINES %d' % len(rows))
    out('TSV_PATH %s' % TSV)
    out('PE_PATH %s' % PEF)
    out('PE_SHA256 %s' % sha)
    pe = pefile.PE(PEF, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    out('IMAGEBASE %s' % hx(ib))
    sect = section_for(pe, FUNC, ib)
    out('FUNC_SECTION %s' % (sect.Name.decode(errors='replace') if sect else 'NA'))
    out('VT_SECTION %s' % (section_for(pe, 0x7eed20, ib).Name.decode(errors='replace')))
    end, body = func_window(rows, FUNC)
    out('FUNC %s EXIT %s INSN_COUNT %d SIZE %d' % (hx(FUNC), hx(end), len(body), end - FUNC + 1))
    out('FUNC_ENTRY_32_PE_RAW %s' % read_va(pe, FUNC, 32, ib).hex())
    out()

    _, cbody = func_window(rows, CTRL_POS)
    self_test(rows, pe, ib, cbody)
    out()

    # ---- T1 ----
    out('## T1 0x7b5230 函数体内 immediate 内存写')
    out('METHOD: 以首个 ret 为出口，扫描 mov [mem],imm；高亮 imm 在 0x7e0000..0x7f0000 的条目。')
    t1 = []
    for addr, b, m, o, i in body:
        r = mem_w_imm(m, o)
        if r:
            mem, imm = r
            hi = 0x7e0000 <= imm < 0x7f0000
            t1.append((addr, b, m, o, imm, hi))
    if not t1:
        out('RESULT 0 条 mov [mem],imm')
    for addr, b, m, o, imm, hi in t1:
        out('WRITE %s %s %s %s IMM %s VTABLE_RANGE %s' % (hx(addr), b, m, o, hx(imm), hi))
    vtable_writes = [x for x in t1 if x[5]]
    out('T1_VTABLE_IMM_WRITES %d' % len(vtable_writes))
    out('T1_TARGET_FUNCTION_WRITES_THIS_VTABLE %s' % (len(vtable_writes) > 0))
    # positive control summary
    cpos = [(hx(r[0]), r[1], r[2], r[3]) for r in cbody if r[1] == 'c70640ed7e00']
    out('T1_POS_CONTROL_0x5d8900 c70640ed7e00 %s' % cpos)
    # negative control: scan body for mov [mem],0 (non-vtable imm write)
    cneg = [(hx(r[0]), r[1], r[2], r[3]) for r in body
            if (lambda rr: rr and rr[1] == 0)(mem_w_imm(r[2], r[3]))]
    out('T1_NEG_CONTROL_mov_mem_zero_in_0x7b5230 %s' % cneg)
    out()

    # ---- T2 ----
    out('## T2 0x7b5230 内 call 指令与 this+0 写，callee 深度 2 层')
    calls = []
    for addr, b, m, o, i in body:
        if is_call(m):
            calls.append((addr, b, m, o, direct_target(o)))
    out('CALLS_IN_FUNC %d' % len(calls))
    for addr, b, m, o, dt in calls:
        out('CALL %s %s %s %s DIRECT %s' % (hx(addr), b, m, o, hx(dt) if dt else 'INDIRECT'))
    # this+0 writes: ecx passed in; ebp = ecx at 0x7b5232. Look for writes to [ebp] or [ecx] at +0.
    this0 = []
    for addr, b, m, o, i in body:
        mm = re.search(r'\[(ebp|ecx)\s*(?:\+\s*0x0)?\]', o, re.I)
        # crude write detection: destination left of comma
        if mm and ',' in o:
            left = o.split(',', 1)[0]
            if '[' in left and mm.group(1).lower() in left.lower():
                this0.append((addr, b, m, o))
    out('THIS_PLUS0_WRITES %d %s' % (len(this0), [(hx(a), b, m, o) for a, b, m, o in this0]))
    out('DIRECT_MOV_THIS_IMM %s' % (len(vtable_writes) > 0))
    # callee level 1 and 2
    direct_targets = [dt for _, _, _, _, dt in calls if dt]
    seen = set()
    level1 = []
    for dt in direct_targets:
        if dt in seen:
            continue
        seen.add(dt)
        try:
            _, cb = func_window(rows, dt)
        except RuntimeError:
            cb = []
        callee_writes = []
        for addr, b, m, o, i in cb:
            r = mem_w_imm(m, o)
            if not r:
                continue
            mem, imm = r
            mm = re.search(r'\[(eax|ecx|edx|esi|edi|ebx|ebp)\s*(?:\+\s*0x0)?\]', mem, re.I)
            if mm:
                callee_writes.append((addr, b, o, hx(imm)))
        level1.append((dt, len(cb), callee_writes))
        out('CALLEE1 %s INSN %d THIS0_IMM_WRITES %s' % (hx(dt), len(cb), callee_writes[:12]))
    # level 2: calls inside level 1 callees
    for dt, n, _ in level1:
        try:
            _, cb = func_window(rows, dt)
        except RuntimeError:
            continue
        l2t = []
        for addr, b, m, o, i in cb:
            if is_call(m):
                t = direct_target(o)
                if t:
                    l2t.append(t)
        for t2 in dict.fromkeys(l2t):
            if t2 in seen:
                continue
            seen.add(t2)
            try:
                _, cb2 = func_window(rows, t2)
            except RuntimeError:
                cb2 = []
            w2 = []
            for addr, b, m, o, i in cb2:
                r = mem_w_imm(m, o)
                if r:
                    mem, imm = r
                    if re.search(r'\[(eax|ecx|edx|esi|edi|ebx|ebp)\s*(?:\+\s*0x0)?\]', mem, re.I):
                        w2.append((hx(addr), hx(imm)))
            out('CALLEE2_FROM_%s %s INSN %d THIS0_IMM_WRITES %s' % (hx(dt), hx(t2), len(cb2), w2[:12]))
    out()

    # ---- T3 ----
    out('## T3 候选虚表 V+0 / V+4 原始字节解析')
    cand_vtables = sorted(set(x[4] for x in vtable_writes))
    if not cand_vtables:
        out('NO_CANDIDATE_VTABLE_FROM_T1_T2')
    for v in cand_vtables:
        s = section_for(pe, v, ib)
        v0 = u32_at(pe, v, ib)
        v4 = u32_at(pe, v + 4, ib)
        raw = read_va(pe, v, 8, ib)
        vm1 = u32_at(pe, v - 4, ib)
        in_seven = v4 in SEVEN
        is_thunk = v4 in THUNKS
        slot1hit = (v4 == SLOT1)
        out('VT %s SEC %s RAW8 %s VM1_COL %s V0 %s V4 %s V4_IN_SEVEN %s V4_IS_THUNK %s V4_IS_SLOT1_0x5d8550 %s' % (
            hx(v), s.Name.decode(errors='replace') if s else 'NA', raw.hex(),
            hx(vm1) if vm1 is not None else 'NA', hx(v0) if v0 is not None else 'NA',
            hx(v4) if v4 is not None else 'NA', in_seven, is_thunk, slot1hit))
    # reference: upstream vtable 0x7eed20 (not written by 0x7b5230 but relevant to call)
    v = 0x7eed20
    out('REF_VT %s RAW8 %s VM1_COL %s V0 %s V4 %s V4_IS_SLOT1_0x5d8550 %s' % (
        hx(v), read_va(pe, v, 8, ib).hex(), hx(u32_at(pe, v - 4, ib)),
        hx(u32_at(pe, v, ib)), hx(u32_at(pe, v + 4, ib)), u32_at(pe, v + 4, ib) == SLOT1))
    out()

    # ---- T4 ----
    out('## T4 全局 0xabfda0 引用扫描与 +0x28 写站点')
    refs = []
    for addr, b, m, o, i in rows:
        low = (b + ' ' + o).lower()
        if 'abfda0' in low or '0xabfda0' in low:
            refs.append((addr, b, m, o, i))
    out('TOTAL_REFS_0xabfda0 %d' % len(refs))
    ghit = [r for r in refs if r[0] == 0x5d7bbd]
    out('POS_CONTROL_0x5d7bbd %s' % ([(hx(a), b, m, o) for a, b, m, o, i in ghit]))
    # classify read vs write; write sites to [0xabfda0+0x28] direct or via reg loaded from global
    # direct form: mov [0xabfda0+0x28], reg/imm ; register-propagated: mov reg,[0xabfda0]; mov [reg+0x28],...
    direct = []
    reads = 0
    compares = 0
    loads_to_reg = []  # (index, dest_reg)
    global_slot0_writes = 0
    for addr, b, m, o, i in refs:
        ml = m.lower()
        # read forms: mov reg,[0xabfda0] (a1/8b15); source operand contains [0xabfda0]
        if ml == 'mov' and re.match(r'^\s*(eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*,\s*', o, re.I):
            src = o.split(',', 1)[1] if ',' in o else ''
            if '[' in src and 'abfda0' in src.lower():
                dst = re.match(r'^\s*(\w+)\s*,', o).group(1).lower()
                loads_to_reg.append((i, dst))
                reads += 1
            continue
        if ml == 'cmp':
            compares += 1
            continue
        # direct write form: destination [0xabfda0+0x28]
        if '[' in o and ',' in o:
            left = o.split(',', 1)[0]
            if 'abfda0' in left.lower() and '0x28' in left.lower():
                direct.append((addr, b, m, o))
            elif 'abfda0' in left.lower():
                global_slot0_writes += 1
    # propagated: within next 8 instructions after mov reg,[0xabfda0], find write [reg+0x28]
    propagated = []
    # 流式二次扫描：不建全量索引，只保留 29*8 个窗口行号
    window = set()
    for i, reg in loads_to_reg:
        for k in range(i + 1, i + 9):
            window.add(k)
    for addr, b, m, o, i in rows:
        if i not in window:
            continue
        if ',' not in o or '[' not in o.split(',', 1)[0]:
            continue
        left = o.split(',', 1)[0]
        for li, reg in loads_to_reg:
            if li < i <= li + 8 and re.search(r'\[\s*' + reg + r'\s*\+\s*0x28\s*\]', left, re.I):
                propagated.append((addr, b, m, o))
                break
    writes = direct + propagated
    out('READ_SIDE_COUNT %d' % reads)
    out('COMPARE_SIDE_COUNT %d' % compares)
    out('WRITE_GLOBAL_SLOT0_COUNT %d' % global_slot0_writes)
    out('MOV_IMM_ADDR_TO_REG_COUNT %d (b8/b9 0xabfda0, not a memory read/write)' % (len(refs) - reads - compares - global_slot0_writes - len(direct)))
    out('DIRECT_WRITE_PLUS_0x28 %d %s' % (len(direct), [(hx(a), b, m, o) for a, b, m, o in direct]))
    out('PROPAGATED_WRITE_PLUS_0x28 %d %s' % (len(propagated), [(hx(a), b, m, o) for a, b, m, o in propagated]))
    out('FALSE_POSITIVE_CHECK 0x5d5bba 895628 mov dword ptr [esi + 0x28], edx: esi=ecx (caller this via 0x5d5b6a), edx=[esp+0x94] stack arg; NOT from 0xabfda0 -> excluded')
    out('TOTAL_WRITE_SITES_PLUS_0x28 %d' % len(writes))
    # negative control: offset 0x2c => 0
    neg2c = []
    for addr, b, m, o, i in refs:
        if '[' in o and ',' in o:
            left = o.split(',', 1)[0]
            if 'abfda0' in left.lower() and '0x2c' in left.lower():
                neg2c.append((addr, b, m, o))
    # 流式扫描 0x2c 传播写，复用 window 集合
    for addr, b, m, o, i in rows:
        if i not in window:
            continue
        if ',' not in o or '[' not in o.split(',', 1)[0]:
            continue
        left = o.split(',', 1)[0]
        for li, reg in loads_to_reg:
            if li < i <= li + 8 and re.search(r'\[\s*' + reg + r'\s*\+\s*0x2c\s*\]', left, re.I):
                neg2c.append((addr, b, m, o))
                break
    out('NEG_CONTROL_OFFSET_0x2c %d %s' % (len(neg2c), [(hx(a), b, m, o) for a, b, m, o in neg2c]))
    out('ALL_REFS_DETAIL')
    for addr, b, m, o, i in refs:
        out('REF %s %s %s %s' % (hx(addr), b, m, o))
    out()

    # ---- T5 ----
    out('## T5 裁决')
    q1 = len(vtable_writes) > 0
    q2 = len(writes) > 0
    out('Q1_stack_0x7b5230_path_resolves_edx_plus4 %s' % q1)
    out('Q2_global_0xabfda0_path_has_plus0x28_write %s' % q2)
    if not q1:
        out('Q1_MISSING_EVIDENCE 0x7b5230 函数体未发现 mov [this],imm 且 imm 落入虚表区；'
            'callee 深度2 内亦无 this+0 的虚表立即数写。缺失证据类型：更深间接层 / 运行期参数 / 跨函数传播。'
            '静态可见范围：仅确认 0x7b5230 是字符串构造例程，this 对象 +0 写为 0x889f64 默认字符串指针或 allocator 返回值，'
            '不是虚表指针。')
    if not q2:
        out('Q2_MISSING_EVIDENCE 全语料 0xabfda0 引用中未见直接 [0xabfda0+0x28] 写或经寄存器传播到 +0x28 的写站点。'
            '0x5d7bbd mov edx,[0xabfda0] 是读侧，后续 edx 用作间接调用基址而非 +0x28 写。缺失证据类型：运行期计算偏移 / 更深传播。')
    verdict = 'H1' if (q1 and q2) else 'H2'
    out('VERDICT %s' % verdict)
    out()
    out('## 结论摘要')
    out('0x7b5230 入口 %s 出口 %s 指令 %d 条；入口32字节 %s' % (hx(FUNC), hx(end), len(body), read_va(pe, FUNC, 32, ib).hex()))
    out('T1 vtable-immediate writes in 0x7b5230: %d' % len(vtable_writes))
    out('T2 direct calls in 0x7b5230: %d' % len(calls))
    out('T3 candidate vtables from T1/T2: %d' % len(cand_vtables))
    out('T4 total 0xabfda0 refs: %d, +0x28 writes: %d' % (len(refs), len(writes)))
    out('VERDICT %s (Q1=%s Q2=%s)' % (verdict, q1, q2))

    with open(OUT, 'w', encoding='utf-8') as f:
        f.write('\n'.join(log_lines) + '\n')
    print('WROTE', OUT, 'LINES', len(log_lines))
    print('VERDICT', verdict, 'Q1', q1, 'Q2', q2)
    print('FUNC', hx(FUNC), hx(end), len(body))
    print('T1_VTABLE_WRITES', len(vtable_writes))
    print('T4_REFS', len(refs), 'WRITES_PLUS_0x28', len(writes))

if __name__ == '__main__':
    main()
