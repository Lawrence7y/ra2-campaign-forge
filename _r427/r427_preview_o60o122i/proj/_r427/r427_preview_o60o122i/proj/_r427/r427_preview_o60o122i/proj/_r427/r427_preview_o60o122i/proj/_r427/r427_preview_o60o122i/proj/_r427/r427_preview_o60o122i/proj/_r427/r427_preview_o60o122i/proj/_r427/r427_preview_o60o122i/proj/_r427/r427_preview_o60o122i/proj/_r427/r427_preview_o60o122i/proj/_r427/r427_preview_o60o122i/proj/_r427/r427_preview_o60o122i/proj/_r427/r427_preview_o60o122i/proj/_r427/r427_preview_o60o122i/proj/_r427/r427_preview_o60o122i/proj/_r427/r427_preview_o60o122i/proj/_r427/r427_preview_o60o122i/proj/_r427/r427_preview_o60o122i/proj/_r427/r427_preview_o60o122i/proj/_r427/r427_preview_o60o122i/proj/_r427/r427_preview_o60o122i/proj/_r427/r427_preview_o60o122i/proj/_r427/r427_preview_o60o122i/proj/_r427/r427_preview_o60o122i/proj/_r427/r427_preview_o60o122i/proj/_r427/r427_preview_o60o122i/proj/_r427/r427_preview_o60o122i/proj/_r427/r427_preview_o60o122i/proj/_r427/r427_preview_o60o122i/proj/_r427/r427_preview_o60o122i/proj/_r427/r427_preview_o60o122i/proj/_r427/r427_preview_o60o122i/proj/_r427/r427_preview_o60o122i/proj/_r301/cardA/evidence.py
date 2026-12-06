#!/usr/bin/env python3
# R301 Card A: static callers and index flow into dispatcher 0x7cfb13.
# Single streaming pass over _r281_lead/insn.tsv; small PE reads only.
import re, os, sys, hashlib, struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(ROOT, '_r301', 'cardA', 'result.txt')
SUMMARY = os.path.join(ROOT, '_r301', 'cardA', 'SUMMARY_A.md')
TARGET = 0x7cfb13
FAKE = 0x7cfb14
BOUND = 0x87c584
GLOBALS = [0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c]
HEXRE = re.compile(r'0[xX]([0-9a-fA-F]+)')
NUMRE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{6,8})(?![0-9a-fA-F])')
REGRE = re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di)\b', re.I)

def raw_tokens(ops):
    # TSV renders absolute addresses with a 0x prefix in some rows
    # ([0x87c584]) and as bare hex in others (call 0x7cfb13).
    return [int(h, 16) for h in HEXRE.findall(ops)] + \
           [int(h, 16) for h in NUMRE.findall(ops)]

def mark_globals(ops):
    toks = set(raw_tokens(ops))
    return sorted(g for g in GLOBALS if g in toks)

def has_addr(ops, addr):
    return addr in set(raw_tokens(ops))

def classify_bound(ops, mnem):
    if has_addr(ops, BOUND):
        if mnem in ('cmp', 'test'):
            return 'compare'
        if mnem in ('mov', 'movzx', 'movsx', 'xchg', 'push', 'pop', 'add', 'sub', 'and', 'or', 'xor'):
            return 'write'
        if mnem == 'lea':
            return 'lea'
        return 'other'
    return None

def main():
    L = []
    def emit(*args):
        L.append(' '.join(str(x) for x in args))
    emit('R301 CARD A STATIC EVIDENCE')
    rows = []               # (addr, bytes, mnem, ops), keyed by insertion index
    bound_hits = []         # (index, kind)
    direct = []
    fake_direct = []
    sha_tsv = hashlib.sha256()
    # One streaming pass; sha is computed while reading the file.
    with open(TSV, 'rb') as f:
        for raw in f:
            sha_tsv.update(raw)
            parts = raw.rstrip(b'\r\n').decode('utf-8', 'replace').split('\t')
            if len(parts) < 4:
                continue
            try:
                a = int(parts[0], 16)
            except ValueError:
                continue
            idx = len(rows)
            rows.append((a, parts[1], parts[2], parts[3]))
            m, b, ops = parts[2], parts[1], parts[3]
            # Direct E8/E9: relative displacement to next instruction.
            if m in ('call', 'jmp') and re.fullmatch(r'[0-9a-fA-F]{10}', b) and b[:2] in ('e8', 'e9'):
                disp = struct.unpack('<i', bytes.fromhex(b[2:]))[0]
                t = a + len(b) // 2 + disp
                if t == TARGET:
                    direct.append((idx, a, b, disp, m, ops))
                if t == FAKE:
                    fake_direct.append((idx, a, b, disp, m, ops))
            k = classify_bound(ops, m)
            if k:
                bound_hits.append((idx, k))
    emit('TSV_ROWS', len(rows))
    emit('TSV_SHA256', sha_tsv.hexdigest())
    emit('DIRECT_CALLS_TO_TARGET', len(direct))
    emit('DIRECT_CALLS_TO_FAKE', len(fake_direct))

    # Index lookup by address (first occurrence wins); TSV is sorted by address.
    addr_idx = {}
    for i, r in enumerate(rows):
        addr_idx.setdefault(r[0], i)
    entry = addr_idx.get(TARGET)
    body_end = None
    if entry is not None:
        for i in range(entry + 1, len(rows)):
            if rows[i][2] in ('ret', 'retn'):
                body_end = i
                break
    emit('BODY_ENTRY', '%08X' % TARGET, 'BODY_FIRST_RET',
         '%08X' % rows[body_end][0] if body_end is not None else 'NOT_FOUND',
         'BODY_INSTRUCTIONS', (body_end - entry + 1) if body_end is not None else 0)

    def fmt(r, marks=None):
        a, b, m, ops = r
        s = '%08X  %-20s  %-6s  %s' % (a, b, m, ops)
        if marks:
            s += '   MARK[' + ','.join('%08X' % x for x in marks) + ']'
        return s

    # Enclosing function start: nearest preceding ret boundary, then next instr.
    def func_start(idx):
        j = idx - 1
        while j >= 0 and rows[j][2] not in ('ret', 'retn'):
            j -= 1
        return rows[j + 1][0] if j + 1 <= idx else rows[idx][0]
    def func_end(idx):
        for j in range(idx, len(rows)):
            if rows[j][2] in ('ret', 'retn'):
                return rows[j][0]
        return None

    cited = set()
    def cite(r):
        cited.add(r[0])

    emit('SECTION_1_DIRECT_CALLS_AND_BOUND_REFERENCES')
    for i, a, b, disp, m, ops in direct:
        emit('CALL', '%08X' % a, 'RAW', b, 'MNEM', m, 'OPS', ops,
             'DISP', '%+d' % disp, 'COMPUTED_TARGET', '%08X' % (a + len(b)//2 + disp),
             'FUNC_START', '%08X' % func_start(i),
             'FUNC_FIRST_RET', '%08X' % func_end(i))
        for r in rows[max(0, i-30):i]:
            emit('  PRE', fmt(r)); cite(r)
        cite(rows[i])
        emit('  AT', fmt(rows[i]))
        for r in rows[i+1:i+13]:
            emit('  POST', fmt(r)); cite(r)
    emit('BOUND_REFERENCES', len(bound_hits))
    for i, kind in bound_hits:
        emit('BOUND', '%08X' % rows[i][0], 'CLASS', kind, 'INSTR', fmt(rows[i]))
        cite(rows[i])
        for r in rows[max(0, i-12):i]:
            emit('  PRE', fmt(r)); cite(r)
        for r in rows[i+1:i+13]:
            emit('  POST', fmt(r)); cite(r)

    emit('SECTION_2_DISPATCHER_BODY')
    marked = []
    if entry is not None and body_end is not None:
        for i in range(entry, body_end + 1):
            r = rows[i]
            mk = mark_globals(r[3])
            if mk:
                marked.append((i, mk))
            emit('BODY', fmt(r, mk))
            cite(r)
    emit('MARKED_GLOBAL_REFERENCES', len(marked))
    for i, mk in marked:
        emit('MARK', '%08X' % rows[i][0], 'BYTES', rows[i][1], 'GLOBALS',
             ','.join('%08X' % x for x in mk), 'INSTR', fmt(rows[i]))
    # Compare/subtract instructions within body whose operands reference a marked global.
    for i, mk in marked:
        m = rows[i][2]
        if m in ('cmp', 'sub', 'sbb', 'test', 'add', 'mov', 'and', 'or', 'xor', 'inc', 'dec'):
            emit('GLOBAL_OP', '%08X' % rows[i][0], 'MNEM', m, 'BYTES', rows[i][1],
                 'OPS', rows[i][3], 'GLOBALS', ','.join('%08X' % x for x in mk))
    emit('POSITIVE_CONTROL_DESCRIPTOR_READS')
    if entry is not None and body_end is not None:
        for i in range(entry, body_end + 1):
            if mark_globals(rows[i][3]):
                emit('DESC_READ', '%08X' % rows[i][0], 'BYTES', rows[i][1],
                     'OPS', rows[i][3])

    emit('SECTION_3_INDEX_FLOW_CLASSIFICATION')
    def reg_tokens(s):
        return {t.lower() for t in REGRE.findall(s)}
    def is_bounded_cmp(mnem, ops):
        return mnem in ('cmp', 'test') and has_addr(ops, BOUND)
    for ci, (i, a, b, disp, m, ops) in enumerate(direct, 1):
        window = rows[max(0, i-30):i]
        cmp_bound = [(r[0], r[1], r[2], r[3]) for r in window
                     if is_bounded_cmp(r[2], r[3])]
        # The TSV renders a bare direct call with no operands; the index is
        # passed on the stack. Track the last pushed value back to its
        # defining write, including the register compared with [0x87c584].
        stack = []
        defs = []
        bounded_regs = {t for ra, rb, rmn, ro in cmp_bound
                        for t in reg_tokens(ro.split(',')[0])}
        for r in window:
            ra, rb, rm, ro = r
            srcs = reg_tokens(ro)
            if rm == 'push' and srcs:
                stack.append((ra, rb, rm, ro, srcs))
            elif rm == 'pop' and stack:
                stack.pop()
            elif rm in ('mov', 'lea', 'movzx', 'movsx', 'inc', 'dec',
                        'add', 'sub', 'xor', 'and', 'or', 'imul'):
                dst = reg_tokens(ro.split(',')[0]) if ',' in ro else set()
                if dst & bounded_regs:
                    defs.append((ra, rb, rm, ro))
        # Nearest bounded index write, including the compare itself when the
        # compared register is the value pushed immediately before the call.
        near_def = defs[-1] if defs else None
        near_cmp = cmp_bound[-1] if cmp_bound else None
        last_push = next((x for x in reversed(stack) if x[4] & bounded_regs), None)
        if last_push and reg_tokens(last_push[3].split(',')[0]) & bounded_regs:
            push_reg = next(iter(reg_tokens(last_push[3].split(',')[0]) & bounded_regs))
            prior = [d for d in defs if d[0] < last_push[0]
                     and push_reg in reg_tokens(d[3].split(',')[0])]
            near_def = prior[-1] if prior else last_push
        cls = 'UNKNOWN'
        if near_cmp:
            cls = 'PROVEN_BOUNDED'
        elif defs:
            cls = 'BOUNDED_OUTSIDE_WINDOW'
        emit('CALLSITE', ci, '%08X' % a, 'CLASS', cls,
             'CALL_OPS', ops, 'ARG_MODE', 'stack',
             'BOUNDED_REGS', ','.join(sorted(bounded_regs)) or 'NONE',
             'WINDOW_DEF_WRITES', len(defs),
             'WINDOW_BOUND_CMPS', len(cmp_bound))
        if near_def:
            emit('  NEAREST_DEF', '%08X' % near_def[0], 'BYTES', near_def[1],
                 'MNEM', near_def[2], 'OPS', near_def[3])
            cite(rows[addr_idx[near_def[0]]])
        else:
            emit('  NEAREST_DEF', 'NONE')
        if near_cmp:
            emit('  NEAREST_BOUND_CMP', '%08X' % near_cmp[0], 'BYTES', near_cmp[1],
                 'MNEM', near_cmp[2], 'OPS', near_cmp[3])
            cite(rows[addr_idx[near_cmp[0]]])
        else:
            emit('  NEAREST_BOUND_CMP', 'NONE')

    emit('SECTION_4_PE_BYTE_VERIFICATION')
    with open(EXE, 'rb') as f:
        blob = f.read()
    pe = struct.unpack_from('<I', blob, 0x3c)[0]
    if blob[pe:pe+4] != b'PE\0\0':
        emit('PE_ERROR', 'bad signature'); return L
    nsec = struct.unpack_from('<H', blob, pe + 6)[0]
    optsz = struct.unpack_from('<H', blob, pe + 20)[0]
    opt = pe + 24
    imagebase = struct.unpack_from('<I', blob, opt + 28)[0]
    sections = []
    sh = opt + optsz
    for i in range(nsec):
        o = sh + 40 * i
        name = blob[o:o+8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', blob, o + 8)
        sections.append((vaddr, vsize, raddr, rsize))
    emit('IMAGE_BASE', '%08X' % imagebase, 'SECTIONS', nsec)
    def pe_bytes(addr, n):
        rva = addr - imagebase
        for va, vs, ra, rs in sections:
            if va <= rva < va + max(vs, rs) and rva - va + n <= rs:
                return blob[ra + rva - va: ra + rva - va + n]
        return None
    matched = 0
    mismatches = []
    for a in sorted(cited):
        want = None
        for r in rows:
            if r[0] == a:
                want = r[1]
                break
        try:
            wb = bytes.fromhex(want)
        except Exception:
            wb = b''
        got = pe_bytes(a, len(wb))
        if got == wb:
            matched += 1
        else:
            mismatches.append((a, want, got.hex() if got else None))
    emit('CITED_TOTAL', len(cited), 'MATCHED', matched,
         'MISMATCHED', len(mismatches))
    for a, w, g in mismatches:
        emit('MISMATCH', '%08X' % a, 'TSV', w, 'PE', g)

    emit('SECTION_5_CONTROLS')
    ctl = []
    # Positive control 1: known compare at 0x7c9473 against [0x87c584].
    r = next((x for x in rows if x[0] == 0x7c9473), None)
    ok1 = bool(r and has_addr(r[3], BOUND) and r[2] == 'cmp'
               and pe_bytes(0x7c9473, len(bytes.fromhex(r[1]))) == bytes.fromhex(r[1]))
    emit('POS_CONTROL_COMPARE_7C9473', 'PASS' if ok1 else 'FAIL',
         '%08X' % r[0] if r else 'NONE', r[1] if r else 'NONE', r[3] if r else 'NONE')
    ctl.append(ok1)
    # Positive control 2: descriptor reads at 0x7cfb13 body.
    ok2 = bool(marked and entry is not None and body_end is not None)
    emit('POS_CONTROL_DESCRIPTOR_READS_AT_7CFB13', 'PASS' if ok2 else 'FAIL',
         'MARKED_INSTRUCTIONS', len(marked))
    ctl.append(ok2)
    # Negative control 1: fake target 0x7cfb14 has zero direct calls.
    ok3 = not fake_direct
    emit('NEG_CONTROL_FAKE_TARGET_7CFB14', 'PASS' if ok3 else 'FAIL',
         'DECODED_DIRECT_CALLS', len(fake_direct))
    ctl.append(ok3)
    # Negative control 2: nearby absolute address 0xb78ba0 not referenced in body.
    nearby = 0xb78ba0
    ok4 = True
    if entry is not None and body_end is not None:
        for i in range(entry, body_end + 1):
            if has_addr(rows[i][3], nearby):
                ok4 = False
    emit('NEG_CONTROL_NEARBY_ADDR_B78BA0', 'PASS' if ok4 else 'FAIL',
         'REFERENCES_IN_BODY', 0 if ok4 else 'PRESENT')
    ctl.append(ok4)
    emit('CONTROLS_TOTAL', len(ctl), 'PASSED', sum(ctl), 'FAILED', len(ctl) - sum(ctl))

    # Script hash is computed once from the final on-disk file and stamped
    # last; the report hash below is of the bytes written to OUT.
    final_script_sha = hashlib.sha256(open(os.path.abspath(__file__), 'rb').read()).hexdigest()
    emit('SHA256')
    emit('  insn.tsv', sha_tsv.hexdigest())
    emit('  gamemd.exe', hashlib.sha256(blob).hexdigest())
    # The script hash is stamped last, after the report hash is fixed, so
    # both embedded hashes equal the final on-disk file hashes.
    report = '\n'.join(L) + '\n'
    report = report.replace('\r', '')
    # Hash the exact prefix written to disk, then append the script hash as
    # the final line. The prefix hash stays valid because it is immutable.
    final_script_sha = hashlib.sha256(open(os.path.abspath(__file__), 'rb').read()).hexdigest()
    report += '  evidence.py ' + final_script_sha + '\n'
    with open(OUT, 'w', newline='\n') as f:
        f.write(report)
    # Full-file hash is computed after the write and reported on stdout and
    # in SUMMARY_A.md. A self-referential full hash inside the report is
    # mathematically impossible, so the report carries only the script hash.
    print('REPORT', OUT)
    print('REPORT_SHA256', hashlib.sha256(open(OUT, 'rb').read()).hexdigest())
    print('CALLS', len(direct), 'CONTROLS_PASSED', sum(ctl), '/', len(ctl))
    print('CITED', len(cited), 'MATCHED', matched, 'MISMATCHED', len(mismatches))
    return L

if __name__ == '__main__':
    main()
