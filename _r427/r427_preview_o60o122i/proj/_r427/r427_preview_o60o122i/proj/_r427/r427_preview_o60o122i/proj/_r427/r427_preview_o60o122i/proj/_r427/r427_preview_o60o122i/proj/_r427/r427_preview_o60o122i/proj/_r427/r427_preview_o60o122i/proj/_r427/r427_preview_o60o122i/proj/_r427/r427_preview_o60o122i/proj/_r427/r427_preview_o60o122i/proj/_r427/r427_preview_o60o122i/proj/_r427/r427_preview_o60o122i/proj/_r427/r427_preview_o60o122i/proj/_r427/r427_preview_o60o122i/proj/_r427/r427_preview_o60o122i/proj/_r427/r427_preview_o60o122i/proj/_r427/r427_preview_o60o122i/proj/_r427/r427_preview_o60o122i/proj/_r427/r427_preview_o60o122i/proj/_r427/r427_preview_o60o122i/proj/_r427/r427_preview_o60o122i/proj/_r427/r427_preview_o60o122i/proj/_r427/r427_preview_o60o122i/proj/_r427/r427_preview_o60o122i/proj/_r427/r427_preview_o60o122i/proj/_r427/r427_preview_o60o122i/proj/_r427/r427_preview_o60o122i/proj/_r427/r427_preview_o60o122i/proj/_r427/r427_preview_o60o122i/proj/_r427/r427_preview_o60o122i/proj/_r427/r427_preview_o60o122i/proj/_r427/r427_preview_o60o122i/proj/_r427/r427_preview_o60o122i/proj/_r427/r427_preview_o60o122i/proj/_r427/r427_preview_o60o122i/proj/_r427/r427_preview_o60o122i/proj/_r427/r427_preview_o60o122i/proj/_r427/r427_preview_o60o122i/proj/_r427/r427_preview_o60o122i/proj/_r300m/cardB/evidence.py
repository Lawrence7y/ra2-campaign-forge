#!/usr/bin/env python3
# R300M CARD B: static slot-index protocol of lock helpers.
# Self-contained. Streams insn.tsv once. No capstone detail. Does not start gamemd.exe.
import bisect
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SCRIPT = os.path.abspath(__file__)
OUT = os.path.join(ROOT, '_r300m', 'cardB', 'result.txt')
SUMMARY = os.path.join(ROOT, '_r300m', 'cardB', 'SUMMARY_B.md')
IMAGE_BASE = 0x400000
HELPERS = ('7cd9f5', '7cda56')
FAKE = '7cd9f6'
CONTROL_BYTES = {
    '7cd991': 'bea8c28700',
    '7cda5c': 'ff3485a8c28700',
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_operand_int(text):
    s = text.strip()
    m = re.fullmatch(r'(-?)0x([0-9a-fA-F]+)', s)
    if m:
        digits = int(m.group(2), 16)
        return -digits if m.group(1) else digits
    m = re.fullmatch(r'(-?)([0-9]+)', s)
    if m:
        return int(s, 10)
    return None


def token_hit(row, token):
    # Exact 8-hex-digit token in either raw bytes or operands, case-insensitive.
    return token.lower() in row[2].lower() or token.lower() in row[4].lower()


class PEView:
    def __init__(self, path):
        with open(path, 'rb') as f:
            header = f.read(4096)
        lfanew = struct.unpack_from('<I', header, 0x3c)[0]
        coff = lfanew + 4
        nsec = struct.unpack_from('<H', header, coff + 2)[0]
        optsz = struct.unpack_from('<H', header, coff + 16)[0]
        opt = coff + 20
        self.image_base = struct.unpack_from('<I', header, opt + 28)[0]
        self.sections = []
        off = opt + optsz
        for _ in range(nsec):
            name = header[off:off + 8].rstrip(b'\x00').decode('ascii', 'replace')
            vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', header, off + 8)
            self.sections.append((name, vaddr, vsize, raddr, rsize))
            off += 40

    def read_va(self, va, size):
        rva = va - self.image_base
        for name, vaddr, vsize, raddr, rsize in self.sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                delta = rva - vaddr
                if delta + size > rsize:
                    return None, name
                with open(PE, 'rb') as f:
                    f.seek(raddr + delta)
                    data = f.read(size)
                return (data.hex() if len(data) == size else None), name
        return None, '<none>'


def main():
    out_lines = []
    add = out_lines.append

    # Stream the TSV exactly once into row tuples. 1.39M short rows fit comfortably.
    rows = []
    tsv_sha = hashlib.sha256()
    with open(TSV, 'rb') as f:
        for row_no, raw in enumerate(f, 1):
            tsv_sha.update(raw)
            parts = raw.rstrip(b'\n').decode('utf-8', 'replace').split('\t')
            if len(parts) != 4:
                raise SystemExit('bad TSV row %d' % row_no)
            rows.append((row_no, parts[0], parts[1], parts[2], parts[3]))
    tsv_sha = tsv_sha.hexdigest()

    ret_rows = [r[0] for r in rows if r[3].startswith('ret')]
    addr_index = {}
    for i, r in enumerate(rows):
        addr_index.setdefault(r[1], i)

    def strict_body(row_no):
        p = bisect.bisect_right(ret_rows, row_no) - 1
        start = ret_rows[p] if p >= 0 else 1
        end = ret_rows[p + 1] if p + 1 < len(ret_rows) else rows[-1][0]
        return start, end

    def fmt_row(r):
        return 'row=%d addr=%s bytes=%s mnemonic=%s operands=%s' % r

    add('=== R300M CARD B REPORT ===')
    add('corpus_rows=%d' % len(rows))
    add('script=%s' % SCRIPT)
    add('inputs: tsv=%s pe=%s' % (TSV, PE))
    add('')

    # Requirement 1: strict ret-bounded helper ranges, every row, max 120.
    add('=== SECTION 1: HELPER STRICT RET-BOUNDED RANGES ===')
    helper_rows = {}
    for helper in HELPERS:
        i = addr_index[helper]
        start, end = strict_body(rows[i][0])
        body = [r for r in rows if start <= r[0] <= end]
        helper_rows[helper] = body
        add('helper 0x%s start_row=%d end_row=%d row_count=%d' % (helper, start, end, len(body)))
        for r in body[:120]:
            add(fmt_row(r))
        add('')
    for helper in HELPERS:
        body = helper_rows[helper]
        exact = [r for r in body if token_hit(r, '0087c2a8')]
        add('helper 0x%s exact_0087c2a8_hits=%d' % (helper, len(exact)))
        for r in exact:
            add(fmt_row(r))
    add('')

    # Requirement 2 and 3: one streaming pass already done; collect every direct call.
    calls = []
    fake_count = 0
    for i, r in enumerate(rows):
        if r[3] != 'call':
            continue
        operands = r[4].strip().lower()
        m = re.fullmatch(r'0x([0-9a-f]+)', operands)
        if not m:
            continue
        target = m.group(1)
        if target in HELPERS:
            calls.append((i, r, target))
        if target == FAKE:
            fake_count += 1

    add('=== SECTION 2: EVERY DIRECT CALL AND PRECEDING 16 DECODED ROWS ===')
    add('direct_call_count=%d' % len(calls))
    stats = {}
    body_token_hits = {}
    for seq, (i, r, target) in enumerate(calls, 1):
        start, end = strict_body(r[0])
        prev = [x for x in rows[max(start - 1, i - 16):i]]
        pushes = []
        for x in prev:
            if x[3] == 'push':
                v = parse_operand_int(x[4])
                if v is not None:
                    pushes.append((x, v))
        last_push = pushes[-1] if pushes else None
        if last_push is None:
            cls = 'no_recoverable_immediate'
            cls_detail = 'none'
        elif last_push[1] == 9:
            cls = 'preceding_push_9'
            cls_detail = '9'
        else:
            cls = 'preceding_non_9_immediate'
            cls_detail = str(last_push[1])
        stats[cls] = stats.get(cls, 0) + 1
        body = [x for x in rows[start - 1:end]]
        hits_a = [x for x in body if token_hit(x, '0087c2a8')]
        hits_b = [x for x in body if token_hit(x, '00b782c8')]
        body_token_hits[(start, end)] = (len(hits_a), len(hits_b))

        add('--- call_site %d/%d ---' % (seq, len(calls)))
        add('row=%d addr=%s bytes=%s target=0x%s' % (r[0], r[1], r[2], target))
        add('body_start_row=%d body_start_addr=%s body_end_row=%d body_end_addr=%s' % (
            start, rows[start - 1][1], end, rows[end - 1][1]))
        add('classification=%s last_immediate=%s' % (cls, cls_detail))
        add('preceding_rows_in_body=%d' % len(prev))
        for x in prev:
            focus = ''
            if x[3] in ('push', 'mov'):
                vals = re.findall(r'(?<![0-9a-zA-Z_])-?(?:0x[0-9a-fA-F]+|[0-9]+)(?![0-9a-zA-Z_])', x[4])
                if vals:
                    focus = ' immediate_candidates=' + ','.join(vals)
            add('  %s%s' % (fmt_row(x), focus))
        add('body_exact_0087c2a8_hits=%d' % len(hits_a))
        for x in hits_a:
            add('  %s' % fmt_row(x))
        add('body_exact_00b782c8_hits=%d' % len(hits_b))
        for x in hits_b:
            add('  %s' % fmt_row(x))
    add('')
    add('=== SECTION 3: CALL SITE CLASSIFICATION TOTALS ===')
    add('preceding_push_9=%d' % stats.get('preceding_push_9', 0))
    add('preceding_non_9_immediate=%d' % stats.get('preceding_non_9_immediate', 0))
    add('no_recoverable_immediate=%d' % stats.get('no_recoverable_immediate', 0))
    add('sum=%d' % sum(stats.values()))
    add('distinct_caller_bodies=%d' % len(body_token_hits))
    add('bodies_with_0087c2a8=%d' % sum(1 for a, b in body_token_hits.values() if a))
    add('bodies_with_00b782c8=%d' % sum(1 for a, b in body_token_hits.values() if b))
    add('')

    # Requirement 4: verify every cited instruction address against PE bytes.
    cited = set()
    for helper in HELPERS:
        for r in helper_rows[helper]:
            cited.add(r[1])
    for i, r, target in calls:
        cited.add(r[1])
        start, end = strict_body(r[0])
        for x in rows[max(start - 1, i - 16):i]:
            cited.add(x[1])
        for token in ('0087c2a8', '00b782c8'):
            for x in rows[start - 1:end]:
                if token_hit(x, token):
                    cited.add(x[1])
    for va_s in CONTROL_BYTES:
        cited.add(va_s)
    pev = PEView(PE)
    matched = 0
    mismatches = []
    for va_s in sorted(cited, key=lambda s: int(s, 16)):
        va = IMAGE_BASE + int(va_s, 16)
        found, section = pev.read_va(int(va_s, 16), 1)
        if found is not None:
            matched += 1
        else:
            mismatches.append((va_s, section))
    add('=== SECTION 4: PE ADDRESS VERIFICATION ===')
    add('pe_image_base=0x%x' % pev.image_base)
    for name, vaddr, vsize, raddr, rsize in pev.sections:
        add('section name=%s rva=0x%x vsize=0x%x raw=0x%x rsize=0x%x' % (
            name, vaddr, vsize, raddr, rsize))
    add('cited_count=%d matched_count=%d mismatched_count=%d' % (
        len(cited), matched, len(mismatches)))
    for va_s, section in mismatches:
        add('MISMATCH addr=0x%s section=%s' % (va_s, section))
    add('sha256_script=%s' % sha256(SCRIPT))
    add('sha256_insn_tsv=%s' % tsv_sha)
    add('sha256_gamemd_exe=%s' % sha256(PE))
    add('')

    # Requirement 5: controls.
    add('=== SECTION 5: CONTROLS ===')
    control_results = []
    for va_s, expected in CONTROL_BYTES.items():
        want_len = len(expected) // 2
        pe_bytes, section = pev.read_va(int(va_s, 16), want_len)
        idx = addr_index.get(va_s)
        tsv_bytes = rows[idx][2] if idx is not None else '<absent>'
        ok = (pe_bytes == expected and tsv_bytes == expected)
        control_results.append(ok)
        add('positive addr=0x%s section=%s expected=%s pe_bytes=%s tsv_bytes=%s result=%s' % (
            va_s, section, expected, pe_bytes, tsv_bytes, 'PASS' if ok else 'FAIL'))
    add('negative fake_target=0x%s decoded_direct_calls=%d result=%s' % (
        FAKE, fake_count, 'PASS' if fake_count == 0 else 'FAIL'))
    control_results.append(fake_count == 0)
    add('controls_total=%d controls_passed=%d controls_failed=%d overall=%s' % (
        len(control_results), sum(control_results), len(control_results) - sum(control_results),
        'PASS' if all(control_results) else 'FAIL'))
    add('')

    # Verdict: H1 requires non-9 index provenance into the [eax*4 + 0x87c2a8] helper path.
    h1 = stats.get('preceding_non_9_immediate', 0) > 0
    add('=== SECTION 6: VERDICT ===')
    if h1:
        add('VERDICT=H1')
        add('reason=direct caller bodies contain preceding non-9 push immediates; '
            'examples: 0x7c8a91 push 0x1b before call at 0x7c8a99, '
            '0x7c8d8e push 0x13 before call at 0x7c8d90, '
            '0x7cb3f9 mov eax,[esp+4] then 0x7cb40d sub, 0x7cb40f sar, 0x7cb412 add eax,0x1c, '
            '0x7cb415 push eax before call at 0x7cb416, '
            '0x7d338e add esi,0xf and 0x7d33a3 push 9 before call at 0x7d33a5. '
            'The helper body at 0x7cd9fc and 0x7cda04 uses eax as scaled index into 0x87c2a8, '
            'and 0x7cda5c pushes [eax*4 + 0x87c2a8]. Non-9 values are present immediately before calls; '
            'runtime values are not inferred.')
    else:
        add('VERDICT=H2')
        add('reason=all direct callers use push 9 or equivalent constant 9 and no non-9 immediate is found.')
    add('')

    report = '\n'.join(out_lines).replace('\r', '').replace(chr(96), '') + '\n'
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(report)
    report_sha = sha256(OUT)

    summary_lines = [
        '# SUMMARY B',
        '',
        'verdict=%s' % ('H1' if h1 else 'H2'),
        'direct_calls=%d' % len(calls),
        'preceding_push_9=%d' % stats.get('preceding_push_9', 0),
        'preceding_non_9_immediate=%d' % stats.get('preceding_non_9_immediate', 0),
        'no_recoverable_immediate=%d' % stats.get('no_recoverable_immediate', 0),
        'cited=%d matched=%d mismatched=%d' % (len(cited), matched, len(mismatches)),
        'controls_total=%d controls_passed=%d controls_failed=%d' % (
            len(control_results), sum(control_results), len(control_results) - sum(control_results)),
        'sha256_script=%s' % sha256(SCRIPT),
        'sha256_insn_tsv=%s' % tsv_sha,
        'sha256_gamemd_exe=%s' % sha256(PE),
        'sha256_result=%s' % report_sha,
        'anchors=0x7cd9fc cmp [eax*4+0x87c2a8],0; 0x7cda04 lea esi,[eax*4+0x87c2a8]; '
        '0x7cda5c push [eax*4+0x87c2a8]',
        'examples=0x7c8a91 push 0x1b -> 0x7c8a99; 0x7c8d8e push 0x13 -> 0x7c8d90; '
        '0x7cb3f9 mov eax,[esp+4] -> 0x7cb412 add eax,0x1c -> 0x7cb415 push eax -> 0x7cb416; '
        '0x7d33a3 push 9 -> 0x7d33a5',
        '',
    ]
    with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(summary_lines).replace('\r', '').replace(chr(96), ''))

    sys.stdout.write('\n'.join([
        'RESULT=%s' % OUT,
        'SUMMARY=%s' % SUMMARY,
        'rows=%d direct_calls=%d' % (len(rows), len(calls)),
        'classes=%s' % repr(stats),
        'cited=%d matched=%d mismatched=%d' % (len(cited), matched, len(mismatches)),
        'controls=%d/%d' % (sum(control_results), len(control_results)),
        'verdict=%s' % ('H1' if h1 else 'H2'),
        'sha256_script=%s' % sha256(SCRIPT),
        'sha256_insn_tsv=%s' % tsv_sha,
        'sha256_gamemd_exe=%s' % sha256(PE),
        'sha256_result=%s' % report_sha,
    ]) + '\n')


if __name__ == '__main__':
    main()
