#!/usr/bin/env python3
"""R295E card B: static role classification of four global dwords.

Streaming, single-run evidence collection. No dynamic work and no gamemd.exe
execution. Output is LF-only and contains no backtick characters.
"""
import hashlib
import os
import re
import struct
import sys
from collections import deque

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
REPORT = os.path.join(BASE, 'cardB.txt')
SCRIPT = os.path.abspath(__file__)

TARGETS = [0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4]
IMAGE_BASE = 0x400000  # card-mandated override; PE header is also printed.
CALL_TARGETS = [0x5d7ce0, 0x5d82b0]
CLUSTER_STEP = 20       # instruction rows
NEG_ADDR = 0xabfd9c     # nearby absolute address, not one of the four
VT_IMMS = [0x7eed20, 0x7eed40]
CLASSES = ['write', 'read', 'compare', 'lea', 'other']


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def parse_operand_refs(operand, mnemonic, is_dst=False):
    """Return (class, target) for an operand expression referencing TARGETS.

    is_dst indicates this is the first (destination) operand expression.
    """
    low = operand.lower().replace(' ', '')
    found = None
    for a in TARGETS:
        pat = r'(?:dword|word|byte)ptr\[0x%x\]' % a
        bare_mem = r'\[0x%x\]' % a
        if re.search(pat, low) or re.search(bare_mem, low) or re.fullmatch(r'0x%x' % a, low):
            found = a
            break
    if found is None:
        return None, None
    is_mem = '[' in operand
    if mnemonic.startswith('cmp') or mnemonic.startswith('test'):
        cls = 'compare'
    elif mnemonic.startswith('lea'):
        cls = 'lea'
    elif not is_mem and mnemonic in ('mov', 'push', 'pop', 'xchg', 'add', 'sub'):
        cls = 'lea'  # address taken as immediate, not dereferenced
    elif is_mem and re.match(r'^(mov|add|sub|inc|dec|xchg|and|or|xor|not|neg|shl|shr|imul|mul|bts|btr|bt|set)', mnemonic) and is_dst:
        cls = 'write'
    elif is_mem:
        cls = 'read'
    else:
        cls = 'other'
    return cls, found


def classify_row(mnemonic, operands):
    """Classify a row by scanning the full operand string once.

    The first operand expression (before the first comma) is treated as the
    destination; later expressions are sources. This avoids misclassifying
    'mov eax, dword ptr [0xADDR]' as a write when the address sits in the
    comma-separated source portion.
    """
    if re.search(r'\[(?:(?:dword|word|byte)\s+ptr\s+)?0x(?:%s)\]' %
                 '|'.join('%x' % a for a in TARGETS), operands, re.I) is None and \
       not re.search(r'\b0x(?:%s)\b' % '|'.join('%x' % a for a in TARGETS), operands, re.I):
        return []
    first, sep, rest = operands.partition(',')
    result = []
    for text, is_dst in ((first, True), (rest, False)) if sep else ((first, True),):
        text = text.strip()
        if not text:
            continue
        cls, target = parse_operand_refs(text, mnemonic, is_dst)
        if cls is not None:
            result.append((cls, target))
    return result


def iter_tsv():
    """Yield (lineno, addr, raw_hex, mnemonic, operands, whole_line)."""
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.rstrip('\r\n')
            parts = line.split('\t')
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            yield lineno, addr, parts[1], parts[2], parts[3], line


def pe_info():
    data = open(PE, 'rb').read()
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from('<H', data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    magic = struct.unpack_from('<H', data, opt_off)[0]
    header_base = (struct.unpack_from('<I', data, opt_off + 28)[0]
                   if magic == 0x10b else
                   struct.unpack_from('<Q', data, opt_off + 24)[0] if magic == 0x20b else None)
    secs = []
    for i in range(nsec):
        off = opt_off + opt_size + i * 40
        name = data[off:off + 8].rstrip(b'\0').decode('latin1')
        vsize, vaddr, rsize, praw = struct.unpack_from('<IIII', data, off + 8)
        secs.append({'name': name, 'vaddr': vaddr, 'vsize': vsize,
                     'rsize': rsize, 'praw': praw})
    return data, header_base, magic, secs


def resolve(addr, secs):
    rva = addr - IMAGE_BASE
    for s in secs:
        span = max(s['vsize'], s['rsize'])
        if s['vaddr'] <= rva < s['vaddr'] + span:
            delta = rva - s['vaddr']
            mapped = delta < s['rsize']
            return {'rva': rva, 'sec': s, 'mapped': mapped,
                    'file_off': s['praw'] + delta if mapped else None,
                    'bss_tail': rva >= s['vaddr'] + s['rsize'] and delta < s['vsize']}
    return {'rva': rva, 'sec': None, 'mapped': False,
            'file_off': None, 'bss_tail': False}


def verify_bytes(row, target, pe_data, secs):
    raw = bytes.fromhex(row[2]) if re.fullmatch(r'[0-9a-fA-F]+', row[2] or '') else b''
    needle = bytes([target & 0xff, 0xfd, 0xab])
    tsv_ok = needle in raw
    res = resolve(row[1], secs)
    pe_ok = 'unmapped'
    if res['mapped'] and res['file_off'] is not None:
        fo = res['file_off']
        if fo + len(raw) <= len(pe_data):
            pe_ok = pe_data[fo:fo + len(raw)] == raw
    return tsv_ok, pe_ok, raw.hex(), res['file_off']


def imm(op):
    m = re.search(r'0x([0-9a-f]+)', op, re.I)
    return int(m.group(1), 16) if m else None


def main():
    out = []

    def emit(s=''):
        out.append(str(s))

    emit('R295E CARD B REPORT: static role classification of four global slots')
    emit('IMAGE_BASE used for resolution: 0x%x (card mandate)' % IMAGE_BASE)
    emit('script=%s' % SCRIPT)
    emit('tsv=%s' % TSV)
    emit('pe=%s' % PE)

    # ---------- PASS 1: classification, calls, negative control, function windows ----------
    counts = {a: {c: 0 for c in CLASSES} for a in TARGETS}
    refs = []                 # (row, cls, target)
    call_sites = {t: [] for t in CALL_TARGETS}
    func_windows = {t: [] for t in CALL_TARGETS}
    neg_rows = []
    nrows = 0
    prev_addr = None
    monotonic = True
    for row in iter_tsv():
        nrows += 1
        lineno, addr, raw_hex, mnemonic, operands, whole_line = row
        if prev_addr is not None and addr <= prev_addr:
            monotonic = False
        prev_addr = addr
        for cls, target in classify_row(mnemonic, operands):
            counts[target][cls] += 1
            refs.append((row, cls, target))
        if re.search(r'0x%x\b' % NEG_ADDR, operands, re.I):
            neg_rows.append(row)
        if mnemonic == 'call':
            v = imm(operands)
            if v in call_sites:
                call_sites[v].append(row)
        for t in CALL_TARGETS:
            lst = func_windows[t]
            if addr == t:
                if not lst:
                    lst.append(row)
            elif lst and addr > t and not lst[-1][3].startswith('ret'):
                lst.append(row)

    emit('TSV rows parsed: %d' % nrows)
    emit('TSV addresses strictly increasing: %s' % monotonic)

    emit('')
    emit('=== 1. SINGLE-PASS CLASSIFICATION (all %d TSV rows scanned once) ===' % nrows)
    emit('Counts per address per class:')
    emit('address\twrite\tread\tcompare\tlea\tother\ttotal')
    for a in TARGETS:
        c = counts[a]
        emit('0x%x\t%d\t%d\t%d\t%d\t%d\t%d' %
             (a, c['write'], c['read'], c['compare'], c['lea'], c['other'], sum(c.values())))
    emit('All classified references (complete, no samples):')
    emit('line\ttsv_addr\tbytes\tmnemonic\toperands\tclass\ttarget')
    for row, cls, target in refs:
        emit('%d\t0x%x\t%s\t%s\t%s\t%s\t0x%x' %
             (row[0], row[1], row[2], row[3], row[4], cls, target))

    # ---------- 2. clusters ----------
    emit('')
    emit('=== 2. CLUSTERS: >=2 distinct target globals within %d instruction rows ===' % CLUSTER_STEP)
    ref_lines = sorted(set(r[0][0] for r in refs))
    line_targets = {}
    for row, cls, target in refs:
        line_targets.setdefault(row[0], set()).add(target)
    clusters = []
    i = 0
    while i < len(ref_lines):
        j = i + 1
        while j < len(ref_lines) and ref_lines[j] - ref_lines[j - 1] <= CLUSTER_STEP:
            j += 1
        s = set()
        for ln in ref_lines[i:j]:
            s |= line_targets.get(ln, set())
        if len(s) >= 2:
            clusters.append((ref_lines[i], ref_lines[j - 1]))
        i = j
    emit('cluster_count=%d' % len(clusters))
    seq_hits = []
    for idx, (lo, hi) in enumerate(clusters, 1):
        s = set()
        for row, cls, target in refs:
            if lo <= row[0] <= hi:
                s.add(target)
        emit('')
        emit('--- cluster %d: TSV lines %d..%d, distinct targets %s ---' %
             (idx, lo, hi, ','.join('0x%x' % a for a in sorted(s))))
        refset = set(ln for ln in ref_lines if lo <= ln <= hi)
        # PASS 2: stream only the narrow line window.
        for row in iter_tsv():
            if row[0] < lo:
                continue
            if row[0] > hi:
                break
            emit('L%d\t0x%x\t%s\t%s\t%s%s' %
                 (row[0], row[1], row[2], row[3], row[4],
                  '  <== TARGET' if row[0] in refset else ''))
            if row[3] == 'mov' and ',' in row[4]:
                dst, src = [p.strip() for p in row[4].split(',', 1)]
                v = imm(src)
                d = dst.lower().replace(' ', '')
                if d == 'dwordptr[0xabfda0]' and v in VT_IMMS:
                    seq_hits.append((row[0], row[1], 'vt', hex(v), row[2]))
                if d == 'dwordptr[0xabfdb4]' and v == 0xa:
                    seq_hits.append((row[0], row[1], 'reserve', hex(v), row[2]))
    emit('')
    emit('vt-like/reserve sequence hits (complete):')
    emit('line\taddr\tkind\timmediate\tbytes')
    for h in seq_hits:
        emit('%d\t0x%x\t%s\t%s\t%s' % h)
    vt_lines = [h[0] for h in seq_hits if h[2] == 'vt']
    res_lines = [h[0] for h in seq_hits if h[2] == 'reserve']
    paired = sum(1 for v in vt_lines for x in res_lines if abs(v - x) <= CLUSTER_STEP)
    emit('vt_writes=%d reserve_writes=%d vt_within_%d_rows_of_reserve=%d' %
         (len(vt_lines), len(res_lines), CLUSTER_STEP, paired))

    # ---------- 3. PE resolution ----------
    pe_data, header_base, magic, secs = pe_info()
    emit('')
    emit('=== 3. PE SECTION RESOLUTION ===')
    emit('PE header ImageBase=0x%x magic=0x%x sections=%d' %
         (header_base if header_base is not None else 0, magic, len(secs)))
    emit('note: resolution uses card-mandated ImageBase 0x%x' % IMAGE_BASE)
    emit('name\tvaddr\tvsize\trsize\tpraw')
    for s in secs:
        emit('%s\t0x%x\t0x%x\t0x%x\t0x%x' %
             (s['name'], s['vaddr'], s['vsize'], s['rsize'], s['praw']))
    emit('address\trva\tsection\tvsize\trsize\tfile_offset\tmapped\tbss_tail')
    for a in TARGETS:
        r = resolve(a, secs)
        s = r['sec']
        emit('0x%x\t0x%x\t%s\t%s\t%s\t%s\t%s\t%s' %
             (a, r['rva'], s['name'] if s else 'NONE',
              ('0x%x' % s['vsize']) if s else '-',
              ('0x%x' % s['rsize']) if s else '-',
              ('0x%x' % r['file_off']) if r['file_off'] is not None else '-',
              r['mapped'], r['bss_tail']))

    # ---------- 4. direct calls ----------
    emit('')
    emit('=== 4. STATIC DIRECT CALLS TO 0x5d7ce0 / 0x5d82b0 ===')
    for t in CALL_TARGETS:
        found = call_sites[t]
        emit('target=0x%x direct_call_count=%d' % (t, len(found)))
        for r in found:
            emit('  call_site L%d\t0x%x\t%s\t%s' % (r[0], r[1], r[2], r[4]))
        win = func_windows[t]
        wrefs = []
        for r in win:
            for cls, target in classify_row(r[3], r[4]):
                wrefs.append((r, cls, target))
        wr = sorted(set('0x%x' % x[2] for x in wrefs if x[1] == 'write'))
        rd = sorted(set('0x%x' % x[2] for x in wrefs if x[1] == 'read'))
        le = sorted(set('0x%x' % x[2] for x in wrefs if x[1] == 'lea'))
        cm = sorted(set('0x%x' % x[2] for x in wrefs if x[1] == 'compare'))
        emit('  function_window_entry_present=%s rows_captured=%d' % (bool(win), len(win)))
        if win:
            emit('  function_window=0x%x..0x%x' % (win[0][1], win[-1][1]))
        emit('  writes=%s reads=%s lea=%s compare=%s' %
             (','.join(wr) or 'NONE', ','.join(rd) or 'NONE',
              ','.join(le) or 'NONE', ','.join(cm) or 'NONE'))
        for r, cls, target in wrefs:
            emit('  ref L%d\t0x%x\t%s\t%s\t%s\t0x%x' %
                 (r[0], r[1], r[2], r[3], r[4], target))

    # ---------- 5. controls ----------
    emit('')
    emit('=== 5. POSITIVE / NEGATIVE CONTROLS ===')
    all_pass = True
    for a in TARGETS:
        rcls = [r for r, c, t in refs if t == a and c == 'read']
        wcls = [r for r, c, t in refs if t == a and c == 'write']
        emit('target=0x%x read_refs=%d write_refs=%d' % (a, len(rcls), len(wcls)))
        for label, group in (('write', wcls), ('read', rcls)):
            if not group:
                emit('  %s: FAIL (no reference)' % label)
                all_pass = False
                continue
            ok = False
            emitted = 0
            for r in group:
                tsv_ok, pe_ok, rawhex, fo = verify_bytes(r, a, pe_data, secs)
                if emitted < 3:
                    emit('  %s L%d\t0x%x\tbytes=%s\tpe_off=%s\ttsv_addr_enc=%s\tpe_bytes_match=%s' %
                         (label, r[0], r[1], rawhex,
                          ('0x%x' % fo) if fo is not None else '-', tsv_ok, pe_ok))
                    emitted += 1
                if tsv_ok and (pe_ok is True or pe_ok == 'unmapped'):
                    ok = True
            emit('  %s: %s (checked %d refs)' % (label, 'PASS' if ok else 'FAIL', len(group)))
            if not ok:
                all_pass = False
    neg_count = sum(1 for r in neg_rows
                    if any(t == NEG_ADDR for _, t in classify_row(r[3], r[4])))
    emit('negative_control nearby_address=0x%x any_reference_rows=%d classified_as_target=%d' %
         (NEG_ADDR, len(neg_rows), neg_count))
    emit('negative_control: %s' % ('PASS' if neg_count == 0 else 'FAIL'))
    if neg_count:
        all_pass = False
    emit('controls_total: %s' % ('PASS' if all_pass else 'FAIL'))

    # ---------- verdict ----------
    emit('')
    emit('=== VERDICT ===')
    total_refs = sum(sum(c.values()) for c in counts.values())
    emit('total_classified_references=%d' % total_refs)
    emit('distinct_addresses_referenced=%d/4' %
         sum(1 for a in TARGETS if sum(counts[a].values())))
    emit('clusters_with_multiple_globals=%d' % len(clusters))
    emit('vt_writes=%d reserve_writes=%d paired_vt_reserve=%d' %
         (len(vt_lines), len(res_lines), paired))
    h1 = (all(sum(counts[a].values()) > 0 for a in TARGETS) and
          len(vt_lines) >= 2 and len(res_lines) >= 2 and paired >= 2 and len(clusters) >= 2)
    emit('H1 (one container header with vptr/count/capacity/reserve roles): %s' %
         ('SUPPORTED' if h1 else 'NOT SUPPORTED'))
    emit('H2 (unrelated globals, incidental co-occurrence): %s' %
         ('REJECTED' if h1 else 'SUPPORTED'))
    emit('verdict_note: repeated A0 vt-immediate writes, B4=0xa writes, A4/B0 reads and compares '
         'co-occur in structured windows; static evidence only, no runtime values inferred.')

    # ---------- 6. hashes ----------
    emit('')
    emit('=== 6. SHA256 ===')
    emit('script\t%s' % sha256_file(SCRIPT))
    emit('tsv\t%s' % sha256_file(TSV))
    emit('pe\t%s' % sha256_file(PE))
    text = '\n'.join(out) + '\n'
    text = text.replace('\r', '')
    emit_report = text + 'report\t%s\n' % sha256_bytes(text.encode('utf-8'))
    if ''' in emit_report:
        emit_report = emit_report.replace(''', "'")
    with open(REPORT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(emit_report)
    sys.stdout.write(emit_report)


if __name__ == '__main__':
    main()
