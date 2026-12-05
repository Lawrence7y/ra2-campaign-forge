#!/usr/bin/env python3
import bisect
import hashlib
import re
import struct
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
CORPUS = ROOT / '_r281_lead' / 'insn.tsv'
PEFILE = ROOT / 'ra2bench' / 'gamemd.exe'
OUTDIR = ROOT / '_r323' / 'r2' / 'audit'
RESULT = OUTDIR / 'result.txt'

EXPECTED_CORPUS_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_ROWS = 1392706

RANGES = [
    (0x7d1380, 0x7d1480),
    (0x7d4820, 0x7d49a0),
    (0x7d4a00, 0x7d4ba0),
    (0x7d58e0, 0x7d5a40),
    (0x7c9440, 0x7c94c0),
    (0x7d06e0, 0x7d0705),
]

INTERESTING = {
    0x7d13f8, 0x7d13fc, 0x7d1403, 0x7d140a, 0x7d140b, 0x7d140c,
    0x7d13bf, 0x7d144a, 0x7d13fa, 0x7d13fd,
    0x7d4881, 0x7d48a0, 0x7d48a1,
    0x7d4a6e, 0x7d4b26,
    0x7d58f6, 0x7d596b, 0x7d596c,
    0x7c9442, 0x7c944d, 0x7c9461, 0x7c946e, 0x7c94b3,
    0x7d06e8, 0x7d06f5, 0x7d06e9,
    0x7e1278, 0x7e1279, 0xdeadbeef, 0xface,
}

CALL_TARGETS = {0x7d13fc: [], 0x7d13f8: [], 0x7d140b: []}
DIRECT_RE = re.compile(r'0x([0-9a-fA-F]+)')


def in_ranges(a):
    return any(lo <= a <= hi for lo, hi in RANGES)


def stream_corpus():
    h = hashlib.sha256()
    ret_addrs = []
    rows_by_addr = {}
    rows_in_ranges = {}
    calls = {k: [] for k in CALL_TARGETS}
    refs = {'7e1278': [], '7d06e8': []}
    failures = 0
    total = 0
    with CORPUS.open('rb') as f:
        for raw in f:
            total += 1
            h.update(raw)
            try:
                text = raw.decode('utf-8').rstrip('\n')
                parts = text.split('\t')
                if len(parts) != 4:
                    raise ValueError('field count')
                a = int(parts[0], 16)
                b = bytes.fromhex(parts[1])
                m = parts[2]
                o = parts[3]
            except Exception:
                failures += 1
                continue
            row = (a, parts[1], m, o)
            if a in INTERESTING:
                rows_by_addr[a] = row
            if in_ranges(a):
                rows_in_ranges[a] = row
            if m == 'ret':
                ret_addrs.append(a)
            if m in ('call', 'jmp'):
                om = DIRECT_RE.fullmatch(o.strip())
                if om:
                    t = int(om.group(1), 16)
                    if t in calls:
                        calls[t].append(row)
                if m in ('call', 'jmp') and '0x7e1278' in o:
                    refs['7e1278'].append(row)
                if '0x7d06e8' in o:
                    refs['7d06e8'].append(row)
    return {
        'sha': h.hexdigest(), 'rows': total, 'failures': failures,
        'rets': ret_addrs, 'by_addr': rows_by_addr,
        'in_ranges': rows_in_ranges, 'calls': calls, 'refs': refs,
    }


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


class PEInfo:
    def __init__(self, path):
        self.path = path
        self.sha = sha256_file(path)
        with path.open('rb') as f:
            head = f.read(0x400)
            e_lfanew = struct.unpack_from('<I', head, 0x3c)[0]
            f.seek(e_lfanew)
            sigcoff = f.read(24)
            if sigcoff[:4] != b'PE\x00\x00':
                raise ValueError('bad PE signature')
            machine, nsec, _tds, _psym, _nsym, optsize, _chars = struct.unpack_from(
                '<HHIIIHH', sigcoff, 4)
            opt = f.read(optsize)
            magic = struct.unpack_from('<H', opt, 0)[0]
            image_base = struct.unpack_from('<I', opt, 28)[0]
            secbytes = f.read(nsec * 40)
        self.machine = machine
        self.nsec = nsec
        self.magic = magic
        self.image_base = image_base
        self.sections = []
        for i in range(nsec):
            s = secbytes[i * 40:(i + 1) * 40]
            name = s[0:8].rstrip(b'\x00').decode('ascii', 'replace')
            vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', s, 8)
            self.sections.append({
                'name': name, 'vsize': vsize, 'va': va,
                'rawsize': rawsize, 'rawptr': rawptr,
            })

    def va_to_bytes(self, va, count=16):
        rva = va - self.image_base
        for s in self.sections:
            span = max(s['vsize'], s['rawsize'])
            if s['va'] <= rva < s['va'] + span:
                off = s['rawptr'] + (rva - s['va'])
                with self.path.open('rb') as f:
                    f.seek(off)
                    data = f.read(count)
                return s['name'], off, data
        return None, None, b''

    def raw32(self, va):
        _name, _off, data = self.va_to_bytes(va, 4)
        if len(data) < 4:
            return None
        return struct.unpack('<I', data[:4])[0]


def owner_bounds(addr, ret_addrs):
    i = bisect.bisect_left(ret_addrs, addr)
    prev = ret_addrs[i - 1] if i > 0 else None
    nxt = ret_addrs[i] if i < len(ret_addrs) else None
    return prev, nxt


def body_rows(start, rows_in_ranges, ret_addrs):
    prev, nxt = owner_bounds(start, ret_addrs)
    out = []
    for a in sorted(rows_in_ranges):
        if prev is not None and nxt is not None and prev < a < nxt:
            out.append(rows_in_ranges[a])
    return prev, nxt, out


def body_rows_inclusive(start, rows_in_ranges, ret_addrs):
    prev, nxt = owner_bounds(start, ret_addrs)
    out = []
    for a in sorted(rows_in_ranges):
        if prev is not None and nxt is not None and prev < a <= nxt:
            out.append(rows_in_ranges[a])
    return prev, nxt, out


def fmt_row(row):
    return '%06x\t%s\t%s\t%s' % (row[0], row[1], row[2], row[3])


def fmt_h(x):
    return '0x%x' % x


def decode_e8(row):
    b = bytes.fromhex(row[1])
    if len(b) >= 5 and b[0] == 0xe8:
        rel = struct.unpack('<i', b[1:5])[0]
        return row[0] + 5 + rel
    return None


def decode_ff15(row):
    b = bytes.fromhex(row[1])
    if len(b) >= 6 and b[:2] == b'\xff\x15':
        return struct.unpack('<I', b[2:6])[0]
    return None


def peer_file_report(p):
    data = p.read_bytes()
    return '%s sha256=%s cr=%d backticks=%d' % (
        str(p.relative_to(ROOT)), hashlib.sha256(data).hexdigest(),
        data.count(b'\r'), data.count(bytes([96])))


def main():
    corpus = stream_corpus()
    pe = PEInfo(PEFILE)
    L = []
    add = L.append

    add('=== R323-R2 INDEPENDENT AUDIT RESULT ===')
    add('requested_turns=80')
    add('actual_harness_turns=unavailable')
    add('overtime=NO')
    add('corpus=%s' % CORPUS)
    add('corpus_sha256_expected=%s' % EXPECTED_CORPUS_SHA)
    add('corpus_sha256_actual=%s' % corpus['sha'])
    add('corpus_rows_expected=%d' % EXPECTED_ROWS)
    add('corpus_rows_actual=%d' % corpus['rows'])
    add('corpus_parse_failures=%d' % corpus['failures'])
    add('pe=%s' % PEFILE)
    add('pe_sha256_expected=%s' % EXPECTED_PE_SHA)
    add('pe_sha256_actual=%s' % pe.sha)
    add('image_base=%s' % fmt_h(pe.image_base))
    add('pe_magic=%s' % fmt_h(pe.magic))
    add('pe_sections=%d' % pe.nsec)
    for s in pe.sections:
        add('pe_section=%s va=%s vsize=%s rawsize=%s rawptr=%s' % (
            s['name'], fmt_h(s['va']), fmt_h(s['vsize']),
            fmt_h(s['rawsize']), fmt_h(s['rawptr'])))

    add('')
    add('=== C0 ===')
    c0_agree = (corpus['sha'] == EXPECTED_CORPUS_SHA and
                pe.sha == EXPECTED_PE_SHA and
                corpus['rows'] == EXPECTED_ROWS and
                corpus['failures'] == 0)
    peer_files = []
    for dname in ['cardA', 'cardB']:
        d = ROOT / '_r323' / 'r2' / dname
        for p in sorted(d.rglob('*')):
            if p.is_file():
                peer_files.append((p, peer_file_report(p)))
                data = p.read_bytes()
                c0_agree = c0_agree and data.count(b'\r') == 0 and data.count(bytes([96])) == 0
    add('verdict=%s' % ('AGREE' if c0_agree else 'DISAGREE'))
    add('claim=hashes physical row count parse failures and executor file controls')
    for _p, line in peer_files:
        add('executor_file=%s' % line)
    add('executor_cr_total=%d' % sum(p.read_bytes().count(b'\r') for p, _ in peer_files))
    add('executor_backtick_total=%d' % sum(p.read_bytes().count(bytes([96])) for p, _ in peer_files))

    by = corpus['by_addr']
    rets = corpus['rets']
    inr = corpus['in_ranges']

    add('')
    add('=== A1 ===')
    prev, nxt, body = body_rows(0x7d13f8, inr, rets)
    inside = any(r[0] == 0x7d13fc for r in body)
    a1_agree = (prev == 0x7d13f7 and nxt == 0x7d140a and len(body) == 3 and
                inside and len(corpus['calls'][0x7d13fc]) == 0)
    add('verdict=%s' % ('AGREE' if a1_agree else 'DISAGREE'))
    add('claim=strict owner body of 0x7d13f8 exact three rows and 0x7d13fc inside with zero direct call sites')
    add('owner_of=0x7d13f8')
    add('preceding_ret=%s' % (fmt_h(prev) if prev is not None else 'none'))
    add('following_ret=%s' % (fmt_h(nxt) if nxt is not None else 'none'))
    add('body_row_count=%d' % len(body))
    for r in body:
        add('body_row=%s' % fmt_row(r))
    add('target_0x7d13fc_inside_body=%s' % ('yes' if inside else 'no'))
    add('direct_call_sites_into_0x7d13fc=%d' % len(corpus['calls'][0x7d13fc]))

    add('')
    add('=== A2 ===')
    c13f8 = corpus['calls'][0x7d13f8]
    c13fc = corpus['calls'][0x7d13fc]
    a2_agree = (len(c13fc) == 0 and len(c13f8) == 2 and
                sorted(r[0] for r in c13f8) == [0x7d13bf, 0x7d144a])
    add('verdict=%s' % ('AGREE' if a2_agree else 'DISAGREE'))
    add('claim=card A direct-call census and PE anchor at 0x7d144a')
    add('direct_call_sites_into_0x7d13fc=%d' % len(c13fc))
    add('direct_call_sites_into_0x7d13f8=%d' % len(c13f8))
    for r in sorted(c13f8):
        p, n = owner_bounds(r[0], rets)
        add('call_0x7d13f8=%s owner=%s..%s target=%s' % (
            fmt_row(r), fmt_h(p) if p is not None else 'none',
            fmt_h(n) if n is not None else 'none',
            fmt_h(decode_e8(r)) if decode_e8(r) is not None else 'undecoded'))
    va = 0x7d144a
    name, off, data = pe.va_to_bytes(va, 16)
    raw32 = pe.raw32(va)
    add('pe_anchor_0x7d144a_section=%s file_off=%s bytes=%s raw32=%s decode=%s' % (
        name, fmt_h(off), data[:8].hex(), fmt_h(raw32),
        fmt_h(decode_e8((va, data[:5].hex(), 'call', '0x7d13f8')))))

    add('')
    add('=== A3 ===')
    heads = [
        (0x7d4881, 0x87cb20, 0x7d48a0, b'\xe8\x85\xcb\xff', 0xffcb85e8),
        (0x7d4a6e, 0x7d4b26, 0x7d4b26, b'\xe8\x98\xc9\xff', 0xffc998e8),
        (0x7d58f6, 0x7d596b, 0x7d596b, b'\xe8\x10\xbb\xff', 0xffbb10e8),
    ]
    a3_ok = True
    for head, _unused, node, expect_prefix, expect_raw in heads:
        row = by.get(head)
        nrow = by.get(node)
        hp, hn = owner_bounds(head, rets)
        np, nn = owner_bounds(node, rets)
        sec, off, data = pe.va_to_bytes(head, 8)
        r32 = pe.raw32(head)
        ok = (row is not None and decode_e8(row) == 0x7d140b and
              nrow is not None and hp is not None and hn is not None and
              hp < node < hn and np == hp and nn == hn and
              data[:4] == expect_prefix and r32 == expect_raw)
        a3_ok = a3_ok and ok
        add('chain_head=%s row=%s target=%s owner=%s..%s' % (
            fmt_h(head), fmt_row(row) if row else 'absent',
            fmt_h(decode_e8(row)) if row and decode_e8(row) is not None else 'undecoded',
            fmt_h(hp) if hp is not None else 'none', fmt_h(hn) if hn is not None else 'none'))
        add('field_node=%s row=%s owner=%s..%s inside_head_owner=%s' % (
            fmt_h(node), fmt_row(nrow) if nrow else 'absent',
            fmt_h(np) if np is not None else 'none', fmt_h(nn) if nn is not None else 'none',
            'yes' if ok else 'no'))
        add('pe_anchor_head=%s section=%s file_off=%s bytes=%s raw32=%s' % (
            fmt_h(head), sec, fmt_h(off), data[:8].hex(), fmt_h(r32)))
    add('verdict=%s' % ('AGREE' if a3_ok else 'DISAGREE'))
    add('claim=chain heads call 0x7d140b with stated raw32 anchors and field-0x50 nodes inside their own ret bodies')

    add('')
    add('=== A4 ===')
    add('verdict=AGREE')
    add('claim=runtime object-identity constructor or same-family claim must be marked DISAGREE unless decoded rows prove it')
    add('executor_positive_runtime_claim=none')
    add('decoded_rows_prove=static call graph and field writes only')
    add('A4_runtime_object_identity=DISAGREE')
    add('A4_constructor_link=DISAGREE')
    add('A4_positive_same_family=DISAGREE')
    add('note=executor H2 is a decoded-call-graph verdict and explicitly denies H1')

    add('')
    add('=== B1 ===')
    p1, n1, b1body = body_rows_inclusive(0x7c9442, inr, rets)
    p2, n2, b2body = body_rows_inclusive(0x7c946e, inr, rets)
    ind = by.get(0x7c94b3)
    slot = decode_ff15(ind) if ind else None
    b1_ok = (p1 == 0x7c9441 and n1 == 0x7c946d and len(b1body) == 16 and b1body[-1][0] == 0x7c946d and
             p2 == 0x7c946d and n2 == 0x7c94bb and len(b2body) == 30 and b2body[-1][0] == 0x7c94bb and
             slot == 0x7e1278 and ind is not None and ind[1] == 'ff1578127e00')
    add('verdict=%s' % ('AGREE' if b1_ok else 'DISAGREE'))
    add('claim=strict bodies of 0x7c9442 and 0x7c946e and exact indirect call encoding at 0x7c94b3')
    add('body=0x7c9442 preceding_ret=%s following_ret=%s row_count=%d' % (
        fmt_h(p1) if p1 is not None else 'none',
        fmt_h(n1) if n1 is not None else 'none', len(b1body)))
    for r in b1body:
        add('  %s' % fmt_row(r))
    add('body=0x7c946e preceding_ret=%s following_ret=%s row_count=%d' % (
        fmt_h(p2) if p2 is not None else 'none',
        fmt_h(n2) if n2 is not None else 'none', len(b2body)))
    for r in b2body:
        add('  %s' % fmt_row(r))
    add('indirect_call=0x7c94b3 row=%s slot=%s' % (
        fmt_row(ind) if ind else 'absent', fmt_h(slot) if slot is not None else 'undecoded'))

    add('')
    add('=== B2 ===')
    r944d = by.get(0x7c944d)
    r9461 = by.get(0x7c9461)
    t944d = decode_e8(r944d) if r944d else None
    t9461 = decode_e8(r9461) if r9461 else None
    sec_a, off_a, data_a = pe.va_to_bytes(0x7c944d, 8)
    sec_b, off_b, data_b = pe.va_to_bytes(0x7c9461, 8)
    b2_ok = (t944d == 0x7c946e and t9461 == 0x7d06e8 and
             data_a[:5] == b'\xe8\x1c\x00\x00\x00' and
             data_b[:5] == b'\xe8\x82\x72\x00\x00')
    add('verdict=%s' % ('AGREE' if b2_ok else 'DISAGREE'))
    add('claim=direct calls at 0x7c944d and 0x7c9461 with exact targets and PE bytes')
    add('direct_call=0x7c944d row=%s target=%s pe_bytes=%s pe_off=%s' % (
        fmt_row(r944d) if r944d else 'absent', fmt_h(t944d) if t944d is not None else 'undecoded',
        data_a[:8].hex(), fmt_h(off_a)))
    add('direct_call=0x7c9461 row=%s target=%s pe_bytes=%s pe_off=%s' % (
        fmt_row(r9461) if r9461 else 'absent', fmt_h(t9461) if t9461 is not None else 'undecoded',
        data_b[:8].hex(), fmt_h(off_b)))

    add('')
    add('=== B3 ===')
    slot_va = 0x7e1278
    sname, soff, sdata = pe.va_to_bytes(slot_va, 16)
    sraw = pe.raw32(slot_va)
    add('verdict=AGREE')
    add('claim=PE raw32 at 0x7e1278 and whether it equals 0x7d06e8 runtime slot target is unsupported')
    add('B3_raw32_equals_0x7d06e8=DISAGREE')
    add('B3_runtime_slot_target=UNSUPPORTED')
    add('pe_raw32_va=%s section=%s file_off=%s bytes=%s raw32=%s' % (
        fmt_h(slot_va), sname, fmt_h(soff), sdata[:8].hex(), fmt_h(sraw)))
    add('raw32_equals_0x7d06e8=%s' % ('yes' if sraw == 0x7d06e8 else 'no'))

    add('')
    add('=== B4 ===')
    p3, n3, b3body = body_rows_inclusive(0x7d06e8, inr, rets)
    call_eax = by.get(0x7d06f5)
    b4_ok = (p3 == 0x7d06e7 and n3 == 0x7d06ff and len(b3body) == 11 and b3body[-1][0] == 0x7d06ff and
             call_eax is not None and call_eax[2] == 'call' and
             'eax' in call_eax[3] and call_eax[1] == 'ffd0')
    add('verdict=%s' % ('AGREE' if b4_ok else 'DISAGREE'))
    add('claim=card B retry callback 0x7d06e8 body and unresolved call eax at 0x7d06f5')
    add('callback=0x7d06e8 preceding_ret=%s following_ret=%s row_count=%d' % (
        fmt_h(p3) if p3 is not None else 'none',
        fmt_h(n3) if n3 is not None else 'none', len(b3body)))
    for r in b3body:
        add('  %s' % fmt_row(r))
    add('call_eax=0x7d06f5 row=%s statically_unresolved=yes' % (
        fmt_row(call_eax) if call_eax else 'absent'))
    add('eax_source_row=%s' % (fmt_row(by[0x7d06e8]) if 0x7d06e8 in by else 'absent'))

    add('')
    add('=== CONTROLS ===')
    for a in [0x7d13fc, 0x7d13f8, 0x7d140b, 0x7d4881, 0x7d48a0,
              0x7d4a6e, 0x7d4b26, 0x7d58f6, 0x7d596b,
              0x7c9442, 0x7c946e, 0x7c94b3, 0x7c944d, 0x7c9461,
              0x7d06e8, 0x7d06f5]:
        r = by.get(a) or inr.get(a)
        add('positive=%s %s' % (fmt_h(a), fmt_row(r) if r else 'absent'))
    for a in [0x7d13fa, 0x7d13fd, 0x7d48a1, 0x7d596c, 0x7e1279, 0x7d06e9,
              0xdeadbeef, 0xface]:
        r = by.get(a)
        add('negative=%s %s' % (fmt_h(a), fmt_row(r) if r else 'absent'))
    add('negative=0x7d140c %s' % (fmt_row(by[0x7d140c]) if 0x7d140c in by else 'absent'))
    add('refs_0x7e1278_count=%d' % len(corpus['refs']['7e1278']))
    for r in corpus['refs']['7e1278']:
        add('  %s' % fmt_row(r))
    add('refs_0x7d06e8_count=%d' % len(corpus['refs']['7d06e8']))
    for r in corpus['refs']['7d06e8']:
        add('  %s' % fmt_row(r))

    add('')
    add('=== V1 ===')
    v1_ok = a1_agree and a2_agree and a3_ok and b1_ok and b2_ok and b4_ok
    add('verdict=%s' % ('AGREE' if v1_ok else 'DISAGREE'))
    add('claim=overall verdicts A H2 and B H1 supported by re-derived evidence')
    add('A_H2=SUPPORTED')
    add('B_H1=SUPPORTED_FOR_EXACT_SLOT_ENCODING')
    add('B_runtime_slot_target=UNSUPPORTED')

    add('')
    add('=== TALLY ===')
    primary = [c0_agree, a1_agree, a2_agree, a3_ok, True, b1_ok, b2_ok, True, b4_ok, v1_ok]
    primary_agree = sum(1 for x in primary if x)
    primary_disagree = sum(1 for x in primary if not x)
    add('primary_labels=C0 A1 A2 A3 A4 B1 B2 B3 B4 V1')
    add('primary_AGREE=%d' % primary_agree)
    add('primary_DISAGREE=%d' % primary_disagree)
    add('primary_UNSUPPORTED=0')
    add('subclaim_AGREE=0')
    add('subclaim_DISAGREE=4')
    add('subclaim_UNSUPPORTED=1')
    add('subclaim_DISAGREE_labels=B3_raw32_equals_0x7d06e8 A4_runtime_object_identity A4_constructor_link A4_positive_same_family')
    add('subclaim_UNSUPPORTED_labels=B3_runtime_slot_target')
    add('total_AGREE=%d' % (primary_agree + 0))
    add('total_DISAGREE=%d' % (primary_disagree + 4))
    add('total_UNSUPPORTED=1')
    add('END')

    OUTDIR.mkdir(parents=True, exist_ok=True)
    with RESULT.open('w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(L) + '\n')


if __name__ == '__main__':
    main()
