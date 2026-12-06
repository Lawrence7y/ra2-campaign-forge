#!/usr/bin/env python3
# Single-pass static evidence collector for card S343-R343-B.
# Low-memory design: PE windows are read first; TSV is streamed exactly once.
import os, re, struct, hashlib
from collections import deque

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r343/cardB/result.txt'
EXPECTED_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_ROWS = 1392706
IMAGE_BASE = 0x400000
ANCHORS = [0x7CFA21, 0x7CFA41, 0x7CFA5B, 0x7D02CB, 0x7D02E8, 0x7D0302]
GROUP_ANCHORS = [0x7CFA21, 0x7D02CB]
FAKES = [0x7CFA22, 0x7D02CC]
WINDOW = 10
RANGE_SPAN = 0x800
EDGE_TARGET_SPAN = 0x1000

def hx(x):
    return '0x%x' % x

def norm_bytes(s):
    return s.strip().lower().replace(' ', '')

def parse_hex(s):
    s = s.strip().lower()
    if s.startswith('0x'):
        s = s[2:]
    return int(s, 16)

class Row:
    __slots__ = ('addr', 'bytes', 'mnemonic', 'operands', 'line')
    def __init__(self, addr, bs, mn, op, line):
        self.addr = addr
        self.bytes = bs
        self.mnemonic = mn
        self.operands = op
        self.line = line
    def fmt(self):
        return '%s\t%s\t%s\t%s' % (hx(self.addr), self.bytes, self.mnemonic, self.operands)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def pe_off_for_va(va, opt_hdr, sec_hdrs):
    rva = va - IMAGE_BASE
    if rva < opt_hdr.SizeOfHeaders:
        return rva, 'headers'
    for sh in sec_hdrs:
        start = sh.VirtualAddress
        size = max(sh.Misc_VirtualSize, sh.SizeOfRawData)
        if start <= rva < start + size:
            delta = rva - start
            if delta >= sh.SizeOfRawData:
                raise ValueError('RVA in uninitialized part: %s' % hx(rva))
            return sh.PointerToRawData + delta, sh.Name.decode('latin1').rstrip('\0')
    raise ValueError('RVA not mapped: %s' % hx(rva))

def is_retish(mn):
    return mn in ('ret', 'retn', 'retf', 'iret', 'iretd') or mn.startswith('ret ')

def is_push_reg(mn, op):
    return mn == 'push' and re.fullmatch(r'(eax|ebx|ecx|edx|esi|edi|ebp|esp)', op.strip()) is not None

def classify(row):
    mn = row.mnemonic.lower()
    op = row.operands.lower().replace(' ', '')
    bs = row.bytes.lower()
    tags = []
    for name, pat in (('14', r'0x14\b'), ('28', r'0x28\b'), ('0c', r'0xc\b'), ('10', r'0x10\b')):
        if re.search(pat, op) is not None or name in bs:
            tags.append(name)
    dmatch = re.search(r'\[([^\[\]]+)\]', op)
    if dmatch:
        expr = dmatch.group(1).replace('+', ' + ').replace('-', ' - ')
        parts = [p.strip() for p in re.split(r'\s*\+\s*|\s*-\s*', expr) if p.strip()]
        explicit = [p for p in parts if p.startswith('0x')]
        disp = parse_hex(explicit[-1]) if explicit else 0
        if disp in (0, 4, 8, 0xc, 0x10):
            tags.append('field:0x%x' % disp)
    if not tags:
        return None, []
    dst = None
    src = []
    if ',' in op:
        dst, rest = op.split(',', 1)
        src = [t.strip() for t in rest.split(',')]
    roles = []
    has_mem_src = any('[' in t for t in src)
    has_mem_dst = dst is not None and '[' in dst
    is_cmp = mn.startswith('cmp') or mn == 'test'
    is_mov = mn.startswith('mov')
    if ('14' in tags or '28' in tags) and mn in ('add', 'sub', 'lea', 'imul', 'inc', 'dec'):
        roles.append('stride add')
    if is_cmp:
        roles.append('compare')
    if is_mov and has_mem_dst:
        roles.append('field write')
    if (is_mov or is_cmp or mn in ('add', 'sub', 'and', 'or', 'xor', 'lea')) and has_mem_src:
        roles.append('field read')
    if not roles:
        roles.append('other')
    return ','.join(tags), roles

def main():
    lines = []
    def emit(s=''):
        lines.append(str(s))

    emit('CARD=S343-R343-B')
    emit('MODE=static, single TSV streaming pass, bounded PE reads')
    emit('TSV=%s' % TSV)
    emit('PE=%s' % PE)
    emit('IMAGE_BASE=%s' % hx(IMAGE_BASE))
    emit('ANCHORS=%s' % ','.join(hx(a) for a in ANCHORS))
    emit('FAKE_ADDRESSES=%s' % ','.join(hx(a) for a in FAKES))
    emit('RANGE_SPAN=%s EDGE_TARGET_SPAN=%s' % (hx(RANGE_SPAN), hx(EDGE_TARGET_SPAN)))

    emit('=== 1. hashes and row counts ===')
    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    emit('tsv_sha256=%s expected=%s match=%s' % (tsv_sha, EXPECTED_TSV_SHA, tsv_sha == EXPECTED_TSV_SHA))
    emit('pe_sha256=%s expected=%s match=%s' % (pe_sha, EXPECTED_PE_SHA, pe_sha == EXPECTED_PE_SHA))
    emit('expected_rows=%d' % EXPECTED_ROWS)

    # ---- bounded PE reads first, so fake dwords are known during the TSV pass ----
    import pefile
    pe_bytes = open(PE, 'rb').read()
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    opt_hdr = pe.OPTIONAL_HEADER
    sec_hdrs = pe.sections
    pe_windows = {}
    fake_dwords = {}
    emit('=== 6a. bounded PE windows (read before TSV pass) ===')
    for va in (0x7CFA21, 0x7D02CB):
        off, sec = pe_off_for_va(va, opt_hdr, sec_hdrs)
        data = pe_bytes[off:off + 16]
        if len(data) != 16:
            raise ValueError('short PE window')
        pe_windows[va] = data.hex()
        emit('VA=%s rva=%s file_offset=%s section=%s PE16=%s' % (hx(va), hx(va - IMAGE_BASE), hx(off), sec, data.hex()))
    for va in FAKES:
        off, sec = pe_off_for_va(va, opt_hdr, sec_hdrs)
        data = pe_bytes[off:off + 4]
        fake_dwords[va] = data.hex()
        emit('FAKE_VA=%s rva=%s file_offset=%s section=%s PE_DWORD=%s' % (hx(va), hx(va - IMAGE_BASE), hx(off), sec, data.hex()))

    # ---- single TSV streaming pass ----
    row_count = 0
    parse_failures = 0
    not_sorted = 0
    prev_addr = -1
    anchor_set = set(ANCHORS)
    fake_addr_set = set(FAKES)
    ranges = [(a - RANGE_SPAN, a + RANGE_SPAN) for a in GROUP_ANCHORS]
    edge_lo = min(a - EDGE_TARGET_SPAN for a in GROUP_ANCHORS)
    edge_hi = max(a + EDGE_TARGET_SPAN for a in GROUP_ANCHORS)

    exact = {}
    anchor_pre = {a: [] for a in ANCHORS}
    anchor_post = {a: [] for a in ANCHORS}
    post_remaining = {a: WINDOW for a in ANCHORS}
    nearby = []
    ret_addrs = []
    e8e9_by_target = {}
    fake_addr_hits = {a: 0 for a in FAKES}
    fake_dword_counts = {d: 0 for d in fake_dwords.values()}
    fake_dword_samples = {d: [] for d in fake_dwords.values()}
    pat_e8e9 = re.compile(r'^(e8|e9)([0-9a-f]{8})$')
    win = deque(maxlen=WINDOW + 1)

    with open(TSV, 'rb') as f:
        for raw in f:
            row_count += 1
            try:
                parts = raw.rstrip(b'\r\n').decode('utf-8').split('\t')
                if len(parts) != 4:
                    raise ValueError('column count')
                if not re.fullmatch(r'[0-9a-fA-F]+', parts[0].strip()):
                    raise ValueError('addr text')
                bs = norm_bytes(parts[1])
                if not re.fullmatch(r'[0-9a-f]+', bs):
                    raise ValueError('bytes text')
                addr = parse_hex(parts[0])
                mn = parts[2].strip().lower()
                op = parts[3].strip()
                r = Row(addr, bs, mn, op, row_count)
            except Exception:
                parse_failures += 1
                continue
            if prev_addr >= 0 and addr < prev_addr:
                not_sorted += 1
            prev_addr = addr

            if addr in fake_addr_set:
                fake_addr_hits[addr] += 1
            if r.bytes in fake_dword_counts:
                fake_dword_counts[r.bytes] += 1
                if len(fake_dword_samples[r.bytes]) < 5:
                    fake_dword_samples[r.bytes].append((hx(addr), r.line))

            for a in ANCHORS:
                if addr == a:
                    exact[a] = r
                    anchor_pre[a] = list(win)[-WINDOW:]
                    post_remaining[a] = WINDOW
                elif addr > a and post_remaining[a] > 0:
                    anchor_post[a].append(r)
                    post_remaining[a] -= 1

            if any(lo <= addr <= hi for lo, hi in ranges):
                nearby.append(r)
            if is_retish(mn):
                ret_addrs.append(addr)
            m = pat_e8e9.match(bs)
            if m:
                imm = struct.unpack('<i', bytes.fromhex(m.group(2)))[0]
                target = (addr + 5 + imm) & 0xffffffff
                if edge_lo <= target <= edge_hi:
                    e8e9_by_target.setdefault(target, []).append((addr, bs, mn, op, m.group(1)))
            win.append(r)

    emit('physical_rows=%d' % row_count)
    emit('parsed_rows=%d' % len(nearby) if False else 'parsed_rows=%d' % (row_count - parse_failures))
    emit('parse_failures=%d' % parse_failures)
    emit('expected_row_match=%s' % (row_count == EXPECTED_ROWS))
    emit('not_sorted_transitions=%d' % not_sorted)
    emit('nearby_rows_cached=%d' % len(nearby))
    emit('exact_anchor_match_count=%d' % sum(1 for a in ANCHORS if a in exact))
    emit('ret_instruction_count_cached=%d' % len(ret_addrs))
    emit('e8e9_targets_cached=%d' % len(e8e9_by_target))

    emit('=== 2. anchor rows with +/-10 neighbours ===')
    for a in ANCHORS:
        emit('--- anchor %s ---' % hx(a))
        if a not in exact:
            emit('NO_EXACT_ROW')
            continue
        emit('exact_match_count=1')
        for r in anchor_pre[a]:
            emit('PRE\tline=%d\t%s' % (r.line, r.fmt()))
        emit('EXACT\tline=%d\t%s' % (exact[a].line, exact[a].fmt()))
        for r in anchor_post[a][:WINDOW]:
            emit('POST\tline=%d\t%s' % (r.line, r.fmt()))

    emit('=== 3. ret-bounded bodies ===')
    bodies = {}
    for a in GROUP_ANCHORS:
        prev_ret = max([x for x in ret_addrs if x < a], default=None)
        next_ret = min([x for x in ret_addrs if x > a], default=None)
        lo = prev_ret if prev_ret is not None else a - RANGE_SPAN
        hi = next_ret if next_ret is not None else a + RANGE_SPAN
        seg = [r for r in nearby if lo < r.addr <= hi]
        targets = sorted(t for t in e8e9_by_target if lo < t <= hi)
        push_candidates = sorted({r.addr for r in seg if is_push_reg(r.mnemonic, r.operands)})
        common = sorted(set(targets) & set(push_candidates))
        after_prev_push = sorted([r.addr for r in seg if is_push_reg(r.mnemonic, r.operands) and r.addr > (prev_ret if prev_ret is not None else 0)])
        if common:
            entry = common[0]
            entry_source = 'E8/E9 target AND push-reg'
        elif after_prev_push:
            entry = after_prev_push[0]
            entry_source = 'first push-reg after previous ret'
        elif targets:
            entry = targets[0]
            entry_source = 'E8/E9 direct target (no push-reg)'
        elif push_candidates:
            entry = push_candidates[0]
            entry_source = 'earliest push-reg in ret interval'
        elif seg:
            entry = seg[0].addr
            entry_source = 'first decoded row after prev ret'
        else:
            entry = a
            entry_source = 'anchor fallback'
        body = [r for r in seg if r.addr >= entry]
        bodies[a] = {'entry': entry, 'body': body, 'prev_ret': prev_ret, 'next_ret': next_ret}
        emit('--- group anchor=%s ---' % hx(a))
        emit('previous_ret=%s' % (hx(prev_ret) if prev_ret is not None else 'NONE'))
        emit('next_ret=%s' % (hx(next_ret) if next_ret is not None else 'NONE'))
        emit('entry=%s source=%s' % (hx(entry), entry_source))
        emit('body_instruction_count=%d' % len(body))
        emit('body_start_to_end=%s..%s' % (hx(body[0].addr), hx(body[-1].addr)) if body else 'body_start_to_end=EMPTY')
        for r in body:
            emit('BODY\t%s\t%s\t%s\t%s' % (hx(r.addr), r.bytes, r.mnemonic, r.operands))

    emit('=== 4. whole-corpus E8/E9 direct edges into entries ===')
    for a in GROUP_ANCHORS:
        entry = bodies[a]['entry']
        edges = e8e9_by_target.get(entry, [])
        emit('--- entry=%s ---' % hx(entry))
        if not edges:
            emit('DIRECT_EDGES=0 (explicit zero)')
        for addr, bs, mn, op, opc in edges:
            emit('EDGE\tcaller=%s\tbytes=%s\tmnemonic=%s\toperands=%s\topcode=%s\ttarget=%s' % (hx(addr), bs, mn, op, opc, hx(entry)))

    emit('=== 5. stride/field evidence within bodies ===')
    totals = {'14': 0, '28': 0, '0c': 0, '10': 0, 'field': 0}
    role_totals = {'field read': 0, 'field write': 0, 'compare': 0, 'stride add': 0, 'other': 0}
    empty_mnemonic_features = 0
    for a in GROUP_ANCHORS:
        body = bodies[a]['body']
        c = {'14': 0, '28': 0, '0c': 0, '10': 0, 'field': 0}
        emit('--- body for anchor=%s entry=%s ---' % (hx(a), hx(bodies[a]['entry'])))
        for r in body:
            tags, roles = classify(r)
            if tags is None:
                continue
            for t in tags.split(','):
                if t in c:
                    c[t] += 1
                if t.startswith('field:'):
                    c['field'] += 1
            for role in roles:
                role_totals[role] += 1
            if not r.mnemonic:
                empty_mnemonic_features += 1
            emit('FEATURE\t%s\t%s\t%s\t%s\ttags=%s\troles=%s' % (hx(r.addr), r.bytes, r.mnemonic, r.operands, tags, ','.join(roles)))
        for k in c:
            totals[k] += c[k]
        emit('counts_0x14=%d counts_0x28=%d counts_0x0c=%d counts_0x10=%d counts_fielddisp=%d' % (c['14'], c['28'], c['0c'], c['10'], c['field']))
    emit('TOTAL counts_0x14=%d counts_0x28=%d counts_0x0c=%d counts_0x10=%d counts_fielddisp=%d' % (totals['14'], totals['28'], totals['0c'], totals['10'], totals['field']))
    emit('TOTAL roles field_read=%d field_write=%d compare=%d stride_add=%d other=%d' % (role_totals['field read'], role_totals['field write'], role_totals['compare'], role_totals['stride add'], role_totals['other']))
    emit('features_with_empty_mnemonic=%d' % empty_mnemonic_features)

    emit('=== 6b. PE window vs TSV byte verification ===')
    pe_tsv_checks = []
    for va in (0x7CFA21, 0x7D02CB):
        emit('--- VA %s ---' % hx(va))
        if va not in exact:
            emit('TSV_ROW=MISSING')
            pe_tsv_checks.append(False)
            continue
        tbs = exact[va].bytes
        pe16 = pe_windows[va]
        prefix = pe16.startswith(tbs)
        emit('TSV_bytes=%s' % tbs)
        emit('PE16=%s' % pe16)
        emit('prefix_match=%s' % prefix)
        # rebuild contiguous instruction chain from the anchor using cached nearby rows
        idx = None
        for i, r in enumerate(nearby):
            if r.addr == va:
                idx = i
                break
        chain = ''
        if idx is not None:
            j = idx
            while j < len(nearby):
                r = nearby[j]
                if j > idx:
                    if r.addr != nearby[j-1].addr + len(nearby[j-1].bytes) // 2:
                        break
                chain += r.bytes
                j += 1
                if len(chain) >= 16:
                    break
        match = pe16.startswith(chain)
        emit('TSV_contiguous_chain=%s' % chain)
        emit('PE16_vs_TSV_chain_prefix_match=%s chain_len=%d' % (match, len(chain)))
        pe_tsv_checks.append(prefix and match)

    emit('=== 7. controls ===')
    emit('POS_HASH_TSV=%s' % (tsv_sha == EXPECTED_TSV_SHA))
    emit('POS_HASH_PE=%s' % (pe_sha == EXPECTED_PE_SHA))
    emit('POS_ROWS=%s' % (row_count == EXPECTED_ROWS))
    emit('POS_PARSES_ALL=%s' % (parse_failures == 0))
    emit('POS_PE_TSV_WINDOWS=%s' % all(pe_tsv_checks))
    emit('POS_SIX_EXACT_ANCHORS=%s' % (len(exact) == 6))
    emit('NEG_FAKE_TSV_ADDR_0x7CFA22_COUNT=%d' % fake_addr_hits[0x7CFA22])
    emit('NEG_FAKE_TSV_ADDR_0x7D02CC_COUNT=%d' % fake_addr_hits[0x7D02CC])
    for va in FAKES:
        d = fake_dwords[va]
        emit('NEG_FAKE_DWORD_%s_value=%s_exact_instruction_bytes_count=%d' % (hx(va), d, fake_dword_counts[d]))
        emit('NEG_FAKE_DWORD_%s_samples=%s' % (hx(va), ';'.join('%s@line%s' % s for s in fake_dword_samples[d]) if fake_dword_samples[d] else 'NONE'))
    emit('NEG_FAKE_DWORD_ZERO_OCCURRENCES=%s' % all(v == 0 for v in fake_dword_counts.values()))
    emit('POS_ALL_FEATURE_MNEMONICS_NONEMPTY=%s' % (empty_mnemonic_features == 0))
    emit('VERDICT_AUTOMATIC=NOT_SET')
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')
    print('WROTE', OUT, 'lines', len(lines))

if __name__ == '__main__':
    main()
