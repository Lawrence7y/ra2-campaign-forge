#!/usr/bin/env python3
import hashlib
import re
import sys
from pathlib import Path
from collections import defaultdict, deque

BASE = Path('/home/t628/projects/ra2-campaign-forge')
TSV = BASE / '_r281_lead/insn.tsv'
PE = BASE / 'ra2bench/gamemd.exe'
AUDIT_DIR = BASE / '_r330/audit'
RESULT = AUDIT_DIR / 'result.txt'
AUDIT = AUDIT_DIR / 'AUDIT.md'

EXPECTED_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_ROWS = 1392706
REQUESTED_TURNS = 80
ACTUAL_HARNESS_TURNS = 'unavailable'

BAND_LO = 0x7d4800
BAND_HI = 0x7d5a70
B_OWNER_LO = 0x7d482b
B_OWNER_HI = 0x7d4974

A1_TARGETS = (0x7d4b26, 0x7d596b)
B1_TARGETS = (0x7d48a0, 0x7d48de)
A4_ADDRS = (0x7d4a73, 0x7d4aa4, 0x7d4b26, 0x7d58fb, 0x7d596b)
B2_ADDRS = (0x7d488d, 0x7d48a0, 0x7d48de, 0x7d48f0)
FAKE_ADDRS = (0x7d4a74, 0x7d4aa5, 0x7d4b27, 0x7d58fc, 0x7d596c,
              0x7d488e, 0x7d48a1, 0x7d48df, 0x7d48f1)
MONITOR_ADDRS = set(A4_ADDRS + B2_ADDRS + FAKE_ADDRS)

EXEC_FILES = (
    BASE / '_r330/cardA/evidence.py',
    BASE / '_r330/cardA/result.txt',
    BASE / '_r330/cardA/SUMMARY_A.md',
    BASE / '_r330/cardB/evidence.py',
    BASE / '_r330/cardB/result.txt',
    BASE / '_r330/cardB/SUMMARY_B.md',
)

STORE_MNEMONICS = {
    'mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'xchg', 'add', 'adc', 'sub',
    'sbb', 'and', 'or', 'xor', 'not', 'neg', 'inc', 'dec', 'shl', 'shr', 'sar',
    'rol', 'ror', 'btc', 'btr', 'bts', 'movd', 'movq'
}
WRITE_FIRST_MNEMONICS = {
    'mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'lea', 'pop', 'add', 'adc',
    'sub', 'sbb', 'and', 'or', 'xor', 'not', 'neg', 'inc', 'dec', 'shl', 'shr',
    'sar', 'rol', 'ror', 'imul', 'btc', 'btr', 'bts'
}
REG32 = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
MEM50_RE = re.compile(
    r'\[[^\]]*(?:\b0x50\b[^\]]*\b' + REG32 + r'\b|\b' + REG32 + r'\b[^\]]*\b0x50\b)[^\]]*\]',
    re.I
)
HEX_TARGET_RE = re.compile(r'^\s*(0x[0-9a-fA-F]+)\s*$')


def split_operands(text):
    if not text.strip():
        return []
    depth = 0
    parts = []
    cur = []
    for ch in text:
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append(''.join(cur).strip())
    return parts


def direct_target(operand):
    m = HEX_TARGET_RE.match(operand)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def file_sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def fmt_row(addr, raw_bytes, mnemonic, operands):
    return f'addr=0x{addr:08x} bytes={raw_bytes} mnemonic={mnemonic} operands={operands}'


def fmt_path(path):
    return ' -> '.join(f'0x{a:08x}' for a in path)


def clean_text(text):
    return text.replace('\r', '').replace(chr(96), '')


physical_lines = 0
parsed_rows = 0
parse_failures = 0
parse_fail_samples = []
tsv_hasher = hashlib.sha256()
exact_rows = defaultdict(list)
ret_rows = []
band_rows = []
corpus_flows = []

with TSV.open('rb') as fh:
    for raw in fh:
        physical_lines += 1
        tsv_hasher.update(raw)
        line = raw.rstrip(b'\n')
        if line.endswith(b'\r'):
            line = line[:-1]
        try:
            text = line.decode('utf-8')
            fields = text.split('\t')
            if len(fields) != 4:
                raise ValueError('field_count')
            addr_s, bytes_s, mnemonic, operands = fields
            addr = int(addr_s, 16)
            if not bytes_s or not mnemonic:
                raise ValueError('empty_field')
        except Exception as exc:
            parse_failures += 1
            if len(parse_fail_samples) < 5:
                parse_fail_samples.append(f'line={physical_lines} reason={type(exc).__name__}')
            continue
        parsed_rows += 1
        mnemonic_l = mnemonic.lower()
        if addr in MONITOR_ADDRS:
            exact_rows[addr].append((addr, bytes_s, mnemonic, operands))
        if BAND_LO <= addr <= BAND_HI:
            band_rows.append((addr, bytes_s, mnemonic, operands))
        if mnemonic_l == 'ret':
            ret_rows.append((addr, bytes_s, mnemonic, operands))
        if mnemonic_l in ('call', 'jmp'):
            tgt = direct_target(operands)
            if tgt is not None and B_OWNER_LO <= tgt <= B_OWNER_HI:
                corpus_flows.append((addr, bytes_s, mnemonic, operands, tgt))

band_rows.sort(key=lambda r: r[0])
ret_addrs = sorted({r[0] for r in ret_rows})
ret_row_map = {r[0]: r for r in ret_rows}
tsv_sha = tsv_hasher.hexdigest()
pe_sha = file_sha256(PE)

try:
    import pefile
    pe_obj = pefile.PE(str(PE), fast_load=True)
    pe_image_base = int(pe_obj.OPTIONAL_HEADER.ImageBase)
    pe_sections = []
    for sec in pe_obj.sections:
        va = getattr(sec, 'VIRTUAL_ADDRESS', getattr(sec, 'VirtualAddress', None))
        vsz = getattr(sec, 'MISC_VIRTUAL_SIZE', getattr(sec, 'Misc_VirtualSize', None))
        rawsz = getattr(sec, 'SIZE_OF_RAW_DATA', getattr(sec, 'SizeOfRawData', None))
        rawptr = getattr(sec, 'POINTER_TO_RAW_DATA', getattr(sec, 'PointerToRawData', None))
        if None in (va, vsz, rawsz, rawptr):
            raise AttributeError('section_fields_unavailable')
        pe_sections.append({
            'name': sec.Name.rstrip(b'\0').decode('ascii', 'replace'),
            'va': int(va), 'vsz': int(vsz),
            'rawsz': int(rawsz), 'rawptr': int(rawptr),
        })
except Exception as exc:
    pe_obj = None
    pe_image_base = None
    pe_sections = []
    pe_error = f'{type(exc).__name__}: {exc}'
else:
    pe_error = 'none'

ANCHOR_ADDRS = tuple(sorted(set(A4_ADDRS + B2_ADDRS)))
pe_anchors = {}
with PE.open('rb') as pe_fh:
    for va in ANCHOR_ADDRS:
        rec = {
            'va': va, 'section': 'unavailable', 'rva': None, 'file_offset': None,
            'raw64': '', 'raw32': '', 'available': False
        }
        if pe_obj is not None and pe_image_base is not None and va >= pe_image_base:
            rva = va - pe_image_base
            sec = None
            for candidate in pe_sections:
                span = max(candidate['vsz'], candidate['rawsz'])
                if candidate['va'] <= rva < candidate['va'] + span:
                    sec = candidate
                    break
            if sec is not None:
                delta = rva - sec['va']
                rec['section'] = sec['name']
                rec['rva'] = rva
                if 0 <= delta < sec['rawsz'] and sec['rawsz'] - delta >= 32:
                    offset = sec['rawptr'] + delta
                    pe_fh.seek(offset)
                    raw = pe_fh.read(32)
                    if len(raw) == 32:
                        rec['file_offset'] = offset
                        rec['raw64'] = raw.hex()
                        rec['raw32'] = raw[:16].hex()
                        rec['available'] = True
        pe_anchors[va] = rec
if pe_obj is not None:
    pe_obj.close()


def exact_record(addr):
    rows = exact_rows.get(addr, [])
    if len(rows) == 1:
        return {
            'addr': addr, 'count': 1, 'bytes': rows[0][1],
            'mnemonic': rows[0][2], 'operands': rows[0][3],
            'row': fmt_row(*rows[0]), 'ok': True
        }
    return {
        'addr': addr, 'count': len(rows), 'bytes': '', 'mnemonic': '',
        'operands': '', 'row': f'addr=0x{addr:08x} count={len(rows)}', 'ok': False
    }


def compute_owner(target):
    before = [a for a in ret_addrs if a < target]
    after = [a for a in ret_addrs if a > target]
    if not before or not after:
        return {
            'target': target, 'prev_ret': None, 'next_ret': None,
            'body_first': None, 'body_last': None, 'body_count': 0,
            'inclusive_count': 0, 'ok': False
        }
    prev = max(before)
    nxt = min(after)
    body = [r for r in band_rows if prev < r[0] < nxt]
    inclusive = [r for r in band_rows if prev <= r[0] <= nxt]
    return {
        'target': target, 'prev_ret': prev, 'next_ret': nxt,
        'body_first': body[0][0] if body else None,
        'body_last': body[-1][0] if body else None,
        'body_count': len(body),
        'inclusive_count': len(inclusive),
        'ok': bool(body)
    }


owner_a1_1 = compute_owner(A1_TARGETS[0])
owner_a1_2 = compute_owner(A1_TARGETS[1])
owner_b1_1 = compute_owner(B1_TARGETS[0])
owner_b1_2 = compute_owner(B1_TARGETS[1])


def owner_rows(owner):
    if not owner['ok']:
        return []
    return [r for r in band_rows if owner['prev_ret'] < r[0] < owner['next_ret']]


def esi_writes_before(rows, target):
    writes = []
    for addr, raw_bytes, mnemonic, operands in rows:
        if addr >= target:
            continue
        ops = split_operands(operands)
        if ops and ops[0] == 'esi' and mnemonic.lower() in WRITE_FIRST_MNEMONICS:
            src = ops[1] if len(ops) > 1 else ''
            writes.append({
                'addr': addr, 'bytes': raw_bytes, 'mnemonic': mnemonic,
                'operands': operands, 'src': src,
                'row': fmt_row(addr, raw_bytes, mnemonic, operands)
            })
    return writes


def build_cfg(rows):
    nodes = [r[0] for r in rows]
    node_set = set(nodes)
    index = {a: i for i, a in enumerate(nodes)}
    succ = {}
    for i, (addr, raw_bytes, mnemonic, operands) in enumerate(rows):
        m = mnemonic.lower()
        outs = []
        nxt = nodes[i + 1] if i + 1 < len(nodes) else None
        tgt = direct_target(operands)
        if m == 'jmp':
            if tgt in node_set:
                outs.append(tgt)
        elif m.startswith('j') and m != 'jmp':
            if tgt in node_set:
                outs.append(tgt)
            if nxt is not None:
                outs.append(nxt)
        elif m == 'ret':
            outs = []
        else:
            if nxt is not None:
                outs.append(nxt)
        succ[addr] = outs
    return nodes, node_set, succ


def bfs_path(nodes, node_set, succ, start, goal, banned):
    if start not in node_set or goal not in node_set or start in banned:
        return None
    q = deque([start])
    parent = {start: None}
    while q:
        cur = q.popleft()
        if cur == goal:
            path = []
            while cur is not None:
                path.append(cur)
                cur = parent[cur]
            return list(reversed(path))
        for nxt in succ.get(cur, []):
            if nxt in banned or nxt in parent:
                continue
            parent[nxt] = cur
            q.append(nxt)
    return None


rows_a1_1 = owner_rows(owner_a1_1)
rows_a1_2 = owner_rows(owner_a1_2)
writes_a1_1 = esi_writes_before(rows_a1_1, A1_TARGETS[0])
writes_a1_2 = esi_writes_before(rows_a1_2, A1_TARGETS[1])
nodes_a1_1, node_set_a1_1, succ_a1_1 = build_cfg(rows_a1_1)
entry_a1_1 = nodes_a1_1[0] if nodes_a1_1 else None
path_73_to_target = bfs_path(nodes_a1_1, node_set_a1_1, succ_a1_1, 0x7d4a73, 0x7d4b26, set())
path_aa4_to_target = bfs_path(nodes_a1_1, node_set_a1_1, succ_a1_1, 0x7d4aa4, 0x7d4b26, set())
path_entry_bypass_aa4 = bfs_path(nodes_a1_1, node_set_a1_1, succ_a1_1, entry_a1_1, 0x7d4b26, {0x7d4aa4})
path_entry_bypass_73 = bfs_path(nodes_a1_1, node_set_a1_1, succ_a1_1, entry_a1_1, 0x7d4b26, {0x7d4a73})

field50_accesses = []
field50_stores = []
for addr, raw_bytes, mnemonic, operands in band_rows:
    ops = split_operands(operands)
    matched = [MEM50_RE.search(op) is not None for op in ops]
    if any(matched):
        rec = {
            'addr': addr, 'bytes': raw_bytes, 'mnemonic': mnemonic,
            'operands': operands,
            'style': 'destination_operand' if matched[0] else 'source_operand',
            'is_store': bool(matched[0] and mnemonic.lower() in STORE_MNEMONICS),
            'row': fmt_row(addr, raw_bytes, mnemonic, operands)
        }
        field50_accesses.append(rec)
        if rec['is_store']:
            field50_stores.append(rec)

A1_OK = (
    owner_a1_1['body_first'] == 0x7d4a10 and owner_a1_1['body_last'] == 0x7d4b8e and
    owner_a1_2['body_first'] == 0x7d58f0 and owner_a1_2['body_last'] == 0x7d5a2a
)
A1_VERDICT = 'AGREE' if A1_OK else ('UNSUPPORTED' if not (owner_a1_1['ok'] and owner_a1_2['ok']) else 'DISAGREE')

w1_ok = any(w['addr'] == 0x7d4a73 and w['bytes'] == '8bf0' and w['src'] == 'eax' for w in writes_a1_1)
w2_ok = any(w['addr'] == 0x7d4aa4 and w['bytes'] == '8b7508' and w['src'] == 'dword ptr [ebp + 8]' for w in writes_a1_1)
a2_before_ok = 0x7d4a73 < A1_TARGETS[0] and 0x7d4aa4 < A1_TARGETS[0]
a2_cfg_ok = bool(path_73_to_target and path_aa4_to_target and (path_entry_bypass_aa4 or path_entry_bypass_73))
A2_OK = w1_ok and w2_ok and a2_before_ok and a2_cfg_ok
A2_VERDICT = 'AGREE' if A2_OK else ('UNSUPPORTED' if not (owner_a1_1['ok'] and exact_rows.get(0x7d4a73) and exact_rows.get(0x7d4aa4)) else 'DISAGREE')

A3_OK = (
    len(writes_a1_2) == 1 and writes_a1_2[0]['addr'] == 0x7d58fb and
    writes_a1_2[0]['bytes'] == '8bf0' and writes_a1_2[0]['src'] == 'eax'
)
A3_VERDICT = 'AGREE' if A3_OK else ('UNSUPPORTED' if not owner_a1_2['ok'] else 'DISAGREE')

a4_expect = {0x7d4a73: '8bf0', 0x7d4aa4: '8b7508', 0x7d4b26: '8b5650',
             0x7d58fb: '8bf0', 0x7d596b: '8b7e50'}
a4_corpus_ok = all(exact_record(a)['count'] == 1 and exact_record(a)['bytes'] == b for a, b in a4_expect.items())
a4_pe_ok = all(pe_anchors[a]['available'] and pe_anchors[a]['raw64'].startswith(b) for a, b in a4_expect.items())
A4_OK = a4_corpus_ok and a4_pe_ok
A4_VERDICT = 'AGREE' if A4_OK else ('UNSUPPORTED' if not a4_corpus_ok else 'DISAGREE')

B1_OK = (
    owner_b1_1['prev_ret'] == B_OWNER_LO and owner_b1_1['next_ret'] == B_OWNER_HI and
    owner_b1_2['prev_ret'] == B_OWNER_LO and owner_b1_2['next_ret'] == B_OWNER_HI
)
B1_VERDICT = 'AGREE' if B1_OK else ('UNSUPPORTED' if not (owner_b1_1['ok'] and owner_b1_2['ok']) else 'DISAGREE')

b2_expect = {0x7d488d: '397e50', 0x7d48a0: '894650', 0x7d48de: '8b0da4cb8700'}
b2_corpus_ok = all(exact_record(a)['count'] == 1 and exact_record(a)['bytes'] == b for a, b in b2_expect.items())
b2_pe_ok = all(pe_anchors[a]['available'] and pe_anchors[a]['raw64'].startswith(b) for a, b in b2_expect.items())
f0_record = exact_record(0x7d48f0)
f0_pe_prefix = pe_anchors[0x7d48f0]['raw64'][:4] if pe_anchors[0x7d48f0]['available'] else 'unavailable'
f0_claim = '83f8??'
b2_last_ok = f0_record['bytes'] == f0_claim and f0_pe_prefix == f0_claim
B2_OK = b2_corpus_ok and b2_pe_ok and b2_last_ok
B2_VERDICT = 'AGREE' if B2_OK else ('UNSUPPORTED' if not (f0_record['count'] == 1 and pe_anchors[0x7d48f0]['available']) else 'DISAGREE')

B3_OK = len(field50_stores) == 1 and field50_stores[0]['addr'] == 0x7d48a0
B3_VERDICT = 'AGREE' if B3_OK else ('UNSUPPORTED' if not band_rows else 'DISAGREE')

B4_VERDICT = 'AGREE' if not corpus_flows else 'DISAGREE'

tsv_hash_ok = tsv_sha == EXPECTED_TSV_SHA
pe_hash_ok = pe_sha == EXPECTED_PE_SHA
row_count_ok = physical_lines == EXPECTED_ROWS and parsed_rows == EXPECTED_ROWS
exec_controls = []
for path in EXEC_FILES:
    rec = {'path': str(path), 'exists': path.exists(), 'cr': None, 'backticks': None, 'sha256': None}
    if rec['exists']:
        data = path.read_bytes()
        rec['cr'] = data.count(b'\r')
        rec['backticks'] = data.count(bytes((96,)))
        rec['sha256'] = hashlib.sha256(data).hexdigest()
    exec_controls.append(rec)
exec_ok = all(r['exists'] and r['cr'] == 0 and r['backticks'] == 0 for r in exec_controls)
C1_OK = tsv_hash_ok and pe_hash_ok and row_count_ok and parse_failures == 0 and exec_ok
C1_VERDICT = 'AGREE' if C1_OK else 'DISAGREE'

verdicts = {
    'A1': A1_VERDICT, 'A2': A2_VERDICT, 'A3': A3_VERDICT, 'A4': A4_VERDICT,
    'B1': B1_VERDICT, 'B2': B2_VERDICT, 'B3': B3_VERDICT, 'B4': B4_VERDICT,
    'C1': C1_VERDICT,
}
tally = {
    'AGREE': sum(1 for v in verdicts.values() if v == 'AGREE'),
    'DISAGREE': sum(1 for v in verdicts.values() if v == 'DISAGREE'),
    'UNSUPPORTED': sum(1 for v in verdicts.values() if v == 'UNSUPPORTED'),
}

fake_counts = [(a, exact_record(a)['count']) for a in FAKE_ADDRS]
positive_unique = [(a, exact_record(a)['count']) for a in sorted(set(A4_ADDRS + B2_ADDRS))]
pe_prefix_checks = []
for a, b in sorted(a4_expect.items()):
    pe_prefix_checks.append((a, b, pe_anchors[a]['raw64'][:len(b)] if pe_anchors[a]['available'] else 'unavailable'))
for a, b in sorted(b2_expect.items()):
    pe_prefix_checks.append((a, b, pe_anchors[a]['raw64'][:len(b)] if pe_anchors[a]['available'] else 'unavailable'))
pe_prefix_checks.append((0x7d48f0, f0_claim, f0_pe_prefix))

self_bytes = Path(__file__).read_bytes()
self_cr = self_bytes.count(b'\r')
self_backticks = self_bytes.count(bytes((96,)))

out = []
aud = []


def emit(line=''):
    out.append(str(line))


def audit(line=''):
    aud.append(str(line))


emit('AUDIT_EVIDENCE_BEGIN requested_turns=80 actual_harness_turns=unavailable')
emit('TSV path=' + str(TSV) + ' sha256=' + tsv_sha + ' expected=' + EXPECTED_TSV_SHA + ' match=' + str(tsv_hash_ok))
emit('PE path=' + str(PE) + ' sha256=' + pe_sha + ' expected=' + EXPECTED_PE_SHA + ' match=' + str(pe_hash_ok))
emit('ROWS physical=' + str(physical_lines) + ' parsed=' + str(parsed_rows) + ' expected=' + str(EXPECTED_ROWS) + ' parse_failures=' + str(parse_failures))
emit('PARSE_FAIL_SAMPLES ' + ('none' if not parse_fail_samples else '; '.join(parse_fail_samples)))
emit('BAND lo=0x%08x hi=0x%08x rows=%d ret_rows=%d' % (BAND_LO, BAND_HI, len(band_rows), len(ret_addrs)))
emit('SECTION=OWNERS')
for name, owner in (('A1_1', owner_a1_1), ('A1_2', owner_a1_2), ('B1_1', owner_b1_1), ('B1_2', owner_b1_2)):
    emit('OWNER %s target=0x%08x prev_ret=%s next_ret=%s body=%s..%s body_rows=%d inclusive_rows=%d' % (
        name, owner['target'],
        ('0x%08x' % owner['prev_ret']) if owner['prev_ret'] is not None else 'none',
        ('0x%08x' % owner['next_ret']) if owner['next_ret'] is not None else 'none',
        ('0x%08x' % owner['body_first']) if owner['body_first'] is not None else 'none',
        ('0x%08x' % owner['body_last']) if owner['body_last'] is not None else 'none',
        owner['body_count'], owner['inclusive_count']
    ))
    for key in ('prev_ret', 'next_ret'):
        addr = owner[key]
        if addr is not None and addr in ret_row_map:
            emit('  RET %s %s' % (key, fmt_row(*ret_row_map[addr])))
emit('SECTION=EXACT_ROWS')
for addr in sorted(set(A4_ADDRS + B2_ADDRS)):
    rec = exact_record(addr)
    emit('EXACT 0x%08x occurrences=%d %s' % (addr, rec['count'], rec['row']))
emit('SECTION=A2_ESI')
emit('A2 writes_before_target_count=%d' % len(writes_a1_1))
for w in writes_a1_1:
    emit('  ESI_WRITE ' + w['row'] + ' src=' + w['src'])
emit('A2 path_73_to_target=' + (fmt_path(path_73_to_target) if path_73_to_target else 'none'))
emit('A2 path_aa4_to_target=' + (fmt_path(path_aa4_to_target) if path_aa4_to_target else 'none'))
emit('A2 path_entry_bypass_aa4=' + (fmt_path(path_entry_bypass_aa4) if path_entry_bypass_aa4 else 'none'))
emit('A2 path_entry_bypass_73=' + (fmt_path(path_entry_bypass_73) if path_entry_bypass_73 else 'none'))
emit('SECTION=A3_ESI')
emit('A3 writes_before_target_count=%d' % len(writes_a1_2))
for w in writes_a1_2:
    emit('  ESI_WRITE ' + w['row'] + ' src=' + w['src'])
emit('SECTION=B3_FIELD50')
emit('FIELD50_ACCESS count=%d store_count=%d' % (len(field50_accesses), len(field50_stores)))
for rec in field50_accesses:
    emit('  ACCESS ' + rec['row'] + ' style=' + rec['style'] + ' is_store=' + str(rec['is_store']))
emit('SECTION=B4_FLOW')
emit('DIRECT_CALL_JMP_INTO_B_OWNER count=%d' % len(corpus_flows))
for addr, raw_bytes, mnemonic, operands, tgt in corpus_flows:
    emit('  FLOW ' + fmt_row(addr, raw_bytes, mnemonic, operands) + ' target=0x%08x' % tgt)
emit('SECTION=PE_ANCHORS image_base=%s pe_error=%s' % (str(pe_image_base), pe_error))
for va in ANCHOR_ADDRS:
    rec = pe_anchors[va]
    emit('PE_ANCHOR va=0x%08x section=%s rva=%s file_offset=%s raw32=%s available=%s' % (
        va, rec['section'],
        ('0x%08x' % rec['rva']) if rec['rva'] is not None else 'none',
        ('0x%08x' % rec['file_offset']) if rec['file_offset'] is not None else 'none',
        rec['raw64'], str(rec['available'])
    ))
emit('SECTION=PE_PREFIX_CHECKS')
for addr, expected, actual in pe_prefix_checks:
    emit('  PREFIX va=0x%08x expected=%s actual=%s match=%s' % (addr, expected, actual, str(expected == actual)))
emit('SECTION=CONTROLS')
emit('POSITIVE_UNIQUE ' + '; '.join('0x%08x=%d' % (a, c) for a, c in positive_unique))
emit('FAKE_NEGATIVE ' + '; '.join('0x%08x=%d' % (a, c) for a, c in fake_counts))
for rec in exec_controls:
    emit('EXEC_FILE path=%s exists=%s cr=%s backticks=%s sha256=%s' % (
        rec['path'], str(rec['exists']), str(rec['cr']), str(rec['backticks']), str(rec['sha256'])))
emit('SELF_CONTROL evidence_cr=%d evidence_backticks=%d' % (self_cr, self_backticks))
emit('SECTION=VERDICTS')
for key in ('A1', 'A2', 'A3', 'A4', 'B1', 'B2', 'B3', 'B4', 'C1'):
    emit(key + '=' + verdicts[key])
emit('TALLY AGREE=%d DISAGREE=%d UNSUPPORTED=%d' % (tally['AGREE'], tally['DISAGREE'], tally['UNSUPPORTED']))
emit('AUDIT_EVIDENCE_END')

audit('# R330 independent audit')
audit('')
audit('Requested turns: 80')
audit('Actual harness turns: unavailable')
audit('')
audit('## Verdict table')
audit('')
audit('| Claim | Verdict | Basis |')
audit('| --- | --- | --- |')
audit('| A1 | ' + A1_VERDICT + ' | nearest ret rows and strict body endpoints recomputed from corpus |')
audit('| A2 | ' + A2_VERDICT + ' | two decoded esi writes and local CFG bypass paths recomputed from corpus |')
audit('| A3 | ' + A3_VERDICT + ' | esi-write census before 0x7d596b inside strict owner |')
audit('| A4 | ' + A4_VERDICT + ' | exact corpus rows and bounded PE raw prefixes |')
audit('| B1 | ' + B1_VERDICT + ' | nearest ret rows before and after both B targets |')
audit('| B2 | ' + B2_VERDICT + ' | exact corpus rows and bounded PE raw prefixes; 0x7d48f0 is not 83f8?? |')
audit('| B3 | ' + B3_VERDICT + ' | register-based [reg+0x50] store census in 0x7d4800..0x7d5a70 |')
audit('| B4 | ' + B4_VERDICT + ' | whole-corpus direct call and jmp target scan into 0x7d482b..0x7d4974 |')
audit('| C1 | ' + C1_VERDICT + ' | row count, parse failures, hashes and executor deliverable LF controls |')
audit('')
audit('Final tally: AGREE=' + str(tally['AGREE']) + ' DISAGREE=' + str(tally['DISAGREE']) + ' UNSUPPORTED=' + str(tally['UNSUPPORTED']))
audit('')
audit('## Inputs and exact counts')
audit('')
audit('TSV path: ' + str(TSV))
audit('TSV sha256: ' + tsv_sha + ' expected: ' + EXPECTED_TSV_SHA + ' match: ' + str(tsv_hash_ok))
audit('PE path: ' + str(PE))
audit('PE sha256: ' + pe_sha + ' expected: ' + EXPECTED_PE_SHA + ' match: ' + str(pe_hash_ok))
audit('Physical lines: ' + str(physical_lines) + ' expected: ' + str(EXPECTED_ROWS) + ' match: ' + str(row_count_ok))
audit('Parsed rows: ' + str(parsed_rows) + ' parse failures: ' + str(parse_failures))
audit('Band rows 0x7d4800..0x7d5a70: ' + str(len(band_rows)))
audit('Ret rows in whole corpus: ' + str(len(ret_addrs)))
audit('Field-0x50 accesses in band: ' + str(len(field50_accesses)) + ' stores: ' + str(len(field50_stores)))
audit('Direct call or jmp rows targeting B owner: ' + str(len(corpus_flows)))
audit('')
audit('## Owner recomputation')
audit('')
audit('| Target | Previous ret | Next ret | Strict body first | Strict body last | Body rows |')
audit('| --- | --- | --- | --- | --- | --- |')
for name, owner in (('0x7d4b26', owner_a1_1), ('0x7d596b', owner_a1_2), ('0x7d48a0', owner_b1_1), ('0x7d48de', owner_b1_2)):
    audit('| %s | %s | %s | %s | %s | %d |' % (
        name,
        ('0x%08x' % owner['prev_ret']) if owner['prev_ret'] is not None else 'none',
        ('0x%08x' % owner['next_ret']) if owner['next_ret'] is not None else 'none',
        ('0x%08x' % owner['body_first']) if owner['body_first'] is not None else 'none',
        ('0x%08x' % owner['body_last']) if owner['body_last'] is not None else 'none',
        owner['body_count']
    ))
audit('')
audit('A1 claim intervals were 0x7d4a10..0x7d4b8e and 0x7d58f0..0x7d5a2a.')
audit('B1 claim interval was ret-boundary form 0x7d482b..0x7d4974; body rows are reported in the table above.')
audit('')
audit('## Exact corpus rows')
audit('')
audit('| Address | Occurrences | Bytes | Mnemonic | Operands |')
audit('| --- | --- | --- | --- | --- |')
for addr in sorted(set(A4_ADDRS + B2_ADDRS)):
    rec = exact_record(addr)
    audit('| 0x%08x | %d | %s | %s | %s |' % (addr, rec['count'], rec['bytes'], rec['mnemonic'], rec['operands']))
audit('')
audit('## A2 and A3 esi evidence')
audit('')
audit('Family 1 esi writes before 0x7d4b26: ' + str(len(writes_a1_1)))
for w in writes_a1_1:
    audit('- ' + w['row'] + ' src=' + w['src'])
audit('Path 0x7d4a73 to 0x7d4b26: ' + (fmt_path(path_73_to_target) if path_73_to_target else 'none'))
audit('Path 0x7d4aa4 to 0x7d4b26: ' + (fmt_path(path_aa4_to_target) if path_aa4_to_target else 'none'))
audit('Entry path to 0x7d4b26 bypassing 0x7d4aa4: ' + (fmt_path(path_entry_bypass_aa4) if path_entry_bypass_aa4 else 'none'))
audit('Entry path to 0x7d4b26 bypassing 0x7d4a73: ' + (fmt_path(path_entry_bypass_73) if path_entry_bypass_73 else 'none'))
audit('Family 2 esi writes before 0x7d596b: ' + str(len(writes_a1_2)))
for w in writes_a1_2:
    audit('- ' + w['row'] + ' src=' + w['src'])
audit('')
audit('## B3 field-0x50 census')
audit('')
audit('| Address | Bytes | Mnemonic | Operands | Style | Store |')
audit('| --- | --- | --- | --- | --- | --- |')
for rec in field50_accesses:
    audit('| 0x%08x | %s | %s | %s | %s | %s |' % (
        rec['addr'], rec['bytes'], rec['mnemonic'], rec['operands'], rec['style'], str(rec['is_store'])))
audit('')
audit('## B4 direct flows into 0x7d482b..0x7d4974')
audit('')
audit('| Source | Target | Bytes | Mnemonic | Operands |')
audit('| --- | --- | --- | --- | --- |')
for addr, raw_bytes, mnemonic, operands, tgt in corpus_flows:
    audit('| 0x%08x | 0x%08x | %s | %s | %s |' % (addr, tgt, raw_bytes, mnemonic, operands))
if not corpus_flows:
    audit('| none | none | none | none | none |')
audit('')
audit('## PE anchors')
audit('')
audit('Image base: ' + str(pe_image_base) + ' PE parse error: ' + pe_error)
audit('| VA | Section | RVA | File offset | Raw 32 bytes | Available |')
audit('| --- | --- | --- | --- | --- | --- |')
for va in ANCHOR_ADDRS:
    rec = pe_anchors[va]
    audit('| 0x%08x | %s | %s | %s | %s | %s |' % (
        va, rec['section'],
        ('0x%08x' % rec['rva']) if rec['rva'] is not None else 'none',
        ('0x%08x' % rec['file_offset']) if rec['file_offset'] is not None else 'none',
        rec['raw64'], str(rec['available'])))
audit('')
audit('Prefix checks:')
for addr, expected, actual in pe_prefix_checks:
    audit('- 0x%08x expected=%s actual=%s match=%s' % (addr, expected, actual, str(expected == actual)))
audit('')
audit('## Controls')
audit('')
audit('Positive exact-row uniqueness: ' + '; '.join('0x%08x=%d' % (a, c) for a, c in positive_unique))
audit('Fake-address absence: ' + '; '.join('0x%08x=%d' % (a, c) for a, c in fake_counts))
audit('Evidence script CR bytes: ' + str(self_cr) + ' backticks: ' + str(self_backticks))
audit('Executor deliverables:')
audit('| File | Exists | CR | Backticks | sha256 |')
audit('| --- | --- | --- | --- | --- |')
for rec in exec_controls:
    audit('| %s | %s | %s | %s | %s |' % (
        rec['path'], str(rec['exists']), str(rec['cr']), str(rec['backticks']), str(rec['sha256'])))
audit('')
audit('No gamemd.exe execution, no whole-text detail disassembly, one TSV stream and bounded PE reads only.')

result_text = clean_text('\n'.join(out) + '\n')
audit_text = clean_text('\n'.join(aud) + '\n')
RESULT.write_bytes(result_text.encode('utf-8'))
AUDIT.write_bytes(audit_text.encode('utf-8'))

output_hashes = {}
for path in (RESULT, AUDIT, Path(__file__)):
    data = path.read_bytes()
    output_hashes[str(path)] = {
        'sha256': hashlib.sha256(data).hexdigest(),
        'lines': data.count(b'\n'),
        'cr': data.count(b'\r'),
        'backticks': data.count(bytes((96,))),
    }

print('AUDIT_DONE requested_turns=80 actual_harness_turns=unavailable')
print('TALLY AGREE=%d DISAGREE=%d UNSUPPORTED=%d' % (tally['AGREE'], tally['DISAGREE'], tally['UNSUPPORTED']))
for key in ('A1', 'A2', 'A3', 'A4', 'B1', 'B2', 'B3', 'B4', 'C1'):
    print('%s=%s' % (key, verdicts[key]))
for path, rec in output_hashes.items():
    print('OUTPUT path=%s sha256=%s lines=%d cr=%d backticks=%d' % (
        path, rec['sha256'], rec['lines'], rec['cr'], rec['backticks']))
