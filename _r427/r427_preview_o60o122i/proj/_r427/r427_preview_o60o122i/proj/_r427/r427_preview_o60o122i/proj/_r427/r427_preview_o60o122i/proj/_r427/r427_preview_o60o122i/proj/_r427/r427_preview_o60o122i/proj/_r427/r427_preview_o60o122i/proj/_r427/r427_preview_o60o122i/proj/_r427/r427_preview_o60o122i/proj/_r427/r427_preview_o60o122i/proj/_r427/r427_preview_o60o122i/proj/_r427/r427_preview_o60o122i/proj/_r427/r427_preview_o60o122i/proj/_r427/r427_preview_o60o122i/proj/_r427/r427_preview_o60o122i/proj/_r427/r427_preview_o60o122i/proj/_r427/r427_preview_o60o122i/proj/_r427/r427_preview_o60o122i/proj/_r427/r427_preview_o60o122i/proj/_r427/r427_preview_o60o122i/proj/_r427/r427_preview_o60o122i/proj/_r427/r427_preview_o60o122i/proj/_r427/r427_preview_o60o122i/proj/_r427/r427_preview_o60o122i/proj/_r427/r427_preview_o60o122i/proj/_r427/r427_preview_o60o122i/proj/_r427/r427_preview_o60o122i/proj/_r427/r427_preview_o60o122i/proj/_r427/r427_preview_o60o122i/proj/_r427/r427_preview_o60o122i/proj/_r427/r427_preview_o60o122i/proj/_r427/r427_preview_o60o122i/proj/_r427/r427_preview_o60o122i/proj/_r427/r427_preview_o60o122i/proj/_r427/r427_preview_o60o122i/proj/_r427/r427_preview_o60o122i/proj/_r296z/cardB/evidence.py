#!/usr/bin/env python3
import hashlib
import os
import re
import struct
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

import capstone
import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
OUT = ROOT / '_r296z' / 'cardB'
OUT.mkdir(parents=True, exist_ok=True)

EXPECT_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
EXPECT_IMAGE_BASE = 0x400000
REAL = ('0xb782c4', '0xb782d8')
FAKE = ('0xb782c5', '0xb782d9')
CALL_TARGETS = ('0x7c9430', '0x7c8b3d')
CODE_VAS = (0x7c9430, 0x7c9442, 0x7c8b3d, 0x7c93e8)
DUMP_VAS = (0xb782c4, 0xb782c5, 0xb782d8, 0xb782d9, 0x7c9430, 0x7c8b3d, 0x7c9442, 0x7c93e8)
HEX_TOKEN = re.compile(r'0x[0-9a-fA-F]+')
IMAGE_SCN_MEM_WRITE = 0x80000000

WRITE_FIRST = {
    'mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'lea', 'add', 'sub', 'adc', 'sbb',
    'and', 'or', 'xor', 'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sal', 'sar',
    'rol', 'ror', 'rcl', 'rcr', 'imul', 'xadd', 'xchg', 'bts', 'btr', 'btc',
    'cmpxchg', 'cmpxchg8b', 'stosb', 'stosw', 'stosd',
}
READ_FIRST = {'cmp', 'test', 'push', 'pushad', 'pushfd', 'pushf', 'bt'}
CONTROL_FLOW = {'call', 'jmp', 'ljmp', 'je', 'jne', 'jz', 'jnz', 'ja', 'jae', 'jb', 'jbe',
                'jg', 'jge', 'jl', 'jle', 'jo', 'jno', 'js', 'jns', 'jp', 'jnp',
                'loop', 'loope', 'loopne'}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def tokens(s):
    return {m.group(0).lower() for m in HEX_TOKEN.finditer(s)}


def first_operand_hex(s):
    op0 = s.split(',', 1)[0].strip().lower()
    return op0 if HEX_TOKEN.fullmatch(op0) else None


def classify(mnemonic, operands, token):
    toks = tokens(operands)
    if token not in toks:
        return 'not_present'
    m = mnemonic.lower()
    op0 = operands.split(',', 1)[0].strip().lower()
    has_first = token in tokens(op0)
    if m in CONTROL_FLOW:
        return 'call_target' if m == 'call' else 'other'
    if m in READ_FIRST:
        return 'source_read'
    if m in WRITE_FIRST:
        return 'dest_write' if has_first else 'source_read'
    return 'other' if has_first else 'source_read'


@dataclass
class Hit:
    row: dict
    matched: tuple
    classes: tuple
    before: list = field(default_factory=list)
    after: list = field(default_factory=list)


def fmt_row(r, prefix=''):
    return (f"{prefix}L{r['line']} A={r['addr']} B={r['bytes']} M={r['mnemonic']} "
            f"O={r['operands']} BID={r['body_id']} BST={r['body_start']} BIX={r['body_idx']}")


def nearest_rows(hit, n=12):
    cand = []
    seen = set()
    for r in hit.before + [hit.row] + hit.after:
        if r['line'] not in seen:
            seen.add(r['line'])
            cand.append(r)
    cand.sort(key=lambda r: (abs(r['body_idx'] - hit.row['body_idx']), r['body_idx']))
    return cand[:n]


lines = []
def emit(s=''):
    lines.append(s)


tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
assert tsv_sha == EXPECT_TSV_SHA, ('TSV sha256 mismatch', tsv_sha)
assert pe_sha == EXPECT_PE_SHA, ('PE sha256 mismatch', pe_sha)

pe = pefile.PE(str(PE))
assert pe.OPTIONAL_HEADER.ImageBase == EXPECT_IMAGE_BASE

emit('R296Z CARD B STATIC EVIDENCE')
emit(f'TSV_SHA256={tsv_sha} PE_SHA256={pe_sha} EXPECTED_ROWS={EXPECT_ROWS} IMAGE_BASE=0x{pe.OPTIONAL_HEADER.ImageBase:x}')

hist = Counter()
all_hits = []
fake_hits = []
bodies = {}
call_counts = Counter({t: 0 for t in CALL_TARGETS})
call_sites = {t: [] for t in CALL_TARGETS}
helper_bodies = {t: {'rows': [], 'done': False} for t in CALL_TARGETS}
helper_bodies.update({'0x7c9442': {'rows': [], 'done': False},
                      '0x7c93e8': {'rows': [], 'done': False}})
current = {'id': 0, 'start': None, 'rows': [], 'count': 0, 'last12': deque(maxlen=12)}
pending = []
row_count = 0

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for lineno, raw in enumerate(f, 1):
        row_count += 1
        parts = raw.rstrip('\n').split('\t')
        assert len(parts) == 4, (lineno, len(parts))
        addr, bts, mnem, ops = parts
        ai = int(addr, 16)
        row = {'line': lineno, 'addr': addr, 'bytes': bts, 'mnemonic': mnem,
               'operands': ops, 'addr_i': ai}

        if current['start'] is None:
            current['id'] += 1
            current['start'] = addr
            current['rows'] = []
            current['count'] = 0
            current['last12'] = deque(maxlen=12)
        row['body_id'] = current['id']
        row['body_start'] = current['start']
        row['body_idx'] = current['count'] + 1
        current['count'] += 1
        if current['count'] <= 30:
            current['rows'].append(row)
        current['last12'].append(row)

        for h in pending:
            if (h.row['body_id'] == current['id'] and row['body_idx'] > h.row['body_idx']
                    and len(h.after) < 12):
                h.after.append(row)
        pending = [h for h in pending if len(h.after) < 12]

        toks = tokens(ops)
        matched_real = tuple(t for t in REAL if t in toks)
        matched_fake = tuple(t for t in FAKE if t in toks)
        if matched_fake:
            fake_hits.append({'line': lineno, 'addr': addr, 'bytes': bts,
                              'mnemonic': mnem, 'operands': ops, 'matched': matched_fake})

        if matched_real:
            classes = tuple(classify(mnem, ops, t) for t in matched_real)
            hit = Hit(row=row, matched=matched_real, classes=classes,
                      before=list(current['last12'])[:-1])
            all_hits.append(hit)
            pending.append(hit)
            bid = current['id']
            rec = bodies.get(bid)
            if rec is None:
                rec = {'start': current['start'], 'count': 0, 'rows': None, 'hits': []}
                bodies[bid] = rec
            rec['hits'].append(hit)
            for t, cls in zip(matched_real, classes):
                hist[(t, cls, mnem, current['start'])] += 1

        if mnem.lower() == 'call':
            op0 = first_operand_hex(ops)
            if op0 in call_counts:
                call_counts[op0] += 1
                if len(call_sites[op0]) < 10:
                    call_sites[op0].append(dict(row))

        if mnem.lower() == 'ret':
            bid = current['id']
            if bid in bodies:
                rec = bodies[bid]
                rec['count'] = current['count']
                rec['rows'] = current['rows'] if current['count'] <= 30 else None
            pending = [h for h in pending if h.row['body_id'] != bid]
            current['start'] = None

assert row_count == EXPECT_ROWS, ('TSV row count mismatch', row_count)
assert not fake_hits, ('fake exact-token controls must have zero hits', fake_hits[:3])

emit(f'ROWS_STREAMED={row_count} REAL_HITS={len(all_hits)} FAKE_HITS={len(fake_hits)}')
emit('FAKE_CONTROL_ASSERT=PASS exact tokens 0xb782c5=0 0xb782d9=0')
for t in REAL:
    subset = [h for h in all_hits if t in h.matched]
    cls_counts = Counter(c for h in subset for tt, c in zip(h.matched, h.classes) if tt == t)
    emit(f'COUNTS {t} hits={len(subset)} ' + ' '.join(f'{k}={v}' for k, v in sorted(cls_counts.items())))
    emit(f'FIRST20 {t} lines=' + ','.join(str(h.row['line']) for h in subset[:20]))

emit('HIT_ROWS_ALL exact token matches')
for h in all_hits:
    emit(fmt_row(h.row, prefix=f"T={','.join(h.matched)} C={','.join(h.classes)} "))

emit('HISTOGRAM target class mnemonic body_start count')
for (t, cls, mnem, bstart), n in sorted(hist.items()):
    emit(f'HIST {t} {cls} {mnem} {bstart} {n}')

emit('BODY_CONTEXTS ret-bounded; at most 12 rows emitted per selected hit')
for bid in sorted(bodies):
    rec = bodies[bid]
    hs = rec['hits']
    if rec['rows'] is not None:
        selected = rec['rows'][:12]
        reason = f"small_body_rows={rec['count']}"
    else:
        seen = set()
        selected = []
        for h in hs:
            for r in nearest_rows(h):
                if r['line'] not in seen:
                    seen.add(r['line'])
                    selected.append(r)
        reason = f"large_body_rows={rec['count']} nearest12_per_hit"
    hit_lines = ','.join(str(h.row['line']) for h in hs)
    emit(f"BODY BID={bid} START={rec['start']} ROWS={rec['count']} HIT_LINES={hit_lines} {reason}")
    for r in selected:
        emit(fmt_row(r, prefix='  '))

emit('CALL_TARGET_COUNTS')
for t in CALL_TARGETS:
    emit(f'CALL {t} count={call_counts[t]}')
    for r in call_sites[t]:
        emit(f"  {fmt_row(r, prefix='')}")

def section_map(va, n):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        name = s.Name.decode('utf-8', 'replace').rstrip('\x00')
        delta = rva - s.VirtualAddress
        if 0 <= delta and delta + n <= s.SizeOfRawData:
            return {'section': name, 'delta': delta, 'raw_backed': True,
                    'writable': bool(s.Characteristics & IMAGE_SCN_MEM_WRITE),
                    'file_off': s.PointerToRawData + delta,
                    'rawsize': s.SizeOfRawData, 'chars': s.Characteristics}
    for s in pe.sections:
        name = s.Name.decode('utf-8', 'replace').rstrip('\x00')
        delta = rva - s.VirtualAddress
        vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if 0 <= delta and delta + n <= vsize:
            return {'section': name, 'delta': delta, 'raw_backed': False,
                    'writable': bool(s.Characteristics & IMAGE_SCN_MEM_WRITE),
                    'file_off': None, 'rawsize': s.SizeOfRawData,
                    'virtual_size': vsize, 'chars': s.Characteristics}
    return {'section': None, 'delta': None, 'raw_backed': False, 'writable': None,
            'file_off': None, 'rawsize': None, 'chars': None}

dumps = {}
with open(PE, 'rb') as f:
    for va in DUMP_VAS:
        m = section_map(va, 16)
        data = None
        if m['raw_backed']:
            f.seek(m['file_off'])
            data = f.read(16)
            assert len(data) == 16, (hex(va), len(data))
        dumps[va] = {'map': m, 'data': data,
                     'dword': int.from_bytes(data[:4], 'little') if data else 0,
                     'origin': 'file_bytes' if data else 'PE_zero_fill_no_raw_backing'}

def collect_ret_body(start_addr):
    body = []
    target = int(start_addr, 16)
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        started = False
        for lineno, raw in enumerate(f, 1):
            parts = raw.rstrip('\n').split('\t')
            ai = int(parts[0], 16)
            if not started and ai != target:
                continue
            started = True
            body.append({'line': lineno, 'addr': parts[0], 'bytes': parts[1],
                         'mnemonic': parts[2], 'operands': parts[3], 'addr_i': ai,
                         'body_id': f'helper-{start_addr}', 'body_start': start_addr,
                         'body_idx': len(body) + 1})
            if parts[2].lower().startswith('ret'):
                break
    return body

for t, hb in helper_bodies.items():
    hb['rows'] = collect_ret_body(t)
    hb['done'] = bool(hb['rows'] and hb['rows'][-1]['mnemonic'].lower().startswith('ret'))

emit('PE_BOUNDED_DUMPS n=16')
for va in DUMP_VAS:
    d = dumps[va]
    m = d['map']
    raw = d['data'].hex() if d['data'] else 'unavailable'
    emit(f"DUMP VA=0x{va:x} SECTION={m['section']} WRITABLE={m['writable']} "
         f"RAW_BACKED={m['raw_backed']} FILE_OFF={m['file_off']} DELTA={m['delta']} "
         f"RAW16={raw} DWORD_LE=0x{d['dword']:08x} ORIGIN={d['origin']}")
for base, ctrl in ((0xb782c4, 0xb782c5), (0xb782d8, 0xb782d9)):
    a, b = dumps[base]['dword'], dumps[ctrl]['dword']
    emit(f"PLUS1_CONTROL BASE=0x{base:x} CTRL=0x{ctrl:x} BASE_DWORD=0x{a:08x} "
         f"CTRL_DWORD=0x{b:08x} DIFFERS={a != b} NOTE=exact_token_fake_controls_zero")

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True


def canonical_operand(s):
    s = re.sub(r'\s+', '', s.lower())
    s = s.replace('dwordptr', 'dwordptr')
    if s.startswith('-0x'):
        s = '0x' + format((int(s, 16)) & 0xffffffff, 'x')
    return s


def canon_insn(mnemonic, op_str):
    m = mnemonic.lower()
    o = canonical_operand(op_str)
    if m == 'call' and o.startswith('0x'):
        try:
            target = int(o, 16)
            rel = target - (current_va + current_insn_size)
            o = f'rel{rel}'
        except ValueError:
            pass
    return m, o


emit('CAPSTONE_DETAIL_COMPARE detail=True one disasm call per VA')
for va in CODE_VAS:
    data = dumps[va]['data']
    assert data is not None
    insns = list(md.disasm(data, va))
    trows = [r for r in helper_bodies.get(f'0x{va:x}', {}).get('rows', [])]
    emitted = []
    for insn, trow in zip(insns, trows):
        if trow['addr_i'] != insn.address:
            break
        current_va = insn.address
        current_insn_size = insn.size
        ci = canon_insn(insn.mnemonic, insn.op_str)
        ti = canon_insn(trow['mnemonic'], trow['operands'])
        byte_match = trow['bytes'].lower().startswith(insn.bytes.hex())
        emitted.append((ci == ti and byte_match, f"{insn.mnemonic} {insn.op_str}",
                        f"{trow['mnemonic']} {trow['operands']}"))
    n = len(emitted)
    matches = sum(1 for ok, _, _ in emitted if ok)
    emit(f"DIS VA=0x{va:x} INSNS=" + '; '.join(f"{insn.mnemonic} {insn.op_str}" for insn in insns[:8]))
    emit(f"COMPARE VA=0x{va:x} compared={n} matched={matches} tsv_rows={len(trows)} tsv_first="
         + '; '.join(f"{r['mnemonic']} {r['operands']}" for r in trows[:4]))

emit('HELPER_BODIES_FROM_TSV all rows')
for t in CALL_TARGETS:
    emit(f'HELPER {t} rows={len(helper_bodies[t]["rows"])} done={helper_bodies[t]["done"]}')
    for r in helper_bodies[t]['rows']:
        emit(fmt_row(r, prefix='  '))
emit('CALLEE_BODIES_FROM_TSV all rows')
for t in ('0x7c9442', '0x7c93e8'):
    emit(f'CALLEE {t} rows={len(helper_bodies[t]["rows"])} done={helper_bodies[t]["done"]}')
    for r in helper_bodies[t]['rows']:
        emit(fmt_row(r, prefix='  '))

writes_c4 = sum(1 for h in all_hits
                if '0xb782c4' in h.matched and 'dest_write' in
                tuple(c for tt, c in zip(h.matched, h.classes) if tt == '0xb782c4'))
writes_d8 = sum(1 for h in all_hits
                if '0xb782d8' in h.matched and 'dest_write' in
                tuple(c for tt, c in zip(h.matched, h.classes) if tt == '0xb782d8'))
initial_c4 = dumps[0xb782c4]['dword']
initial_d8 = dumps[0xb782d8]['dword']
nonzero_c4 = dumps[0xb782c4]['data'] is not None and any(dumps[0xb782c4]['data'][:4])
if writes_c4 >= 1 and nonzero_c4:
    verdict = 'H1'
elif writes_c4 == 0 and not nonzero_c4:
    verdict = 'H2'
else:
    verdict = 'H3'
turn_keys = sorted(k for k in os.environ if 'TURN' in k.upper())
turn_info = ','.join(f'{k}={os.environ[k]}' for k in turn_keys) or 'unavailable'
emit('SUMMARY_B')
emit(f'VERDICT={verdict}')
emit(f'WRITES_0xb782c4={writes_c4} WRITES_0xb782d8={writes_d8}')
emit(f'INITIAL_DWORD_0xb782c4=0x{initial_c4:08x} INITIAL_DWORD_0xb782d8=0x{initial_d8:08x}')
emit(f'INITIAL_ORIGIN_0xb782c4={dumps[0xb782c4]["origin"]} INITIAL_ORIGIN_0xb782d8={dumps[0xb782d8]["origin"]}')
emit(f'SECTION_0xb782c4={dumps[0xb782c4]["map"]["section"]} WRITABLE_0xb782c4={dumps[0xb782c4]["map"]["writable"]} '
     f'SECTION_0xb782d8={dumps[0xb782d8]["map"]["section"]} WRITABLE_0xb782d8={dumps[0xb782d8]["map"]["writable"]}')
emit(f'INITIAL_NONZERO_0xb782c4={nonzero_c4}')
emit(f'CALL_COUNTS 0x7c9430={call_counts["0x7c9430"]} 0x7c8b3d={call_counts["0x7c8b3d"]}')
emit(f'TSV_SHA256={tsv_sha} PE_SHA256={pe_sha} ROWS={row_count}')
emit(f'REQUESTED_TURNS=80 ACTUAL_TURN_COUNT={turn_info}')

result = '\n'.join(lines) + '\n'
assert '\r' not in result and '`' not in result
assert result.count('\n') <= 400, ('result.txt line budget exceeded', result.count('\n'))
with open(OUT / 'result.txt', 'w', encoding='utf-8', newline='\n') as f:
    f.write(result)

summary = '\n'.join(lines[lines.index('SUMMARY_B'):]) + '\n'
assert '\r' not in summary and '`' not in summary
with open(OUT / 'SUMMARY_B.md', 'w', encoding='utf-8', newline='\n') as f:
    f.write(summary)

print(result)
pe.close()
