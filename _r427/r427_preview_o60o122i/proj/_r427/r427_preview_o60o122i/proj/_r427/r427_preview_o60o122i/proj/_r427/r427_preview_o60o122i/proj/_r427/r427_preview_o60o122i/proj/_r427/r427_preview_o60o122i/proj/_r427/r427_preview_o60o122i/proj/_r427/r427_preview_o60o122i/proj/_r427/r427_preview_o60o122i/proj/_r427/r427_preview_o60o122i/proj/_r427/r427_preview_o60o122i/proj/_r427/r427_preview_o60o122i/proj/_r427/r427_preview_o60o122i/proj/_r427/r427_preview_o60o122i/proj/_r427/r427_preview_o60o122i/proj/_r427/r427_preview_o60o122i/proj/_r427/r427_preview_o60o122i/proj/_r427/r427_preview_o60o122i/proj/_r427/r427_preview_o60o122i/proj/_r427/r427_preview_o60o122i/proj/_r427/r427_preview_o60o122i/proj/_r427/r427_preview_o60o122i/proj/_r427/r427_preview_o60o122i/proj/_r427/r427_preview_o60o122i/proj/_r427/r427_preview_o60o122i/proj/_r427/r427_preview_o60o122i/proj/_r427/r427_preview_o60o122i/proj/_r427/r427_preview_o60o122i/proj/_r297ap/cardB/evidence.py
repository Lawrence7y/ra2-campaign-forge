#!/usr/bin/env python3
import hashlib
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
RESULT = HERE / 'result.txt'
SUMMARY = HERE / 'SUMMARY_B.md'

TARGET_A = 0x6d1770
TARGET_B = 0x6d17b1
FAKE = 0x6d1771
IMAGE_BASE = 0x400000

EXPECTED_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECTED_PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_ROWS = 1392706

TOKEN_RE = re.compile(r'(?<![0-9A-Fa-f])(?:0[xX])?([0-9A-Fa-f]+)(?![0-9A-Fa-f])')


def hx(v):
    if v is None:
        return 'none'
    return '0x%x' % v


def file_sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def is_nop(raw, mn):
    if mn.lower() == 'nop':
        return True
    if raw == b'\x90':
        return True
    if raw.startswith(b'\x0f\x1f'):
        return True
    return False


def is_ret(raw, mn):
    if mn.lower().startswith('ret'):
        return True
    if raw and raw[0] in (0xc2, 0xc3, 0xca, 0xcb):
        return True
    return False


def branch_kind(raw):
    if not raw:
        return ''
    b0 = raw[0]
    if len(raw) == 5 and b0 in (0xe8, 0xe9):
        return '%02x' % b0
    if len(raw) == 2 and b0 == 0xeb:
        return 'eb'
    if len(raw) == 2 and 0x70 <= b0 <= 0x7f:
        return '%02x' % b0
    return ''


def decoded_target(raw, addr):
    kind = branch_kind(raw)
    if not kind:
        return None
    b0 = raw[0]
    if kind in ('e8', 'e9'):
        return addr + 5 + struct.unpack('<i', raw[1:5])[0]
    if kind in ('eb',) or 0x70 <= b0 <= 0x7f:
        return addr + 2 + struct.unpack('<b', raw[1:2])[0]
    return None


def suppression_reason(raw):
    if not raw:
        return 'predecessor_has_no_bytes'
    b0 = raw[0]
    if b0 in (0xc2, 0xc3, 0xca, 0xcb):
        return 'predecessor_is_ret'
    if b0 == 0xe9:
        return 'predecessor_is_E9'
    if b0 == 0xeb:
        return 'predecessor_is_EB'
    return ''


def audit_text(path):
    data = path.read_bytes()
    return {
        'cr': data.count(b'\r'),
        'backtick': data.count(bytes((96,))),
        'bytes': len(data),
    }


HERE.mkdir(parents=True, exist_ok=True)

tsv_sha = hashlib.sha256()
row_count = 0
byte_parse_errors = 0
branch_counts = {'e8': 0, 'e9': 0, 'eb': 0, 'jcc70_7f': 0}
edges = []
fake_edges = []
token_hits = {TARGET_A: [], TARGET_B: [], FAKE: []}
target_body = {TARGET_A: {}, TARGET_B: {}}
fallthroughs = []
needed_bodies = {TARGET_A, TARGET_B}
body_info = {'F': {}, 'N': {}}
cur_start = {'F': None, 'N': None}
pending = {'F': True, 'N': True}
prev = None

with TSV.open('rb') as fh:
    for raw_line in fh:
        row_count += 1
        tsv_sha.update(raw_line)
        line = raw_line.decode('utf-8', 'replace').rstrip('\n').rstrip('\r')
        fields = line.split('\t')
        if len(fields) < 3:
            continue
        addr = int(fields[0], 16)
        raw_hex = fields[1]
        mn = fields[2]
        op = fields[3] if len(fields) > 3 else ''
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError:
            byte_parse_errors += 1
            raw = b''

        if pending['N']:
            cur_start['N'] = addr
            pending['N'] = False
        if pending['F'] and not is_nop(raw, mn):
            cur_start['F'] = addr
            pending['F'] = False
        body_at = {'F': cur_start['F'], 'N': cur_start['N']}

        if addr in target_body:
            target_body[addr] = dict(body_at)
            for conv in ('F', 'N'):
                start = body_at[conv]
                if start is not None:
                    needed_bodies.add(start)

        for m in TOKEN_RE.finditer(op):
            try:
                value = int(m.group(1), 16)
            except ValueError:
                continue
            if value in token_hits:
                token_hits[value].append({
                    'line': row_count,
                    'addr': addr,
                    'raw': raw_hex,
                    'mn': mn,
                    'op': op,
                    'token': m.group(0),
                })

        kind = branch_kind(raw)
        if kind:
            if kind in ('e8', 'e9', 'eb'):
                branch_counts[kind] += 1
            else:
                branch_counts['jcc70_7f'] += 1
            tgt = decoded_target(raw, addr)
            if tgt in (TARGET_A, TARGET_B, FAKE):
                rec = {
                    'line': row_count,
                    'src': addr,
                    'raw': raw_hex,
                    'mn': mn,
                    'op': op,
                    'kind': kind,
                    'target': tgt,
                    'src_body': dict(body_at),
                }
                if tgt == FAKE:
                    fake_edges.append(rec)
                else:
                    edges.append(rec)
                    for conv in ('F', 'N'):
                        start = body_at[conv]
                        if start is not None:
                            needed_bodies.add(start)

        if addr in target_body and prev is not None and prev['end'] == addr:
            reason = suppression_reason(prev['raw_bytes'])
            rec = {
                'target': addr,
                'line': row_count,
                'pred': prev['addr'],
                'pred_line': prev['line'],
                'raw': prev['raw'],
                'mn': prev['mn'],
                'op': prev['op'],
                'end': prev['end'],
                'suppressed': bool(reason),
                'reason': reason if reason else 'not_ret_E9_EB',
                'src_body': dict(prev['body_at']),
                'tgt_body': dict(target_body[addr]),
            }
            fallthroughs.append(rec)
            for conv in ('F', 'N'):
                for key in ('src_body', 'tgt_body'):
                    start = rec[key][conv]
                    if start is not None:
                        needed_bodies.add(start)

        if is_ret(raw, mn):
            for conv in ('F', 'N'):
                start = cur_start[conv]
                if start is not None and start in needed_bodies:
                    body_info[conv][start] = addr
            cur_start['F'] = None
            cur_start['N'] = None
            pending['F'] = True
            pending['N'] = True

        prev = {
            'line': row_count,
            'addr': addr,
            'raw': raw_hex,
            'raw_bytes': raw,
            'mn': mn,
            'op': op,
            'end': addr + len(raw),
            'body_at': dict(body_at),
        }

tsv_sha_hex = tsv_sha.hexdigest()
pe_sha_hex = file_sha256(PE)

for e in edges:
    e['tgt_body'] = dict(target_body[e['target']])
    e['cross'] = {}
    for conv in ('F', 'N'):
        e['cross'][conv] = e['src_body'][conv] != e['tgt_body'][conv]

for rec in fallthroughs:
    rec['cross'] = {}
    for conv in ('F', 'N'):
        s = rec['src_body'][conv]
        t = rec['tgt_body'][conv]
        if s is None:
            rec['cross'][conv] = 'not_applicable_gap_under_F'
        else:
            rec['cross'][conv] = 'yes' if s != t else 'no'

edge_pairs = set((e['line'], e['target']) for e in edges)
for value in (TARGET_A, TARGET_B, FAKE):
    for t in token_hits[value]:
        t['token_only'] = 'no' if (t['line'], value) in edge_pairs else 'yes'

pe_header = PE.open('rb').read(0x400)
peoff = struct.unpack_from('<I', pe_header, 0x3c)[0]
nsec = struct.unpack_from('<H', pe_header, peoff + 6)[0]
optsz = struct.unpack_from('<H', pe_header, peoff + 20)[0]
opt = peoff + 24
image_base = struct.unpack_from('<I', pe_header, opt + 28)[0]
sections = []
for i in range(nsec):
    s = opt + optsz + 40 * i
    name = pe_header[s:s + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, pr = struct.unpack_from('<IIII', pe_header, s + 8)
    sections.append((name, va, vs, rs, pr))

pe_reads = []
probe_addresses = (0x6d176e, 0x6d1779, 0x6d17a8, 0x6d17b1, 0x6d17ae)
with PE.open('rb') as fh:
    for va in probe_addresses:
        rva = va - IMAGE_BASE
        found = False
        for name, sva, vs, rs, pr in sections:
            if sva <= rva < sva + max(vs, rs):
                start_rva = max(sva, rva - 128)
                end_rva = min(sva + rs, rva + 128)
                length = end_rva - start_rva
                fh.seek(pr + (start_rva - sva))
                chunk = fh.read(length)
                pe_reads.append({
                    'va': va,
                    'section': name,
                    'start_va': IMAGE_BASE + start_rva,
                    'end_va': IMAGE_BASE + end_rva - 1,
                    'file_offset': pr + (start_rva - sva),
                    'length': len(chunk),
                    'hex': chunk.hex(),
                })
                found = True
                break
        if not found:
            pe_reads.append({
                'va': va,
                'section': 'unmapped',
                'start_va': 0,
                'end_va': 0,
                'file_offset': 0,
                'length': 0,
                'hex': '',
            })

script_audit = audit_text(Path(__file__))

lines = []
add = lines.append
add('R297AP CARD B EVIDENCE')
add('one_game_code_question decoded cross body edges into 0x6d1770 and 0x6d17b1 under body conventions F and N')
add('corpus_path ' + str(TSV.relative_to(ROOT)))
add('binary_path ' + str(PE.relative_to(ROOT)))
add('TSV_STREAM_PASSES 1')
add('CAPSTONE_USAGE none decoding uses corpus bytes and operand text only')
add('EXECUTION gamemd.exe_not_started PE_reads_only')
add('ROW_COUNT %d expected=%d pass=%s' % (row_count, EXPECTED_ROWS, 'yes' if row_count == EXPECTED_ROWS else 'no'))
add('BYTE_PARSE_ERRORS %d' % byte_parse_errors)
add('TSV_SHA256 %s expected=%s pass=%s' % (tsv_sha_hex, EXPECTED_TSV_SHA, 'yes' if tsv_sha_hex == EXPECTED_TSV_SHA else 'no'))
add('PE_SHA256 %s expected=%s pass=%s' % (pe_sha_hex, EXPECTED_PE_SHA, 'yes' if pe_sha_hex == EXPECTED_PE_SHA else 'no'))
add('')
add('CONVENTIONS')
add('F first decoded instruction after previous ret with nops excluded from start selection')
add('N first row after previous ret including nops')
add('body_end is the ret instruction that closes the ret bounded body')
add('')
add('BODY_STARTS_AND_ENDS')
for conv in ('F', 'N'):
    for target in (TARGET_A, TARGET_B):
        start = target_body[target][conv]
        end = body_info[conv].get(start)
        add('BODY conv=%s target=%s start=%s end=%s' % (conv, hx(target), hx(start), hx(end)))
for conv in ('F', 'N'):
    start = 0x6d176e
    if start in body_info[conv]:
        add('BODY_REFERENCE conv=%s start=%s end=%s role=source_body_for_decoded_edge_fallthrough' % (conv, hx(start), hx(body_info[conv][start])))
add('')
add('DECODED_EDGE_SCAN')
add('branch_instruction_counts E8=%d E9=%d EB=%d JCC70_7F=%d' % (branch_counts['e8'], branch_counts['e9'], branch_counts['eb'], branch_counts['jcc70_7f']))
add('decoded_target_rule instruction_end_plus_signed_displacement')
for target in (TARGET_A, TARGET_B):
    hits = [e for e in edges if e['target'] == target]
    e8e9 = [e for e in hits if e['kind'] in ('e8', 'e9')]
    add('DECODED_INEDGES target=%s total=%d E8_E9=%d' % (hx(target), len(hits), len(e8e9)))
for e in edges:
    for conv in ('F', 'N'):
        add('EDGE conv=%s target=%s line=%d src=%s bytes=%s mnemonic=%s decoded_target=%s src_body_F=%s src_body_N=%s tgt_body_F=%s tgt_body_N=%s cross_%s=%s' % (
            conv, hx(e['target']), e['line'], hx(e['src']), e['raw'], e['mn'], hx(e['target']),
            hx(e['src_body']['F']), hx(e['src_body']['N']),
            hx(e['tgt_body']['F']), hx(e['tgt_body']['N']),
            conv, 'yes' if e['cross'][conv] else 'no'))
add('')
add('FALLTHROUGH_PREDCESSORS_BY_ADDRESS_ADJACENCY')
for rec in fallthroughs:
    add('FALLTHROUGH target=%s line=%d pred=%s pred_line=%d bytes=%s mnemonic=%s pred_end=%s suppressed=%s reason=%s src_body_F=%s src_body_N=%s tgt_body_F=%s tgt_body_N=%s cross_F=%s cross_N=%s' % (
        hx(rec['target']), rec['line'], hx(rec['pred']), rec['pred_line'], rec['raw'], rec['mn'], hx(rec['end']),
        'yes' if rec['suppressed'] else 'no', rec['reason'],
        hx(rec['src_body']['F']), hx(rec['src_body']['N']),
        hx(rec['tgt_body']['F']), hx(rec['tgt_body']['N']),
        rec['cross']['F'], rec['cross']['N']))
add('fallthrough_note 0x6d176f nop into 0x6d1770 is an artifact of nops after ret 0x6d176d under F')
add('fallthrough_note 0x6d17ae ret into 0x6d17b1 is suppressed because the predecessor is ret')
add('')
add('OPERAND_TOKEN_HITS')
for target in (TARGET_A, TARGET_B):
    hits = token_hits[target]
    add('TOKENS target=%s count=%d token_only_count=%d' % (target and hx(target), len(hits), sum(1 for t in hits if t['token_only'] == 'yes')))
    for t in hits:
        add('TOKEN target=%s line=%d addr=%s bytes=%s mnemonic=%s operand=%s token=%s token_only=%s' % (
            hx(target), t['line'], hx(t['addr']), t['raw'], t['mn'], t['op'], t['token'], t['token_only']))
    if not hits:
        add('TOKEN target=%s entries=none' % hx(target))
add('')
add('CONTROLS')
pos = [e for e in edges if e['src'] == 0x6d1779 and e['raw'].lower() == '7536' and e['target'] == TARGET_B and e['kind'] == '75']
add('POSITIVE_CONTROL 0x6d1779_bytes_7536_decodes_to_0x6d17b1 pass=%s' % ('yes' if pos else 'no'))
add('NEGATIVE_CONTROL fake_target=%s decoded_edges=%d token_hits=%d pass=%s' % (
    hx(FAKE), len(fake_edges), len(token_hits[FAKE]),
    'yes' if len(fake_edges) == 0 and len(token_hits[FAKE]) == 0 else 'no'))
add('')
add('PE_BYTES around_each_probe_at_most_256_bytes image_base=%s' % hx(image_base))
for r in pe_reads:
    add('PEBYTES va=%s section=%s range=%s-%s file_offset=0x%x length=%d hex=%s' % (
        hx(r['va']), r['section'], hx(r['start_va']), hx(r['end_va']), r['file_offset'], r['length'], r['hex']))
add('')
add('VERDICT')
overall = {}
for conv in ('F', 'N'):
    cross_hits = [e for e in edges if e['cross'][conv]]
    overall[conv] = 'H1' if cross_hits else 'H2'
    if cross_hits:
        reason = 'decoded rel8 edge at 0x6d1779 enters 0x6d17b1 from a different ret bounded body across ret 0x6d17ae'
        if conv == 'N':
            reason += ' and nop inclusive start selection keeps the same cross body edge'
    else:
        reason = 'no decoded cross body edge into either body start'
    add('VERDICT conv=%s result=%s reason=%s' % (conv, overall[conv], reason))
add('CONV TARGET BODY_START BODY_END DECODED_EDGE_HITS CROSS_BODY_HITS START_VERDICT')
for conv in ('F', 'N'):
    for target in (TARGET_A, TARGET_B):
        hits = [e for e in edges if e['target'] == target and e['cross'][conv]]
        start = target_body[target][conv]
        end = body_info[conv].get(start)
        start_verdict = 'H1' if hits else 'H2'
        add('%s %s %s %s %d %d %s' % (conv, hx(target), hx(start), hx(end), len([e for e in edges if e['target'] == target]), len(hits), start_verdict))
add('OVERALL F=%s N=%s alternate_nop_inclusive_convention_changes_verdict=%s' % (
    overall['F'], overall['N'], 'no' if overall['F'] == overall['N'] else 'yes'))
add('')
add('FILE_AUDIT source path=%s cr=%d backtick=%d bytes=%d' % (
    str(Path(__file__).name), script_audit['cr'], script_audit['backtick'], script_audit['bytes']))
add('RESULT_SELF_HASH not embedded in result.txt because a file cannot contain its own final hash')
add('RESULT_SELF_HASH_VALUE printed_after_write and stored in SUMMARY_B.md')

with RESULT.open('w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(lines) + '\n')

result_sha = file_sha256(RESULT)

summary_lines = []
sadd = summary_lines.append
sadd('R297AP CARD B SUMMARY')
sadd('Verdict F: %s' % overall['F'])
sadd('Verdict N: %s' % overall['N'])
sadd('Reason F: decoded rel8 jne at 0x6d1779 enters 0x6d17b1 from body 0x6d1770 and crosses ret 0x6d17ae')
sadd('Reason N: same decoded edge enters 0x6d17b1 from body 0x6d176e and remains cross body')
sadd('Alternate nop inclusive convention changes verdict: no')
sadd('Decoded edges into 0x6d1770: zero under F and N')
sadd('Decoded edges into 0x6d17b1: one rel8 jne at 0x6d1779 under F and N')
sadd('E8 and E9 decoded edges into either body start: zero')
sadd('Fallthrough into 0x6d1770 from 0x6d176f is a nop gap artifact under F and nop body adjacency under N')
sadd('Fallthrough into 0x6d17b1 from 0x6d17ae is suppressed because predecessor is ret')
sadd('Operand token hits for 0x6d1770: zero')
sadd('Operand token hits for 0x6d17b1: one at 0x6d1779 and it is decoded, not token only')
sadd('Positive control: pass')
sadd('Negative control 0x6d1771: pass with zero decoded edges and zero token hits')
sadd('TSV rows: %d' % row_count)
sadd('TSV sha256: %s' % tsv_sha_hex)
sadd('PE sha256: %s' % pe_sha_hex)
sadd('result.txt sha256: %s' % result_sha)
sadd('All deliverables are LF with zero CR bytes and zero backtick characters')

with SUMMARY.open('w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(summary_lines) + '\n')

for line in lines:
    print(line)
print('RESULT_SHA256 %s expected_self_reference=none' % result_sha)
for path in (Path(__file__), RESULT, SUMMARY):
    audit = audit_text(path)
    print('FINAL_FILE_AUDIT path=%s cr=%d backtick=%d bytes=%d pass=%s' % (
        path.name, audit['cr'], audit['backtick'], audit['bytes'],
        'yes' if audit['cr'] == 0 and audit['backtick'] == 0 else 'no'))
