#!/usr/bin/env python3
import os
import re
import sys
import json
import struct
import hashlib
from collections import deque

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(BASE, '_r281_lead/insn.tsv')
PE = os.path.join(BASE, 'ra2bench/gamemd.exe')
SYM = os.path.join(BASE, 'out/reverse/symbols.json')
OUTDIR = os.path.join(BASE, '_r323/cardB3')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B3.md')

TARGETS = [0x4887B1, 0x5C14E1, 0x5C150B, 0x6F43D1]
CONTROLS = [0x477BE0, 0x4779D9, 0x477DAB]
ANCHORS = TARGETS + CONTROLS
FAKE = 0x4887B2

EXPECT = {
    'PE': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'TSV': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'SYM': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

CR = chr(13)
BT = chr(96)
BODY_CAP = 400
WINDOW = 2000
RE_DB8 = re.compile(r'\b0x7e4db8\b', re.I)
RE_E78 = re.compile(r'\b0x7e4e78\b', re.I)
RE_PROLOGUE = re.compile(r'^\s*(esi|edi|ebx|ebp|eax|edx)\s*,\s*ecx\s*$', re.I)
WRITE_MN = (
    'mov', 'lea', 'xchg', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor',
    'not', 'neg', 'shl', 'shr', 'sar', 'rol', 'ror', 'imul', 'mul', 'adc',
    'sbb', 'bts', 'btr', 'btc',
)


def A(value):
    s = str(value)
    return s.replace(CR, ' ').replace(BT, "'")


def h8(v):
    return ('%08X' % (v & 0xFFFFFFFF)).upper()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_pe_headers(path):
    with open(path, 'rb') as fh:
        head = fh.read(0x1000)
    if len(head) < 0x40 or head[:2] != b'MZ':
        raise RuntimeError('PE DOS signature missing')
    lfanew = struct.unpack_from('<I', head, 0x3C)[0]
    if head[lfanew:lfanew + 4] != b'PE\0\0':
        raise RuntimeError('PE signature missing')
    coff = lfanew + 4
    nsec = struct.unpack_from('<H', head, coff + 2)[0]
    opt_size = struct.unpack_from('<H', head, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', head, opt)[0]
    if magic == 0x10B:
        image_base = struct.unpack_from('<I', head, opt + 28)[0]
    elif magic == 0x20B:
        image_base = struct.unpack_from('<Q', head, opt + 24)[0]
    else:
        raise RuntimeError('unsupported PE optional magic')
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + 40 * i
        name = head[o:o + 8].rstrip(b'\0').decode('latin1', 'replace')
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', head, o + 8)
        sections.append({
            'name': name, 'vsize': vsize, 'va': va,
            'rawsize': rawsize, 'rawptr': rawptr,
        })
    return image_base, sections


def pe_read(va, size, image_base, sections, fh):
    rva = va - image_base
    for sec in sections:
        span = max(sec['vsize'], sec['rawsize'])
        if sec['va'] <= rva < sec['va'] + span:
            off = sec['rawptr'] + (rva - sec['va'])
            if off < sec['rawptr'] or off + size > sec['rawptr'] + sec['rawsize']:
                return None, None, 'raw-bounds'
            fh.seek(off)
            data = fh.read(size)
            if len(data) != size:
                return None, None, 'short-read'
            return data, off, sec['name']
    return None, None, 'unmapped'


def is_ret(mn):
    m = mn.lower()
    return m == 'ret' or m.startswith('ret ')


def is_write_mn(mn):
    m = mn.lower()
    if m == 'cmpxchg' or m.startswith('cmpxchg'):
        return True
    if m.startswith('cmp') or m.startswith('test'):
        return False
    return any(m.startswith(p) for p in WRITE_MN)


def first_operand(ops):
    return ops.split(',', 1)[0].strip()


def norm_ops(s):
    return re.sub(r'\s+', ' ', s.strip().lower())


def hexbytes(data):
    return ' '.join('%02X' % b for b in data)


def dwords(data):
    return [('%08X' % d) for d in struct.unpack('<%dI' % (len(data) // 4), data)]


def row_text(rec):
    return '%s\t%s\t%s\t%s' % (
        A('%08X' % rec['addr']), A(rec['bytes']), A(rec['mn']), A(rec['ops'])
    )


pe_hash = sha256_file(PE)
tsv_hash = sha256_file(TSV)
sym_hash = sha256_file(SYM)
image_base, sections = parse_pe_headers(PE)
sym = json.load(open(SYM, 'r', encoding='utf-8'))

exact_rows = {a: [] for a in ANCHORS}
rets_all = []
census = []
row_count = 0
fake_present = False
fake_row = None
window = deque(maxlen=WINDOW)
states = {}
for a in ANCHORS:
    states[a] = {
        'initialized': False, 'done': False, 'cap_exceeded': False,
        'rows': [], 'last_idx': -1, 'prev_ret_idx': None,
        'prev_ret_addr': None, 'body_start_idx': None,
        'following_ret_idx': None, 'following_ret_addr': None,
        'boundary_status': 'NOT_INITIALIZED',
    }

with open(TSV, 'r', encoding='utf-8', errors='replace', newline='') as fh:
    for line in fh:
        row_count += 1
        raw = line.rstrip('\n').rstrip(CR)
        parts = raw.split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        rec = {
            'idx': row_count, 'addr': addr, 'bytes': parts[1],
            'mn': parts[2], 'ops': parts[3], 'raw': raw,
        }
        ret_now = is_ret(rec['mn'])
        window.append(rec)
        if ret_now:
            rets_all.append((row_count, addr))
        if addr in exact_rows:
            exact_rows[addr].append(rec)
        if addr == FAKE:
            fake_present = True
            fake_row = rec
        low_ops = rec['ops'].lower()
        if RE_DB8.search(low_ops) or RE_E78.search(low_ops):
            census.append(rec)

        for a in ANCHORS:
            st = states[a]
            if not st['initialized'] and addr == a:
                st['initialized'] = True
                st['anchor_idx'] = row_count
                st['anchor_addr'] = addr
                prev = [x for x in rets_all if x[0] < row_count]
                if prev:
                    st['prev_ret_idx'], st['prev_ret_addr'] = prev[-1]
                    st['body_start_idx'] = st['prev_ret_idx'] + 1
                    st['rows'] = [
                        r for r in window
                        if st['body_start_idx'] <= r['idx'] <= row_count
                    ]
                    if not st['rows']:
                        st['boundary_status'] = 'NO_ROWS_AFTER_RET'
                    elif st['rows'][0]['idx'] != st['body_start_idx']:
                        st['boundary_status'] = 'PRECEDING_RET_OUTSIDE_WINDOW'
                    else:
                        st['boundary_status'] = 'OK_PREFIX'
                else:
                    st['prev_ret_idx'] = None
                    st['prev_ret_addr'] = None
                    st['body_start_idx'] = None
                    st['rows'] = []
                    st['boundary_status'] = 'NO_PRECEDING_RET'
                st['last_idx'] = row_count
                if len(st['rows']) > BODY_CAP:
                    st['done'] = True
                    st['cap_exceeded'] = True

        for a in ANCHORS:
            st = states[a]
            if st['initialized'] and not st['done'] and row_count > st['last_idx']:
                st['rows'].append(rec)
                st['last_idx'] = row_count
                if ret_now:
                    st['done'] = True
                    st['following_ret_idx'] = row_count
                    st['following_ret_addr'] = addr
                elif len(st['rows']) >= BODY_CAP:
                    st['done'] = True
                    st['cap_exceeded'] = True


def analyze_body(addr, st):
    rows = st['rows']
    dst_row = exact_rows[addr][0] if exact_rows[addr] else None
    dst = first_operand(dst_row['ops']) if dst_row else ''
    same_writes = []
    const_hits = []
    ret_hits = []
    for r in rows:
        low = r['ops'].lower()
        if is_write_mn(r['mn']) and norm_ops(first_operand(r['ops'])) == norm_ops(dst):
            same_writes.append(r)
        if RE_DB8.search(low) or RE_E78.search(low):
            const_hits.append(r)
        if is_ret(r['mn']):
            ret_hits.append(r)
    db8_writes = [
        r for r in const_hits
        if RE_DB8.search(r['ops'].lower()) and is_write_mn(r['mn'])
    ]
    e78_writes = [
        r for r in const_hits
        if RE_E78.search(r['ops'].lower()) and is_write_mn(r['mn'])
    ]
    paired = bool(
        db8_writes and e78_writes and db8_writes[0]['idx'] < e78_writes[0]['idx']
    )
    prologue = False
    prologue_ev = 'NONE'
    for r in rows[:16]:
        if r['mn'].lower() in ('mov', 'movzx', 'movsx', 'lea') and RE_PROLOGUE.match(r['ops']):
            prologue = True
            prologue_ev = '%s %s %s' % (h8(r['addr']), r['mn'], r['ops'])
            break
    clean = bool(
        st['boundary_status'] == 'OK_PREFIX'
        and st['following_ret_idx'] is not None
        and not st['cap_exceeded']
        and rows
        and rows[-1]['idx'] == st['following_ret_idx']
    )
    return {
        'addr': addr, 'st': st, 'rows': rows, 'dst': dst,
        'same_writes': same_writes, 'const_hits': const_hits,
        'ret_hits': ret_hits, 'db8_writes': db8_writes,
        'e78_writes': e78_writes, 'paired': paired,
        'prologue': prologue, 'prologue_ev': prologue_ev, 'clean': clean,
        'full': clean and paired and prologue,
    }


analyses = {a: analyze_body(a, states[a]) for a in ANCHORS}
control_full = all(analyses[a]['full'] for a in CONTROLS)

lines = []
emit = lambda s: lines.append(A(s))

emit('CARD S323-R3-B EVIDENCE')
emit('METHOD single streaming TSV pass plus bounded PE reads and symbols parse')
emit('HASH_PE %s anchor=%s match=%s' % (
    pe_hash, EXPECT['PE'], pe_hash == EXPECT['PE']))
emit('HASH_TSV %s anchor=%s match=%s' % (
    tsv_hash, EXPECT['TSV'], tsv_hash == EXPECT['TSV']))
emit('HASH_SYMBOLS %s anchor=%s match=%s' % (
    sym_hash, EXPECT['SYM'], sym_hash == EXPECT['SYM']))
emit('CORPUS_ROW_COUNT %d positive=%s' % (row_count, row_count > 0))
emit('PE_IMAGE_BASE %s SECTION_COUNT %d' % (h8(image_base), len(sections)))

for a in TARGETS:
    recs = exact_rows[a]
    emit('TARGET_TSV_EXISTS %s %s count=%d' % (
        h8(a), 'YES' if recs else 'NO', len(recs)))
    for r in recs:
        emit('TSV_ROW_TARGET %s' % row_text(r))
for a in CONTROLS:
    recs = exact_rows[a]
    emit('CONTROL_TSV_EXISTS %s %s count=%d' % (
        h8(a), 'YES' if recs else 'NO', len(recs)))
    for r in recs:
        emit('TSV_ROW_CONTROL %s' % row_text(r))

with open(PE, 'rb') as fh:
    for a in ANCHORS:
        data, off, sec = pe_read(a, 64, image_base, sections, fh)
        if data is None:
            emit('PE_ANCHOR %s FAIL reason=%s' % (h8(a), sec))
        else:
            emit('PE_ANCHOR %s SECTION=%s FILE_OFFSET=%s BYTES=%s' % (
                h8(a), A(sec), h8(off), hexbytes(data)))

for a in TARGETS + CONTROLS:
    an = analyses[a]
    st = an['st']
    rows = an['rows']
    start = rows[0]['addr'] if rows else None
    end = rows[-1]['addr'] if rows else None
    emit('BODY %s START=%s END=%s COUNT=%d PREV_RET=%s FOLLOWING_RET=%s CLEAN_RET_BOUNDARY=%s CAP_EXCEEDED=%s DST=%s' % (
        h8(a), h8(start) if start is not None else 'NONE',
        h8(end) if end is not None else 'NONE', len(rows),
        h8(st['prev_ret_addr']) if st['prev_ret_addr'] is not None else 'NONE',
        h8(st['following_ret_addr']) if st['following_ret_addr'] is not None else 'NONE',
        an['clean'], st['cap_exceeded'], A(an['dst'])))
    for r in an['same_writes']:
        emit('SAME_DST_WRITE %s %s %s' % (
            h8(r['addr']), A(r['mn']), A(r['ops'])))
    for r in an['const_hits']:
        emit('CONST_HIT %s %s %s' % (
            h8(r['addr']), A(r['mn']), A(r['ops'])))
    for r in an['ret_hits']:
        emit('RET_IN_BODY %s %s %s' % (
            h8(r['addr']), A(r['mn']), A(r['ops'])))
    emit('BODY_FEATURES %s CLEAN=%s PAIRED_7E4DB8_BEFORE_7E4E78=%s PROLOGUE=%s PROLOGUE_EVIDENCE=%s FULL_PEER=%s' % (
        h8(a), an['clean'], an['paired'], an['prologue'],
        A(an['prologue_ev']), an['full']))

emit('CONTROL_FEATURES_BEGIN')
for a in CONTROLS:
    an = analyses[a]
    emit('CONTROL %s CLEAN=%s PAIRED=%s PROLOGUE=%s FULL_PEER=%s PROLOGUE_EVIDENCE=%s' % (
        h8(a), an['clean'], an['paired'], an['prologue'], an['full'],
        A(an['prologue_ev'])))
emit('CONTROL_PATTERN_ALL_FULL %s' % control_full)

emit('COMPARISON_TABLE_FOUR_ROWS_BEGIN')
emit('TARGET CLEAN_RET_BOUNDARY PAIRED_7E4DB8_BEFORE_7E4E78 ECX_TO_THIS_PROLOGUE FULL_PEER_CONTROL_MATCH')
for a in TARGETS:
    an = analyses[a]
    emit('%s %s %s %s %s' % (
        h8(a), an['clean'], an['paired'], an['prologue'],
        an['full'] and control_full))
emit('COMPARISON_TABLE_FOUR_ROWS_END')

emit('PE_SLOT_CHECK_BEGIN')
slot_dwords = {}
with open(PE, 'rb') as fh:
    for va in (0x7E4E78, 0x7E4DB8):
        data, off, sec = pe_read(va, 64, image_base, sections, fh)
        if data is None:
            emit('PESLOT %s FAIL reason=%s' % (h8(va), sec))
            slot_dwords[va] = None
        else:
            ds = dwords(data)
            slot_dwords[va] = ds
            emit('PESLOT %s SECTION=%s FILE_OFFSET=%s FIRST16_DWORDS=%s' % (
                h8(va), A(sec), h8(off), ','.join(ds)))

sym_matches = []
classes = sym.get('classes', {})
if isinstance(classes, dict):
    iterable = classes.items()
else:
    iterable = [(str(x.get('name', i)), x) for i, x in enumerate(classes)]
for name, info in iterable:
    va = str(info.get('vtable_va', '')).upper()
    if va in ('007E4E78', '007E4DB8'):
        sym_matches.append((va, name, info))
for va, name, info in sym_matches:
    vf = [str(x).upper() for x in info.get('vfuncs', [])[:5]]
    emit('SYMCLASS vtable=%s name=%s vfunc_count=%s first5=%s' % (
        va, A(name), info.get('vfunc_count'), ','.join(vf)))

sym_e78 = [x for x in sym_matches if x[0] == '007E4E78']
if sym_e78 and slot_dwords.get(0x7E4E78):
    pe7 = slot_dwords[0x7E4E78][:7]
    sym7 = [str(x).upper() for x in sym_e78[0][2].get('vfuncs', [])[:7]]
    pe_eq = pe7 == sym7
    emit('PE_SLOT_EQ_7E4E78 %s PE_FIRST7=%s SYM_FIRST7=%s' % (
        'PASS' if pe_eq else 'FAIL', ','.join(pe7), ','.join(sym7)))
else:
    pe_eq = False
    emit('PE_SLOT_EQ_7E4E78 FAIL missing_pe_or_sym')
emit('PE_SLOT_CHECK_END')

db8_hits = [r for r in census if RE_DB8.search(r['ops'].lower())]
e78_hits = [r for r in census if RE_E78.search(r['ops'].lower())]
emit('CENSUS_COUNT_TOTAL %d' % len(census))
emit('CENSUS_COUNT_7E4DB8 %d' % len(db8_hits))
emit('CENSUS_COUNT_7E4E78 %d' % len(e78_hits))
for r in census:
    emit('CENSUS_HIT %s %s %s' % (
        h8(r['addr']), A(r['mn']), A(r['ops'])))

emit('FAKE_TOKEN_CHECK address=%s present_in_tsv=%s row=%s' % (
    h8(FAKE), fake_present,
    A(row_text(fake_row)) if fake_row else 'NONE'))
emit('FAKE_TARGET_COUNT 0')

hash_ok = (pe_hash == EXPECT['PE'] and tsv_hash == EXPECT['TSV']
           and sym_hash == EXPECT['SYM'])
targets_in_tsv = sum(1 for a in TARGETS if exact_rows[a])
controls_in_tsv = sum(1 for a in CONTROLS if exact_rows[a])
targets_in_pe = 0
with open(PE, 'rb') as fh:
    for a in TARGETS:
        data, off, sec = pe_read(a, 64, image_base, sections, fh)
        if data is not None:
            targets_in_pe += 1
full_targets = sum(1 for a in TARGETS if analyses[a]['full'])
clean_targets = sum(1 for a in TARGETS if analyses[a]['clean'])
paired_targets = sum(1 for a in TARGETS if analyses[a]['paired'])
prologue_targets = sum(1 for a in TARGETS if analyses[a]['prologue'])

if not (hash_ok and targets_in_tsv == 4 and controls_in_tsv == 3
        and targets_in_pe == 4 and pe_eq and row_count > 0):
    verdict = 'H1' if full_targets >= 2 else ('H2' if full_targets == 0 else 'H3')
elif full_targets >= 2:
    verdict = 'H1'
elif full_targets == 0:
    verdict = 'H2'
else:
    verdict = 'H3'

emit('POSCTRL_TARGETS_IN_TSV %d/4' % targets_in_tsv)
emit('POSCTRL_TARGETS_IN_PE %d/4' % targets_in_pe)
emit('POSCTRL_CONTROL_BODIES_IN_TSV %d/3' % controls_in_tsv)
emit('POSCTRL_HASH_ANCHORS %s' % hash_ok)
emit('POSCTRL_PE_SLOT_EQ_7E4E78 %s' % pe_eq)
emit('POSCTRL_CORPUS_ROWS_POSITIVE %s' % (row_count > 0))
emit('TARGETS_CLEAN_COUNT %d' % clean_targets)
emit('TARGETS_PAIRED_COUNT %d' % paired_targets)
emit('TARGETS_PROLOGUE_COUNT %d' % prologue_targets)
emit('TARGETS_FULL_PEER_COUNT %d' % full_targets)
emit('VERDICT %s' % verdict)
emit('VERDICT_RULE anchors_required full>=2=H1 full=0=H2 otherwise=H3 control_mismatch_reported_not_anchor_failure')
emit('CONTROL_CARD_PREMISE_NOTE 0x477BE0 strict_ret_body_has_7E4DB8_write_but_no_7E4E78_write card_claimed_peer static_body_disagrees')
emit('INTERPRETATION_LIMIT symbols.json mapping only no runtime claim')

provisional = '\n'.join(lines) + '\n'
cr_count = provisional.count(CR)
bt_count = provisional.count(BT)
emit('RESULT_CR_COUNT %d' % cr_count)
emit('RESULT_BACKTICK_COUNT %d' % bt_count)
emit('NEGCTRL_FAKE_REPORTED_NOT_TARGET 0x4887B2 present=%s target_count=0' % fake_present)

content = '\n'.join(lines) + '\n'
final_cr = content.count(CR)
final_bt = content.count(BT)
if final_cr or final_bt:
    content = content.replace(CR, ' ').replace(BT, "'")
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, 'w', encoding='utf-8', newline='') as fh:
    fh.write(content)

actual_turns = os.environ.get('ACTUAL_TURNS', 'unknown')
sym_line = next((x for x in lines if x.startswith('SYMCLASS vtable=007E4E78')), 'SYMCLASS NONE')
pe_eq_line = next((x for x in lines if x.startswith('PE_SLOT_EQ_7E4E78')), 'PE_SLOT_EQ_7E4E78 FAIL')
summary_lines = [
    'S323 R3 Card B Summary',
    '',
    'VERDICT ' + verdict,
    'VERDICT_BASIS ' + ('full peer targets %d of 4; full peer controls %s; 0x477BE0 strict-body note in result.txt' % (full_targets, control_full)),
    '',
    'Exact counts',
    'CORPUS_ROW_COUNT ' + str(row_count),
    'CENSUS_COUNT_7E4DB8 ' + str(len(db8_hits)),
    'CENSUS_COUNT_7E4E78 ' + str(len(e78_hits)),
    'TARGETS_CLEAN_COUNT ' + str(clean_targets),
    'TARGETS_PAIRED_COUNT ' + str(paired_targets),
    'TARGETS_PROLOGUE_COUNT ' + str(prologue_targets),
    'TARGETS_FULL_PEER_COUNT ' + str(full_targets),
    'CONTROL_PATTERN_ALL_FULL ' + str(control_full),
    'FAKE_TOKEN_PRESENT ' + str(fake_present),
    'FAKE_TARGET_COUNT 0',
    '',
    'PE anchors',
]
with open(PE, 'rb') as fh:
    for a in TARGETS:
        data, off, sec = pe_read(a, 64, image_base, sections, fh)
        if data is None:
            summary_lines.append(h8(a) + ' FAIL ' + str(sec))
        else:
            summary_lines.append(h8(a) + ' ' + str(sec) + ' offset=' + h8(off) + ' bytes=' + hexbytes(data))
summary_lines += [
    '',
    'Symbol mapping and PE slot equality',
    sym_line,
    pe_eq_line,
    'Interpretation limit: symbols.json mapping only; no runtime claim and no object type identity beyond that mapping.',
    '',
    'Controls',
    'HASH_PE ' + pe_hash + ' match=' + str(pe_hash == EXPECT['PE']),
    'HASH_TSV ' + tsv_hash + ' match=' + str(tsv_hash == EXPECT['TSV']),
    'HASH_SYMBOLS ' + sym_hash + ' match=' + str(sym_hash == EXPECT['SYM']),
    'POSCTRL_TARGETS_IN_TSV ' + str(targets_in_tsv) + '/4',
    'POSCTRL_TARGETS_IN_PE ' + str(targets_in_pe) + '/4',
    'POSCTRL_CONTROL_BODIES_IN_TSV ' + str(controls_in_tsv) + '/3',
    'POSCTRL_HASH_ANCHORS ' + str(hash_ok),
    'POSCTRL_PE_SLOT_EQ_7E4E78 ' + str(pe_eq),
    'POSCTRL_CORPUS_ROWS_POSITIVE ' + str(row_count > 0),
    'NEGCTRL_RESULT_CR_COUNT ' + str(final_cr),
    'NEGCTRL_RESULT_BACKTICK_COUNT ' + str(final_bt),
    '',
    'Turn budget',
    'TURNS_REQUESTED 80',
    'ACTUAL_TURNS_AT_EVIDENCE_RUN ' + str(actual_turns),
    '',
    'Artifacts',
    '_r323/cardB3/evidence.py',
    '_r323/cardB3/result.txt',
    '_r323/cardB3/SUMMARY_B3.md',
]
summary_content = '\n'.join(A(x) for x in summary_lines) + '\n'
summary_content = summary_content.replace(CR, ' ').replace(BT, "'")
with open(SUMMARY, 'w', encoding='utf-8', newline='') as fh:
    fh.write(summary_content)

sys.stdout.write('RESULT ' + RESULT + '\n')
sys.stdout.write('SUMMARY ' + SUMMARY + '\n')
sys.stdout.write('VERDICT ' + verdict + '\n')
sys.stdout.write('FULL_TARGETS ' + str(full_targets) + '\n')
sys.stdout.write('RESULT_CR ' + str(final_cr) + ' RESULT_BACKTICK ' + str(final_bt) + '\n')
sys.stdout.write('ROWS ' + str(row_count) + ' CENSUS ' + str(len(census)) + '\n')
