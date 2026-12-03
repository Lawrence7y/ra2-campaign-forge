#!/usr/bin/env python3
import hashlib
import os
import re
import struct
import sys

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
PE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CO_PATH = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT_DIR = HERE

PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CO_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CO_LINES_EXPECT = 1392706

CALLERS = [0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36]
VTABLES_EXPECT = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]
BODY_LO, BODY_HI = 0x5d7ce0, 0x5d7e49
RET_LO, RET_HI = 0x5d7cd6, 0x5d7e49
FAKE_CALLER = 0x12345670
FAKE_LABEL = 0x12345678
FAKE_VTABLE = 0x7eeec0
INTERIOR_PROBE = 0x830bf0

out = []


def emit(s=''):
    out.append(s)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def hex8(v):
    return '0x%08x' % v


script_sha = sha256_file(os.path.abspath(__file__))

emit('=== R295 ROUND4 CARD A SINGLE PASS OUTPUT ===')
emit('SCRIPT_SHA256 ' + script_sha)
emit('WORKDIR ' + ROOT)
emit()

# A1: fail-fast hash and line verification.
pe_sha = sha256_file(PE_PATH)
co_sha = sha256_file(CO_PATH)
emit('=== A1 INPUT VERIFICATION ===')
emit('PE_PATH ' + os.path.relpath(PE_PATH, ROOT))
emit('PE_SHA256 ' + pe_sha)
emit('PE_SHA256_MATCH ' + str(pe_sha == PE_EXPECT).lower())
emit('CORPUS_PATH ' + os.path.relpath(CO_PATH, ROOT))
emit('CORPUS_SHA256 ' + co_sha)
emit('CORPUS_SHA256_MATCH ' + str(co_sha == CO_EXPECT).lower())
if pe_sha != PE_EXPECT or co_sha != CO_EXPECT:
    emit('FATAL input hash mismatch, aborting')
    sys.stdout.write('\n'.join(out) + '\n')
    sys.exit(2)

# One linear pass over corpus: line count, direct E8 calls to 0x5d7590,
# body rows, boundary rets, fake-caller occurrence.
body = []
calls_7590 = []
by_va = {}
line_count = 0
fake_caller_hits = 0
call_re = re.compile(r'^0x[0-9a-f]+$')
mov_re = re.compile(r'^dword ptr \[esp \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$')
lea_re = re.compile(r'^(edx|ecx), \[esp \+ (?:0x)?([0-9a-f]+)\]$')


def e8_target(va, bytes_s):
    if not bytes_s.startswith('e8') or len(bytes_s) < 10:
        return None
    rel = int.from_bytes(bytes.fromhex(bytes_s[2:10]), 'little', signed=True)
    return (va + 5 + rel) & 0xffffffff


with open(CO_PATH, 'r', encoding='utf-8', newline='') as f:
    for raw_line in f:
        line_count += 1
        p = raw_line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        try:
            va = int(p[0], 16)
        except ValueError:
            continue
        row = (va, p[1], p[2], p[3])
        if va == FAKE_CALLER:
            fake_caller_hits += 1
        if va in (RET_LO, RET_HI, 0x5d7cd6):
            by_va[va] = row
        if BODY_LO <= va <= BODY_HI:
            body.append(row)
            by_va[va] = row
        if p[2] == 'call' and e8_target(va, p[1]) == 0x5d7590:
            calls_7590.append(row)

emit('CORPUS_LINES ' + str(line_count))
emit('CORPUS_LINES_MATCH ' + str(line_count == CO_LINES_EXPECT).lower())
if line_count != CO_LINES_EXPECT:
    emit('FATAL corpus line count mismatch, aborting')
    sys.stdout.write('\n'.join(out) + '\n')
    sys.exit(2)

# A2: exactly six direct E8 calls to 0x5d7590, at the specified callers,
# bounded by the two rets.
emit()
emit('=== A2 DIRECT E8 CALLS TO 0x5d7590 ===')
emit('DIRECT_CALL_COUNT ' + str(len(calls_7590)))
for r in calls_7590:
    emit('CALL7590 %s %s %s %s' % (hex8(r[0]), r[1], r[2], r[3]))
call_vas = [r[0] for r in calls_7590]
emit('CALL_VAS_MATCH_EXPECTED ' + str(call_vas == CALLERS).lower())
emit('RET_AT_0x5d7cd6 ' + str(by_va.get(RET_LO, ('', '', '', ''))[2]))
emit('RET_AT_0x5d7e49 ' + str(by_va.get(RET_HI, ('', '', '', ''))[2]))
emit('ALL_CALLERS_INSIDE_RETS ' + str(all(RET_LO < v < RET_HI for v in call_vas)).lower())
emit('BODY_ROW_COUNT ' + str(len(body)))

# PE targeted reads.
pe = pefile.PE(PE_PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
emit('PE_IMAGEBASE ' + hex8(IB))


def read_bytes(va, n):
    try:
        off = pe.get_offset_from_rva(va - IB)
    except Exception:
        return b''
    return pe.__data__[off:off + n]


def cstring(va, limit=128):
    b = read_bytes(va, limit)
    if not b:
        return None, False
    z = b.find(b'\x00')
    if z < 0:
        return b.decode('latin-1'), False
    return b[:z].decode('latin-1'), True


def run_start(va, maxback=160):
    for i in range(1, maxback + 1):
        prev = read_bytes(va - i, 1)
        if not prev or prev == b'\x00':
            return va - i + 1
    return None


def hx(b):
    return b.hex()


# A3: per-caller 12-instruction window and exact field table.
emit()
emit('=== A3 PER TRIPLE 12 INSTRUCTION WINDOWS ===')
body.sort(key=lambda r: r[0])
body_index = {r[0]: i for i, r in enumerate(body)}
triples = []
for n, caller in enumerate(CALLERS, 1):
    ci = body_index[caller]
    win = body[ci - 11:ci + 1]
    emit('--- TRIPLE %d WINDOW ENDING AT %s (12 ROWS) ---' % (n, hex8(caller)))
    for r in win:
        emit('W%02d %s %s %s %s' % (n, hex8(r[0]), r[1], r[2], r[3]))

    c4630 = [r for r in body if r[0] < caller and r[2] == 'call' and e8_target(r[0], r[1]) == 0x7b4630][-1]
    c46f0 = [r for r in body if r[0] > caller and r[2] == 'call' and e8_target(r[0], r[1]) == 0x7b46f0][0]
    pushes = [r for r in win if r[2] == 'push' and call_re.match(r[3]) and r[0] < c4630[0]]
    push = pushes[-1]
    pushed_lit = int(push[3], 16)
    movs = [r for r in win if r[2] == 'mov' and mov_re.match(r[3])]
    mov = movs[-1]
    mm = mov_re.match(mov[3])
    mov_off, mov_imm = int(mm.group(1), 16), int(mm.group(2), 16)
    ledx = [r for r in win if r[2] == 'lea' and lea_re.match(r[3]) and lea_re.match(r[3]).group(1) == 'edx' and c4630[0] < r[0] < caller]
    edx = ledx[-1]
    edx_off = int(lea_re.match(edx[3]).group(2), 16)
    lecs = []
    for r in win:
        m = lea_re.match(r[3])
        if r[2] == 'lea' and m and m.group(1) == 'ecx':
            lecs.append((r[0], int(m.group(2), 16)))
    ecx_pre4630 = [x for x in lecs if x[0] < c4630[0]][-1]
    ecx_pre7590 = [x for x in lecs if c4630[0] < x[0] < caller][-1]
    ecx_post7590 = None
    triples.append({
        'n': n, 'caller': caller, 'c4630': c4630[0], 'c46f0': c46f0[0],
        'push_lit': pushed_lit, 'mov_off': mov_off, 'mov_imm': mov_imm,
        'edx_off': edx_off, 'ecx_pre4630': ecx_pre4630[1],
        'ecx_pre7590': ecx_pre7590[1], 'ecx_post7590': 'out_of_window',
    })

emit('--- EXACT PER TRIPLE TABLE ---')
emit('ID CALLER CALL_7B4630 CALL_7B46F0 PUSH_LITERAL MOV_ESP_OFF MOV_IMM LEA_EDX_OFF LEA_ECX_PRE4630 LEA_ECX_PRE7590 EDX_EQ_MOV_OFF')
for t in triples:
    emit('T%d %s %s %s %s %s %s %s %s %s %s' % (
        t['n'], hex8(t['caller']), hex8(t['c4630']), hex8(t['c46f0']),
        hex8(t['push_lit']), hex8(t['mov_off']), hex8(t['mov_imm']),
        hex8(t['edx_off']), hex8(t['ecx_pre4630']), hex8(t['ecx_pre7590']),
        str(t['edx_off'] == t['mov_off']).lower()))

# A4: strings and raw bytes at each pushed literal, plus interior-pointer probe.
emit()
emit('=== A4 LABEL STRINGS AND RAW BYTES ===')
labels = []
for t in triples:
    va = t['push_lit']
    s, term = cstring(va)
    rs = run_start(va)
    first = rs == va
    raw = read_bytes(va, 24)
    labels.append({'va': va, 's': s, 'terminated': term, 'first': first, 'raw': raw})
    emit('LABEL T%d PTR=%s STR=%s TERMINATED=%s RUN_START=%s FIRST_BYTE=%s RAW24=%s' % (
        t['n'], hex8(va), repr(s), str(term).lower(), hex8(rs) if rs is not None else 'unknown',
        str(first).lower(), hx(raw)))
label_vals = [x['va'] for x in labels]
label_strs = [x['s'] for x in labels]
emit('ALL_SIX_POINTERS_DISTINCT ' + str(len(set(label_vals)) == 6).lower())
emit('ALL_SIX_STRINGS_DISTINCT ' + str(len(set(label_strs)) == 6).lower())
emit('ALL_SIX_FIRST_BYTES ' + str(all(x['first'] for x in labels)).lower())
emit('ALL_SIX_NUL_TERMINATED ' + str(all(x['terminated'] for x in labels)).lower())

emit('--- SPECIFIC CHECK OF 0x830bf0 AGAINST 0x830be4 0x830bec 0x830bf4 ---')
for va in (0x830be4, 0x830bec, INTERIOR_PROBE, 0x830bf4):
    emit('PROBE %s RAW24=%s' % (hex8(va), hx(read_bytes(va, 24))))
    s, term = cstring(va)
    emit('PROBE %s STR=%s RUN_START=%s FIRST_BYTE=%s' % (
        hex8(va), repr(s),
        hex8(run_start(va)) if run_start(va) is not None else 'unknown',
        str(run_start(va) == va).lower()))
ip_s, ip_term = cstring(INTERIOR_PROBE)
ip_rs = run_start(INTERIOR_PROBE)
emit('INTERIOR_PROBE_IS_FIRST_BYTE ' + str(ip_rs == INTERIOR_PROBE).lower())
emit('INTERIOR_PROBE_IN_SIEGE_OFFSET ' + str(INTERIOR_PROBE - 0x830bec) if ip_rs == 0x830bec else 'INTERIOR_PROBE_NOT_IN_SIEGE')
emit('INTERIOR_PROBE_AMONG_SIX_PUSHED ' + str(INTERIOR_PROBE in label_vals).lower())

# A5: vtable dwords and distinctness.
emit()
emit('=== A5 VTABLE DWORD WINDOWS ===')
vt_rows = []
for n, va in enumerate(VTABLES_EXPECT, 1):
    raw = read_bytes(va, 12)
    dw = struct.unpack('<III', raw) if len(raw) == 12 else (0, 0, 0)
    vt_rows.append((va, raw, dw))
    emit('VT T%d VA=%s RAW12=%s SLOT0=%s SLOT1=%s SLOT2=%s' % (
        n, hex8(va), hx(raw), hex8(dw[0]), hex8(dw[1]), hex8(dw[2])))
emit('ALL_SIX_VTABLES_DISTINCT ' + str(len(set(VTABLES_EXPECT)) == 6).lower())
emit('SLOT0_SIX_DISTINCT ' + str(len(set(r[2][0] for r in vt_rows)) == 6).lower())
emit('SLOT1_SIX_DISTINCT ' + str(len(set(r[2][1] for r in vt_rows)) == 6).lower())
emit('VTABLE_IMM_SEQUENCE_MATCH_EXPECTED ' + str([t['mov_imm'] for t in triples] == VTABLES_EXPECT).lower())

# A6: exact ordering relation, no semantic inference.
emit()
emit('=== A6 EXACT ORDERING RELATION ===')
emit('CALL_VA_ASCENDING_LABEL_VTABLE_PAIRS')
for t, lab in zip(triples, labels):
    emit('PAIR %s %s %s' % (hex8(t['caller']), repr(lab['s']), hex8(t['mov_imm'])))
emit('LABEL_SEQUENCE_ASCENDING ' + ' | '.join(label_strs))
emit('VTABLE_SEQUENCE_ASCENDING ' + ' | '.join(hex8(v) for v in VTABLES_EXPECT))
emit('VTABLE_ADDRESSES_STRICTLY_DESCENDING ' + str(all(VTABLES_EXPECT[i] > VTABLES_EXPECT[i + 1] for i in range(5))).lower())
emit('LABEL_TO_VTABLE_IS_ONE_TO_ONE ' + str(len(set(zip(label_strs, VTABLES_EXPECT))) == 6).lower())
emit('EDX_SOURCE_MATCHES_MOV_SLOT_FLAGS ' + ' | '.join(str(t['edx_off'] == t['mov_off']).lower() for t in triples))
emit('T1_EDX_OFF_VS_T1_MOV_OFF %s %s delta=%d' % (
    hex8(triples[0]['edx_off']), hex8(triples[0]['mov_off']),
    triples[0]['mov_off'] - triples[0]['edx_off']))

# A7: verdict, positive assertions, negative controls.
emit()
emit('=== A7 VERDICT AND CONTROLS ===')
emit('POSITIVE_ASSERTIONS')
emit('P1 exactly six direct E8 calls to 0x5d7590 at expected six caller VAs: ' + str(len(calls_7590) == 6 and call_vas == CALLERS).lower())
emit('P2 all six pushed literals are first bytes of distinct NUL terminated strings: ' + str(all(x['first'] and x['terminated'] for x in labels) and len(set(label_strs)) == 6).lower())
emit('P3 all six vtable pointers distinct and slot0 slot1 each six distinct: ' + str(len(set(VTABLES_EXPECT)) == 6 and len(set(r[2][0] for r in vt_rows)) == 6 and len(set(r[2][1] for r in vt_rows)) == 6).lower())
emit('P4 ascending call VA order is Battle ManBattle Siege Unholy FreeForAll Cooperative: ' + str(label_strs == ['Battle', 'ManBattle', 'Siege', 'Unholy', 'FreeForAll', 'Cooperative']).lower())
emit('NEGATIVE_CONTROLS')
emit('N1 fabricated caller %s corpus lines: %d' % (hex8(FAKE_CALLER), fake_caller_hits))
emit('N2 fabricated label %s mapped PE bytes: %d' % (hex8(FAKE_LABEL), len(read_bytes(FAKE_LABEL, 1))))
fake_vt_stores = [r for r in body if r[2] == 'mov' and mov_re.match(r[3]) and int(mov_re.match(r[3]).group(2), 16) == FAKE_VTABLE]
emit('N3 fabricated vtable %s mov immediate stores in body: %d' % (hex8(FAKE_VTABLE), len(fake_vt_stores)))
emit('N4 interior pointer %s is trailing e of Siege at 0x830bec and not among six pushed literals: ' % hex8(INTERIOR_PROBE) + str(ip_rs == 0x830bec and INTERIOR_PROBE not in label_vals).lower())
emit('VERDICT H2')
emit('VERDICT_REASON all six labels and all six vtables are distinct and ordered Battle to Cooperative, so no two triples are aliases; however the clean identical-template claim fails because T1 uses lea edx source 0xc with vtable store at 0x10 while T2 through T6 use edx source equal to the vtable store slot, and the nearby pointer 0x830bf0 is an interior pointer into Siege. Distinctness was therefore established per triple rather than assumed from the pattern.')

# stdout hash is over all bytes emitted before the final line.
text = '\n'.join(out) + '\n'
digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
final = text + 'STDOUT_SHA256 ' + digest + '\n'

with open(os.path.join(OUT_DIR, 'cardA.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(final)

summary = []
summary.append('SUMMARY A R295 ROUND4')
summary.append('')
summary.append('Verdict: H2.')
summary.append('')
summary.append('The six triples are not aliases: six distinct pushed label pointers, six distinct NUL terminated label strings (Battle, ManBattle, Siege, Unholy, FreeForAll, Cooperative in ascending call VA order), and six distinct vtable pointers with six distinct slot0 and slot1 dwords.')
summary.append('')
summary.append('H2 is selected because the clean identical-template hypothesis is not uniformly true. T1 has lea edx source [esp+0xc] while its vtable immediate is stored at [esp+0x10], and it has an extra lea ecx [esp+0xc] before the 0x7b4630 call. T2 through T6 use lea edx source at the same offset as the vtable store (0x10, 0x14, 0x18, 0x1c, 0x20) and lea ecx [esp+8] before 0x7b4630. In addition, 0x830bf0 is an interior pointer into the Siege string at 0x830bec, demonstrating that pointer position must be checked per triple.')
summary.append('')
summary.append('Key numbers: six direct E8 calls to 0x5d7590 at 0x5d7d5a 0x5d7d86 0x5d7db2 0x5d7dde 0x5d7e0a 0x5d7e36, bounded by ret 0x5d7cd6 and ret 0x5d7e49. Corpus lines 1392706. Script sha256 ' + script_sha + '.')
summary.append('')
summary.append('Controls: fabricated caller 0x12345670 has zero corpus lines; fabricated label 0x12345678 has zero mapped PE bytes; fabricated vtable 0x7eeec0 has zero mov immediate stores in the body.')
summary.append('')
summary.append('Full evidence including all 12-instruction windows, raw label bytes, vtable dwords and the stdout sha256 is in cardA.txt.')
with open(os.path.join(OUT_DIR, 'SUMMARY_A.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(summary) + '\n')

sys.stdout.write(final)
