#!/usr/bin/env python3
"""R309 independent one-pass static audit of the 0x87c2a8 array."""
from pathlib import Path
import hashlib, re, struct

BASE = Path('/home/t628/projects/ra2-campaign-forge')
INSN = BASE / '_r281_lead/insn.tsv'
PE = BASE / 'ra2bench/gamemd.exe'
SYM = BASE / 'out/reverse/symbols.json'
OUT = BASE / '_r309/audit/audit_out.txt'
ARRAY = 0x87C2A8
ARRAY_END = ARRAY + 48 * 4
EXPECTED = {
    'insn': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
FUNCS = [
    (0x7CD960, 0x7CD988),
    (0x7CD989, 0x7CD9F4),
    (0x7CD9F5, 0x7CDA55),
    (0x7CDA56, 0x7CDA6A),
]

L = []
def out(s=''):
    L.append(str(s))

def fmt(va, b, m, o):
    return '%08x\t%s\t%s\t%s' % (va, b, m, o)

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def func_of(va):
    for start, end in FUNCS:
        if start <= va <= end:
            return start
    return None

actual = {'insn': sha(INSN), 'pe': sha(PE), 'sym': sha(SYM)}
out('== HASHES ==')
for k in ('insn', 'pe', 'sym'):
    out('%s expected=%s actual=%s ok=%s' % (k, EXPECTED[k], actual[k], actual[k] == EXPECTED[k]))
hashes_ok = all(actual[k] == EXPECTED[k] for k in EXPECTED)
out('ALL_HASHES_OK=%s' % hashes_ok)

# One streaming pass. Only candidate rows are retained, not a whole-text detail list.
hexes = re.compile(r'0x[0-9a-fA-F]+')
array_refs = []
bound_refs = []
indirect_slots = []
writer_rows = []
reader_rows = []
window = {}
nlines = 0
bad_rows = 0
with INSN.open() as f:
    for raw in f:
        nlines += 1
        p = raw.rstrip('\n').split('\t')
        if len(p) != 4:
            bad_rows += 1
            continue
        va = int(p[0], 16)
        b, m, o = p[1], p[2], p[3]
        nums = [int(x, 16) for x in hexes.findall(o)]
        in_array = any(ARRAY <= n < ARRAY_END for n in nums)
        if in_array:
            array_refs.append((va, b, m, o))
        if ARRAY_END in nums:
            bound_refs.append((va, b, m, o))
        if 0x7CD900 <= va <= 0x7CDA70:
            window[va] = (b, m, o)
            mm = re.search(r'\[(0x7e11[0-9a-f]{2})\]', o)
            if mm and m in ('call', 'mov'):
                indirect_slots.append((va, b, m, o, int(mm.group(1), 16)))
        mm = re.search(r'\[([^\]]+)\]', o)
        if mm:
            a = mm.group(1)
            if a.startswith('dword ptr '):
                a = a[len('dword ptr '):]
            if a.startswith('mov '):
                a = a.split(None, 1)[1] if len(a.split(None, 1)) > 1 else a
            abs_in_array = any(ARRAY <= n < ARRAY_END for n in [int(x, 16) for x in hexes.findall(a)])
            scaled_array = ('0x87c2a8' in a.lower() and re.search(r'eax\*4', a, re.I) is not None)
            esi_array = (a == 'esi' and (0x7CD989 <= va <= 0x7CDA4B))
            is_store = (m == 'mov' and o.startswith('dword ptr ['))
            mem_hit = abs_in_array or scaled_array or esi_array
            if is_store and mem_hit:
                writer_rows.append((va, b, m, o))
            elif m in ('mov', 'push', 'cmp') and mem_hit:
                reader_rows.append((va, b, m, o))

out('')
out('== CORPUS ==')
out('lines=%d parsed=%d bad_rows=%d array_entry_refs=%d array_end_bound_refs=%d indirect_rows=%d distinct_indirect_slots=%d' % (
    nlines, nlines - bad_rows, bad_rows, len(array_refs), len(bound_refs), len(indirect_slots),
    len(set(s for _, _, _, _, s in indirect_slots))))
out('distinct_indirect_slots=%s' % ['0x%x' % s for s in sorted(set(s for _, _, _, _, s in indirect_slots))])
out('')
out('== ALL OPERAND REFERENCES TO ARRAY ENTRY RANGE [0x87c2a8,0x87c368) ==')
for r in array_refs:
    out(fmt(*r))
out('== ARRAY END BOUNDARY OPERANDS (0x87c368, not an entry) ==')
for r in bound_refs:
    out(fmt(*r))
out('')
out('== INDIRECT SLOTS IN TARGET WINDOW [0x7cd900,0x7cda70] ==')
for va, b, m, o, slot in indirect_slots:
    out('%08x\t%s\t%s\t%s\tslot=0x%x' % (va, b, m, o, slot))

# Q1 predicate, evaluated from the retained strict-body rows.
def rows(a, b):
    return [(va, window[va]) for va in sorted(window) if a <= va <= b]

loop_exclusions = {0x7CD99C: 0x87C2EC, 0x7CD9A4: 0x87C2DC,
                   0x7CD9AC: 0x87C2CC, 0x7CD9B4: 0x87C2AC}
post_pushes = {0x7CD9D2: 0x87C2CC, 0x7CD9DA: 0x87C2DC,
               0x7CD9E2: 0x87C2EC, 0x7CD9EA: 0x87C2AC}
def index(n):
    return (n - ARRAY) // 4

out('')
out('== Q1 STRICT-BODY EVIDENCE ==')
callee = window.get(0x7CD98B)
out('callee_load@0x7cd98b: ' + (fmt(0x7CD98B, *callee) if callee else 'MISSING'))
callee_ok = (callee is not None and callee[0] == '8b3de4117e00' and
             callee[1] == 'mov' and callee[2].endswith('dword ptr [0x7e11e4]'))
loop_ok = True
for va, target in loop_exclusions.items():
    r = rows(va, va + 8)
    cmp_ok = r[0][1][1] == 'cmp' and r[0][1][2].startswith('esi,') and ('0x%x' % target) in r[0][1][2]
    je_ok = len(r) > 1 and r[1][1][1] == 'je' and r[1][1][2] == '0x7cd9c7'
    loop_ok &= cmp_ok and je_ok
    out('loop_exclude va=0x%x target=0x%x idx=%d cmp_ok=%s je_exit_ok=%s' % (
        va, target, index(target), cmp_ok, je_ok))
    for v, (b, m, o) in r:
        out('  ' + fmt(v, b, m, o))
post_ok = True
for va, target in post_pushes.items():
    r = rows(va, va + 6)
    push_ok = r[0][1][1] == 'push' and ('0x%x' % target) in r[0][1][2]
    call_ok = len(r) > 1 and r[1][1][1] == 'call' and r[1][1][2] == 'edi'
    post_ok &= push_ok and call_ok
    out('post_push va=0x%x target=0x%x idx=%d push_ok=%s call_edi_ok=%s' % (
        va, target, index(target), push_ok, call_ok))
    for v, (b, m, o) in r:
        out('  ' + fmt(v, b, m, o))
loop_body = rows(0x7CD9BC, 0x7CD9C6)
out('loop_body_call_rows:')
for v, (b, m, o) in loop_body:
    out('  ' + fmt(v, b, m, o))
body_call_edi = any(m == 'call' and o == 'edi' for _, (b, m, o) in loop_body)
edi_redefs = [(va, m, o) for va, (b, m, o) in window.items()
              if 0x7CD98B < va < 0x7CD9F0 and m in ('mov', 'lea', 'pop', 'xchg') and re.search(r'\bedi\b', o)]
out('body_call_edi=%s edi_redefs_between_load_and_pop=%s' % (body_call_edi, edi_redefs))
ex_set = {index(v) for v in loop_exclusions.values()}
push_set = {index(v) for v in post_pushes.values()}
out('excluded_indices=%s pushed_indices=%s set_equal=%s callee_ok=%s loop_cmp_je_ok=%s post_push_call_ok=%s' % (
    sorted(ex_set), sorted(push_set), ex_set == push_set, callee_ok, loop_ok, post_ok))
q1 = hashes_ok and callee_ok and loop_ok and post_ok and body_call_edi and not edi_redefs and ex_set == push_set
out('Q1_PREDICATE=%s' % q1)
out('Q1_ANSWER=%s' % ('YES' if q1 else 'NO'))

# Q2 predicate: writer stores a value into array memory; reader loads a value from it.
out('')
out('== Q2 WRITER PREDICATE ROWS (whole corpus) ==')
for r in writer_rows:
    out('%s\tfunc=0x%x' % (fmt(*r), func_of(r[0])))
out('')
out('== Q2 READER PREDICATE ROWS (whole corpus) ==')
for r in reader_rows:
    out('%s\tfunc=0x%x' % (fmt(*r), func_of(r[0])))
named_funcs = sorted(s for s, _ in FUNCS)
reader_funcs = sorted(set(func_of(va) for va, _, _, _ in reader_rows if func_of(va) is not None))
helper_writers = bool(writer_rows) and all(0x7CD9F5 <= va <= 0x7CDA53 for va, _, _, _ in writer_rows)
out('Q2_writer_count=%d writer_only_helper=%s' % (len(writer_rows), helper_writers))
out('named_functions=%s' % ['0x%x' % s for s in named_funcs])
out('reader_functions=%s reader_set_equal_named=%s' % (
    ['0x%x' % s for s in reader_funcs], reader_funcs == named_funcs))
out('NOTE: lea esi,[eax*4+0x87c2a8] is address materialization, not a value reader, and is excluded from reader_rows.')
q2 = hashes_ok and helper_writers and reader_funcs == named_funcs
out('Q2_PREDICATE=%s' % q2)
out('Q2_ANSWER=%s' % ('YES' if q2 else 'NO'))

# Bounded PE byte anchors.
data = PE.read_bytes()
out('')
out('== PE BOUNDED BYTE ANCHORS ==')
out('MZ@0x0=%s e_lfanew_raw@0x3c=%s' % (data[0:2].hex(), data[0x3C:0x40].hex()))
peoff = struct.unpack_from('<I', data, 0x3C)[0]
out('e_lfanew=0x%x PE_sig=%s' % (peoff, data[peoff:peoff + 4].decode('latin1')))
nsec = struct.unpack_from('<H', data, peoff + 6)[0]
optsz = struct.unpack_from('<H', data, peoff + 20)[0]
image_base = struct.unpack_from('<I', data, peoff + 24 + 28)[0]
sec_off = peoff + 24 + optsz
sections = []
for i in range(nsec):
    so = sec_off + i * 40
    name = data[so:so + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ro = struct.unpack_from('<IIII', data, so + 8)
    sections.append((name, va, vs, ro, rs))
    if name == '.text':
        out('.text VA=0x%x VSize=0x%x RawOff=0x%x RawSize=0x%x' % (va, vs, ro, rs))
out('image_base=0x%x section_count=%d' % (image_base, nsec))
def va2off(v):
    r = v - image_base
    for name, va, vs, ro, rs in sections:
        if va <= r < va + min(vs, rs):
            return ro + (r - va)
    return None
anchors = [0x7CD98B, 0x7CD99C, 0x7CD9A4, 0x7CD9AC, 0x7CD9B4,
           0x7CD9D2, 0x7CD9DA, 0x7CD9E2, 0x7CD9EA, 0x7CD9FC, 0x7CDA38]
anchors_ok = True
for va in anchors:
    off = va2off(va)
    b, m, o = window[va]
    raw = data[off:off + len(bytes.fromhex(b))].hex()
    ok = raw == b
    anchors_ok &= ok
    out('va=0x%x fileoff=0x%x bytes=%s raw=%s match=%s insn=%s %s' % (
        va, off, b, raw, ok, m, o))
out('ALL_PE_ANCHORS_OK=%s' % anchors_ok)

out('')
out('== CONTROLS ==')
out('positive array_ref_0x7cd9fc=%s' % any(va == 0x7CD9FC for va, _, _, _ in array_refs))
out('positive indirect_slot_0x7e11e4=%s' % any(s == 0x7E11E4 for _, _, _, _, s in indirect_slots))
out('positive writer_0x7cda38=%s' % any(va == 0x7CDA38 for va, _, _, _ in writer_rows))
out('positive reader_0x7cda5c=%s' % any(va == 0x7CDA5C for va, _, _, _ in reader_rows))
out('negative bogus_array_0x87c2a7=%s' % any(0x87C2A7 in [int(x, 16) for x in hexes.findall(o)] for _, _, _, o in array_refs))
out('negative bogus_slot_0x7e1100=%s' % any(s == 0x7E1100 for _, _, _, _, s in indirect_slots))
out('negative writer_outside_helper=%s' % any(not (0x7CD9F5 <= va <= 0x7CDA53) for va, _, _, _ in writer_rows))
out('negative reader_outside_named_four=%s' % any(func_of(va) not in named_funcs for va, _, _, _ in reader_rows))
out('negative adjacent_0x87c2a0_not_array=%s' % (0x87C2A0 < ARRAY))

result = '\n'.join(L) + '\n'
out('')
out('== RESULT HYGIENE ==')
out('CR_COUNT=%d BACKTICK_COUNT=%d LINES=%d' % (result.count('\r'), result.count(chr(96)), len(L)))
final = '\n'.join(L) + '\n'
OUT.write_text(final)
import sys
sys.stdout.buffer.write(final.encode('utf-8'))
