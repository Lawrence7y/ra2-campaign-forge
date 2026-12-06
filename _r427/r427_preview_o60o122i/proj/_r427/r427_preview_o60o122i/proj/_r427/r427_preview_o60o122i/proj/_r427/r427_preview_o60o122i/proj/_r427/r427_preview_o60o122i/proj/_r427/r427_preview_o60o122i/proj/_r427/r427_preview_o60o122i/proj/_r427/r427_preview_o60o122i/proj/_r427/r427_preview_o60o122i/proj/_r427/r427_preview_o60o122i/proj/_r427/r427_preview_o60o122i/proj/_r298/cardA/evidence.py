#!/usr/bin/env python3
# R298 Card A executor: classify the direct helper at 0x7ca090.
# One TSV stream, one symbols load, bounded PE seeks, one output file.
import hashlib
import json
import re
import struct
import collections
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = ROOT + '/ra2bench/gamemd.exe'
TSV_PATH = ROOT + '/_r281_lead/insn.tsv'
SYM_PATH = ROOT + '/out/reverse/symbols.json'
OUT_PATH = ROOT + '/_r298/cardA/result.txt'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
TARGET = 0x7ca090
FAKE = 0x7ca091
CALLSITE = 0x7cfad6
VT_LITS = (0x7e195c, 0x7edfac, 0x7f108c)
IAT_KNOWN = {0x7e1278: 'HeapAlloc', 0x7e127c: 'HeapFree',
             0x7e12a0: 'HeapSize', 0x7e1190: 'HeapDestroy'}

L = []
def emit(s=''):
    L.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def hx(v):
    return '0x%x' % v

# ---------- inputs ----------
pe_sha = sha256(PE_PATH)
tsv_sha = sha256(TSV_PATH)
sym_sha = sha256(SYM_PATH)
emit('=== INPUTS ===')
emit('PE_PATH %s' % PE_PATH)
emit('PE_SHA256 %s EXPECTED %s MATCH %s' % (pe_sha, EXP_PE, pe_sha == EXP_PE))
emit('TSV_PATH %s' % TSV_PATH)
emit('TSV_SHA256 %s EXPECTED %s MATCH %s' % (tsv_sha, EXP_TSV, tsv_sha == EXP_TSV))
emit('SYM_PATH %s' % SYM_PATH)
emit('SYM_SHA256 %s' % sym_sha)
sym = json.load(open(SYM_PATH, encoding='utf-8'))
emit('SYM_TOP_KEYS %s' % ','.join(sym.keys()))
emit('SYM_CLASS_COUNT %d' % len(sym.get('classes', {})))
sym_hits = []
for cname, cval in sym.get('classes', {}).items():
    for k, v in cval.items():
        if isinstance(v, str):
            for a in (TARGET, CALLSITE, 0x7cf7e8):
                if v.lower().lstrip('0x') == ('%06x' % a):
                    sym_hits.append('class=%s field=%s value=%s match=%s' % (cname, k, v, hx(a)))
emit('SYM_EXACT_ADDRESS_HITS count=%d' % len(sym_hits))
for s in sym_hits[:16]:
    emit('SYM_HIT %s' % s)

# ---------- PE section table and bounded seeks ----------
pe = pefile.PE(PE_PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append((s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
                     s.PointerToRawData, s.Name.rstrip(b'\0').decode('ascii', 'replace')))
emit('')
emit('=== PE SECTION TABLE ===')
emit('IMAGE_BASE %s' % hx(IB))
for v, size, raw, name in sections:
    emit('SECTION %s va=%s vsize=%s raw=%s' % (name, hx(IB + v), hx(size), hx(raw)))
pf = open(PE_PATH, 'rb')
def pe_bytes(va, n):
    rva = va - IB
    for v, size, raw, name in sections:
        if v <= rva < v + size:
            off = raw + (rva - v)
            pf.seek(off)
            return pf.read(n), name, off
    return None, None, None

# ---------- single TSV stream ----------
rows = {}
all_lines = []
callers = collections.defaultdict(list)
e8_dests = set()
indirect_named_edges = []
malformed = 0
with open(TSV_PATH, encoding='utf-8', errors='replace') as f:
    for ln, line in enumerate(f, 1):
        s = line.rstrip('\n').rstrip('\r')
        all_lines.append(s)
        p = s.split('\t')
        if len(p) != 4:
            malformed += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        rows[a] = (p[1], p[2], p[3], ln)
        if p[2] == 'call':
            if re.fullmatch(r'e8[0-9a-fA-F]{8}', p[1]):
                rel = struct.unpack('<i', bytes.fromhex(p[1])[1:])[0]
                dst = (a + 5 + rel) & 0xffffffff
                callers[dst].append((a, p[1], p[2], p[3], ln))
                e8_dests.add(dst)
            else:
                if re.search(r'0x0*7ca090\b', p[3], re.I):
                    indirect_named_edges.append((a, p[1], p[2], p[3], ln))
emit('')
emit('=== TSV STREAM ===')
emit('TSV_ROWS %d EXPECTED 1392706 MATCH %s' % (len(all_lines), len(all_lines) == 1392706))
emit('TSV_UNIQUE_ADDRESSES %d' % len(rows))
emit('TSV_MALFORMED_LINES %d' % malformed)
emit('TSV_DIRECT_E8_EDGES_TOTAL %d' % sum(len(v) for v in callers.values()))
emit('TSV_DIRECT_E8_DESTINATIONS_TOTAL %d' % len(e8_dests))

# ---------- ret-bounded strict body ----------
def ret_body(start):
    out = []
    a = start
    seen = set()
    while a in rows and a not in seen:
        seen.add(a)
        b, m, o, l = rows[a]
        out.append((a, b, m, o, l))
        if m in ('ret', 'retn', 'retf'):
            return out, True
        a = (a + len(b) // 2) & 0xffffffff
    return out, False

BODY, terminated = ret_body(TARGET)
emit('')
emit('=== STRICT_BODY_0x7ca090 ===')
emit('BODY_FIRST_CONVENTION first_exact_row_at_target, linear_next_by_encoded_length, stop_at_first_ret')
emit('BODY_ROW_PRESENT_AT_TARGET %s' % (TARGET in rows))
emit('BODY_INSN_COUNT %d' % len(BODY))
emit('BODY_TERMINATED_BY_RET %s' % terminated)
emit('BODY_START %s BODY_END %s' % (hx(BODY[0][0]), hx(BODY[-1][0])))
emit('BODY_BYTES_TOTAL %d' % sum(len(x[1]) // 2 for x in BODY))
emit('ADDR\tBYTES\tMNEMONIC\tOPERANDS\tTSV_LINE\tPE_MATCH')
for a, b, m, o, l in BODY:
    pb, sec, off = pe_bytes(a, len(b) // 2)
    ok = bool(pb is not None and pb.hex() == b.lower())
    emit('%s\t%s\t%s\t%s\t%d\t%s' % (hx(a), b, m, o, l, ok))

# ---------- pattern census inside strict body ----------
rep_movsd = [(a, b, m, o) for a, b, m, o, l in BODY if 'rep movsd' in m.lower()]
rep_movsb = [(a, b, m, o) for a, b, m, o, l in BODY if 'rep movsb' in m.lower()]
byte_src = [(a, b, m, o) for a, b, m, o, l in BODY
            if m == 'mov' and re.search(r'\[esi\b', o, re.I) and re.search(r'\bal\b', o, re.I)]
byte_dst = [(a, b, m, o) for a, b, m, o, l in BODY
            if m == 'mov' and re.search(r'\[edi\b', o, re.I) and re.search(r'\bal\b', o, re.I)]
ptr_advance = [(a, b, m, o) for a, b, m, o, l in BODY
               if m in ('add', 'inc', 'sub') and re.search(r'\b(esi|edi)\b', o, re.I)]
direct_calls = []
indirect_calls = []
for a, b, m, o, l in BODY:
    if m != 'call':
        continue
    if re.fullmatch(r'e8[0-9a-fA-F]{8}', b):
        rel = struct.unpack('<i', bytes.fromhex(b)[1:])[0]
        dst = (a + 5 + rel) & 0xffffffff
        direct_calls.append((a, b, o, dst, IAT_KNOWN.get(dst, 'NOT_KNOWN_IAT')))
    else:
        indirect_calls.append((a, b, o))
import_slots = []
for a, b, m, o, l in BODY:
    for mm in re.finditer(r'0x([0-9a-fA-F]+)', o):
        v = int(mm.group(1), 16)
        if v in IAT_KNOWN:
            import_slots.append((a, b, m, o, v, IAT_KNOWN[v]))
vtable_stores = []
for a, b, m, o, l in BODY:
    for v in VT_LITS:
        if re.search(r'\b%06x\b|\b%08x\b' % (v, v), o, re.I):
            vtable_stores.append((a, b, m, o, hx(v)))
off5518 = [(a, b, m, o) for a, b, m, o, l in BODY if re.search(r'\b5518\b', o, re.I)]
globals_ref = [(a, b, m, o) for a, b, m, o, l in BODY
               if re.search(r'\[0x[0-9a-fA-F]+\]', o, re.I)]
stack_alloc = [(a, b, m, o) for a, b, m, o, l in BODY
               if (m in ('sub', 'add') and re.search(r'\besp\b', o, re.I)) or
               (m == 'push' and re.search(r'\b(ebp|edi|esi|ebx)\b', o, re.I)) or
               m in ('leave', 'enter')]
si_di = [(a, b, m, o) for a, b, m, o, l in BODY if re.search(r'\b(esi|edi)\b', o, re.I)]

def dump_pat(name, seq, extra=''):
    emit('%s_COUNT %d%s' % (name, len(seq), extra))
    for x in seq:
        emit('%s_ITEM %s' % (name, '\t'.join(hx(v) if isinstance(v, int) else str(v) for v in x)))

emit('')
emit('=== PATTERN_CENSUS_STRICT_BODY ===')
dump_pat('REP_MOVSD', rep_movsd)
dump_pat('REP_MOVSB', rep_movsb)
dump_pat('BYTE_COPY_FROM_ESI', byte_src)
dump_pat('BYTE_COPY_TO_EDI', byte_dst)
dump_pat('POINTER_ADVANCE_ESI_EDI', ptr_advance)
dump_pat('DIRECT_E8_CALL', direct_calls)
dump_pat('INDIRECT_CALL', indirect_calls)
dump_pat('IMPORT_SLOT_REFERENCE', import_slots)
dump_pat('VTABLE_LITERAL_STORE', vtable_stores)
dump_pat('OFFSET_5518', off5518)
dump_pat('GLOBAL_OPERAND', globals_ref)
dump_pat('STACK_FRAME_OR_ALLOC', stack_alloc)
dump_pat('ESI_EDI_USE', si_di)
emit('EXPLICIT_COPY_LOOP_PRESENT %s' % bool(rep_movsd or rep_movsb or (byte_src and byte_dst and ptr_advance)))
emit('KNOWN_ALLOCATOR_IMPORT_CALLS_IN_BODY %d' % sum(1 for x in import_slots if x[5] in ('HeapAlloc', 'HeapFree', 'HeapSize', 'HeapDestroy')))
emit('JUMP_TABLE_REFERENCE_ROWS')
for a, b, m, o, l in BODY:
    if m == 'jmp' and re.search(r'dword\s+ptr', o, re.I) and re.search(r'0x7ca', o, re.I):
        emit('JUMP_TABLE_REF %s\t%s\t%s\t%s' % (hx(a), b, m, o))
emit('NOTE bytes e8a17c00f0 at 0x7ca1d8 lie inside the dword jump-table block named by jmp dword ptr [edx*4 + 0x7ca1d8]')

# ---------- whole-corpus in-edges ----------
E = callers.get(TARGET, [])
FE = callers.get(FAKE, [])
emit('')
emit('=== WHOLE_CORPUS_IN_EDGES ===')
emit('EXACT_E8_EDGES_TO_0x7ca090 count=%d unique_sources=%d' % (len(E), len(set(x[0] for x in E))))
emit('FAKE_EXACT_E8_EDGES_TO_0x7ca091 count=%d' % len(FE))
emit('INDIRECT_CALL_IN_EDGES_NAMING_0x7ca090 count=%d' % len(indirect_named_edges))
emit('E8_CALL_AT_0x7cfad6 count=%d' % len(callers.get(CALLSITE, [])))
emit('EDGE_ADDR\tBYTES\tMNEMONIC\tOPERANDS\tTSV_LINE\tSOURCE_ROW_PRESENT')
for a, b, m, o, l in E:
    emit('%s\t%s\t%s\t%s\t%d\t%s' % (hx(a), b, m, o, l, a in rows))
for x in indirect_named_edges:
    emit('INDIRECT_NAMED_EDGE %s\t%s\t%s\t%s\t%d' % (hx(x[0]), x[1], x[2], x[3], x[4]))

# ---------- per-source anchors and corpus windows ----------
emit('')
emit('=== SOURCE_SITE_EVIDENCE ===')
emit('SOURCE_FUNCTION_ENTRY_DEFINITION address is a destination of at least one exact decoded E8 call in the same corpus')
for a, b, m, o, l in E:
    pb, sec, off = pe_bytes(a, 32)
    emit('--- SOURCE %s bytes=%s tsv_line=%d' % (hx(a), b, l))
    emit('PE_ANCHOR32 %s section=%s file_offset=%s bytes=%s' %
         (hx(a), sec, hx(off) if off is not None else 'NONE', pb.hex() if pb else 'NONE'))
    is_entry = a in e8_dests
    emit('SOURCE_IS_FUNCTION_ENTRY %s' % is_entry)
    if is_entry:
        sb, ok = ret_body(a)
        if sb:
            emit('SOURCE_BODY start=%s end=%s insns=%d terminated_by_ret=%s' %
                 (hx(sb[0][0]), hx(sb[-1][0]), len(sb), ok))
        else:
            emit('SOURCE_BODY NO_ROWS_AT_SOURCE')
    lo = max(1, l - 15)
    hi = min(len(all_lines), l + 15)
    emit('CORPUS_WINDOW lines %d..%d center_line=%d' % (lo, hi, l))
    for j in range(lo, hi + 1):
        mark = '>>' if j == l else '  '
        emit('%s %d %s' % (mark, j, all_lines[j - 1]))

# ---------- anchors and controls ----------
emit('')
emit('=== ANCHORS_AND_CONTROLS ===')
for va, n in ((TARGET, 64), (TARGET, 16), (CALLSITE, 16)):
    pb, sec, off = pe_bytes(va, n)
    emit('PE_WINDOW va=%s n=%d section=%s file_offset=%s bytes=%s' %
         (hx(va), n, sec, hx(off) if off is not None else 'NONE', pb.hex() if pb else 'NONE'))
cs_row = rows.get(CALLSITE)
pos_row = TARGET in rows
pos_e8 = bool(cs_row and re.fullmatch(r'e8[0-9a-fA-F]{8}', cs_row[0]))
pos_dst = None
if pos_e8:
    rel = struct.unpack('<i', bytes.fromhex(cs_row[0])[1:])[0]
    pos_dst = (CALLSITE + 5 + rel) & 0xffffffff
emit('POS_CONTROL_ROW_AT_0x7ca090 %s' % pos_row)
emit('POS_CONTROL_E8_AT_0x7cfad6 %s bytes=%s decoded_dest=%s equals_target=%s' %
     (pos_e8, cs_row[0] if cs_row else 'NONE', hx(pos_dst) if pos_dst is not None else 'NONE', pos_dst == TARGET))
emit('NEG_CONTROL_FAKE_0x7ca091_E8_IN_EDGES %d' % len(FE))
emit('NEG_CONTROL_VTABLE_IMMEDIATE_STORES_IN_STRICT_BODY %d' % len(vtable_stores))
emit('NEG_CONTROL_ALLOCATOR_IMPORT_CALLS_IN_STRICT_BODY %d' % len(import_slots))
emit('NEG_CONTROL_OFFSET_5518_WRITES_IN_STRICT_BODY %d' % len(off5518))

emit('')
emit('=== VERDICT_INPUTS ===')
emit('OBSERVATION rep_movsd_addresses %s' % ','.join(hx(x[0]) for x in rep_movsd))
emit('OBSERVATION rep_movsd_bytes %s' % ','.join(x[1] for x in rep_movsd))
emit('OBSERVATION rep_movsd_operands %s' % ','.join(x[3] for x in rep_movsd))
emit('OBSERVATION arg_setup')
for a, b, m, o, l in BODY[:10]:
    emit('ARG_SETUP %s\t%s\t%s\t%s' % (hx(a), b, m, o))
emit('ALL_COUNTS_FROM_EMITTED_DATA_ONLY true')
emit('DONE')

result_sha = hashlib.sha256(('\n'.join(L) + '\n').encode('utf-8')).hexdigest()
emit('RESULT_SHA256 %s' % result_sha)

text = '\n'.join(L) + '\n'
assert '\r' not in text and chr(96) not in text
open(OUT_PATH, 'w', encoding='utf-8', newline='\n').write(text)
print('WROTE', OUT_PATH, 'lines', len(L), 'result_sha256', result_sha)
pf.close()
