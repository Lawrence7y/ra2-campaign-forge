#!/usr/bin/env python3
"""R297T Card B evidence collector.

Single streaming pass over insn.tsv plus bounded PE reads. Static decoded
evidence only: no runtime object identity, heap state, allocation success or
dynamic dispatch target is inferred.
"""
import hashlib
import json
import re
import time
from collections import OrderedDict

import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PEF = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r297/slot0/result.txt'

ENTRY_ORDER = [0x49ee10, 0x49f040, 0x49eff0, 0x49efa0]
PLUS_ONE = [0x49ee11, 0x49f041, 0x49eff1, 0x49efa1]
CAP_RANGES = [
    (0x49ee10, 0x49ee70),
    (0x49efa0, 0x49f000),
    (0x49eff0, 0x49f050),
    (0x49f040, 0x49f0c0),
]
VTABLES = [0x7e5bc4, 0x7e5be4, 0x7e5c04, 0x7e5c24]
FAKE_TOKEN = 0x7e5bc5
OWNER_BY_VTABLE = {
    0x7e5bc4: '?$DynamicVectorClass@PAD',
    0x7e5be4: '?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@',
    0x7e5c04: '?$VectorClass@PAV?$DynamicVectorClass@PAD@@',
    0x7e5c24: '?$VectorClass@PAD',
}
OWNER_BY_ENTRY = {
    0x49ee10: '?$DynamicVectorClass@PAD',
    0x49f040: '?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@',
    0x49eff0: '?$VectorClass@PAV?$DynamicVectorClass@PAD@@',
    0x49efa0: '?$VectorClass@PAD',
}
HELPER = 0x7c8b3d


def hx(v):
    return '0x%x' % v


def norm_va(s):
    if s is None:
        return None
    return int(str(s), 16)


def hash_counts(data):
    return hashlib.sha256(data).hexdigest(), len(data), data.count(b'\n'), data.count(b'\r')


def parse_imm(text):
    t = text.strip().lower()
    if t.startswith(b'0x'):
        try:
            return int(t[2:], 16)
        except ValueError:
            return None
    if t.isdigit():
        return int(t, 10)
    return None


def mem_form(op):
    return b'[' in op and b']' in op


def imm_mem_store(row):
    if row['m'] != b'mov':
        return None
    parts = row['ops'].split(b',', 1)
    if len(parts) != 2:
        return None
    dest, src = parts
    imm = parse_imm(src)
    if imm is None or not mem_form(dest):
        return None
    dst_form = 'memory' if mem_form(dest) else ('register' if re.fullmatch(rb'[a-z]{2,3}', dest.strip()) else 'other')
    return {
        'imm': imm,
        'dst_form': dst_form,
        'dest': dest.strip().decode('ascii', 'replace'),
        'src': src.strip().decode('ascii', 'replace'),
    }


start = time.time()
L = []


def emit(s):
    L.append(str(s))


emit('R297T_CARD_B_SLOT0_EVIDENCE')
emit('SCOPE static decoded evidence only; no runtime object identity, heap state, allocation success or dynamic dispatch target inferred')
emit('START_UTC_EPOCH %.3f' % start)

# ---------- PE and symbols (bounded reads) ----------
with open(PEF, 'rb') as f:
    pe_data = f.read()
with open(SYM, 'rb') as f:
    sym_data = f.read()

pe_sha, pe_bytes_n, pe_lf, pe_cr = hash_counts(pe_data)
sym_sha, sym_bytes_n, sym_lf, sym_cr = hash_counts(sym_data)
emit('FILE PE path %s sha256 %s byte_count %d LF %d CR %d' % (PEF, pe_sha, pe_bytes_n, pe_lf, pe_cr))
emit('FILE SYMBOLS path %s sha256 %s byte_count %d LF %d CR %d' % (SYM, sym_sha, sym_bytes_n, sym_lf, sym_cr))

pe = pefile.PE(data=pe_data, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
emit('PE_IMAGE_BASE %s' % hx(image_base))
sec_info = {}
for sec in pe.sections:
    name = sec.Name.rstrip(b'\x00').decode('ascii', 'replace')
    if name in ('.text', '.rdata'):
        va0 = image_base + sec.VirtualAddress
        va1 = va0 + sec.Misc_VirtualSize
        raw0 = sec.PointerToRawData
        raw1 = raw0 + sec.SizeOfRawData
        sec_info[name] = (va0, va1, raw0, raw1)
        emit('PE_SECTION %s VA_START %s VA_END %s VIRTUAL_SIZE %s RAW_START %s RAW_END %s RAW_SIZE %s' % (
            name, hx(va0), hx(va1), hx(sec.Misc_VirtualSize), hx(raw0), hx(raw1), hx(sec.SizeOfRawData)))
if '.rdata' not in sec_info:
    raise SystemExit('missing .rdata section')
rdata_va0, rdata_va1 = sec_info['.rdata'][0], sec_info['.rdata'][1]


def pe_bytes(va, n):
    rva = va - image_base
    off = pe.get_offset_from_rva(rva)
    if off is None or off < 0 or off + n > len(pe_data):
        return None, None
    return pe_data[off:off + n], off


sym = json.loads(sym_data.decode('utf-8'))
classes = sym['classes']
for vt in VTABLES:
    name = OWNER_BY_VTABLE[vt]
    rec = classes.get(name)
    emit('SYMBOL_CLASS %s vtable %s bases %s vfunc0 %s' % (
        name, hx(norm_va(rec['vtable_va'])), ','.join(rec.get('bases', [])),
        rec.get('vfuncs', [None])[0] if rec else 'NONE'))
own_vt = {}
base_vts = {}
for entry, owner in OWNER_BY_ENTRY.items():
    rec = classes[owner]
    own_vt[entry] = norm_va(rec['vtable_va'])
    base_vts[entry] = set()
    for b in rec.get('bases', []):
        if b == owner or b not in classes:
            continue
        bvt = norm_va(classes[b].get('vtable_va'))
        if bvt is not None:
            base_vts[entry].add(bvt)
    emit('SYMBOL_OWNER entry %s owner %s own_vtable %s base_vtables_from_symbols %s' % (
        hx(entry), owner, hx(own_vt[entry]), ','.join(sorted(hx(v) for v in base_vts[entry])) or 'NONE'))


def classify(entry, imm):
    if imm is None:
        return 'unknown'
    if imm == own_vt[entry]:
        return 'own vtable'
    if imm in base_vts[entry]:
        return 'base vtable'
    if imm in VTABLES:
        return 'other known vtable'
    if imm == FAKE_TOKEN:
        return 'fake token'
    return 'unknown'


# ---------- one streaming pass over insn.tsv ----------
tsv_hash = hashlib.sha256()
tsv_byte_n = 0
tsv_lf = tsv_cr = 0
tsv_lines = 0
cap = {}
dup_cap = 0
REF_NEEDLES = [b'49ee10', b'49f040', b'49eff0', b'49efa0', b'7e5bc5']
ref_patterns = {n: re.compile(rb'(?<![0-9a-f])' + n + rb'(?![0-9a-f])') for n in REF_NEEDLES}
ref_counts = {n: 0 for n in REF_NEEDLES}
with open(TSV, 'rb') as f:
    for line_no, line in enumerate(f, 1):
        tsv_hash.update(line)
        tsv_byte_n += len(line)
        tsv_lf += line.count(b'\n')
        tsv_cr += line.count(b'\r')
        tsv_lines += 1
        parts = line.rstrip(b'\r\n').split(b'\t', 3)
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        mnem = parts[2]
        ops = parts[3] if len(parts) > 3 else b''
        ops_l = ops.lower()
        for n in REF_NEEDLES:
            if ref_patterns[n].search(ops_l):
                ref_counts[n] += 1
        if any(lo <= addr < hi for lo, hi in CAP_RANGES):
            if addr in cap:
                dup_cap += 1
            else:
                cap[addr] = {
                    'line': line_no, 'addr': addr, 'bytes': parts[1].decode('ascii', 'replace').lower(),
                    'm': mnem, 'ops': ops,
                }

emit('FILE TSV path %s sha256 %s byte_count %d LF %d CR %d rows %d duplicate_captured_addresses %d' % (
    TSV, tsv_hash.hexdigest(), tsv_byte_n, tsv_lf, tsv_cr, tsv_lines, dup_cap))
emit('STREAM_PASSES_TSV 1')

sorted_cap = [cap[a] for a in sorted(cap)]
by_addr = {r['addr']: r for r in sorted_cap}


def rows_from(entry):
    return [r for r in sorted_cap if r['addr'] >= entry]


def body_of(entry):
    ret = None
    for r in sorted_cap:
        if r['addr'] >= entry and r['m'].startswith(b'ret'):
            ret = r
            break
    if ret is None:
        return [], None
    return [r for r in sorted_cap if entry <= r['addr'] <= ret['addr']], ret


def store_rows(body):
    out = []
    for r in body:
        hit = imm_mem_store(r)
        if hit:
            hit['row'] = r
            out.append(hit)
    return out


def vptr_stores(stores):
    return [s for s in stores if s['imm'] in VTABLES or rdata_va0 <= s['imm'] < rdata_va1]


def verify(row):
    va = row['addr']
    peb, off = pe_bytes(va, len(row['bytes']) // 2)
    pe_hex = peb.hex() if peb is not None else 'NONE'
    b0, _ = pe_bytes(va, 1)
    b1, _ = pe_bytes(va + 1, 1)
    return {
        'pe_hex': pe_hex, 'tsv_hex': row['bytes'], 'file_off': off,
        'match': peb is not None and pe_hex == row['bytes'],
        'b0': b0.hex() if b0 else 'NONE', 'b1': b1.hex() if b1 else 'NONE',
        'differ': b0 is not None and b1 is not None and b0 != b1,
    }


all_bodies = {}
all_vptr = {}
for entry in ENTRY_ORDER:
    emit('')
    emit('=== SLOT0 %s owner %s ===' % (hx(entry), OWNER_BY_ENTRY[entry]))
    first30 = rows_from(entry)[:30]
    body, ret = body_of(entry)
    all_bodies[entry] = body
    emit('FIRST30_ROW_COUNT %d' % len(first30))
    emit('RET_BOUNDED_BODY_END %s ROW_COUNT %d FOUND %s' % (
        hx(ret['addr']) if ret else 'NONE', len(body), 'yes' if ret else 'no'))
    for r in first30:
        emit('FIRST30 line %d addr %s bytes %s mnemonic %s operands %s' % (
            r['line'], hx(r['addr']), r['bytes'], r['m'].decode('ascii', 'replace'),
            r['ops'].decode('ascii', 'replace')))
    push_n = sum(1 for r in body if r['m'] == b'push')
    stores = store_rows(body)
    mov_imm_mem_n = len(stores)
    call_n = sum(1 for r in body if r['m'] == b'call')
    ret_n = sum(1 for r in body if r['m'].startswith(b'ret'))
    jmp_n = sum(1 for r in body if r['m'] == b'jmp')
    c706_n = sum(1 for r in body if r['bytes'].startswith('c706'))
    c700_n = sum(1 for r in body if r['bytes'].startswith('c700'))
    emit('BODY_COUNTS push %d mov_immediate_to_memory %d call %d ret %d jmp %d c706 %d c700 %d' % (
        push_n, mov_imm_mem_n, call_n, ret_n, jmp_n, c706_n, c700_n))
    vps = vptr_stores(stores)
    all_vptr[entry] = vps
    for s in stores:
        r = s['row']
        emit('IMM_MEM_STORE line %d addr %s bytes %s mnemonic %s operands %s dest_form %s dest %s imm %s class %s' % (
            r['line'], hx(r['addr']), r['bytes'], r['m'].decode('ascii', 'replace'),
            r['ops'].decode('ascii', 'replace'), s['dst_form'], s['dest'], hx(s['imm']),
            classify(entry, s['imm'])))
    for s in vps:
        r = s['row']
        emit('VPTR_STORE line %d addr %s bytes %s mnemonic %s operands %s dest_form %s dest %s imm %s class %s' % (
            r['line'], hx(r['addr']), r['bytes'], r['m'].decode('ascii', 'replace'),
            r['ops'].decode('ascii', 'replace'), s['dst_form'], s['dest'], hx(s['imm']),
            classify(entry, s['imm'])))
    ev = verify(by_addr[entry])
    emit('BYTE_CHECK kind slot0_entry addr %s pe %s tsv %s file_off %s match %s plus_one_b0 %s plus_one_b1 %s differ %s' % (
        hx(entry), ev['pe_hex'], ev['tsv_hex'], hx(ev['file_off']) if ev['file_off'] is not None else 'NONE',
        ev['match'], ev['b0'], ev['b1'], ev['differ']))
    for s in vps:
        r = s['row']
        ev = verify(r)
        le32 = ''
        if r['bytes'].startswith(('c706', 'c700')):
            immb, _ = pe_bytes(r['addr'] + 2, 4)
            le32 = ' le32_immediate %s' % (hx(int.from_bytes(immb, 'little')) if immb else 'NONE')
        emit('BYTE_CHECK kind vptr_store addr %s pe %s tsv %s file_off %s match %s plus_one_b0 %s plus_one_b1 %s differ %s opc %s%s' % (
            hx(r['addr']), ev['pe_hex'], ev['tsv_hex'], hx(ev['file_off']) if ev['file_off'] is not None else 'NONE',
            ev['match'], ev['b0'], ev['b1'], ev['differ'], r['bytes'][:4], le32))
    calls_to_helper = [r for r in body if r['m'] == b'call' and parse_imm(r['ops'].lstrip()) == HELPER]
    emit('HELPER_CALLS target %s count %d addresses %s' % (
        hx(HELPER), len(calls_to_helper), ','.join(hx(r['addr']) for r in calls_to_helper) or 'NONE'))

emit('')
emit('=== CONTROLS ===')
pc_body = all_bodies[0x49ee10]
pc_stores = all_vptr[0x49ee10]
pc_base_store = [s for s in pc_stores if s['imm'] == 0x7e5c24]
pc_helper = [r for r in pc_body if r['m'] == b'call' and parse_imm(r['ops'].lstrip()) == HELPER]
emit('POS_CONTROL 0x49ee10 base_vtable_store_0x7e5c24 count %d addresses %s' % (
    len(pc_base_store), ','.join(hx(s['row']['addr']) for s in pc_base_store) or 'NONE'))
emit('POS_CONTROL 0x49ee10 helper_0x7c8b3d_calls count %d addresses %s' % (
    len(pc_helper), ','.join(hx(r['addr']) for r in pc_helper) or 'NONE'))
emit('FAKE_TOKEN %s operand_text_refs_whole_tsv %d vptr_store_immediate_anchors %d pe_byte %s plus_one_byte %s differ %s' % (
    hx(FAKE_TOKEN), ref_counts[b'7e5bc5'],
    sum(1 for vps in all_vptr.values() for s in vps if s['imm'] == FAKE_TOKEN),
    (pe_bytes(FAKE_TOKEN, 1)[0] or b'').hex() or 'NONE',
    (pe_bytes(FAKE_TOKEN + 1, 1)[0] or b'').hex() or 'NONE',
    (pe_bytes(FAKE_TOKEN, 1)[0] != pe_bytes(FAKE_TOKEN + 1, 1)[0])))
for addr in PLUS_ONE:
    r = by_addr.get(addr)
    if r is None:
        emit('PLUS_ONE_CONTROL addr %s row FOUND no' % hx(addr))
        continue
    s = imm_mem_store(r)
    is_vp = bool(s and (s['imm'] in VTABLES or rdata_va0 <= s['imm'] < rdata_va1))
    ev = verify(r)
    emit('PLUS_ONE_CONTROL addr %s bytes %s mnemonic %s operands %s vptr_store_anchor_at_exact_address %d pe %s tsv %s match %s plus_one_b0 %s plus_one_b1 %s differ %s' % (
        hx(addr), r['bytes'], r['m'].decode('ascii', 'replace'), r['ops'].decode('ascii', 'replace'),
        1 if is_vp else 0, ev['pe_hex'], ev['tsv_hex'], ev['match'], ev['b0'], ev['b1'], ev['differ']))
for n in REF_NEEDLES[:4]:
    emit('NEG_CONTROL address %s operand_text_refs_whole_tsv %d' % (hx(int(n, 16)), ref_counts[n]))

emit('')
emit('=== VERDICT INPUT ===')
class_rows = []
for entry in ENTRY_ORDER:
    vps = all_vptr[entry]
    kinds = [classify(entry, s['imm']) for s in vps]
    emit('ENTRY %s owner %s own_vtable %s store_count %d store_immediates %s classes %s' % (
        hx(entry), OWNER_BY_ENTRY[entry], hx(own_vt[entry]), len(vps),
        ','.join(hx(s['imm']) for s in vps) or 'NONE', ','.join(kinds) or 'NONE'))
    class_rows.append((entry, kinds))
base_entries = [e for e, ks in class_rows if 'base vtable' in ks]
own_only_entries = [e for e, ks in class_rows if ks and all(k == 'own vtable' for k in ks)]
emit('BASE_VTABLE_INSTALL_ENTRY_COUNT %d entries %s' % (len(base_entries), ','.join(hx(e) for e in base_entries) or 'NONE'))
emit('OWN_VTABLE_ONLY_ENTRY_COUNT %d entries %s' % (len(own_only_entries), ','.join(hx(e) for e in own_only_entries) or 'NONE'))
emit('ALL_FOUR_BASE_INSTALL %s' % ('yes' if len(base_entries) == 4 else 'no'))
if len(base_entries) >= 1:
    verdict = 'H2'
elif len(own_only_entries) == 4:
    verdict = 'H1'
else:
    verdict = 'UNDETERMINED'
emit('VERDICT %s' % verdict)
emit('VERDICT_BASIS H1 requires all four slot0 bodies to store only their own vtable; H2 requires at least one body to store a base-class vtable distinct from its own. Static decoded rows and PE bytes above.')
emit('END_UTC_EPOCH %.3f' % time.time())
emit('ELAPSED_SECONDS %.3f' % (time.time() - start))

payload = '\n'.join(L) + '\n'
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(payload)
with open(OUT, 'rb') as f:
    out_data = f.read()
emit('RESULT_SHA256 %s' % hashlib.sha256(out_data).hexdigest())
emit('RESULT_LF %d' % out_data.count(b'\n'))
emit('RESULT_CR %d' % out_data.count(b'\r'))
emit('RESULT_BACKTICKS %d' % out_data.count(b'`'))
with open(OUT, 'a', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(L[-4:]) + '\n')
with open(__file__, 'rb') as f:
    evidence_sha = hashlib.sha256(f.read()).hexdigest()
emit('EVIDENCE_PY_SHA256 %s' % evidence_sha)
with open(OUT, 'a', encoding='utf-8', newline='\n') as f:
    f.write('EVIDENCE_PY_SHA256 %s\n' % evidence_sha)
print('WROTE %s lines %d verdict %s' % (OUT, len(L), verdict))
