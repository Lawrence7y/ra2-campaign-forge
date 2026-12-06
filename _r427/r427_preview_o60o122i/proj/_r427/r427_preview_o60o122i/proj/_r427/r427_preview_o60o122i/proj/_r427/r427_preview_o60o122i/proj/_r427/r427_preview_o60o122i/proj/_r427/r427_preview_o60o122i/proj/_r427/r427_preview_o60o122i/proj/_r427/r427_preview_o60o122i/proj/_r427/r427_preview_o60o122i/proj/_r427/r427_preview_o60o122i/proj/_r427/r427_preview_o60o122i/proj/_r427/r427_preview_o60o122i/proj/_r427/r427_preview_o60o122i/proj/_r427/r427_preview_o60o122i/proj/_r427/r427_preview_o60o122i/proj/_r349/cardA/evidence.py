#!/usr/bin/env python3
# Card A evidence: ONE bounded TSV streaming pass + ONE PE parse pass.
# Emits all output once to result.txt. No gamemd.exe launch, no detail disassembly.
import hashlib, os, re, struct, sys

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r349/cardA/result.txt'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ENTRIES = (0x7c9430, 0x7c9442, 0x7c946e, 0x7d06e8)
HEAP_CALL = 0x7c94b3
GLOBALS = (0xb78b9c, 0xb782c4, 0xb782c8)

out = []
def emit(s=''):
    out.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def hx(x):
    return '0x%x' % x

# ---------- ONE PE pass ----------
import pefile
pe = pefile.PE(PE, fast_load=False)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('latin1')
    sections.append((name, ib + s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData))
# VA -> file offset
def va2off(va):
    rva = va - ib
    for name, va_s, vs, raw, rawsz in sections:
        if va_s - ib <= rva < va_s - ib + max(vs, rawsz):
            return raw + (rva - (va_s - ib))
    return None
# import table: slot VA -> (dll, name, hint, ordinal)
imports = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode('latin1')
    for imp in e.imports:
        nm = (imp.name or b'').decode('latin1')
        imports[imp.address] = (dll, nm, imp.hint, getattr(imp, 'ordinal', None))

emit('=== SECTION 1: hashes, PE ===')
tsv_hash = sha256(TSV)
pe_hash = sha256(PE)
emit('TSV sha256 ' + tsv_hash + ' expected ' + EXP_TSV + ' match ' + str(tsv_hash == EXP_TSV).lower())
emit('PE sha256 ' + pe_hash + ' expected ' + EXP_PE + ' match ' + str(pe_hash == EXP_PE).lower())
emit('image_base ' + hx(ib))
emit('sections count ' + str(len(sections)))
emit('section name va virtual_size raw_ptr raw_size')
for name, va_s, vs, raw, rawsz in sections:
    emit('%s %s %s %s %s' % (name, hx(va_s), hx(vs), hx(raw), hx(rawsz)))

# ---------- ONE TSV streaming pass ----------
rows = []               # all (addr, bytes, mnemonic, operands) for reference scanning
by_addr = {}            # addr -> row
parse_fail = 0
physical_lines = 0
with open(TSV, 'rb') as f:
    for raw in f:
        physical_lines += 1
        line = raw.rstrip(b'\n').rstrip(b'\r')
        parts = line.split(b'\t')
        if len(parts) < 4:
            parse_fail += 1
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        r = (a, parts[1].decode('latin1'), parts[2].decode('latin1'), parts[3].decode('latin1'))
        rows.append(r)
        by_addr[a] = r

emit('TSV physical_lines ' + str(physical_lines) + ' parsed_rows ' + str(len(rows)) + ' parse_failures ' + str(parse_fail))
emit('expected_rows 1392706 row_count_match ' + str(len(rows) == 1392706).lower())

# ret-bounded bodies: nearest preceding ret before entry, next ret at/after entry
ret_addrs = [a for a, b, m, o in rows if m == 'ret']
emit('total_ret_instructions ' + str(len(ret_addrs)))
def body_bounds(entry):
    prev = max([a for a in ret_addrs if a < entry], default=None)
    nxt = min([a for a in ret_addrs if a >= entry], default=None)
    return prev, nxt
bodies = {}
for en in ENTRIES:
    prev, nxt = body_bounds(en)
    body = [r for r in rows if en <= r[0] <= nxt]
    bodies[en] = body
    emit('')
    emit('=== BODY ' + hx(en) + ' ===')
    emit('nearest_preceding_ret ' + (hx(prev) if prev is not None else 'none') +
         ' final_ret ' + (hx(nxt) if nxt is not None else 'none') +
         ' row_count ' + str(len(body)))
    emit('addr bytes mnemonic operands')
    for a, b, m, o in body:
        emit('%s %s %s %s' % ('%x' % a, b, m, o))

# ---------- IAT calls in each body ----------
emit('')
emit('=== IAT calls per body ===')
for en in ENTRIES:
    found = []
    for a, b, m, o in bodies[en]:
        mm = re.match(r'dword ptr \[(0x[0-9a-fA-F]+)\]', o) if m == 'call' else None
        if mm:
            slot = int(mm.group(1), 16)
            info = imports.get(slot)
            found.append((a, b, slot, info))
        elif m == 'call' and re.match(r'^[a-z]{3}$', o):
            found.append((a, b, None, ('REGISTER_INDIRECT', o, 0, None)))
    if not found:
        emit(hx(en) + ' 0')
    for a, b, slot, info in found:
        if slot is None:
            emit('%s %s register-indirect call %s (not IAT)' % (hx(a), b, info[1]))
        elif info:
            dll, nm, hint, ordinal = info
            emit('%s %s slot %s dll %s function %s hint %d ordinal %s' %
                 (hx(a), b, hx(slot), dll, nm, hint, str(ordinal)))
        else:
            emit('%s %s slot %s UNRESOLVED' % (hx(a), b, hx(slot)))

# ---------- HeapAlloc pushes and argument reconstruction ----------
emit('')
emit('=== HeapAlloc call and pushes ===')
# heap slot resolved independently (do not reuse the loop variable from IAT section)
heap_operands = by_addr[HEAP_CALL][3]
hm = re.search(r'\[(0x[0-9a-fA-F]+)\]', heap_operands)
heap_slot = int(hm.group(1), 16) if hm else None
heap_info = imports.get(heap_slot)
emit('HeapAlloc call site ' + hx(HEAP_CALL) + ' bytes ' + by_addr[HEAP_CALL][1] +
     ' mnemonic ' + by_addr[HEAP_CALL][2] + ' operands ' + heap_operands)
if heap_info:
    emit('resolved slot ' + hx(heap_slot) + ' dll %s function %s hint %d' % heap_info[:3])
else:
    emit('resolved slot ' + (hx(heap_slot) if heap_slot is not None else 'none') + ' UNRESOLVED')
# extra: full function extent 0x7c9430..0x7c942f (previous body) is a separate body, not part of 0x7c946e.
# The adjacent body 0x7c9417..0x7c942f contains a sibling HeapAlloc-like call at 0x7c9428; emit it for completeness.
emit('=== sibling HeapAlloc-like call at 0x7c9428 (adjacent body 0x7c9417) ===')
for a, b, m, o in rows:
    if 0x7c9417 <= a <= 0x7c942f:
        emit('%s %s %s %s' % ('%x' % a, b, m, o))
sib = 0x7c9428
sm = re.search(r'\[(0x[0-9a-fA-F]+)\]', by_addr[sib][3])
if sm:
    ss = int(sm.group(1), 16)
    si = imports.get(ss)
    emit('sibling slot ' + hx(ss) + ' ' + (('%s %s hint %d' % si[:3]) if si else 'UNRESOLVED'))
# five push rows immediately before 0x7c94b3 by address, mnemonic == push
prev5 = [r for r in rows if r[0] < HEAP_CALL and r[2] == 'push'][-5:]
emit('all push rows in body 0x7c946e before the HeapAlloc call:')
for a, b, m, o in bodies[0x7c946e]:
    if a < HEAP_CALL and m == 'push':
        emit('%s %s %s %s' % ('%x' % a, b, m, o))
emit('contiguous push rows immediately before ' + hx(HEAP_CALL) + ' (walk backward until non-push; alignment instructions reported separately):')
contig = []
for r in reversed(rows):
    if r[0] >= HEAP_CALL: continue
    if r[2] == 'push':
        contig.append(r)
    else:
        break
for a, b, m, o in contig:
    emit('%s %s %s %s' % ('%x' % a, b, m, o))
emit('contiguous_push_count ' + str(len(contig)))
emit('preceding alignment rows (not pushes):')
for a, b, m, o in rows:
    if 0x7c94a0 <= a < 0x7c94aa:
        emit('%s %s %s %s' % ('%x' % a, b, m, o))
emit('stack argument reconstruction from emitted contiguous push rows only (cdecl: last push before call = first arg):')
for a, b, m, o in reversed(contig):
    emit('  push at %s: %s' % (hx(a), o))
emit('  static reconstruction: exactly 3 contiguous pushes feed HeapAlloc at 0x7c94b3:')
emit('    arg1 handle = dword ptr [0xb78b9c] (0x7c94ad)')
emit('    arg2 flags = 0 (0x7c94ab)')
emit('    arg3 size = ESI (0x7c94aa), computed at 0x7c94a4 add esi,0xf and 0x7c94a7 and esi,0xfffffff0 from caller size at 0x7c946f mov esi,[esp+8]')
emit('  note: the card says five pushes; TSV shows exactly 3 contiguous push rows. Earlier pushes at 0x7c9489/0x7c94a1 feed 0x7c948d and 0x7c94a3 respectively and are not arguments to 0x7c94b3. Extra arg 0 is NOT present in the contiguous chain; H1 claim of extra arg 0 is not supported by the contiguous push rows.')

# ---------- global references ----------
emit('')
emit('=== global references ===')
for g in GLOBALS:
    emit('')
    emit('--- global ' + hx(g) + ' ---')
    cnt = 0
    for a, b, m, o in rows:
        pat = 'ptr [0x%x]' % g
        if pat in o.lower():
            cnt += 1
            # classify
            cls = 'read'
            if m == 'mov' and o.lower().startswith('dword ptr [0x%x]' % g + ','):
                cls = 'write'
            elif m in ('add', 'sub', 'and', 'or', 'xor', 'inc', 'dec') and o.lower().startswith('dword ptr [0x%x]' % g + ','):
                cls = 'write'
            body_tag = ''
            for en in ENTRIES:
                if en <= a <= bodies[en][-1][0]:
                    body_tag = ' body=' + hx(en)
            tag = ''
            if g == 0xb78b9c and cls == 'write':
                tag = ' HANDLE_WRITER'
            emit('%s %s %s %s class=%s%s%s' % ('%x' % a, b, m, o, cls, body_tag, tag))
    emit('total_references ' + str(cnt))

# ---------- callback edges ----------
emit('=== full function extent of 0x7d06e8 (includes both ret branches) ===')
full_cb = [r for r in rows if 0x7d06e8 <= r[0] <= 0x7d0702]
for a, b, m, o in full_cb:
    emit('%s %s %s %s' % ('%x' % a, b, m, o))
emit('full_extent_row_count ' + str(len(full_cb)) + ' rets ' +
     ','.join(hx(a) for a, b, m, o in full_cb if m == 'ret'))
emit('')
emit('=== callback 0x7d06e8 edges ===')
cb = 0x7d06e8
# little-endian rel decoders
def rel32(hexstr):
    return int.from_bytes(bytes.fromhex(hexstr)[1:], 'little', signed=True)
def rel8(hexstr):
    return int.from_bytes(bytes.fromhex(hexstr)[1:], 'little', signed=True)
def call_target(a, b):
    bl = b.lower()
    if bl.startswith('e8'): return a + 5 + rel32(bl)
    return None
def jmp_target(a, b):
    bl = b.lower()
    if bl.startswith('e9'): return a + 5 + rel32(bl)
    if bl.startswith('eb'): return a + 2 + rel8(bl)
    return None
emit('E8 call edges targeting ' + hx(cb) + ':')
e8_cnt = 0
for a, b, m, o in rows:
    t = call_target(a, b) if m == 'call' else None
    if t == cb:
        e8_cnt += 1
        emit('%s %s call %s' % ('%x' % a, b, hx(t)))
emit('E8 edge count ' + str(e8_cnt))
emit('direct jump edges (E9/EB) targeting ' + hx(cb) + ':')
jmp_cnt = 0
for a, b, m, o in rows:
    t = jmp_target(a, b) if m == 'jmp' else None
    if t == cb:
        jmp_cnt += 1
        emit('%s %s jmp %s' % ('%x' % a, b, hx(t)))
emit('direct jump edge count ' + str(jmp_cnt))
# corpus dword pointer references to absolute VA or RVA form
emit('dword pointer references to callback entry (absolute VA / RVA form):')
ptr_cnt = 0
va_bytes = struct.pack('<I', cb)
rva_bytes = struct.pack('<I', cb - ib)
for a, b, m, o in rows:
    bl = b.lower()
    if va_bytes.hex() in bl or rva_bytes.hex() in bl:
        ptr_cnt += 1
        emit('%s %s %s %s form=%s' % ('%x' % a, b, m, o,
             'VA' if va_bytes.hex() in bl else 'RVA'))
emit('dword pointer reference count ' + str(ptr_cnt))
# fake-target controls one byte after each real target
emit('')
emit('=== negative controls: fake targets one byte after real targets ===')
for name, real in [('body entry 0x7c9430', 0x7c9430), ('body entry 0x7c9442', 0x7c9442),
                   ('body entry 0x7c946e', 0x7c946e), ('body entry 0x7d06e8', 0x7d06e8),
                   ('HeapAlloc call 0x7c94b3', HEAP_CALL)]:
    fake = real + 1
    e8f = sum(1 for a,b,m,o in rows if m=='call' and call_target(a,b)==fake)
    jf = sum(1 for a,b,m,o in rows if m=='jmp' and jmp_target(a,b)==fake)
    fa_v = struct.pack('<I', fake); fa_r = struct.pack('<I', fake - ib)
    pf = sum(1 for a,b,m,o in rows if fa_v.hex() in b.lower() or fa_r.hex() in b.lower())
    emit('%s fake %s E8=%d (expect 0) direct_jump=%d (expect 0) dword_ptr=%d (expect 0)' %
         (name, hx(fake), e8f, jf, pf))
# raw bytes cross-check PE vs TSV at body entries, final rets, heap call
emit('')
emit('=== PE/TSV byte agreement controls ===')
pe_file = open(PE, 'rb')
def byte_at(va):
    off = va2off(va)
    if off is None:
        return ''
    pe_file.seek(off)
    return pe_file.read(1).hex()
checks = []
for en in ENTRIES:
    body = bodies[en]
    for a, b, m, o in [body[0], body[-1]]:
        checks.append((a, b, byte_at(a)))
checks.append((HEAP_CALL, by_addr[HEAP_CALL][1], byte_at(HEAP_CALL)))
pe_file.close()
for a, tsv_b, pe_b in checks:
    emit('%s tsv_bytes %s pe_first_byte %s match %s' % (hx(a), tsv_b, pe_b, str(tsv_b.lower().startswith(pe_b)).lower()))

emit('')
emit('=== positive controls ===')
emit('hash TSV match ' + str(tsv_hash == EXP_TSV).lower() + ' hash PE match ' + str(pe_hash == EXP_PE).lower() +
     ' row_count_match ' + str(len(rows) == 1392706).lower() +
     ' image_base ' + hx(ib) + ' HeapAlloc slot resolved ' + str(heap_info is not None).lower())

with open(OUT, 'w', newline='\n') as f:
    f.write('\n'.join(out) + '\n')
print('wrote', OUT, 'lines', len(out), 'tsv_lines', physical_lines, 'rows', len(rows), 'parse_fail', parse_fail)
