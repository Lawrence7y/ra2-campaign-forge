#!/usr/bin/env python3
"""R317 Card C static evidence: one streaming TSV pass + bounded PE reads."""
import hashlib
import json
import struct

PE_PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
TSV_PATH = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
SYM_PATH = '/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'
OUT_PATH = '/home/t628/projects/ra2-campaign-forge/_r317/cardC/result.txt'
PUSH_SITES = [0x595D04, 0x595D78, 0x595DDB]
A_TAIL = 0x7C8E17
NEG_TARGETS = [0x7C8E18, 0x7C8E16]
NEG_ADDR = 0x595D05
IMAGE_BASE = 0x400000
out = []


def rel32(raw):
    b = bytes.fromhex(raw[2:10])
    d = int.from_bytes(b, 'little')
    if d & 0x80000000:
        d -= 0x100000000
    return d


def emit(s=''):
    out.append(str(s))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def pe_u16(data, off):
    return struct.unpack_from('<H', data, off)[0]


def pe_u32(data, off):
    return struct.unpack_from('<I', data, off)[0]


def va_to_raw(data, va):
    pe_off = pe_u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b'PE\0\0':
        raise ValueError('bad PE signature')
    coff = pe_off + 4
    nsec = pe_u16(data, coff + 2)
    opt_size = pe_u16(data, coff + 16)
    opt = coff + 20
    magic = pe_u16(data, opt)
    if magic == 0x10B:
        entry_rva = pe_u32(data, opt + 16)
        image_base = pe_u32(data, opt + 28)
    elif magic == 0x20B:
        entry_rva = pe_u32(data, opt + 16)
        image_base = pe_u32(data, opt + 24)
    else:
        raise ValueError('unsupported optional magic %x' % magic)
    sections = []
    sec_off = opt + opt_size
    for i in range(nsec):
        s = sec_off + 40 * i
        name = data[s:s + 8].rstrip(b'\0').decode('latin1')
        vsize = pe_u32(data, s + 8)
        vaddr = pe_u32(data, s + 12)
        raw_size = pe_u32(data, s + 16)
        raw_ptr = pe_u32(data, s + 20)
        sections.append((name, image_base + vaddr, vsize, raw_ptr, raw_size))
    rva = va - image_base
    for name, base, vsize, raw_ptr, raw_size in sections:
        if base - image_base <= rva < base - image_base + max(vsize, raw_size):
            delta = rva - (base - image_base)
            if delta >= raw_size:
                raise ValueError('VA %x in uninitialized region' % va)
            return image_base + entry_rva, sections, raw_ptr + delta
    raise ValueError('VA %x not in any section' % va)


# Bounded PE reads: header + tiny windows only.
with open(PE_PATH, 'rb') as f:
    header = f.read(0x400)
    pe_off = pe_u32(header, 0x3C)
    coff = pe_off + 4
    nsec = pe_u16(header, coff + 2)
    opt_size = pe_u16(header, coff + 16)
    opt = coff + 20
    magic = pe_u16(header, opt)
    if magic == 0x10B:
        entry_rva = pe_u32(header, opt + 16)
        pe_base = pe_u32(header, opt + 28)
    elif magic == 0x20B:
        entry_rva = pe_u32(header, opt + 16)
        pe_base = pe_u32(header, opt + 24)
    else:
        raise ValueError('unsupported optional magic %x' % magic)
    sections = []
    for i in range(nsec):
        s = opt + opt_size + 40 * i
        name = header[s:s + 8].rstrip(b'\0').decode('latin1')
        vsize = pe_u32(header, s + 8)
        vaddr = pe_u32(header, s + 12)
        raw_size = pe_u32(header, s + 16)
        raw_ptr = pe_u32(header, s + 20)
        sections.append((name, pe_base + vaddr, vsize, raw_ptr, raw_size))
    tiny = {}
    for va in PUSH_SITES + [NEG_ADDR, A_TAIL] + NEG_TARGETS:
        rva = va - pe_base
        for name, base, vsize, raw_ptr, raw_size in sections:
            if base - pe_base <= rva < base - pe_base + max(vsize, raw_size):
                delta = rva - (base - pe_base)
                if delta + 16 <= raw_size:
                    f.seek(raw_ptr + delta)
                    tiny[va] = f.read(16)
                break

emit('=== SECTION 1: PROVENANCE ===')
emit('PE_SHA256 ' + sha256_file(PE_PATH))
emit('TSV_SHA256 ' + sha256_file(TSV_PATH))
emit('SYMBOLS_SHA256 ' + sha256_file(SYM_PATH))
with open(SYM_PATH, 'rb') as f:
    sym = json.load(f)
emit('SYMBOLS_IMAGE_BASE ' + str(sym.get('image_base')))
emit('SYMBOLS_TEXT_SHA256 ' + str(sym.get('text_sha256')))
emit('PE_IMAGE_BASE 0x%x' % pe_base)
emit('PE_ENTRYPOINT 0x%x' % (pe_base + entry_rva))
emit('PE_MAGIC 0x%x' % magic)
for name, base, vsize, raw_ptr, raw_size in sections:
    emit('SECTION %s va=0x%x vsize=0x%x raw=0x%x rsize=0x%x' %
         (name, base, vsize, raw_ptr, raw_size))
for va in PUSH_SITES + [NEG_ADDR, A_TAIL] + NEG_TARGETS:
    emit('PE_BYTES 0x%x %s' % (va, tiny.get(va, b'').hex()))

# One streaming pass over the whole TSV.
rows = []
by_addr = {}
ret_addresses = []
all_e8e9 = []
exact_tail_ops = []
neg_ops = {t: [] for t in NEG_TARGETS}
tsv_lines = 0
with open(TSV_PATH, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        tsv_lines += 1
        parts = line.rstrip('\r\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        raw = parts[1]
        mnem = parts[2]
        ops = parts[3]
        row = (addr, raw, mnem, ops)
        rows.append(row)
        by_addr[addr] = row
        if mnem in ('ret', 'retn'):
            ret_addresses.append(addr)
        if mnem in ('call', 'jmp') and raw.startswith(('e8', 'e9')) and len(raw) >= 10:
            try:
                delta = rel32(raw)
                target = addr + 5 + delta
                all_e8e9.append((addr, mnem, target, raw, ops))
            except ValueError:
                pass
        toks = ops.replace(',', ' ').replace('[', ' ').replace(']', ' ').split()
        for tok in toks:
            if tok == '0x%x' % A_TAIL:
                exact_tail_ops.append((addr, mnem, raw, ops))
            for t in NEG_TARGETS:
                if tok == '0x%x' % t:
                    neg_ops[t].append((addr, mnem, raw, ops))
emit('TSV_ROWS %d' % tsv_lines)
emit('TSV_PARSED_ROWS %d' % len(rows))
emit('TSV_RETS %d' % len(ret_addresses))

# Index of sorted addresses/rows for context windows.
addrs = [r[0] for r in rows]
import bisect


def context_window(target, before=32, after=16):
    i = bisect.bisect_left(addrs, target)
    if i >= len(rows) or rows[i][0] != target:
        return []
    return rows[max(0, i - before):min(len(rows), i + after + 1)]


emit()
emit('=== SECTION 2: PUSH SITE CONTEXT ===')
for site in PUSH_SITES:
    emit('--- site 0x%x ---' % site)
    emit('PE_BYTES_AT_SITE %s' % tiny.get(site, b'').hex())
    row = by_addr.get(site)
    if row is None:
        emit('NOT_FOUND_IN_TSV')
        continue
    emit('PUSH_ROW addr=0x%x bytes=%s mnem=%s ops=%s' % row)
    window = context_window(site)
    for r in window:
        emit('CTX 0x%x %s %s %s' % r)
    # Determine next call after the push within the window.
    idx = [w[0] for w in window].index(site)
    after_rows = window[idx + 1:]
    next_call = None
    between = []
    for r in after_rows:
        if r[2] == 'call' and r[1].startswith('e8'):
            next_call = r
            break
        between.append(r)
    if next_call:
        emit('NEXT_DIRECT_CALL addr=0x%x bytes=%s mnem=%s ops=%s' % next_call)
        delta = rel32(next_call[1])
        emit('RESOLVED_CALL_TARGET 0x%x' % (next_call[0] + 5 + delta))
    else:
        emit('NEXT_DIRECT_CALL NONE')
    allowed = ('push', 'mov', 'lea', 'add', 'sub', 'xor', 'or', 'and', 'inc', 'dec',
               'test', 'cmp', 'nop', 'xchg')
    setup_ok = all(r[2] in allowed for r in between)
    emit('BETWEEN_ROWS_ALL_STACK_OR_REGISTER_SETUP %s count=%d' %
         ('YES' if setup_ok else 'NO', len(between)))
    for r in between:
        if r[2] not in allowed:
            emit('NONSETUP 0x%x %s %s %s' % r)

emit()
emit('=== SECTION 3: RET-DELIMITED BODIES ===')
bodies = {}
for site in PUSH_SITES:
    if site not in by_addr:
        continue
    pre = [a for a in ret_addresses if a < site]
    post = [a for a in ret_addresses if a > site]
    start = pre[-1] + 1 if pre else min(addrs)
    end = post[0] if post else max(addrs)
    lo = bisect.bisect_left(addrs, start)
    hi = bisect.bisect_left(addrs, end)
    body_rows = rows[lo:hi]
    byte_start = by_addr[start][0] if start in by_addr else (body_rows[0][0] if body_rows else 0)
    byte_end = body_rows[-1][0] + len(bytes.fromhex(body_rows[-1][1])) if body_rows else 0
    bodies[site] = {
        'start': start, 'end': end, 'rows': body_rows,
        'count': len(body_rows), 'bytes': (byte_start, byte_end),
        'prev_ret': pre[-1] if pre else None, 'next_ret': post[0] if post else None,
    }
    emit('BODY 0x%x start=0x%x end=0x%x prev_ret=%s next_ret=%s count=%d span=[0x%x,0x%x)' %
         (site, start, end,
          ('0x%x' % pre[-1]) if pre else 'NONE',
          ('0x%x' % post[0]) if post else 'NONE',
          len(body_rows), byte_start, byte_end))
keys = list(bodies)
for i in range(len(keys)):
    for j in range(i + 1, len(keys)):
        a, b = bodies[keys[i]], bodies[keys[j]]
        identical = a['rows'] == b['rows']
        overlap = not (a['end'] <= b['start'] or b['end'] <= a['start'])
        emit('BODY_REL 0x%x vs 0x%x identical=%s overlap=%s' %
             (keys[i], keys[j], identical, overlap))

emit()
emit('=== SECTION 4: XREFS TO BODY STARTS AND A TAIL ===')
for site in PUSH_SITES:
    if site not in bodies:
        continue
    start = bodies[site]['start']
    xs = [(a, m, t, raw, o) for (a, m, t, raw, o) in all_e8e9 if t == start]
    emit('BODY_START_XREF 0x%x from_mask=0x%x total=%d' % (start, site, len(xs)))
    for a, m, t, raw, o in xs:
        emit('XREF 0x%x %s bytes=%s ops=%s -> 0x%x' % (a, m, raw, o, t))

FUNC_ENTRY = 0x595CE0
fxs = [(a, m, t, raw, o) for (a, m, t, raw, o) in all_e8e9 if t == FUNC_ENTRY]
emit('FUNC_ENTRY_XREF 0x%x total=%d' % (FUNC_ENTRY, len(fxs)))
for a, m, t, raw, o in fxs:
    emit('FUNCXREF 0x%x %s bytes=%s ops=%s -> 0x%x' % (a, m, raw, o, t))
tail_xrefs = [(a, m, raw, o) for (a, m, t, raw, o) in all_e8e9 if t == A_TAIL]
emit('A_TAIL_E8E9_XREF_TARGET 0x%x total=%d' % (A_TAIL, len(tail_xrefs)))
for a, m, raw, o in tail_xrefs:
    emit('TAILXREF 0x%x %s bytes=%s ops=%s' % (a, m, raw, o))

emit()
emit('=== SECTION 5: EXACT TOKEN CENSUS AND NEGATIVE CONTROLS ===')
calls = [e for e in exact_tail_ops if e[1] == 'call']
others = [e for e in exact_tail_ops if e[1] != 'call']
emit('EXACT_TOKEN_A_TAIL total=%d call=%d other=%d' %
     (len(exact_tail_ops), len(calls), len(others)))
for e in others:
    emit('NONCALL 0x%x %s %s %s' % e)
for t in NEG_TARGETS:
    tcalls = [e for e in neg_ops[t] if e[1] == 'call']
    emit('NEG_TARGET 0x%x token_total=%d call_total=%d' % (t, len(neg_ops[t]), len(tcalls)))
    for e in tcalls:
        emit('NEG_CALL 0x%x %s %s %s' % e)
emit('NEG_ADDR 0x%x TSV row=%s' %
     (NEG_ADDR, ('0x%x %s %s %s' % by_addr[NEG_ADDR]) if NEG_ADDR in by_addr else 'NOT_FOUND'))
emit('NEG_ADDR_PE_BYTES %s' % tiny.get(NEG_ADDR, b'').hex())

emit()
emit('=== SECTION 6: OTHER PUSH IMMEDIATES IN SAME BODY ===')
for site in PUSH_SITES:
    if site not in bodies:
        continue
    br = bodies[site]['rows']
    vals = []
    for a, raw, mnem, ops in br:
        if mnem == 'push' and raw.startswith('6a') and len(raw) == 4:
            vals.append((a, 'imm8', int(raw[2:], 16)))
        elif mnem == 'push' and raw.startswith('68') and len(raw) == 10:
            vals.append((a, 'imm32', int.from_bytes(bytes.fromhex(raw[2:]), 'little')))
        elif mnem == 'push' and raw.startswith('6a'):
            vals.append((a, 'imm8', int(raw[2:4], 16)))
    emit('BODY_PUSH_IMMEDIATES 0x%x count=%d' % (site, len(vals)))
    for a, k, v in vals:
        emit('PUSHIMM 0x%x %s 0x%x%s' % (a, k, v, ' SITE' if a == site else ''))
    others140 = [v for v in vals if v[2] == 0x140]
    emit('BODY_140_COUNT 0x%x %d' % (site, len(others140)))

emit()
emit('=== SECTION 7: VERDICT AND CONTROLS ===')
pos_c1 = all(site in by_addr and by_addr[site][1] == '6840010000' and
             by_addr[site][2] == 'push' and by_addr[site][3] == '0x140'
             for site in PUSH_SITES)
pos_c2 = True
for site in PUSH_SITES:
    window = context_window(site)
    idx = [w[0] for w in window].index(site) if site in [w[0] for w in window] else -1
    ok = False
    if idx >= 0:
        for r in window[idx + 1:]:
            if r[2] == 'call' and r[1].startswith('e8'):
                delta = rel32(r[1])
                if r[0] + 5 + delta == A_TAIL:
                    ok = True
                break
    pos_c2 = pos_c2 and ok
neg_c1 = all(len([e for e in neg_ops[t] if e[1] == 'call']) == 0 for t in NEG_TARGETS)
neg_row = by_addr.get(NEG_ADDR)
neg_c2 = neg_row is None or not (neg_row[1] == '6840010000' and neg_row[3] == '0x140')
emit('POS-C1 three push 0x140 bytes 6840010000 at stated addresses: %s' % pos_c1)
emit('POS-C2 each followed by direct call 0x7c8e17: %s' % pos_c2)
emit('NEG-C1 fake targets 0x7c8e18/0x7c8e16 have zero direct call xrefs: %s' % neg_c1)
emit('NEG-C2 0x595d05 does not decode as push 0x140: %s' % neg_c2)
same_body = all(b['start'] == bodies[PUSH_SITES[0]]['start'] for b in bodies.values()) if len(bodies) == 3 else False
emit('SAME_STRICT_RET_DELIMITED_BODY %s' % same_body)
emit('VERDICT %s' % ('H1' if (same_body and pos_c1 and pos_c2 and neg_c1 and neg_c2) else 'H2'))

with open(OUT_PATH, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(out) + '\n')
print('WROTE %s lines=%d' % (OUT_PATH, len(out)))
