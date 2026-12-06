#!/usr/bin/env python3
# S342 R342 Card B: one bounded TSV streaming pass, bounded PE reads, emits result.txt once.
import hashlib, os, re, struct, sys
import pefile

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE  = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r342/cardB/result.txt'
EXP_TSV_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE_SHA  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_ROWS = 1392706
IMAGE_BASE = 0x400000
ANCHORS = [0x7cd868, 0x7cf6b1, 0x7cf6d1, 0x7cf77f]
FAKES = [0x7cd869, 0x7cf6b2, 0x7cf6d2, 0x7cf780]

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

out = []
def emit(s=''):
    out.append(str(s))

def fmt(addr, bytes_, mnemonic, operands):
    return '%x\t%s\t%s\t%s' % (addr, bytes_, mnemonic, operands)

# ---------- hashes ----------
tsv_sha = sha256(TSV)
pe_sha = sha256(PE)
emit('=== 1. HASHES AND ROW COUNT ===')
emit('tsv_path\t%s' % TSV)
emit('tsv_sha256\t%s\texpected\t%s\tmatch\t%s' % (tsv_sha, EXP_TSV_SHA, tsv_sha == EXP_TSV_SHA))
emit('pe_path\t%s' % PE)
emit('pe_sha256\t%s\texpected\t%s\tmatch\t%s' % (pe_sha, EXP_PE_SHA, pe_sha == EXP_PE_SHA))

# ---------- one bounded streaming pass over TSV ----------
# Keep only rows inside bounded windows around the four anchors, plus counters.
WINDOWS = [(0x7cd700, 0x7cda00), (0x7cf600, 0x7cf800)]
window_rows = []   # list of (addr, bytes, mnemonic, operands); bounded (<3000 rows)
exact = {}         # addr -> list of rows
fake_hits = {a: 0 for a in FAKES}
addr_set = set()
nrows = 0
dup_anchors = {a: 0 for a in ANCHORS}
iso_bytes = {}
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        nrows += 1
        parts = line.rstrip('\n').split('\t', 3)
        if len(parts) != 4:
            continue
        a = int(parts[0], 16)
        in_window = False
        for lo, hi in WINDOWS:
            if lo <= a <= hi:
                in_window = True
                break
        is_target = a in exact or any(a == t for t in ANCHORS)
        is_fake = a in fake_hits
        if not (in_window or is_target or is_fake):
            continue
        rec = (a, parts[1], parts[2], parts[3])
        if in_window:
            window_rows.append(rec)
        if a in ANCHORS:
            dup_anchors[a] += 1
            exact.setdefault(a, []).append(rec)
        if a in fake_hits:
            fake_hits[a] += 1
            # keep fake rows out of window dumps only if outside windows; they are outside by construction

emit('tsv_rows\t%d\texpected\t%d\tmatch\t%s' % (nrows, EXP_ROWS, nrows == EXP_ROWS))
emit('window_rows_kept\t%d' % len(window_rows))

# index by address
by_addr = {}
for rec in window_rows:
    by_addr.setdefault(rec[0], []).append(rec)
for a, rows in exact.items():
    for r in rows:
        if r[0] not in by_addr:
            by_addr[r[0]] = [r]

# ---------- 2. exact rows with five rows before/after ----------
emit('')
emit('=== 2. EXACT ROWS PLUS FIVE BEFORE/AFTER ===')
# use sorted address order within the decoded stream (TSV is address ascending)
ordered = sorted(by_addr.keys())
for t in ANCHORS:
    emit('--- anchor %x ---' % t)
    idx = ordered.index(t)
    lo_i = max(0, idx - 5)
    hi_i = min(len(ordered) - 1, idx + 5)
    for a in ordered[lo_i:hi_i + 1]:
        for r in by_addr[a]:
            emit(fmt(*r) + ('\t<== TARGET' if a == t else ''))

# ---------- helpers for body reconstruction ----------
def is_ret(m):
    return m == 'ret' or m.startswith('ret ')

def decode_direct(bytes_, operands):
    """Return direct E8/E9 target if bytes are E8/E9 rel32 and operands look like 0x..."""
    b = bytes_.lower()
    if len(b) < 10 or b[0:2] not in ('e8', 'e9'):
        return None
    if not operands.startswith('0x'):
        return None
    try:
        body = bytes.fromhex(b)
    except ValueError:
        return None
    if len(body) < 5:
        return None
    rel = struct.unpack('<i', body[1:5])[0]
    return (int(operands, 16), rel)

def strict_body(anchor):
    """Walk contiguous decoded addresses from anchor backward to preceding ret,
       and forward to the next ret; include the terminal ret."""
    if anchor not in ordered:
        return None
    i = ordered.index(anchor)
    start = None
    for j in range(i, -1, -1):
        if is_ret(by_addr[ordered[j]][0][2]):
            start = ordered[j]
            break
    # preceding ret is exclusive body start; body begins at the instruction after it
    if start is None:
        return None
    si = ordered.index(start)
    body_start = ordered[si + 1] if si + 1 < len(ordered) else None
    body_end = None
    for j in range(i, len(ordered)):
        if is_ret(by_addr[ordered[j]][0][2]):
            body_end = ordered[j]
            break
    if body_start is None or body_end is None or body_start > body_end:
        return None
    recs = []
    for a in ordered:
        if body_start <= a <= body_end:
            for r in by_addr[a]:
                recs.append(r)
    return (body_start, body_end, recs)

caller = strict_body(0x7cd868)
wrapper = strict_body(0x7cf6b1)
alloc = strict_body(0x7cf77f)

# ---------- 3. caller body ----------
emit('')
emit('=== 3. STRICT RET-BOUNDED BODY CONTAINING 0x7cd868 ===')
if caller is None:
    emit('BODY_UNRESOLVED')
else:
    bs, be, recs = caller
    emit('body_bounds\t%x\t%x\tinstructions\t%d' % (bs, be, len(recs)))
    emit('-- all rets --')
    for r in recs:
        if is_ret(r[2]):
            emit(fmt(*r))
    emit('-- direct E8/E9 calls/jumps (target, rel32) --')
    dcount = 0
    for r in recs:
        d = decode_direct(r[1], r[3])
        if d:
            dcount += 1
            emit('%s\ttarget\t0x%x\trel32\t%d' % (fmt(*r), d[0], d[1]))
    emit('direct_edge_count\t%d' % dcount)
    emit('calls_to_0x7cf6b1_count\t%d' % sum(1 for r in recs if decode_direct(r[1], r[3]) and decode_direct(r[1], r[3])[0] == 0x7cf6b1))
    emit('-- memory write operands --')
    wcount = 0
    for r in recs:
        m, o = r[2], r[3]
        if m.startswith('mov') and ('ptr [' in o) and (',' in o):
            dst = o.split(',', 1)[0].strip()
            if 'ptr [' in dst:
                emit('%s\tdst\t%s' % (fmt(*r), dst))
                wcount += 1
        elif m in ('push',) and False:
            pass
    emit('memory_write_count\t%d' % wcount)

# ---------- 4. wrapper body ----------
emit('')
emit('=== 4. STRICT RET-BOUNDED BODY CONTAINING 0x7cf6b1 ===')
if wrapper is None:
    emit('BODY_UNRESOLVED')
else:
    bs, be, recs = wrapper
    emit('body_bounds\t%x\t%x\tinstructions\t%d' % (bs, be, len(recs)))
    emit('-- all rets --')
    for r in recs:
        if is_ret(r[2]):
            emit(fmt(*r))
    emit('-- direct E8 targets --')
    dc = 0
    for r in recs:
        if r[1].lower().startswith('e8'):
            d = decode_direct(r[1], r[3])
            emit('%s\ttarget\t%s' % (fmt(*r), ('0x%x' % d[0]) if d else 'undecoded'))
            dc += 1
    emit('direct_e8_count\t%d' % dc)
    emit('calls_to_0x7cf77f_count\t%d' % sum(1 for r in recs if decode_direct(r[1], r[3]) and decode_direct(r[1], r[3])[0] == 0x7cf77f))
    emit('-- IAT-indirect calls --')
    ic = 0
    for r in recs:
        if r[2] == 'call' and r[1].lower().startswith('ff15'):
            emit('%s\toperand\t%s' % (fmt(*r), r[3]))
            ic += 1
    emit('iat_indirect_call_count\t%d' % ic)

# ---------- 5. PE import resolution ----------
emit('')
emit('=== 5. PE IMPORT RESOLUTION ===')
pe = pefile.PE(PE, fast_load=True)
pe.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat_map = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('utf-8', 'replace')
    for imp in entry.imports:
        if imp.address:
            iat_map[imp.address] = (dll, imp.name.decode('utf-8', 'replace') if imp.name else 'ordinal_%d' % imp.ordinal)
emit('image_base\t0x%x' % (IMAGE_BASE + pe.OPTIONAL_HEADER.ImageBase - IMAGE_BASE if False else pe.OPTIONAL_HEADER.ImageBase))
emit('iat_entries_total\t%d' % len(iat_map))
# collect all IAT addresses called in the two bodies
called_iats = set()
for label, body in (('caller', caller), ('wrapper', wrapper)):
    if body is None:
        continue
    for r in body[2]:
        if r[2] == 'call' and r[1].lower().startswith('ff15'):
            try:
                m = re.search(r'0x[0-9a-fA-F]+', r[3])
                if not m: continue
                called_iats.add(int(m.group(0), 16))
            except ValueError:
                pass
# include every IAT called in caller too, plus 0x7e1278 explicitly
called_iats.add(0x7e1278)
emit('called_iat_count\t%d' % len(called_iats))
for a in sorted(called_iats):
    ident = iat_map.get(a)
    emit('iat\t0x%x\t%s\t%s' % (a, ident[0], ident[1]) if ident else 'iat\t0x%x\tUNRESOLVED\tUNRESOLVED' % a)
if alloc:
    emit('-- allocator body 0x7cf77f IAT calls --')
    for r in alloc[2]:
        if r[2] == 'call' and r[1].lower().startswith('ff15'):
            m = re.search(r'0x[0-9a-fA-F]+', r[3])
            if not m: continue
            a = int(m.group(0), 16)
            ident = iat_map.get(a)
            emit('%s\t%s\t%s' % (fmt(*r), ident[0], ident[1]) if ident else '%s\tUNRESOLVED\tUNRESOLVED' % fmt(*r))

# ---------- 6. PE byte anchors ----------
emit('')
emit('=== 6. PE BYTE ANCHORS AND DISPLACEMENTS ===')
sections = []
for s in pe.sections:
    va = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
    sections.append((va, va + max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData))
def rva_to_off(rva):
    va = pe.OPTIONAL_HEADER.ImageBase + rva
    for lo, hi, raw in sections:
        if lo <= va < hi:
            return raw + (va - lo)
    return None
with open(PE, 'rb') as f:
    for a in ANCHORS:
        rva = a - pe.OPTIONAL_HEADER.ImageBase
        off = rva_to_off(rva)
        f.seek(off)
        b = f.read(16)
        hexb = b.hex()
        tsvb = exact.get(a, [None])[0][1] if exact.get(a) else ''
        emit('anchor\t0x%x\toffset\t0x%x\tbytes16\t%s\ttsv_bytes\t%s\tmatch\t%s' %
             (a, off, hexb, tsvb, hexb.startswith(tsvb.lower())))
        # decode E8 displacement if present
        if b[0] == 0xe8:
            rel = struct.unpack('<i', b[1:5])[0]
            emit('E8_disp\t0x%x\trel\t%d\ttarget\t0x%x' % (a, rel, a + 5 + rel))

# ---------- 7. controls ----------
emit('')
emit('=== 7. CONTROLS ===')
emit('hash_tsv_match\t%s' % (tsv_sha == EXP_TSV_SHA))
emit('hash_pe_match\t%s' % (pe_sha == EXP_PE_SHA))
emit('row_count_match\t%s' % (nrows == EXP_ROWS))
for a in ANCHORS:
    emit('anchor_unique\t0x%x\tcount\t%d\tmatch\t%s' % (a, dup_anchors[a], dup_anchors[a] == 1))
for a in FAKES:
    emit('fake_zero\t0x%x\tcount\t%d\tmatch\t%s' % (a, fake_hits[a], fake_hits[a] == 0))
# PE anchors vs TSV bytes rechecked from stored reads
for a in ANCHORS:
    rva = a - pe.OPTIONAL_HEADER.ImageBase
    off = rva_to_off(rva)
    with open(PE, 'rb') as f:
        f.seek(off)
        b = f.read(16).hex()
    tsvb = exact.get(a, [None])[0][1].lower() if exact.get(a) else ''
    emit('pe_anchor_match\t0x%x\t%s' % (a, b.startswith(tsvb)))
# positive control: 0x7cf77f body contains jne at 0x7cf799 and ret at 0x7cf79b
if alloc:
    addrs = set(r[0] for r in alloc[2])
    emit('positive_jne_7cf799\t%s' % (0x7cf799 in addrs and any(r[0] == 0x7cf799 and r[2] == 'jne' for r in alloc[2])))
    emit('positive_ret_7cf79b\t%s' % (0x7cf79b in addrs and any(r[0] == 0x7cf79b and is_ret(r[2]) for r in alloc[2])))
else:
    emit('positive_jne_7cf799\tFalse')
    emit('positive_ret_7cf79b\tFalse')
# negative control: vtable-literal = c705 with a 0xb7xxxxx immediate (absolute vtable LITERAL),
# or a 890d/c705 store whose source is a code/data pointer token (offset name or [reg] pointer) into 0xb7xxxxx.
# Plain scalar global stores (mov [0xb7xxxx], reg) are enumerated separately, not treated as vtable literals.
vtable_found = []
scalar_abs_stores = []
for label, body in (('caller', caller), ('wrapper', wrapper)):
    if body is None:
        continue
    for r in body[2]:
        b, o, m = r[1].lower(), r[3].lower(), r[2].lower()
        imm_match = None
        if b.startswith('c705') and len(b) >= 10:
            try:
                imm = struct.unpack('<I', bytes.fromhex(b)[2:6])[0]
                if 0xb70000 <= imm <= 0xb7ffff:
                    imm_match = imm
            except ValueError:
                pass
        dst_abs = bool(re.match(r'dword ptr \[0xb7[0-9a-f]{4}\]', o)) and m.startswith('mov')
        if imm_match is not None:
            vtable_found.append((label, r))
        elif dst_abs:
            scalar_abs_stores.append((label, r))
emit('vtable_literal_pattern_count\t%d' % len(vtable_found))
for label, r in vtable_found:
    emit('vtable_literal_hit\t%s\t%s' % (label, fmt(*r)))
emit('negative_vtable_absent\t%s' % (len(vtable_found) == 0))
emit('scalar_absolute_global_store_count\t%d' % len(scalar_abs_stores))
for label, r in scalar_abs_stores:
    emit('scalar_absolute_global_store\t%s\t%s' % (label, fmt(*r)))
# object-style field write: [reg + disp] or [reg] with a mem write, distinct from absolute globals
obj_writes = []
for label, body in (('caller', caller), ('wrapper', wrapper)):
    if body is None:
        continue
    for r in body[2]:
        m, o = r[2], r[3]
        if not m.startswith('mov') or ',' not in o:
            continue
        dst = o.split(',', 1)[0].strip()
        if 'ptr [' not in dst:
            continue
        inner = dst[dst.index('[')+1:dst.rindex(']')].lower()
        if inner.startswith('0x') or inner.startswith('ebp'):
            continue  # absolute global or stack local, not an object field
        obj_writes.append((label, r))
deref_reads = []
for label, body in (('caller', caller), ('wrapper', wrapper)):
    if body is None:
        continue
    for r in body[2]:
        o = r[3]
        if o.startswith('dword ptr [') and 'ebp' not in o and 'esp' not in o and '0x' not in o:
            deref_reads.append((label, r))
emit('nonstack_register_deref_count\t%d' % len(deref_reads))
for label, r in deref_reads:
    emit('nonstack_register_deref\t%s\t%s' % (label, fmt(*r)))
emit('object_style_write_count\t%d' % len(obj_writes))
for label, r in obj_writes:
    emit('object_style_write\t%s\t%s' % (label, fmt(*r)))

# ---------- write once ----------
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(out) + '\n')
print('wrote %s with %d lines' % (OUT, len(out)))
