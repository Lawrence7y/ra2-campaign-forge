#!/usr/bin/env python3
# R297AK Card B: one streaming TSV pass + bounded PE seeks -> one evidence file.
import sys, struct, hashlib, re
import pefile

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PEP = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r297ak/cardB/result.txt'
IB = 0x400000
WRAPPERS = (0x723ea0, 0x723eb0)
CONTROLS = (0x723ea1, 0x723eb1)
TABLES = (0x7e195c, 0x7edfac, 0x7f108c)
LO, HI = 0x7e0000, 0x810000
MASK = 0xffffffff

out = []
def w(s=''):
    out.append(str(s))

def hx(v):
    return '0x%x' % v

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

pe = pefile.PE(PEP)
sections = pe.sections
with open(PEP, 'rb') as f:
    data = f.read()

def sec_of_rva(rva):
    for s in sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.SizeOfRawData, s.Misc_VirtualSize):
            return s
    return None

def off_of_rva(rva):
    s = sec_of_rva(rva)
    if s is None:
        return None, 'HEADER'
    return s.PointerToRawData + rva - s.VirtualAddress, s.Name.decode().rstrip('\0')

pe_cache = {}
def peek(va, n=24):
    key = (va, n)
    if key in pe_cache:
        return pe_cache[key]
    rva = va - IB
    o, sn = off_of_rva(rva)
    v = (data[o:o + n].hex(), sn, o) if o is not None else ('', sn, None)
    pe_cache[key] = v
    return v

rows = []
bytes_by_addr = {}
in_edges = {t: [] for t in WRAPPERS + CONTROLS}
operand_hits = {t: [] for t in TABLES}
generic_hits = {t: [] for t in TABLES}
edge_log = []
all_edges = {}
row_count = 0
ret_count = 0
off2d = 0
off2e = 0
decoded_e8e9 = 0
bad_decode = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 3:
            continue
        row_count += 1
        a = int(p[0], 16)
        b = p[1]
        m = p[2]
        o = p[3] if len(p) > 3 else ''
        rows.append((a, m, o))
        bytes_by_addr[a] = b
        if m == 'ret':
            ret_count += 1
        if '0x2d]' in o:
            off2d += 1
        if '0x2e]' in o:
            off2e += 1
        for t in TABLES:
            if hx(t) in o:
                operand_hits[t].append((a, b, m, o))
            if LO <= t <= HI and hx(t) in o:
                generic_hits[t].append((a, b, m, o))
        if m in ('call', 'jmp') and len(b) == 10 and b[:2] in ('e8', 'e9'):
            try:
                raw = bytes.fromhex(b)
                rel = struct.unpack('<i', raw[1:])[0]
                tgt = (a + len(raw) + rel) & MASK
                decoded_e8e9 += 1
                all_edges.setdefault(tgt, []).append((a, b, m, o))
            except Exception:
                bad_decode += 1
                continue
            if tgt in in_edges:
                in_edges[tgt].append((a, b, m, o, tgt))
                edge_log.append((tgt, a, b, m, o))

by_addr = {}
for i, (a, m, o) in enumerate(rows):
    by_addr[a] = i

def ret_body(site):
    i = by_addr.get(site)
    if i is None:
        return None
    j = i - 1
    while j >= 0 and rows[j][1] != 'ret':
        j -= 1
    st = rows[j + 1][0] if j + 1 <= i else rows[i][0]
    k = i
    while k < len(rows) and rows[k][1] != 'ret':
        k += 1
    end = rows[k][0] if k < len(rows) else None
    si = by_addr[st]
    return st, end, k - si + 1 if k < len(rows) else k - si

w('R297AK_CARD_B_RESULT')
w('source_tsv=' + TSV)
w('source_tsv_sha256=' + sha(TSV))
w('source_pe=' + PEP)
w('source_pe_sha256=' + sha(PEP))
w('tsv_rows=' + str(row_count))
w('decoded_e8e9_rows=' + str(decoded_e8e9))
w('bad_e8e9_decodes=' + str(bad_decode))
w('image_base=' + hx(IB))
w('')

w('=== ITEM1 EXACT DECODED IN-EDGES ===')
direct = []
for t in WRAPPERS:
    es = in_edges[t]
    w('target=%s count=%d' % (hx(t), len(es)))
    for a, b, m, o, tg in es:
        w('  caller=%s bytes=%s mnemonic=%s operands=%s target=%s' % (hx(a), b, m, o, hx(tg)))
        direct.append((t, a))
for t in CONTROLS:
    es = in_edges[t]
    w('control_target=%s count=%d required_zero=%s' % (hx(t), len(es), 'PASS' if len(es) == 0 else 'FAIL'))
w('')

w('=== ITEM2 DIRECT-CALLER RET-BOUNDED BODIES AND STORE SITES ===')
bodies = {}
for target, site in direct:
    rb = ret_body(site)
    if rb is None:
        w('caller=%s target=%s body=NOT_FOUND' % (hx(site), hx(target)))
        continue
    st, en, n = rb
    bodies.setdefault(st, []).append((site, target, en, n))
    w('caller=%s target=%s body_start=%s body_end=%s row_count=%d' % (hx(site), hx(target), hx(st), hx(en), n))
    i0 = by_addr[st]
    i1 = by_addr[en] if en in by_addr else len(rows) - 1
    hits = 0
    for i in range(i0, i1 + 1):
        a, m, o = rows[i]
        for t in TABLES:
            if hx(t) in o and m == 'mov' and o.startswith('dword ptr ['):
                hits += 1
                inshex = bytes_by_addr.get(a, '')
                hxbytes, sn, fo = peek(a, 20)
                w('  VPTR_STORE site=%s insbytes=%s table=%s operands=%s pe_bytes=%s section=%s file_off=%s' % (
                    hx(a), inshex, hx(t), o, hxbytes[:max(20, len(inshex) + 4)], sn,
                    hx(fo) if fo is not None else 'none'))
    if hits == 0:
        w('  VPTR_STORE none')
w('')

w('=== ITEM3 SECOND-LEVEL EXACT DECODED REVERSE EDGES ===')
def second_edges(st):
    return list(all_edges.get(st, []))
for st in sorted(bodies):
    w('body_start=%s direct_sites=%s' % (hx(st), ','.join(hx(x[0]) for x in bodies[st])))
    ses = second_edges(st)
    w('  second_level_count=%d' % len(ses))
    for a, b, m, o in ses:
        rb = ret_body(a)
        rbstart = hx(rb[0]) if rb else 'NOT_FOUND'
        markers = []
        if rb:
            i0 = by_addr[rb[0]]
            i1 = by_addr[rb[1]] if rb[1] in by_addr else len(rows) - 1
            for i in range(i0, i1 + 1):
                aa, mm, oo = rows[i]
                for t in TABLES:
                    if hx(t) in oo:
                        markers.append(hx(t))
                nums = re.findall(r'0x([0-9a-fA-F]+)', oo)
                for x in nums:
                    v = int(x, 16)
                    if LO <= v <= HI:
                        markers.append(hx(v))
        w('  second_caller=%s bytes=%s mnemonic=%s operands=%s caller_body_start=%s literals=%s' % (
            hx(a), b, m, o, rbstart, ','.join(sorted(set(markers))) if markers else 'none'))
w('')

w('=== ITEM4 RAW PE DWORD HITS FOR THREE TABLES ===')
for t in TABLES:
    needle = struct.pack('<I', t)
    pat = bytes.fromhex('1122334455667788')
    rawhits = []
    start = 0
    while True:
        idx = data.find(needle, start)
        if idx < 0:
            break
        rva = idx - sections[0].PointerToRawData + sections[0].VirtualAddress
        hitsec = None
        for s in sections:
            if s.PointerToRawData <= idx < s.PointerToRawData + s.SizeOfRawData:
                hitsec = s
                break
        if hitsec is not None:
            rva = hitsec.VirtualAddress + idx - hitsec.PointerToRawData
            sn = hitsec.Name.decode().rstrip('\0')
            exe = bool(hitsec.Characteristics & 0x20000000)
        else:
            sn, exe = 'HEADER', False
        rawhits.append((idx, rva, sn, exe, data[max(0, idx - 8):idx + 12].hex()))
        start = idx + 1
    oh = operand_hits[t]
    exehits = [r for r in rawhits if r[3]]
    w('table=%s raw_dword_hits=%d raw_executable_section_hits=%d tsv_operand_token_rows=%d' % (
        hx(t), len(rawhits), len(exehits), len(oh)))
    for idx, rva, sn, exe, ctx in rawhits:
        w('  raw file_off=%s section=%s image_va=%s executable=%s context16=%s' % (
            hx(idx), sn, hx(rva + IB), str(exe).lower(), ctx))
    for a, b, m, o in oh:
        w('  tsv addr=%s bytes=%s mnemonic=%s operands=%s' % (hx(a), b, m, o))
w('')

w('=== ITEM5 CONTROLS ===')
hxbytes, sn, fo = peek(0x40100a, 10)
w('positive_decode_control bytes_at_0x40100a=%s section=%s file_off=%s' % (hxbytes, sn, hx(fo)))
tb = 0x407100
a = 0x40100a
raw = bytes.fromhex(hxbytes[:10])
rel = struct.unpack('<i', raw[1:])[0]
w('positive_decode_control decoded_target=%s expected=%s result=%s' % (
    hx((a + len(raw) + rel) & MASK), hx(tb), 'PASS' if ((a + len(raw) + rel) & MASK) == tb else 'FAIL'))
hxbytes2, sn2, fo2 = peek(0x6d024e, 1)
w('negative_pe_control byte_at_0x6d024e=%s section=%s file_off=%s expected=0x8b result=%s' % (
    hxbytes2, sn2, hx(fo2), 'PASS' if hxbytes2 == '8b' else 'FAIL'))
w('fake_store_offset_0x2e_rows=%d real_store_offset_0x2d_rows=%d differ=%s' % (
    off2e, off2d, 'PASS' if off2e != off2d else 'FAIL'))
w('ret_rows=%d' % ret_count)
w('tsv_sha256=' + sha(TSV))
w('pe_sha256=' + sha(PEP))

text = '\n'.join(out) + '\n'
text = text.replace('\r', '')
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
w2 = 'result_file=' + OUT
w2 += '\nresult_rows=' + str(len(text.splitlines()))
w2 += '\nresult_cr_count=' + str(text.count('\r'))
w2 += '\nresult_backtick_count=' + str(text.count(chr(96)))
w2 += '\nresult_sha256=' + hashlib.sha256(text.encode()).hexdigest()
print('\n'.join(out))
print(w2)
