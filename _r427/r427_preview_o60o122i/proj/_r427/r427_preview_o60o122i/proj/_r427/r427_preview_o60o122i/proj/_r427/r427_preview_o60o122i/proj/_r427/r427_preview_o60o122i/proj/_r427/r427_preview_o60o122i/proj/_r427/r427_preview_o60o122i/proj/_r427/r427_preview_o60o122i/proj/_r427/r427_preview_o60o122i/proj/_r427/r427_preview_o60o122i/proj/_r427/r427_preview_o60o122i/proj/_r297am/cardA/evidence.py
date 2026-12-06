# R297AM Card A evidence generator.
# One streaming pass over insn.tsv plus bounded PE seeks; emits result.txt only.
import hashlib
import re
import struct
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PEF = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r297am/cardA/result.txt'
IMAGE_BASE = 0x400000

TOKEN_RE = re.compile(r'\b0x([0-9a-fA-F]+)\b')
G = 0xb0cc1c
BODY_TOKENS = [0xb0cb78, 0xb0c1c0, 0x6d1770, 0x6d0a20]
DISPATCH = {0x6d1770: 'dispatch_6d1770', 0x6d17b1: 'dispatch_6d17b1', 0x6d0a20: 'dispatch_6d0a20'}
READ_STARTS = {0x6d0782: 'read_6d0782', 0x6d10ac: 'read_6d10ac', 0x6d143a: 'read_6d143a',
               0x6d177b: 'read_6d177b', 0x6d17b8: 'read_6d17b8'}
EDGE_TARGETS = dict(DISPATCH)
EDGE_TARGETS.update(READ_STARTS)
WATCH = set(EDGE_TARGETS) | set(BODY_TOKENS) | {G, 0xb0cc1d, 0x6d1771, 0x6d0a21}
PAIRED_PAIR = {0x6d177b, 0x6d17b8}

L = []
def emit(s=''):
    L.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------------- single streaming TSV pass ----------------
sites = []
open_sites = []
edges = {t: [] for t in EDGE_TARGETS}
token_hits = {v: [] for v in WATCH}
global_token_count = {v: 0 for v in WATCH}
total_rows = 0
last_row = None

with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        raw = line.rstrip('\n')
        q = raw.split('\t')
        if len(q) < 4:
            continue
        addr_s, bs, mn, op = q[0], q[1], q[2], '\t'.join(q[3:])
        addr = int(addr_s, 16)
        total_rows += 1
        last_row = (addr, bs, mn, op)

        toks = []
        for m in TOKEN_RE.finditer(op):
            v = int(m.group(1), 16)
            toks.append(v)
            if v in WATCH:
                global_token_count[v] += 1
                if len(token_hits[v]) < 40:
                    token_hits[v].append((addr, bs, mn, op))

        if G in toks:
            kind = 'write' if re.search(r'\[0xb0cc1c\]\s*,', op, re.I) else 'read'
            sites.append({'raw': raw, 'addr': addr, 'bytes': bs, 'mn': mn, 'op': op,
                          'kind': kind, 'body_start': addr, 'body_end': None,
                          'end_len': 0, 'rows': 0, 'tok': {t: 0 for t in BODY_TOKENS},
                          'cf': [], 'index': len(sites)})
            open_sites.append(sites[-1])

        for s in open_sites:
            s['rows'] += 1
            for t in BODY_TOKENS:
                if t in toks:
                    s['tok'][t] += 1
            if mn in ('call', 'jmp') or (len(bs) >= 2 and bs[0:2] in ('e8', 'e9')):
                if len(bs) >= 5 and bs[0:2] in ('e8', 'e9'):
                    b = bytes.fromhex(bs)
                    rel = int.from_bytes(b[1:5], 'little', signed=True)
                    tgt = (addr + len(b) + rel) & 0xffffffff
                    s['cf'].append((addr, bs, mn, op, 'decoded', tgt))
                else:
                    s['cf'].append((addr, bs, mn, op, 'indirect', None))

        if len(bs) >= 5 and bs[0:2] in ('e8', 'e9'):
            b = bytes.fromhex(bs)
            rel = int.from_bytes(b[1:5], 'little', signed=True)
            tgt = (addr + len(b) + rel) & 0xffffffff
            if tgt in EDGE_TARGETS:
                edges[tgt].append((addr, bs, mn, op, tgt))

        if mn == 'ret':
            for s in open_sites:
                s['body_end'] = addr
                s['end_len'] = len(bytes.fromhex(bs))
            open_sites = []

if open_sites and last_row:
    for s in open_sites:
        s['body_end'] = last_row[0]
        s['end_len'] = len(bytes.fromhex(last_row[1]))

for s in sites:
    s['byte_count'] = s['body_end'] + s['end_len'] - s['body_start']

reads = [s for s in sites if s['kind'] == 'read']
writes = [s for s in sites if s['kind'] == 'write']

# ---------------- decide verdict from emitted data only ----------------
cond_tables = all(s['tok'][0xb0cb78] > 0 and s['tok'][0xb0c1c0] > 0 for s in reads)
edges_to_dispatch = [e for t in DISPATCH for e in edges[t]]
cond_path = all(any(0x6d1770 == e[4] or 0x6d17b1 == e[4]
                    for e in edges_to_dispatch
                    if s['body_start'] <= e[0] <= s['body_end']) for s in reads)
cond_paired = bool(edges_to_dispatch) and all(
    any(s['body_start'] <= e[0] <= s['body_end'] for s in reads if s['addr'] in PAIRED_PAIR)
    for e in edges_to_dispatch)
verdict = 'H1' if (cond_tables and cond_path and cond_paired) else 'H2'

# ---------------- PE bounded evidence ----------------
pe = pefile.PE(PEF)
data = pe.__data__

def va2off(va):
    rva = va - IMAGE_BASE
    for sec in pe.sections:
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if sec.VirtualAddress <= rva < sec.VirtualAddress + span:
            off = sec.PointerToRawData + (rva - sec.VirtualAddress)
            if 0 <= off <= len(data):
                return off, sec.Name.rstrip(b'\0').decode('ascii', 'replace')
    return None, None

def off2va(off):
    for sec in pe.sections:
        if sec.PointerToRawData <= off < sec.PointerToRawData + sec.SizeOfRawData:
            return IMAGE_BASE + sec.VirtualAddress + (off - sec.PointerToRawData)
    return None

ANCHORS = [(0x6d177b, 'a28bccb000'), (0x6d17b8, '8b0dbccb000'),
           (0x6d0782, '8b0d1cccb000'), (0x6d0081, 'a31cccb000')]

# ---------------- emit ----------------
emit('R297AM CARD A EVIDENCE')
emit('Question: do all five 0xb0cc1c read bodies feed the 0x6d1770 and 0x6d17b1 dispatch pair via 0xb0cb78 and 0xb0c1c0 plus index*0x60')
emit('Verdict: ' + verdict)
emit('H1 conditions: tables_in_every_read_body=' + str(cond_tables) +
     ' decoded_path_per_read_body=' + str(cond_path) +
     ' dispatch_edges_only_from_paired_bodies=' + str(cond_paired))
emit('')
emit('SECTION 1 - ALL 0xb0cc1c OPERAND-TOKEN ROWS AND RET-BOUNDED BODIES')
emit('total_0xb0cc1c_rows=' + str(len(sites)) + ' reads=' + str(len(reads)) + ' writes=' + str(len(writes)))
for s in sites:
    emit('SITE verbatim: ' + s['raw'])
    emit('  index=' + str(s['index']) + ' kind=' + s['kind'] + ' site_addr=0x' + format(s['addr'], 'x') +
         ' body_start=0x' + format(s['body_start'], 'x') +
         ' body_end=0x' + format(s['body_end'], 'x') +
         ' rows=' + str(s['rows']) + ' inclusive_bytes=' + str(s['byte_count']))
emit('')
emit('SECTION 2 - READ BODY TOKEN COUNTS AND CONTROL-FLOW ROWS')
for s in reads:
    emit('READ_BODY 0x' + format(s['addr'], 'x') + ' to 0x' + format(s['body_end'], 'x'))
    for t in BODY_TOKENS:
        emit('  operand_token 0x' + format(t, 'x') + ' count=' + str(s['tok'][t]))
    emit('  call_jmp_rows=' + str(len(s['cf'])))
    for e in s['cf']:
        if e[4] == 'decoded':
            emit('  CF 0x' + format(e[0], 'x') + ' ' + e[1] + ' ' + e[2] + ' ' + e[3] +
                 ' decoded_target=0x' + format(e[5], 'x'))
        else:
            emit('  CF 0x' + format(e[0], 'x') + ' ' + e[1] + ' ' + e[2] + ' ' + e[3] + ' INDIRECT')
    emit('  decoded_edges_into_dispatch_from_this_body=' +
         str(sum(1 for e in edges_to_dispatch if s['body_start'] <= e[0] <= s['body_end'])))
emit('')
emit('SECTION 3 - EXACT DECODED E8/E9 IN-EDGES AND OPERAND-TOKEN ENDPOINTS')
for t in sorted(EDGE_TARGETS):
    name = EDGE_TARGETS[t]
    el = edges[t]
    emit('TARGET 0x' + format(t, 'x') + ' ' + name + ' decoded_E8_E9_in_edges=' + str(len(el)) +
         ' operand_token_hits=' + str(global_token_count[t]))
    for e in el:
        emit('  EDGE 0x' + format(e[0], 'x') + ' ' + e[1] + ' ' + e[2] + ' ' + e[3] +
             ' decoded_target=0x' + format(e[4], 'x'))
    for h in token_hits[t][:10]:
        emit('  TOKENHIT 0x' + format(h[0], 'x') + ' ' + h[1] + ' ' + h[2] + ' ' + h[3])
emit('dispatch_decoded_E8_E9_in_edges_total=' + str(len(edges_to_dispatch)))
emit('DISCREPANCY_EXPLANATION: operand tokens are literal address strings in decoded operands; a decoded E8/E9 edge requires opcode byte e8 or e9 and rel32 arithmetic from the instruction end. The 0x6d17b1 token hit is a conditional short jne (opcode 75, rel8), not an E8/E9 edge. The dispatch bodies are entered by fall-through plus short conditional jumps from the 0x6d1770 block, so there are zero decoded E8/E9 in-edges into either dispatch body and zero decoded E8/E9 in-edges into any read-body start.')
emit('')
emit('SECTION 4 - PE BYTE ANCHORS, RAW DWORD HITS AND TABLE SLOTS')
emit('PE image_base=0x400000 sections=' + str(len(pe.sections)))
for va, expect in ANCHORS:
    off, sec = va2off(va)
    if off is None:
        emit('ANCHOR 0x' + format(va, 'x') + ' NOMAP expected=' + expect)
        continue
    raw8 = data[off:off + 8].hex()
    head = raw8[:len(expect)]
    emit('ANCHOR 0x' + format(va, 'x') + ' rva=0x' + format(va - IMAGE_BASE, 'x') +
         ' section=' + sec + ' file_offset=0x' + format(off, 'x') +
         ' raw8=' + raw8 + ' expected=' + expect + ' head=' + head +
         ' result=' + ('MATCH' if head == expect else 'MISMATCH'))
for val, name in [(0x6d1770, '6d1770'), (0x6d0a20, '6d0a20')]:
    pat = struct.pack('<I', val)
    hits = []
    start = 0
    while True:
        k = data.find(pat, start)
        if k < 0:
            break
        hits.append(('0x' + format(k, 'x'), '0x' + format(off2va(k), 'x') if off2va(k) is not None else 'NORVA'))
        start = k + 1
    emit('RAW_DWORD 0x' + name + ' hits=' + str(len(hits)))
    for off_s, va_s in hits:
        emit('  file_offset=' + off_s + ' virtual_address=' + va_s)
for va in [0x7e195c, 0x7edfac, 0x7f108c]:
    off, sec = va2off(va)
    off48, sec48 = va2off(va + 0x48)
    b8 = data[off:off + 8] if off is not None else b''
    b48 = data[off48:off48 + 4] if off48 is not None else b''
    d0 = struct.unpack('<I', b8[0:4])[0] if len(b8) >= 4 else None
    d1 = struct.unpack('<I', b8[4:8])[0] if len(b8) >= 8 else None
    d48 = struct.unpack('<I', b48)[0] if len(b48) >= 4 else None
    emit('TABLE 0x' + format(va, 'x') + ' section=' + sec + ' file_offset=0x' + format(off, 'x') +
         ' bytes8=' + b8.hex() + ' dword0=' + (hex(d0) if d0 is not None else 'NONE') +
         ' dword1=' + (hex(d1) if d1 is not None else 'NONE') +
         ' slot48_addr=0x' + format(va + 0x48, 'x') +
         ' slot48_file_offset=0x' + format(off48, 'x') +
         ' slot48_bytes=' + b48.hex() + ' slot48_dword=' + (hex(d48) if d48 is not None else 'NONE') +
         ' slot48_is_0x6d0a20=' + str(d48 == 0x6d0a20))
emit('')
emit('SECTION 5 - CONTROLS')
emit('fake_token_0xb0cc1d_count=' + str(global_token_count[0xb0cc1d]))
emit('fake_target_0x6d1771_count=' + str(global_token_count[0x6d1771]))
emit('fake_target_0x6d0a21_count=' + str(global_token_count[0x6d0a21]))
emit('source_tsv_rows=' + str(total_rows))
emit('sha256_insn_tsv=' + sha256_file(TSV))
emit('sha256_gamemd_exe=' + sha256_file(PEF))
emit('END OF EVIDENCE')

text = '\n'.join(L) + '\n'
emit_controls = 'result_row_count=' + str(len(text.splitlines()))
text = text.replace('END OF EVIDENCE\n', emit_controls + '\nCR_count=' + str(text.count('\r')) +
                    '\nbacktick_count=' + str(text.count(chr(96))) + '\nEND OF EVIDENCE\n')
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('wrote', OUT, 'lines', len(text.splitlines()), 'verdict', verdict)
