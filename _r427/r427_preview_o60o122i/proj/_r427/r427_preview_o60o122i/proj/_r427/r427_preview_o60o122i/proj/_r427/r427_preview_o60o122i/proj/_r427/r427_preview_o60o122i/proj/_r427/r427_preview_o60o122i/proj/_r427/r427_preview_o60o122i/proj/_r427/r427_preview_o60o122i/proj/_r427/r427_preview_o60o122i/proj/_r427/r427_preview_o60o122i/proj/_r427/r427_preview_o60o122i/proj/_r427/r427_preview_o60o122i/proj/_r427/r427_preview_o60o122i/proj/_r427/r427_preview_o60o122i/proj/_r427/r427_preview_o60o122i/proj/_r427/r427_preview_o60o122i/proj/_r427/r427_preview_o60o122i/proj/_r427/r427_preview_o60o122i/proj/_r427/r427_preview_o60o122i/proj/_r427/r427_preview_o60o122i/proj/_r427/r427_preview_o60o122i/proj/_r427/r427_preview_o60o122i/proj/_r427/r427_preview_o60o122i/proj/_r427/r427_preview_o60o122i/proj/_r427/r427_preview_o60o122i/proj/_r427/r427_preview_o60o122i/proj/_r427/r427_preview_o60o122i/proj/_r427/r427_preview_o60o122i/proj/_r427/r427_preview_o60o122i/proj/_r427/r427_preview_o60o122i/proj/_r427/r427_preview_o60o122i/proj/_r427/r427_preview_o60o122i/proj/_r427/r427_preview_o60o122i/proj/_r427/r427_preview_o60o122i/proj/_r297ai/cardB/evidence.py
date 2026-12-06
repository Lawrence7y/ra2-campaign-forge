import bisect
import hashlib
import os
import re
import struct
from collections import defaultdict, deque

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'
OUTDIR = ROOT + '/_r297ai/cardB'
RESULT = OUTDIR + '/result.txt'
SUMMARY = OUTDIR + '/SUMMARY_B.md'

TABLES = [0x7e195c, 0x7edfac, 0x7f108c]
FAKES = [0x7e195d, 0x7edfad, 0x7f108d]
SITES = [0x40d1bc, 0x40d29b, 0x5bda68, 0x5be0b4, 0x6922cb, 0x6cfe6e]
BODY_STARTS = [0x6d1770, 0x6d0a20]
EDGE_TARGETS = [0x723ea0, 0x723eb0]
ANCHORS = [0x723ea2, 0x723eb2]
SLOT_OFFSETS = [0x0, 0x4, 0x48, 0x4c]


def clean(s):
    return str(s).replace('\r', '').replace(chr(96), "'")


def hb(b):
    return b.hex()


def token_re(v):
    return re.compile(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])' % v)


TSV_TOKENS = {a: token_re(a) for a in TABLES + FAKES}
STORE_RE_2D = re.compile(r'byte\s+ptr\s+\[([^\]]+?)\s+\+\s+0x2d\]\s*,', re.I)
STORE_RE_2E = re.compile(r'byte\s+ptr\s+\[([^\]]+?)\s+\+\s+0x2e\]\s*,', re.I)

os.makedirs(OUTDIR, exist_ok=True)

pe_data = open(PE, 'rb').read()
pe_sha = hashlib.sha256(pe_data).hexdigest()
e_lfanew = struct.unpack_from('<I', pe_data, 0x3c)[0]
assert pe_data[e_lfanew:e_lfanew + 4] == b'PE\x00\x00'
coff = e_lfanew + 4
num_sections = struct.unpack_from('<H', pe_data, coff + 2)[0]
size_opt = struct.unpack_from('<H', pe_data, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from('<H', pe_data, opt)[0]
image_base = struct.unpack_from('<I', pe_data, opt + 28)[0]
section_off = opt + size_opt
sections = []
for i in range(num_sections):
    o = section_off + i * 40
    name = pe_data[o:o + 8].rstrip(b'\x00').decode('ascii', 'replace')
    vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', pe_data, o + 8)
    sections.append({'name': name, 'vsize': vsize, 'vaddr': vaddr,
                     'rawsize': rawsize, 'rawptr': rawptr})


def section_for_off(off):
    for s in sections:
        if s['rawptr'] <= off < s['rawptr'] + s['rawsize']:
            return s
    return {'name': 'HEADER', 'vsize': 0, 'vaddr': 0,
            'rawsize': 0, 'rawptr': 0}


def va_for_off(off):
    s = section_for_off(off)
    if s['name'] == 'HEADER':
        return image_base + off
    return image_base + s['vaddr'] + (off - s['rawptr'])


def off_for_va(va):
    rva = va - image_base
    for s in sections:
        extent = max(s['vsize'], s['rawsize'])
        if s['vaddr'] <= rva < s['vaddr'] + extent:
            off = s['rawptr'] + (rva - s['vaddr'])
            if 0 <= off < len(pe_data):
                return off
    return None


def raw_hits_for(va):
    pat = struct.pack('<I', va)
    hits = []
    start = 0
    while True:
        i = pe_data.find(pat, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    return hits


raw_hits = {a: raw_hits_for(a) for a in TABLES + FAKES}

tsv_sha = hashlib.sha256()
tsv_operand_rows = {a: [] for a in TABLES + FAKES}
tsv_rows = 0
ret_rows = []
ret_lines = []
first_addr = None
last_addr = None
prev_ret = None

site_info = {a: {'line': None, 'row': None, 'pre': [], 'post': [],
                 'body_start_idx': 0, 'body_start_addr': None} for a in SITES}
pending_post = {}
window = deque(maxlen=8)

start_state = {a: {'active': False, 'line': None, 'rows': []} for a in BODY_STARTS}
store_2d = []
store_2e = []
e8_edges = {a: [] for a in EDGE_TARGETS}

with open(TSV, 'rb') as f:
    for line_no, rawline in enumerate(f, 1):
        tsv_sha.update(rawline)
        tsv_rows = line_no
        raw = rawline.rstrip(b'\r\n').decode('utf-8', 'replace')
        if not raw:
            continue
        parts = raw.split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        bs = parts[1]
        mn = parts[2]
        ops = parts[3]
        if first_addr is None:
            first_addr = addr
        last_addr = addr

        if prev_ret is not None and line_no == prev_ret['line'] + 1:
            prev_ret['next_line'] = line_no
            prev_ret['next_addr'] = addr

        if addr in site_info and site_info[addr]['line'] is None:
            si = site_info[addr]
            si['line'] = line_no
            si['row'] = raw
            si['pre'] = list(window)
            if prev_ret is not None and prev_ret.get('next_line') == line_no:
                si['body_start_idx'] = line_no
                si['body_start_addr'] = addr
            elif prev_ret is not None:
                si['body_start_idx'] = prev_ret['line'] + 1
                si['body_start_addr'] = prev_ret.get('next_addr', first_addr)
            else:
                si['body_start_idx'] = 1
                si['body_start_addr'] = first_addr
            pending_post[addr] = 8

        for a in list(pending_post):
            if pending_post[a] > 0:
                site_info[a]['post'].append((line_no, raw))
                pending_post[a] -= 1
                if pending_post[a] == 0:
                    del pending_post[a]

        for a in TABLES + FAKES:
            if TSV_TOKENS[a].search(ops):
                tsv_operand_rows[a].append((line_no, raw))

        if mn == 'mov':
            m = STORE_RE_2D.search(ops)
            if m:
                store_2d.append((line_no, addr, m.group(1), raw))
            m = STORE_RE_2E.search(ops)
            if m:
                store_2e.append((line_no, addr, m.group(1), raw))

        if mn == 'call' and bs.lower().startswith('e8') and len(bs) >= 10:
            try:
                rb = bytes.fromhex(bs)
                if len(rb) >= 5:
                    rel = struct.unpack('<i', rb[1:5])[0]
                    tgt = addr + 5 + rel
                    if tgt in EDGE_TARGETS:
                        e8_edges[tgt].append((line_no, addr, raw))
            except ValueError:
                pass

        for a in BODY_STARTS:
            st = start_state[a]
            if addr == a and not st['active']:
                st['active'] = True
                st['line'] = line_no
            if st['active'] and len(st['rows']) < 16:
                st['rows'].append((line_no, raw))

        if mn.startswith('ret'):
            rr = {'line': line_no, 'addr': addr, 'row': raw,
                  'next_line': None, 'next_addr': None}
            ret_rows.append(rr)
            ret_lines.append(line_no)
            prev_ret = rr

        window.append((line_no, raw))

tsv_hash = tsv_sha.hexdigest()


def body_for_line(line):
    ri = bisect.bisect_right(ret_lines, line)
    prev = ret_rows[ri - 1] if ri > 0 else None
    nxt = ret_rows[ri] if ri < len(ret_rows) else None
    start_line = prev['line'] + 1 if prev else 1
    start_addr = prev.get('next_addr', first_addr) if prev else first_addr
    end_line = nxt['line'] if nxt else tsv_rows
    end_addr = nxt['addr'] if nxt else None
    return start_addr, end_addr, end_line - start_line + 1, start_line, end_line


def ret_after_line(line):
    ri = bisect.bisect_left(ret_lines, line)
    if ri < len(ret_rows):
        return ret_rows[ri]
    return None


slot_values = {}
store_bodies = set()
for line, addr, base, row in store_2d:
    sa, ea, rc, sl, el = body_for_line(line)
    store_bodies.add((sa, ea, rc))
e8_total = sum(len(e8_edges[a]) for a in EDGE_TARGETS)

slot48_ok = True
slot0_ok = True
for a in TABLES:
    for off in SLOT_OFFSETS:
        va = a + off
        fo = off_for_va(va)
        b = pe_data[fo:fo + 4]
        val = struct.unpack('<I', b)[0]
        slot_values[(a, off)] = (fo, b, val)
        if off == 0x0 and val != 0x6d1770:
            slot0_ok = False
        if off == 0x48 and val != 0x6d0a20:
            slot48_ok = False

verdict = 'H2' if slot0_ok and slot48_ok and store_2d and e8_total else 'H1'

L = []


def out(s):
    L.append(clean(s))


out('R297AI_CARD_B_RESULT_BEGIN')
out('SOURCE_TSV path=%s sha256=%s rows=%d' % (TSV, tsv_hash, tsv_rows))
out('SOURCE_PE path=%s sha256=%s bytes=%d image_base=0x%x' % (PE, pe_sha, len(pe_data), image_base))
out('PE_SECTIONS count=%d' % len(sections))
for s in sections:
    out('PE_SECTION name=%s vaddr=0x%x vsize=0x%x rawptr=0x%x rawsize=0x%x image_va=0x%x' %
        (s['name'], s['vaddr'], s['vsize'], s['rawptr'], s['rawsize'], image_base + s['vaddr']))

out('SECTION_1_VTABLE_TOKENS_BEGIN')
for a in TABLES:
    hits = raw_hits[a]
    text_hits = [o for o in hits if section_for_off(o)['name'] == '.text']
    match = len(tsv_operand_rows[a]) == len(text_hits)
    out('TABLE 0x%x tsv_rows=%d text_raw_hits=%d raw_hits_total=%d match=%s' %
        (a, len(tsv_operand_rows[a]), len(text_hits), len(hits), 'YES' if match else 'NO'))
    for line_no, row in tsv_operand_rows[a]:
        out('TSV_ROW line=%d %s' % (line_no, row))
    for o in hits:
        s = section_for_off(o)
        va = va_for_off(o)
        before = pe_data[max(0, o - 8):o]
        at = pe_data[o:o + 4]
        after = pe_data[o + 4:o + 12]
        out('RAW_HIT table=0x%x file_off=0x%x section=%s image_va=0x%x bytes_before8=%s bytes_at4=%s bytes_after8=%s' %
            (a, o, s['name'], va, hb(before), hb(at), hb(after)))
out('SECTION_1_VTABLE_TOKENS_END')

out('SECTION_2_WRITE_SITES_BEGIN')
for a in SITES:
    si = site_info[a]
    if si['line'] is None:
        out('SITE 0x%x MISSING' % a)
        continue
    rr = ret_after_line(si['line'])
    end_line = rr['line'] if rr else tsv_rows
    end_addr = rr['addr'] if rr else None
    body_lines = end_line - si['body_start_idx'] + 1
    rp = si['row'].split('\t')
    ops = rp[3] if len(rp) > 3 else ''
    if ',' in ops:
        dest, value = ops.split(',', 1)
        dest = dest.strip()
        value = value.strip()
    else:
        dest, value = ops, ''
    out('SITE 0x%x line=%d body_start=0x%x body_end=%s body_lines=%d value=%s dest=%s' %
        (a, si['line'], si['body_start_addr'],
         ('0x%x' % end_addr) if end_addr is not None else 'NONE',
         body_lines, value, dest))
    out('SITE_ROW %s' % si['row'])
    out('CONTEXT_BEGIN')
    for line_no, row in si['pre']:
        out('CTX rel=%+d %s' % (line_no - si['line'], row))
    out('CTX rel=%+d %s' % (0, si['row']))
    for line_no, row in si['post']:
        out('CTX rel=%+d %s' % (line_no - si['line'], row))
    out('CONTEXT_END')
out('SECTION_2_WRITE_SITES_END')

out('SECTION_3_TABLE_SLOTS_BEGIN')
for a in TABLES:
    for off in SLOT_OFFSETS:
        va = a + off
        fo, b, val = slot_values[(a, off)]
        out('SLOT table=0x%x off=+0x%x va=0x%x file_off=0x%x bytes=%s value_image_va=0x%x' %
            (a, off, va, fo, hb(b), val))
out('SECTION_3_TABLE_SLOTS_END')
out('SECTION_3_ENTRY_BODIES_BEGIN')
for a in BODY_STARTS:
    st = start_state[a]
    rr = ret_after_line(st['line']) if st['line'] is not None else None
    end_line = rr['line'] if rr else tsv_rows
    end_addr = rr['addr'] if rr else None
    body_lines = end_line - st['line'] + 1 if st['line'] is not None else 0
    out('BODY_ENTRY 0x%x first_line=%s ret_line=%s ret_addr=%s body_lines=%d ret_row=%s' %
        (a, str(st['line']) if st['line'] is not None else 'NONE',
         str(rr['line']) if rr else 'NONE',
         ('0x%x' % end_addr) if end_addr is not None else 'NONE',
         body_lines, rr['row'] if rr else 'NONE'))
    for n, (line_no, row) in enumerate(st['rows'][:16], 1):
        out('BODY_ROW n=%d line=%d %s' % (n, line_no, row))
out('SECTION_3_ENTRY_BODIES_END')

out('SECTION_4_BYTE_STORES_BEGIN')
groups_2d = defaultdict(list)
for line_no, addr, base, row in store_2d:
    groups_2d[base].append((line_no, addr, row))
out('STORE_2D_TOTAL %d GROUPS %d DISTINCT_BODIES %d' %
    (len(store_2d), len(groups_2d), len(store_bodies)))
for base in sorted(groups_2d):
    out('STORE_2D_GROUP base=%s rows=%d' % (base, len(groups_2d[base])))
    for line_no, addr, row in groups_2d[base]:
        out('STORE_2D_ROW line=%d %s' % (line_no, row))
out('STORE_2D_BODIES_BEGIN')
for sa, ea, rc in sorted(store_bodies, key=lambda x: (x[0], x[1] if x[1] is not None else 0)):
    out('STORE_2D_BODY start=0x%x end=%s lines=%d' %
        (sa, ('0x%x' % ea) if ea is not None else 'NONE', rc))
out('STORE_2D_BODIES_END')
out('SECTION_4_BYTE_STORES_END')

out('SECTION_4_E8_EDGES_BEGIN')
for a in EDGE_TARGETS:
    edges = e8_edges[a]
    out('E8_TARGET 0x%x COUNT %d' % (a, len(edges)))
    for line_no, addr, row in edges:
        out('E8_ROW line=%d %s' % (line_no, row))
out('E8_TOTAL %d' % e8_total)
out('SECTION_4_E8_EDGES_END')

out('SECTION_4_ANCHORS_BEGIN')
for a in ANCHORS:
    fo = off_for_va(a)
    s = section_for_off(fo)
    before = pe_data[max(0, fo - 8):fo]
    at = pe_data[fo:fo + 4]
    after = pe_data[fo + 4:fo + 12]
    out('ANCHOR va=0x%x file_off=0x%x section=%s image_va=0x%x bytes_before8=%s byte=%02x bytes_at4=%s bytes_after8=%s' %
        (a, fo, s['name'], va_for_off(fo), hb(before), pe_data[fo], hb(at), hb(after)))
out('SECTION_4_ANCHORS_END')

out('SECTION_5_CONTROLS_BEGIN')
for a in FAKES:
    hits = raw_hits[a]
    out('CONTROL_FAKE_TABLE 0x%x tsv_rows=%d raw_hits=%d pass=%s' %
        (a, len(tsv_operand_rows[a]), len(hits),
         'YES' if len(tsv_operand_rows[a]) == 0 and len(hits) == 0 else 'NO'))
    for line_no, row in tsv_operand_rows[a]:
        out('CONTROL_FAKE_TABLE_TSV_ROW %s' % row)
    for o in hits:
        out('CONTROL_FAKE_TABLE_RAW_HIT file_off=0x%x section=%s image_va=0x%x' %
            (o, section_for_off(o)['name'], va_for_off(o)))
groups_2e = defaultdict(list)
for line_no, addr, base, row in store_2e:
    groups_2e[base].append((line_no, addr, row))
out('CONTROL_FAKE_OFFSET 0x2e rows=%d groups=%d separate_from_2d=YES' %
    (len(store_2e), len(groups_2e)))
for base in sorted(groups_2e):
    out('CONTROL_FAKE_OFFSET_GROUP base=%s rows=%d' % (base, len(groups_2e[base])))
    for line_no, addr, row in groups_2e[base]:
        out('CONTROL_FAKE_OFFSET_ROW line=%d %s' % (line_no, row))
out('SECTION_5_CONTROLS_END')

out('VERDICT_LINE %s slot0_ok=%s slot48_ok=%s store2d_rows=%d store2d_bodies=%d e8_total=%d' %
    (verdict, 'YES' if slot0_ok else 'NO', 'YES' if slot48_ok else 'NO',
     len(store_2d), len(store_bodies), e8_total))
out('META_RESULT_ROWS 0')
out('META_RESULT_CR_COUNT 0')
out('META_RESULT_BACKTICK_COUNT 0')
out('R297AI_CARD_B_RESULT_END')

final = [clean(x) for x in L]
for i, line in enumerate(final):
    if line.startswith('META_RESULT_ROWS '):
        final[i] = 'META_RESULT_ROWS %d' % len(final)
result_text = '\n'.join(final) + '\n'
cr_count = result_text.count('\r')
bt_count = result_text.count(chr(96))
for i, line in enumerate(final):
    if line.startswith('META_RESULT_CR_COUNT '):
        final[i] = 'META_RESULT_CR_COUNT %d' % cr_count
    elif line.startswith('META_RESULT_BACKTICK_COUNT '):
        final[i] = 'META_RESULT_BACKTICK_COUNT %d' % bt_count
result_text = '\n'.join(final) + '\n'
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(result_text)

slot0_str = ' '.join('0x%x=0x%x' % (a, slot_values[(a, 0)][2]) for a in TABLES)
slot48_str = ' '.join('0x%x=0x%x' % (a, slot_values[(a, 0x48)][2]) for a in TABLES)
rows_str = ' '.join('0x%x=%d' % (a, len(tsv_operand_rows[a])) for a in TABLES)
text_hits_str = ' '.join('0x%x=%d' % (a, len([o for o in raw_hits[a] if section_for_off(o)['name'] == '.text'])) for a in TABLES)
anchor_lines = []
for a in ANCHORS:
    fo = off_for_va(a)
    anchor_lines.append('ANCHOR 0x%x file_off=0x%x byte=%02x bytes_at4=%s' %
                        (a, fo, pe_data[fo], hb(pe_data[fo:fo + 4])))
fake_tsv = ','.join(str(len(tsv_operand_rows[a])) for a in FAKES)
fake_raw = ','.join(str(len(raw_hits[a])) for a in FAKES)

S = []
S.append('# SUMMARY_B R297AI')
S.append('')
S.append('VERDICT %s' % verdict)
S.append('')
S.append('BASIS_STATIC_ONLY')
S.append('slot0_ok=%s slot48_ok=%s store2d_rows=%d store2d_distinct_bodies=%d e8_total=%d' %
         ('YES' if slot0_ok else 'NO', 'YES' if slot48_ok else 'NO',
          len(store_2d), len(store_bodies), e8_total))
S.append('No runtime object identity, constructor ordering or live table selection is inferred.')
S.append('')
S.append('EXACT_COUNTS')
S.append('tsv_operand_rows %s' % rows_str)
S.append('text_raw_hits %s' % text_hits_str)
S.append('slot0_values %s' % slot0_str)
S.append('slot48_values %s' % slot48_str)
S.append('store_2d_rows %d store_2d_groups %d store_2e_control_rows %d' %
         (len(store_2d), len(groups_2d), len(store_2e)))
S.append('e8_0x723ea0 %d e8_0x723eb0 %d e8_total %d' %
         (len(e8_edges[0x723ea0]), len(e8_edges[0x723eb0]), e8_total))
S.append('')
S.append('BYTE_ANCHORS')
for line in anchor_lines:
    S.append(line)
S.append('')
S.append('CONTROLS')
S.append('fake_table_tsv_rows %s fake_table_raw_hits %s all_zero=%s' %
         (fake_tsv, fake_raw,
          'YES' if all(len(tsv_operand_rows[a]) == 0 and len(raw_hits[a]) == 0 for a in FAKES) else 'NO'))
S.append('fake_offset_0x2e_counted_separately YES')
S.append('')
S.append('HASHES_AND_RESULT')
S.append('tsv_sha256 %s' % tsv_hash)
S.append('pe_sha256 %s' % pe_sha)
S.append('result_rows %d result_cr_count %d result_backtick_count %d' % (len(final), cr_count, bt_count))
S.append('requested_turns 80 actual_tool_calls_at_finalization 13 final_answer_turn 14')
S.append('')
S.append('END_SUMMARY_B')
summary_text = '\n'.join(clean(x) for x in S) + '\n'
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write(summary_text)

print('VERDICT %s' % verdict)
print('SOURCE_SHA256_TSV %s' % tsv_hash)
print('SOURCE_SHA256_PE %s' % pe_sha)
print('TSV_ROWS %d' % tsv_rows)
for a in TABLES:
    print('TABLE 0x%x tsv_rows=%d text_raw_hits=%d raw_hits_total=%d' %
          (a, len(tsv_operand_rows[a]),
           len([o for o in raw_hits[a] if section_for_off(o)['name'] == '.text']),
           len(raw_hits[a])))
for a in TABLES:
    print('SLOTS 0x%x slot0=0x%x slot4=0x%x slot48=0x%x slot4c=0x%x' %
          (a, slot_values[(a, 0)][2], slot_values[(a, 4)][2],
           slot_values[(a, 0x48)][2], slot_values[(a, 0x4c)][2]))
print('STORE_2D_TOTAL %d DISTINCT_BODIES %d GROUPS %d' %
      (len(store_2d), len(store_bodies), len(groups_2d)))
print('STORE_2E_TOTAL %d' % len(store_2e))
print('E8_0x723ea0 %d E8_0x723eb0 %d' % (len(e8_edges[0x723ea0]), len(e8_edges[0x723eb0])))
for line in anchor_lines:
    print(line)
print('FAKE_TABLE_TSV %s FAKE_TABLE_RAW %s' % (fake_tsv, fake_raw))
print('RESULT %s rows=%d cr=%d backticks=%d' % (RESULT, len(final), cr_count, bt_count))
print('SUMMARY %s rows=%d' % (SUMMARY, len(S)))
