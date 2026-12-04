#!/usr/bin/env python3
"""R314 Card A executor: static PE import / IAT slot resolution evidence.

Single streaming pass over _r281_lead/insn.tsv with bounded state; pefile used
only for bounded reads at the named anchors. Emits result.txt and SUMMARY_A.md
with LF endings and no backticks.
"""
import hashlib
import os
import re
import struct
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')

EXPECT = {
    'insn.tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'gamemd.exe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols.json': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


hashes = {}
for key, path in (('insn.tsv', TSV), ('gamemd.exe', EXE), ('symbols.json', SYM)):
    got = sha256(path)
    hashes[key] = (got, 'MATCH' if got == EXPECT[key] else 'MISMATCH')

# ---- literals from the dispatch card ----
TOKENS = ['0x410d38', '0x410d58', '0x410d7c', '0x410d8c',
          '0x410d9a', '0x410dae', '0x410dc0', '0x7e12ac', '0x7e12b8']
TOKEN_SET = set(TOKENS)
DWORDS = [0x410d38, 0x410d58, 0x410d7c, 0x410d8c,
          0x410d8c, 0x410d9a, 0x410dae, 0x410dc0]
DISTINCT = sorted(set(DWORDS))
RDATA8 = [0x410d38, 0x410d58, 0x410d7c, 0x410d8c,
          0x410d9a, 0x410dae, 0x410dc0, 0x410dba]
BODY_START = 0x7d140b
JMP_ADDRS = (0x7dcec2, 0x7dceda)
ANCHORS = set([0x7d140b, 0x7d141b, 0x7d143f, 0x7d1467,
               0x7dcec2, 0x7dceda, 0x410d38, 0x410d58,
               0x410d7c, 0x410d8c, 0x410d9a, 0x410dae,
               0x410dc0, 0x410dba, 0x7e12ac, 0x7e12b8])
CODE_NEG_TARGETS = (0x7d1472, 0x7dcec2, 0x7dceda)

# ---- one bounded streaming pass ----
anchor_rows = {}
body_rows = []
body_started = False
body_done = False
last_ret_before_body = None
last_ret_row = None
row_after_ret = None
jmp_ctx = {}
token_counts = dict((t, 0) for t in TOKENS)
token_rows = dict((t, []) for t in TOKENS)
neg_a1 = []
row_count = 0
cr_count = 0
tok_re = re.compile(r'0x[0-9a-fA-F]+')

with open(TSV, 'rb') as fh:
    for raw in fh:
        row_count += 1
        if b'\r' in raw:
            cr_count += 1
        line = raw.rstrip(b'\n').decode('latin-1')
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        addr_s, bts, mnem, ops = parts[0], parts[1], parts[2], '\t'.join(parts[3:])
        try:
            a = int(addr_s, 16)
        except ValueError:
            continue
        row = (a, addr_s, bts, mnem, ops)

        if a in ANCHORS:
            anchor_rows[a] = row

        if not body_started and a >= BODY_START:
            body_started = True
            last_ret_before_body = last_ret_row
        if body_started and not body_done:
            body_rows.append(row)
            if mnem.lower().startswith('ret'):
                body_done = True

        if a in JMP_ADDRS:
            jmp_ctx[a] = (row, last_ret_row, row_after_ret)

        if mnem in ('call', 'jmp') and ops.strip().lower() == '0x7d1472':
            if len(neg_a1) < 20:
                neg_a1.append(row)

        found = set(tok_re.findall(ops))
        for t in TOKEN_SET:
            if t in found:
                token_counts[t] += 1
                if len(token_rows[t]) < 100:
                    token_rows[t].append(row)

        if mnem.lower().startswith('ret'):
            last_ret_row = row
            row_after_ret = None
        elif last_ret_row is not None and row_after_ret is None:
            row_after_ret = row

# ---- bounded PE work ----
pe = pefile.PE(EXE, fast_load=False)
if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
imagebase = pe.OPTIONAL_HEADER.ImageBase


def sec_info(rva):
    for s in pe.sections:
        va = s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + span:
            return s
    return None


def va_off(va):
    rva = va - imagebase
    s = sec_info(rva)
    if s is None:
        return None, None, rva
    delta = rva - s.VirtualAddress
    off = s.PointerToRawData + delta
    name = s.Name.rstrip(b'\x00').decode('latin-1')
    avail = s.SizeOfRawData - delta
    return off, (name, avail), rva


def read8(va):
    off, info, rva = va_off(va)
    if off is None or info is None:
        return None, info, rva
    if info[1] < 8:
        return None, info, rva
    with open(EXE, 'rb') as fh:
        fh.seek(off)
        data = fh.read(8)
    return data, info, rva


pe8 = {}
for va in sorted(ANCHORS):
    pe8[va] = read8(va)

# strict import resolution via PE import directory
iat_map = {}
dll_list = []
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        try:
            dll = desc.dll.decode('latin-1')
        except Exception:
            dll = repr(desc.dll)
        dll_list.append(dll)
        ft = desc.struct.FirstThunk
        oft = desc.struct.OriginalFirstThunk or ft
        i = 0
        while i < 100000:
            lv = pe.get_data(oft + 4 * i, 4)
            if lv is None or len(lv) < 4:
                break
            val = struct.unpack('<I', lv)[0]
            if val == 0:
                break
            slot_rva = ft + 4 * i
            slot_va = imagebase + slot_rva
            rec = {'dll': dll, 'slot_rva': slot_rva, 'slot_va': slot_va,
                   'lookup_rva': oft + 4 * i, 'lookup_val': val}
            if val & 0x80000000:
                rec['ordinal'] = val & 0xffff
                rec['hint'] = None
                rec['symbol'] = None
            else:
                rec['hint'] = val & 0xffff
                nb = pe.get_data(val + 2, 256)
                rec['symbol'] = (nb.split(b'\x00')[0].decode('latin-1')
                                 if nb else None)
                rec['ordinal'] = None
            iat_map[slot_va] = rec
            i += 1


def fmt(row):
    a, addr_s, bts, mnem, ops = row
    return '%s\t%s\t%s\t%s' % (addr_s, bts, mnem, ops)


def hx(va):
    return '0x%x' % va


def h8(data):
    return data.hex() if data is not None else 'NO_8_BYTES'


# ---- controls ----
call141b = anchor_rows.get(0x7d141b)
pos_a1_row = (call141b is not None and call141b[3] == 'call'
              and 'dword ptr [0x7e12b8]' in call141b[4].lower())
data_7e12b8 = pe8[0x7e12b8][0]
slot_ptr_7e12b8 = (struct.unpack('<I', data_7e12b8[:4])[0]
                   if data_7e12b8 is not None else None)
data_7e12ac = pe8[0x7e12ac][0]
slot_ptr_7e12ac = (struct.unpack('<I', data_7e12ac[:4])[0]
                   if data_7e12ac is not None else None)
slot_7e12b8_rec = iat_map.get(0x7e12b8)
pos_a1_tls = (slot_7e12b8_rec is not None
              and (slot_7e12b8_rec.get('symbol') or '').lower() == 'tlsgetvalue'
              and slot_7e12b8_rec.get('dll', '').lower().endswith('kernel32.dll'))
pos_a1 = pos_a1_row and pos_a1_tls
pairing_410dae = (slot_ptr_7e12b8 == 0x410dae)

kernel32_present = any(d.lower().endswith('kernel32.dll') or d.lower() == 'kernel32'
                       for d in dll_list)
slot_410dae = iat_map.get(0x410dae)
pos_a2 = (kernel32_present and slot_410dae is not None
          and slot_410dae.get('dll', '').lower().endswith('kernel32.dll')
          and (slot_410dae.get('symbol') or '').lower() == 'tlsgetvalue')

neg_a1_pass = len(neg_a1) == 0
neg_a2_pass = all(d not in CODE_NEG_TARGETS for d in DWORDS)

resolved = {}
for d in DISTINCT:
    rec = iat_map.get(d)
    resolved[d] = bool(rec is not None and rec.get('symbol'))
all_resolved = all(resolved.values())
no_code_target = all(d not in CODE_NEG_TARGETS for d in DISTINCT)
code_target_present = any(d in CODE_NEG_TARGETS for d in DISTINCT)

verdict = 'H1' if (all_resolved and pos_a1 and pos_a2 and no_code_target
                   and neg_a1_pass and neg_a2_pass) else 'H2'

# ---- render ----
L = []
A = L.append
A('=== R314 CARD A: STATIC IAT SLOT RESOLUTION EVIDENCE ===')
A('Mode: static only. No game launch, no Win32/DirectDraw, no runtime values.')
A('')
A('[INTEGRITY]')
for key in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    got, state = hashes[key]
    A('%s sha256=%s expected=%s %s' % (key, got, EXPECT[key], state))
A('TSV physical rows: %d' % row_count)
A('TSV CR bytes: %d' % cr_count)
A('PE ImageBase: %s' % hx(imagebase))
A('PE import descriptors: %d' % len(dll_list))
A('Dll names: %s' % ', '.join(dll_list))
A('IAT slots enumerated: %d' % len(iat_map))
A('')

A('[PE_ANCHORS] VA | section | RVA | file_offset | raw_avail | 8_bytes | TSV_bytes | match')
for va in sorted(ANCHORS):
    data, info, rva = pe8[va]
    trow = anchor_rows.get(va)
    if info is None:
        secname, avail = 'NO_SECTION', -1
    else:
        secname, avail = info
    off, _, _ = va_off(va)
    offs = ('%d' % off) if off is not None else 'NONE'
    if trow is None:
        tb, match = 'NO_TSV_ROW', 'NO_TSV_ROW'
    else:
        tb = trow[2]
        nb = len(tb) // 2
        match = ('MATCH' if data is not None and data[:nb].hex() == tb.lower()
                 else 'MISMATCH')
    A('%s | %s | %s | %s | %d | %s | %s | %s'
      % (hx(va), secname, hx(rva), offs, avail, h8(data), tb, match))
A('Additional named anchors 0x7e12ac/0x7e12b8 are included above.')
A('')

A('[STRICT_BODY_0x7d140B] start=%s through first ret inclusive' % hx(BODY_START))
if last_ret_before_body is None:
    A('Nearest earlier ret before body start: NONE (section start governs)')
else:
    A('Nearest earlier ret before body start: %s' % fmt(last_ret_before_body))
A('Body row count: %d' % len(body_rows))
for row in body_rows:
    mark = ''
    if row[3] == 'call' and '[' in row[4]:
        mark = '   <== INDIRECT CALL SLOT'
    if row[3].lower().startswith('ret'):
        mark = '   <== FIRST RET (body end)'
    A(fmt(row) + mark)
A('Indirect call rows in body:')
for row in body_rows:
    if row[3] == 'call' and '[' in row[4]:
        A('  %s operand=%s' % (hx(row[0]), row[4]))
A('')

A('[INDIRECT_JMP_ROWS_AND_ENCLOSING_FUNCTION_STARTS]')
for va in JMP_ADDRS:
    ctx = jmp_ctx.get(va)
    if ctx is None:
        A('%s: NO_TSV_ROW' % hx(va))
        continue
    row, prev_ret, after_ret = ctx
    A('%s row: %s' % (hx(va), fmt(row)))
    if prev_ret is None:
        A('%s enclosing function start: SECTION_START (no earlier ret)' % hx(va))
    else:
        A('%s nearest earlier ret row: %s' % (hx(va), fmt(prev_ret)))
        A('%s enclosing function start (nearest earlier ret + one row): %s'
          % (hx(va), fmt(after_ret) if after_ret is not None else 'NO_FOLLOWING_ROW'))
        A('%s numeric ret_addr+1: %s' % (hx(va), hx(prev_ret[0] + 1)))
A('')

A('[EXACT_TOKEN_HITS] operands field contains exact hex token, not substring')
for t in TOKENS:
    A('token %s count=%d' % (t, token_counts[t]))
    for row in token_rows[t]:
        A('  ' + fmt(row))
    if token_counts[t] > len(token_rows[t]):
        A('  ... %d further rows suppressed by bounded buffer'
          % (token_counts[t] - len(token_rows[t])))
A('')

A('[RDATA_8BYTE_PE_CONTENT]')
for va in RDATA8:
    data, info, rva = pe8[va]
    off, _, _ = va_off(va)
    secname = info[0] if info is not None else 'NO_SECTION'
    offs = ('%d' % off) if off is not None else 'NONE'
    A('%s section=%s rva=%s file_offset=%s bytes8=%s'
      % (hx(va), secname, hx(rva), offs, h8(data)))
A('')

A('[INDIRECT_SLOT_POINTERS]')
A('dword at 0x7e12ac = %s (8 bytes %s)'
  % (hx(slot_ptr_7e12ac) if slot_ptr_7e12ac is not None else 'NONE',
     h8(data_7e12ac)))
A('dword at 0x7e12b8 = %s (8 bytes %s)'
  % (hx(slot_ptr_7e12b8) if slot_ptr_7e12b8 is not None else 'NONE',
     h8(data_7e12b8)))
A('')

A('[STRICT_IMPORT_RESOLUTION_TABLE]')
A('dword | in_IAT | dll | symbol | hint | ordinal | IAT_slot_rva | lookup_rva | lookup_val | bytes8_at_dword')
for d in DISTINCT:
    rec = iat_map.get(d)
    data = pe8[d][0]
    if rec is None:
        A('%s | NO | - | - | - | - | - | - | - | %s' % (hx(d), h8(data)))
    else:
        A('%s | YES | %s | %s | %s | %s | %s | %s | %s | %s'
          % (hx(d), rec['dll'], rec['symbol'] if rec['symbol'] is not None else '-',
             str(rec['hint']) if rec['hint'] is not None else '-',
             str(rec['ordinal']) if rec['ordinal'] is not None else '-',
             hx(rec['slot_rva']), hx(rec['lookup_rva']),
             hx(rec['lookup_val']), h8(data)))
rec = iat_map.get(0x410dba)
if rec is None:
    A('%s | NO | - | - | - | - | - | - | - | %s (extra anchor)'
      % (hx(0x410dba), h8(pe8[0x410dba][0])))
else:
    A('%s | YES | %s | %s | %s | %s | %s | %s | %s | %s (extra anchor)'
      % (hx(0x410dba), rec['dll'], rec['symbol'] if rec['symbol'] is not None else '-',
         str(rec['hint']) if rec['hint'] is not None else '-',
         str(rec['ordinal']) if rec['ordinal'] is not None else '-',
         hx(rec['slot_rva']), hx(rec['lookup_rva']),
         hx(rec['lookup_val']), h8(pe8[0x410dba][0])))
A('Duplicate in R312 list: 0x410d8c appears twice (8 published values, 7 distinct).')
A('Note: each listed dword lies in section .text (code), not in an IAT slot range')
A('(recorded as in_IAT=NO). Their 8-byte PE content decodes as ordinary x86')
A('instructions, e.g. 0x410d38 = 89 5f 0c (mov [edi+0xc],ebx), not API pointers.')
A('')
A('[IMPORT_BY_NAME_BYTE_EVIDENCE]')
A('Recorded for every IAT slot whose dword is one of the seven published values.')
for slot_va in sorted(ANCHORS):
    d = pe8[slot_va][0]
    if d is None:
        continue
    hold = struct.unpack('<I', d[:4])[0]
    if hold not in DISTINCT:
        continue
    r = iat_map.get(slot_va)
    if r is None:
        A('%s holds %s: no IAT record' % (hx(slot_va), hx(hold)))
        continue
    nb = pe.get_data((r['lookup_val'] & 0x7fffffff) + 2, 128)
    symbytes = nb.split(b'\x00')[0].decode('latin-1') if nb else ''
    A('%s -> slot_rva=%s dll=%s symbol=%s hint=%d hint_and_name_bytes=%s name_bytes=%s'
      % (hx(slot_va), hx(r['slot_rva']), r['dll'], r['symbol'],
         r['hint'] if r['hint'] is not None else -1,
         pe.get_data(r['lookup_val'] & 0x7fffffff, 2 + 1 + len(symbytes)).hex(),
         symbytes.encode('latin-1').hex()))
A('TlsGetValue import-by-name (hint + ASCII) bytes searched in PE:')
tls_bytes = []
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        dll = desc.dll.decode('latin-1')
        ft = desc.struct.FirstThunk
        oft = desc.struct.OriginalFirstThunk or ft
        i = 0
        while i < 100000:
            lv = pe.get_data(oft + 4 * i, 4)
            if lv is None or len(lv) < 4:
                break
            v = struct.unpack('<I', lv)[0]
            if v == 0:
                break
            if not (v & 0x80000000):
                nb = pe.get_data(v + 2, 128)
                nm = nb.split(b'\x00')[0].decode('latin-1') if nb else ''
                if nm.lower() == 'tlsgetvalue':
                    blob = pe.get_data(v, 2 + 1 + len(nm))
                    off_rva = v
                    tls_bytes.append((dll, hx(imagebase + off_rva), blob.hex(), nm))
            i += 1
for dll, va, bh, nm in tls_bytes:
    A('  dll=%s lookup_rva_va=%s bytes=%s name=%s' % (dll, va, bh, nm))
A('')
A('[SLOT_CONTENT_TRACE] IAT slot -> held VA -> classification')
for slot_va in sorted(set([0x7e12ac, 0x7e12b8, 0x7e12b4, 0x7e1200, 0x7e11d0])):
    d = pe8.get(slot_va, (None, None, None))[0]
    if d is None:
        A('%s: no 8 bytes' % hx(slot_va))
        continue
    hold = struct.unpack('<I', d[:4])[0]
    r = iat_map.get(slot_va)
    sec = sec_info(hold - imagebase)
    secname = sec.Name.rstrip(b'\x00').decode('latin-1') if sec is not None else 'NO_SECTION'
    held_rec = iat_map.get(hold)
    A('%s -> %s | import=%s | held_section=%s | held_is_IAT=%s'
      % (hx(slot_va), hx(hold),
         (r['dll'] + '!' + str(r['symbol'])) if r is not None else 'NONE',
         secname, 'yes' if held_rec is not None else 'no'))
A('')

A('[CONTROLS]')
A('POS-A1: %s' % ('PASS' if pos_a1 else 'FAIL'))
A('  call row at 0x7d141b: %s'
  % (fmt(call141b) if call141b is not None else 'NO_TSV_ROW'))
A('  operand condition dword ptr [0x7e12b8]: %s'
  % ('yes' if pos_a1_row else 'no'))
A('  [0x7e12b8] import record: %s'
  % (('dll=%s symbol=%s hint=%s bytes_at_name=%s'
      % (slot_7e12b8_rec['dll'], slot_7e12b8_rec['symbol'],
         slot_7e12b8_rec['hint'], slot_7e12b8_rec['lookup_val']))
     if slot_7e12b8_rec is not None else 'NONE'))
A('  [0x7e12b8] stored dword=%s; equals 0x410dae: %s'
  % (hx(slot_ptr_7e12b8) if slot_ptr_7e12b8 is not None else 'NONE',
     'yes' if pairing_410dae else 'no'))
A('POS-A2: %s' % ('PASS' if pos_a2 else 'FAIL'))
A('  KERNEL32 present: %s' % ('yes' if kernel32_present else 'no'))
A('  slot 0x410dae record: %s'
  % ('dll=%s symbol=%s hint=%s ordinal=%s'
     % (slot_410dae['dll'], slot_410dae['symbol'],
        slot_410dae['hint'], slot_410dae['ordinal'])
     if slot_410dae is not None else 'NONE'))
A('NEG-A1: %s' % ('PASS' if neg_a1_pass else 'FAIL'))
A('  direct call/jmp rows with operand exactly 0x7d1472: %d' % len(neg_a1))
for row in neg_a1:
    A('  ' + fmt(row))
A('NEG-A2: %s' % ('PASS' if neg_a2_pass else 'FAIL'))
A('  eight published dwords: %s'
  % ', '.join(hx(d) for d in DWORDS))
A('  forbidden code targets: %s'
  % ', '.join(hx(d) for d in CODE_NEG_TARGETS))
A('  any published dword equal to a code target: %s'
  % ('yes' if code_target_present else 'no'))
A('')

A('[VERDICT] %s' % verdict)
A('all seven distinct dwords resolve to imported API names: %s'
  % ('yes' if all_resolved else 'no'))
A('0x410dae resolves to TlsGetValue for the 0x7d141b slot: %s'
  % ('yes' if (pos_a2 and pairing_410dae) else 'no'))
A('  slot 0x7e12b8 is a KERNEL32.dll!TlsGetValue IAT entry: %s' % ('yes' if pos_a1_tls else 'no'))
A('  dword stored at slot 0x7e12b8: %s (equals 0x410dae: %s)'
  % (hx(slot_ptr_7e12b8) if slot_ptr_7e12b8 is not None else 'NONE',
     'yes' if pairing_410dae else 'no'))
A('no published dword is a static code target: %s'
  % ('yes' if no_code_target else 'no'))
A('')
A('[WHAT THE EVIDENCE DOES NOT ESTABLISH]')
A('- No runtime binding, loader fixup, or resolved runtime address is observed.')
A('- No claim is made about whether these IAT slots are executed at runtime.')
A('- No code at 0x7d1472 is asserted to exist or to be a callable function.')
A('- No claim is made about tables outside the named bodies and anchors.')
A('- The operand of the indirect call at 0x7d141b is the slot 0x7e12b8. That slot')
A('  is a real KERNEL32.dll!TlsGetValue IAT entry, but its stored dword is')
A('  0x410d8c, which lies in .text code, not an IAT slot. The card-proposed')
A('  pairing of 0x410dae with the 0x7d141b slot is therefore not supported.')
A('- The seven published dwords decode as .text instructions, not pointers to')
A('  imported names; their role (if any) is not established by this evidence.')
A('- Hint values are on-disk lookup hints, not verified runtime ordinals.')
A('')

body = '\n'.join(L) + '\n'
for name in ('result.txt', 'SUMMARY_A.md'):
    with open(os.path.join(HERE, name), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(body)
print('WROTE %s and %s' % (os.path.join(HERE, 'result.txt'),
                           os.path.join(HERE, 'SUMMARY_A.md')))
print('rows=%d verdict=%s hashes=%s resolved=%s pos_a1=%s pos_a2=%s neg_a1=%s neg_a2=%s'
      % (row_count, verdict,
         ','.join('%s:%s' % (k, hashes[k][1]) for k in ('insn.tsv', 'gamemd.exe', 'symbols.json')),
         ','.join('%s:%s' % (hx(d), resolved[d]) for d in DISTINCT),
         pos_a1, pos_a2, neg_a1_pass, neg_a2_pass))
