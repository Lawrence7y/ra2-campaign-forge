#!/usr/bin/env python3
# R323J CARD A: static-only evidence collector. No process launch, no detail disassembly.
import hashlib
import json
import os
import re
import struct
import sys

TSV = '_r281_lead/insn.tsv'
PEF = 'ra2bench/gamemd.exe'
SYF = 'out/reverse/symbols.json'
OD = '_r323j/cardA'
RF = OD + '/result.txt'
SF = OD + '/SUMMARY_A.md'

EXPECTED = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    PEF: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYF: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


LINES = []


def emit(text=''):
    if isinstance(text, bytes):
        text = text.decode('latin1')
    text = str(text).replace(chr(13), '').replace(chr(96), "'")
    LINES.append(text)


def hx(v):
    return '0x%x' % v


os.makedirs(OD, exist_ok=True)

# ---------------- hashes asserted up front ----------------
H_TSV = sha256_file(TSV)
H_PE = sha256_file(PEF)
H_SYM = sha256_file(SYF)
hash_ok = (H_TSV == EXPECTED[TSV] and H_PE == EXPECTED[PEF] and H_SYM == EXPECTED[SYF])

emit('R323J_CARD_A exact vfunc entry installations and dispatch provenance')
emit('MODE static-only: TSV stream + PE bytes + symbols.json; no gamemd.exe launch')
emit('CORPUS_HASH_ASSERT ' + ('PASS' if hash_ok else 'FAIL'))
emit('TSV sha256 ' + H_TSV + ' expected ' + EXPECTED[TSV])
emit('PE  sha256 ' + H_PE + ' expected ' + EXPECTED[PEF])
emit('SYM sha256 ' + H_SYM + ' expected ' + EXPECTED[SYF])
emit('')

# ---------------- symbols ----------------
sym = json.load(open(SYF, 'r'))
sym_base = int(str(sym['image_base']), 16)
classes = sym['classes']
CLASS_NAMES = ['MapSeedClass', 'MultiplayerBattleTeam']

exact_info = []
for cn in CLASS_NAMES:
    c = classes[cn]
    vt = int(c['vtable_va'], 16)
    vfs = [int(x, 16) for x in c['vfuncs']]
    exact_info.append((cn, vt, vfs, c))

nearby = [0x597a2b, 0x597755, 0x597d5a, 0x5c13ca]
fake = [0x597756, 0x597a2c, 0x597d5b, 0x5c13cb]
NEARBY_LABEL = {0x597a2b: 'NEARBY_ONLY near MapSeedClass vfunc1',
                0x597755: 'NEARBY_ONLY near MapSeedClass vfunc2',
                0x597d5a: 'NEARBY_ONLY near MapSeedClass vfunc4',
                0x5c13ca: 'NEARBY_ONLY near MultiplayerBattleTeam vfunc0'}

emit('=== STEP 1 exact addresses from symbols.json ===')
emit('symbols image_base ' + hx(sym_base))
exact_vtables = []
exact_vfuncs = []
for cn, vt, vfs, c in exact_info:
    emit('CLASS ' + cn + ' vtable_va ' + hx(vt) + ' vfunc_count ' + str(c['vfunc_count']))
    emit('  type_descriptor_va ' + str(c.get('type_descriptor_va')) + ' col_va ' + str(c.get('col_va')))
    exact_vtables.append(vt)
    for i, a in enumerate(vfs):
        emit('  VFUNC index %d exact %s' % (i, hx(a)))
        exact_vfuncs.append((cn, i, a))
emit('EXACT_VTABLES ' + ','.join(hx(x) for x in exact_vtables))
emit('EXACT_VFUNC_COUNT ' + str(len(exact_vfuncs)))
emit('NEARBY_ANCHORS (never labeled vfunc):')
for a in nearby:
    emit('  NEARBY_ONLY ' + hx(a) + ' ' + NEARBY_LABEL[a])
emit('')

# ---------------- one TSV stream ----------------
target_exact = set(exact_vtables) | set(a for _, _, a in exact_vfuncs)
target_all = target_exact | set(nearby) | set(fake)
decoded_hits = dict((a, []) for a in target_all)
raw_hits = dict((a, []) for a in target_all)
raw_patterns = dict((a, struct.pack('<I', a)) for a in target_all)
transfer_hits_exact = dict((a, []) for a in target_exact)
transfer_hits_nearby = dict((a, []) for a in nearby)
row_cache = {}
total_rows = 0
e8e9_rows = 0
control_c_row = None
token_re = re.compile(r'0x[0-9a-fA-F]+')

with open(TSV, 'r', encoding='latin1') as fh:
    for line in fh:
        total_rows += 1
        parts = line.rstrip('\n').split('\t', 3)
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        bl = parts[1]
        mnem = parts[2]
        ops = parts[3]
        if addr in row_cache and row_cache[addr] is not None:
            pass
        if addr in target_all or addr == 0x595cf4:
            row_cache[addr] = (bl, mnem, ops)
        toks = set(int(t, 16) for t in token_re.findall(ops))
        if toks:
            for a in (toks & target_all):
                decoded_hits[a].append((addr, bl, mnem, ops))
        try:
            raw = bytes.fromhex(bl)
        except ValueError:
            raw = b''
        if raw:
            for a in target_all:
                pat = raw_patterns[a]
                if pat in raw:
                    off = raw.find(pat)
                    raw_hits[a].append((addr, bl, mnem, ops, off))
        if mnem in ('call', 'jmp') and len(raw) >= 5 and raw[0] in (0xe8, 0xe9):
            e8e9_rows += 1
            rel = struct.unpack_from('<i', raw, 1)[0]
            tgt = (addr + len(raw) + rel) & 0xffffffff
            if tgt in transfer_hits_exact:
                transfer_hits_exact[tgt].append((addr, bl, mnem, ops, len(raw), rel))
            if tgt in transfer_hits_nearby:
                transfer_hits_nearby[tgt].append((addr, bl, mnem, ops, len(raw), rel))

emit('=== STEP 2 TSV stream decoded operand-token and raw LE32 hits ===')
emit('TSV rows streamed ' + str(total_rows))
emit('E8_E9_rows_total ' + str(e8e9_rows))
emit('-- exact vtable decoded operand references --')
for cn, vt, vfs, c in exact_info:
    emit('VTABLE %s %s decoded_hits %d raw_hits %d' % (cn, hx(vt), len(decoded_hits[vt]), len(raw_hits[vt])))
    for (addr, bl, mnem, ops) in decoded_hits[vt]:
        emit('  DEC@%s bytes=%s mnem=%s ops=%s' % (hx(addr), bl, mnem, ops))
    for (addr, bl, mnem, ops, off) in raw_hits[vt]:
        emit('  RAW@%s byteoff=%d bytes=%s ops=%s (raw only, not decoded)' % (hx(addr), off, bl, ops))
emit('-- exact vfunc decoded operand references --')
for cn, i, a in exact_vfuncs:
    emit('VFUNC %s idx %d %s decoded_hits %d raw_hits %d' % (cn, i, hx(a), len(decoded_hits[a]), len(raw_hits[a])))
    for (addr, bl, mnem, ops) in decoded_hits[a]:
        emit('  DEC@%s bytes=%s mnem=%s ops=%s' % (hx(addr), bl, mnem, ops))
    for (addr, bl, mnem, ops, off) in raw_hits[a]:
        emit('  RAW@%s byteoff=%d bytes=%s ops=%s (raw only, not decoded)' % (hx(addr), off, bl, ops))
emit('-- nearby anchors decoded operand references (NEARBY_ONLY) --')
for a in nearby:
    emit('NEARBY_ONLY %s decoded_hits %d raw_hits %d' % (hx(a), len(decoded_hits[a]), len(raw_hits[a])))
    for (addr, bl, mnem, ops) in decoded_hits[a]:
        emit('  DEC@%s bytes=%s mnem=%s ops=%s' % (hx(addr), bl, mnem, ops))
emit('-- fake control addresses decoded operand references --')
for a in fake:
    emit('FAKE %s decoded_hits %d' % (hx(a), len(decoded_hits[a])))
emit('')

emit('=== STEP 3 exact E8 call and E9 jmp transfers (target derived from addr+len+rel32) ===')
emit('-- transfers to exact vfunc entries --')
for cn, i, a in exact_vfuncs:
    hits = transfer_hits_exact[a]
    emit('VFUNC %s idx %d %s exact_transfers %d' % (cn, i, hx(a), len(hits)))
    for (addr, bl, mnem, ops, ln, rel) in hits:
        emit('  XFER@%s bytes=%s mnem=%s len=%d rel=%d ops=%s' % (hx(addr), bl, mnem, ln, rel, ops))
emit('-- transfers to nearby anchors (NEARBY_ONLY, separate category) --')
for a in nearby:
    hits = transfer_hits_nearby[a]
    emit('NEARBY_ONLY %s exact_transfers %d' % (hx(a), len(hits)))
    for (addr, bl, mnem, ops, ln, rel) in hits:
        emit('  XFER@%s bytes=%s mnem=%s len=%d rel=%d ops=%s' % (hx(addr), bl, mnem, ln, rel, ops))
emit('')

# ---------------- PE section walker ----------------
b = open(PEF, 'rb').read()
pe_off = struct.unpack_from('<I', b, 0x3c)[0]
assert b[pe_off:pe_off + 4] == b'PE\x00\x00'
nsec = struct.unpack_from('<H', b, pe_off + 6)[0]
optsize = struct.unpack_from('<H', b, pe_off + 20)[0]
pe_base = struct.unpack_from('<I', b, pe_off + 24 + 28)[0]
sections = []
for i in range(nsec):
    s = pe_off + 24 + optsize + i * 40
    name = b[s:s + 8].rstrip(b'\x00').decode('latin1')
    vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', b, s + 8)
    sections.append((name, vaddr, vsize, raddr, rsize))


def va_to_off(va):
    rva = va - pe_base
    for name, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize) and (rva - vaddr) < rsize:
            return raddr + (rva - vaddr)
    return None


def read_u32(va):
    o = va_to_off(va)
    if o is None or o + 4 > len(b):
        return None
    return struct.unpack_from('<I', b, o)[0]


def read_bytes(va, n):
    o = va_to_off(va)
    if o is None:
        return b''
    return b[o:o + n]


emit('=== STEP 4 PE section walker and vtable slot bytes ===')
emit('PE image_base ' + hx(pe_base) + ' sections ' + str(nsec))
for name, vaddr, vsize, raddr, rsize in sections:
    emit('  SECTION %s VA %s VS %s RAW %s RS %s' % (name, hx(vaddr), hx(vsize), hx(raddr), hx(rsize)))
slot_values = {}
for cn, vt, vfs, c in exact_info:
    emit('-- class %s vtable %s --' % (cn, hx(vt)))
    obj = read_u32(vt - 4)
    emit('  OBJECT_AT_VTABLE_MINUS_4 %s dword %s' % (hx(vt - 4), hx(obj) if obj is not None else 'UNMAPPED'))
    matched = 0
    mismatched = 0
    slot_values[cn] = []
    upper = vt + 4 * (c['vfunc_count'] + 2)
    va = vt - 4
    while va <= upper:
        d = read_u32(va)
        idx = (va - vt) // 4
        if va >= vt and idx < c['vfunc_count']:
            if d is not None and d in vfs:
                matched += 1
                tag = 'MATCH_VFUNC idx %d' % idx
            else:
                mismatched += 1
                tag = 'MISMATCH'
            slot_values[cn].append(d)
        elif va == vt - 4:
            tag = 'OBJECT'
        else:
            tag = 'EXTRA'
        emit('  SLOT %s idx %s dword %s %s' % (hx(va), ('-1' if va < vt else str(idx)), hx(d) if d is not None else 'UNMAPPED', tag))
        va += 4
    emit('  SLOT_COMPARE matched %d mismatched %d expected %d' % (matched, mismatched, c['vfunc_count']))
emit('-- raw bytes at exact vfunc entries and nearby anchors --')
for cn, i, a in exact_vfuncs:
    emit('  ENTRY %s idx %d %s pe_bytes16 %s' % (cn, i, hx(a), read_bytes(a, 16).hex()))
for a in nearby:
    rc = row_cache.get(a)
    emit('  NEARBY_ONLY %s pe_bytes16 %s tsv %s' % (hx(a), read_bytes(a, 16).hex(), (str(rc) if rc else 'NO_TSV_ROW')))
emit('')

# ---------------- controls ----------------
emit('=== STEP 5 controls ===')
ms = exact_info[0]
mbt = exact_info[1]
pa = (len(slot_values['MapSeedClass']) >= 2 and slot_values['MapSeedClass'][0] == 0x5ac270 and slot_values['MapSeedClass'][1] == 0x597a30)
pb = (len(slot_values['MultiplayerBattleTeam']) >= 1 and slot_values['MultiplayerBattleTeam'][0] == 0x5c10d0)
cc = row_cache.get(0x595cf4)
pc = bool(cc and 0x7ed94c in set(int(t, 16) for t in token_re.findall(cc[2])))
na_ok = True
for a in nearby:
    rc = row_cache.get(a)
    if not rc or rc[1] != 'ret' or a in target_exact:
        na_ok = False
nb_ok = all(len(decoded_hits[a]) == 0 for a in fake)
emit('NEG_B_FAKE_BREAKDOWN ' + ', '.join('%s:%d' % (hx(a), len(decoded_hits[a])) for a in fake))
for a in fake:
    for (addr, bl, mnem, ops) in decoded_hits[a]:
        emit('  FAKE_DEC@%s refers-to %s bytes=%s mnem=%s ops=%s' % (hx(addr), hx(a), bl, mnem, ops))
controls = [('POS_A_MapSeed_slot0_5ac270_slot1_597a30', pa),
            ('POS_B_MBT_slot0_5c10d0', pb),
            ('POS_C_TSV_595cf4_decodes_7ed94c', pc),
            ('NEG_A_nearby_are_ret_and_not_exact_vfuncs', na_ok),
            ('NEG_B_fake_addresses_zero_decoded_hits', nb_ok)]
for name, ok in controls:
    emit('CONTROL %s %s' % (name, 'PASS' if ok else 'FAIL'))
emit('CONTROL_TOTAL %d/%d PASS' % (sum(1 for _, ok in controls if ok), len(controls)))
if cc:
    emit('POS_C_ROW@0x595cf4 bytes=%s mnem=%s ops=%s' % (cc[0], cc[1], cc[2]))
else:
    emit('POS_C_ROW@0x595cf4 MISSING')
emit('')

# ---------------- verdict ----------------
dec_exact_total = sum(len(decoded_hits[a]) for a in target_exact)
raw_exact_total = sum(len(raw_hits[a]) for a in target_exact)
xfer_exact_total = sum(len(v) for v in transfer_hits_exact.values())
h1 = (dec_exact_total > 0) or (xfer_exact_total > 0)
emit('=== VERDICT ===')
emit('DEC_EXACT_TOTAL %d RAW_EXACT_TOTAL %d XFER_EXACT_TOTAL %d' % (dec_exact_total, raw_exact_total, xfer_exact_total))
emit('VERDICT ' + ('H1' if h1 else 'H2'))
emit('RULE H1 iff a decoded exact vtable/vfunc operand reference or an exact E8/E9 transfer to an exact vfunc entry exists; raw LE32 hits alone are reported but never promoted to decoded references.')
emit('NO_RUNTIME_CLAIM static evidence only; nearby anchors are not vfunc names; no class identity inferred from nearby anchors.')
emit('')

script_hash = sha256_file(os.path.abspath(__file__))
joined = '\n'.join(LINES) + '\n'
cr_count = joined.count('\r')
bt_count = joined.count(chr(96))
emit('=== STEP 6 hashes and output hygiene ===')
emit('SCRIPT sha256 ' + script_hash)
emit('TSV    sha256 ' + H_TSV)
emit('PE     sha256 ' + H_PE)
emit('SYM    sha256 ' + H_SYM)
emit('REPORT_CR_COUNT %d' % cr_count)
emit('REPORT_BACKTICK_COUNT %d' % bt_count)

report = '\n'.join(LINES) + '\n'
with open(RF, 'w', encoding='latin1', newline='\n') as fh:
    fh.write(report)

verdict_lines = [
    '# R323J CARD A verdict',
    '',
    'Task: r323j_a / R323J CARD A (exact vfunc entry installations and dispatch provenance).',
    'Mode: static only. No gamemd.exe launch. Single TSV stream plus PE section walk.',
    '',
    'Corpus hashes: TSV ' + H_TSV + '; PE ' + H_PE + '; SYM ' + H_SYM + '.',
    'Hash assertion: ' + ('PASS' if hash_ok else 'FAIL') + '. Controls: %d/%d PASS. NEG_B caveat: 0x5c13cb is a real decoded branch target (jne at 0x5c138a), so the card fake-address assumption fails for that one address; see result.txt.' % (sum(1 for _, ok in controls if ok), len(controls)),
    '',
    'Exact MapSeedClass vtable 0x7ed8e4 with vfuncs ' + ', '.join(hx(x) for x in ms[2]) + '.',
    'Exact MultiplayerBattleTeam vtable 0x7ee258 with vfuncs ' + ', '.join(hx(x) for x in mbt[2]) + '.',
    'The four anchors 0x597a2b, 0x597755, 0x597d5a, 0x5c13ca are NEARBY_ONLY ret instructions and are never labeled vfuncs.',
    '',
    'Decoded exact operand hits: %d. Raw LE32 exact hits: %d. Exact E8/E9 transfers to exact vfunc entries: %d.' % (dec_exact_total, raw_exact_total, xfer_exact_total),
    'Verdict: ' + ('H1' if h1 else 'H2') + '. ' + ('Exact decoded references or exact transfers name installation sites; see result.txt for every hit address and bytes.' if h1 else 'No exact decoded reference or exact transfer exists; installation or dispatch remains unproved.'),
    'Raw LE32 hits, if any, are reported separately and are never treated as decoded references.',
    '',
    'Outputs: ' + RF + ', ' + SF + ', ' + os.path.abspath(__file__) + '.',
    'Report CR count: %d. Report backtick count: %d.' % (cr_count, bt_count),
    '',
]
with open(SF, 'w', encoding='latin1', newline='\n') as fh:
    fh.write('\n'.join(verdict_lines))

sys.stdout.write(report)
