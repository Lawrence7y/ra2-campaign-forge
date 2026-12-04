#!/usr/bin/env python3
"""R317 Card B: single-run static evidence for the two 0x7d06e8 call sites.

Produces evidence.json and prints all anchors, counts, hashes and
positive/negative self-controls.  Wide work is byte-anchored (raw pattern
scan) followed by disasm_lite (detail=False) decoding of the handful of hit
instructions and of the two bounded caller functions.  No detail=True decode,
no full-section in-memory decoding.
"""

import hashlib
import json
import os
import re
import struct

import capstone
import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r317', 'cardB')
JSON_OUT = os.path.join(OUTDIR, 'evidence.json')

EXPECTED_SHA256 = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
REAL_TOKENS = [0x7D06E8, 0x7D06BE, 0xB782C8, 0x87C2A8]
FAKE_TOKENS = [0x7D06E9, 0x7D06BF, 0xB782C9]
ALL_TOKENS = REAL_TOKENS + FAKE_TOKENS
GATE = 0xB782C4
FUNC_A = {'key': 'A', 'start': 0x7D0F45, 'ret': 0x7D107C, 'call_site': 0x7D1063}
FUNC_B = {'key': 'B', 'start': 0x7D3374, 'ret': 0x7D33FC, 'call_site': 0x7D33DF}
THUNK, SETTER, SLOT = 0x7D06E8, 0x7D06BE, 0xB782C8
WRITE_MNEMONICS = {
    'mov', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor', 'not', 'neg',
    'shl', 'shr', 'sal', 'sar', 'rol', 'ror', 'xchg', 'adc', 'sbb',
    'bts', 'btr', 'btc', 'movzx', 'movsx',
}
CONTEXT_N = 6
MAX_PREFIX = 12

_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_md.detail = False


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def tok_re(value):
    return re.compile(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])' % value, re.I)


RE = {v: tok_re(v) for v in ALL_TOKENS + [GATE]}


def row_of(ins):
    return {'address': ins.address, 'bytes': ins.bytes.hex(),
            'mnemonic': ins.mnemonic, 'op_str': ins.op_str}


def first_insn(va):
    off, _ = va_to_off(va)
    if off is None:
        return None
    with open(EXE, 'rb') as fh:
        fh.seek(off)
        blob = fh.read(16)
    for ins in _md.disasm(blob, va):
        return row_of(ins)
    return None


def decode_range(start, end):
    off, _ = va_to_off(start)
    with open(EXE, 'rb') as fh:
        fh.seek(off)
        blob = fh.read(end - start + 1)
    return [row_of(i) for i in _md.disasm(blob, start)]


def decode_window(va, n=24):
    off, _ = va_to_off(va)
    with open(EXE, 'rb') as fh:
        fh.seek(off)
        blob = fh.read(n * 16)
    out = []
    for i in _md.disasm(blob, va):
        out.append(row_of(i))
        if len(out) >= n:
            break
    return out


# ---------------------------------------------------------------- PE anchors
sha = sha256(EXE)
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append({
        'name': s.Name.decode('ascii', 'replace').rstrip('\0'),
        'rva': s.VirtualAddress, 'virtual_size': s.Misc_VirtualSize,
        'raw_ptr': s.PointerToRawData, 'raw_size': s.SizeOfRawData,
        'va': ib + s.VirtualAddress,
    })


def va_to_off(va):
    rva = va - ib
    for s in sections:
        if s['rva'] <= rva < s['rva'] + max(s['virtual_size'], s['raw_size']):
            delta = rva - s['rva']
            if delta >= s['raw_size']:
                return None, s
            return s['raw_ptr'] + delta, s
    return None, None


text_sec = next(s for s in sections if s['name'] == '.text')
text_len = min(text_sec['virtual_size'], text_sec['raw_size'])
with open(EXE, 'rb') as fh:
    fh.seek(text_sec['raw_ptr'])
    text = fh.read(text_len)
text_base = text_sec['va']

bounded_pe_reads = {}
with open(EXE, 'rb') as fh:
    for va in [0x7D06E8, 0x7D06BE, 0x7D06D2, 0x7D1063, 0x7D33DF,
               0x7D0F45, 0x7D3374, SLOT, GATE, 0x87C2A8]:
        off, sec = va_to_off(va)
        blob = fh.read(0) if False else None
        if off is not None:
            fh.seek(off)
            blob = fh.read(16)
        bounded_pe_reads['0x%x' % va] = {
            'off': off, 'section': sec['name'] if sec else None,
            'bytes16': blob.hex() if blob else None,
            'dword': struct.unpack_from('<I', blob, 0)[0] if blob else None,
        }

# ------------------------------------------- byte-anchored instruction census
def raw_find(pattern):
    pos = 0
    while True:
        i = text.find(pattern, pos)
        if i < 0:
            break
        yield text_base + i, pattern
        pos = i + 1


def anchored_hits(value):
    """Every instruction in .text whose bytes/operand name the exact token."""
    pat = struct.pack('<I', value)
    hits = {}
    raw_occurrences = 0
    for addr, _ in raw_find(pat):
        raw_occurrences += 1
        for back in range(0, MAX_PREFIX + 1):
            ins = first_insn(addr - back)
            if not ins:
                continue
            b = bytes.fromhex(ins['bytes'])
            if not (ins['address'] <= addr < ins['address'] + len(b)):
                continue
            if b[addr - ins['address']:addr - ins['address'] + 4] != pat:
                continue
            if not RE[value].search(ins['op_str']):
                continue
            if ins['address'] not in hits:
                wins = decode_window(max(text_base, ins['address'] - 48), 28)
                before, after = [], []
                seen = False
                for w in wins:
                    if w['address'] == ins['address']:
                        seen = True
                        continue
                    (after if seen else before).append(w)
                hits[ins['address']] = {'row': ins, 'before': before[-CONTEXT_N:],
                                        'after': after[:CONTEXT_N]}
            break
    return raw_occurrences, hits


def call_target_hits(target):
    """Instructions whose decoded call operand names an exact code address."""
    hits = {}
    raw = 0
    pos = 0
    while True:
        i = text.find(b'\xe8', pos)
        if i < 0:
            break
        pos = i + 1
        if i + 5 > len(text):
            continue
        rel = struct.unpack_from('<i', text, i + 1)[0]
        va = text_base + i
        if va + 5 + rel != target:
            continue
        raw += 1
        ins = first_insn(va)
        if (ins and ins['bytes'] == text[i:i + 5].hex() and
                ins['mnemonic'] == 'call' and
                ins['op_str'].strip().lower() == ('0x%x' % target)):
            wins = decode_window(max(text_base, va - 48), 28)
            before, after = [], []
            seen = False
            for w in wins:
                if w['address'] == va:
                    seen = True
                    continue
                (after if seen else before).append(w)
            hits[va] = {'row': ins, 'before': before[-CONTEXT_N:],
                        'after': after[:CONTEXT_N]}
    return raw, hits


census = {}
for v in ALL_TOKENS:
    raw_n, hits = anchored_hits(v)
    if v in (THUNK, SETTER) and raw_n == 0:
        raw_n, hits = call_target_hits(v)
    census[v] = {'raw_occurrences': raw_n, 'count': len(hits),
                 'rows': [hits[a] for a in sorted(hits)]}

# ----------------------------------------- direct call xrefs (E8 byte anchor)
def call_xref(target):
    pat_rel = None
    hits = {}
    raw = 0
    pos = 0
    while True:
        i = text.find(b'\xe8', pos)
        if i < 0:
            break
        pos = i + 1
        if i + 5 > len(text):
            continue
        rel = struct.unpack_from('<i', text, i + 1)[0]
        va = text_base + i
        if va + 5 + rel != target:
            continue
        raw += 1
        ins = first_insn(va)
        if (ins and ins['bytes'] == text[i:i + 5].hex() and
                ins['mnemonic'] == 'call' and
                ins['op_str'].strip().lower() == ('0x%x' % target)):
            hits[va] = ins
    return raw, [hits[a] for a in sorted(hits)]


xrefs = {v: call_xref(v) for v in (THUNK, SETTER)}

# --------------------------------------------------------- caller functions
functions = {}
for f in (FUNC_A, FUNC_B):
    k = f['key']
    rows = decode_range(f['start'], f['ret'])
    calls = []
    for r in rows:
        if r['mnemonic'] != 'call':
            continue
        op = r['op_str'].strip().lower()
        kind = 'direct' if op.startswith('0x') else 'register-or-memory-indirect'
        calls.append({
            'address': r['address'], 'bytes': r['bytes'], 'op_str': r['op_str'],
            'kind': kind, 'target': int(op, 16) if kind == 'direct' else None,
        })
    ret_rows = [r for r in rows if r['mnemonic'] == 'ret']
    functions[k] = {
        'declared_start': f['start'], 'declared_ret': f['ret'],
        'first_row': rows[0] if rows else None,
        'final_row': rows[-1] if rows else None,
        'first_ret_row': ret_rows[0] if ret_rows else None,
        'ret_bytes': ret_rows[0]['bytes'] if ret_rows else None,
        'instruction_count': len(rows), 'instructions': rows,
        'call_targets': calls, 'call_site': f['call_site'],
        'refs_0x7d06e8': [r['row']['address'] for r in census[THUNK]['rows']
                          if f['start'] <= r['row']['address'] <= f['ret']],
        'refs_0x7d06be': [r['row']['address'] for r in census[SETTER]['rows']
                          if f['start'] <= r['row']['address'] <= f['ret']],
        'refs_0xb782c8': [r['row']['address'] for r in census[SLOT]['rows']
                          if f['start'] <= r['row']['address'] <= f['ret']],
        'refs_0xb782c4': [r['address'] for r in rows if RE[GATE].search(r['op_str'])],
        'writes_0xb782c8': [r['address'] for r in rows
                             if r['mnemonic'] in WRITE_MNEMONICS and
                             tok_re(SLOT).search(r['op_str'].split(',', 1)[0])],
        'calls_0x7d06e8': [c['address'] for c in calls if c['target'] == THUNK],
        'calls_0x7d06be': [c['address'] for c in calls if c['target'] == SETTER],
        'arg_setup': [r for r in rows
                      if f['call_site'] - 0x18 <= r['address'] <= f['call_site'] + 8],
    }

# -------------------------------------------------------------- slot writes
slot_writes = []
for rec in census[SLOT]['rows']:
    r = rec['row']
    if r['mnemonic'] in WRITE_MNEMONICS and tok_re(SLOT).search(r['op_str'].split(',', 1)[0]):
        slot_writes.append(rec)

# ------------------------------------------------------------------ controls
pos = {}
pos['hash'] = 'PASS' if sha == EXPECTED_SHA256 else 'FAIL'
pos['call_A'] = 'PASS' if functions['A']['calls_0x7d06e8'] == [0x7D1063] else 'FAIL'
pos['call_B'] = 'PASS' if functions['B']['calls_0x7d06e8'] == [0x7D33DF] else 'FAIL'
pos['call_bytes'] = 'PASS' if (
    functions['A']['call_site'] in [c['address'] for c in functions['A']['call_targets']] and
    functions['B']['call_site'] in [c['address'] for c in functions['B']['call_targets']] and
    any(r['address'] == 0x7D1063 and r['bytes'] == 'e880f6ffff' for r in xrefs[THUNK][1]) and
    any(r['address'] == 0x7D33DF and r['bytes'] == 'e804d3ffff' for r in xrefs[THUNK][1])) else 'FAIL'
pos['setter_write'] = 'PASS' if any(
    r['row']['address'] == 0x7D06D2 and r['row']['bytes'] == 'a3c882b700'
    for r in slot_writes) else 'FAIL'
pos['raw_decode_agreement'] = 'PASS' if all(
    xrefs[v][0] == xrefs[v][1].__len__() for v in (THUNK, SETTER)) else 'FAIL'
pos['pe_read_anchor'] = 'PASS' if (
    bounded_pe_reads['0x7d1063']['bytes16'].startswith('e880f6ffff') and
    bounded_pe_reads['0x7d33df']['bytes16'].startswith('e804d3ffff')) else 'FAIL'
pos['slot_in_data'] = 'PASS' if bounded_pe_reads['0xb782c8']['section'] == '.data' else 'FAIL'
pos['gate_in_data'] = 'PASS' if bounded_pe_reads['0xb782c4']['section'] == '.data' else 'FAIL'
pos['rets_found'] = 'PASS' if all(
    functions[k]['ret_bytes'] in ('c3', 'c20000', 'c3') for k in ('A', 'B')) else 'FAIL'

neg = {}
for v in FAKE_TOKENS:
    neg['fake_0x%x' % v] = 'PASS' if census[v]['count'] == 0 else 'FAIL'
neg['0x87c2a8_is_vtable_not_hook_slot'] = 'PASS' if (
    bounded_pe_reads['0x87c2a8']['dword'] != SLOT and
    all(r['row']['mnemonic'] != 'call' for r in census[0x87C2A8]['rows'])) else 'FAIL'
neg['call_sites_not_function_starts'] = 'PASS' if all(
    functions[k]['first_row']['address'] != functions[k]['call_site']
    for k in ('A', 'B')) else 'FAIL'
neg['no_setter_in_A'] = 'PASS' if not functions['A']['calls_0x7d06be'] else 'FAIL'
neg['no_setter_in_B'] = 'PASS' if not functions['B']['calls_0x7d06be'] else 'FAIL'
neg['no_slot_ref_in_A'] = 'PASS' if not functions['A']['refs_0xb782c8'] else 'FAIL'
neg['no_slot_ref_in_B'] = 'PASS' if not functions['B']['refs_0xb782c8'] else 'FAIL'
neg['no_slot_write_in_A'] = 'PASS' if not functions['A']['writes_0xb782c8'] else 'FAIL'
neg['no_slot_write_in_B'] = 'PASS' if not functions['B']['writes_0xb782c8'] else 'FAIL'
all_controls = all(v == 'PASS' for v in pos.values()) and all(v == 'PASS' for v in neg.values())

conclusion = {
    'A_direct_call_0x7d06e8': bool(functions['A']['calls_0x7d06e8']),
    'B_direct_call_0x7d06e8': bool(functions['B']['calls_0x7d06e8']),
    'A_calls_setter_0x7d06be': bool(functions['A']['calls_0x7d06be']),
    'B_calls_setter_0x7d06be': bool(functions['B']['calls_0x7d06be']),
    'A_writes_slot_0xb782c8': bool(functions['A']['writes_0xb782c8']),
    'B_writes_slot_0xb782c8': bool(functions['B']['writes_0xb782c8']),
    'both_gate_on_0xb782c4': bool(functions['A']['refs_0xb782c4'] and
                                  functions['B']['refs_0xb782c4']),
    'both_push_one_arg_before_call': all(
        any(r['mnemonic'] == 'push' and r['address'] == f['call_site'] - 1
            for r in functions[f['key']]['instructions'])
        for f in (FUNC_A, FUNC_B)),
    'hypothesis_supported': ('H2_callers_are_invokers_not_installers'
                             if all_controls else 'CONTROL_FAILURE'),
}

result = {
    'meta': {
        'task': 'R317-B', 'role': 'static-executor', 'family': 'hy4',
        'target': os.path.relpath(EXE, ROOT), 'sha256': sha,
        'sha256_expected': EXPECTED_SHA256,
        'capstone_version': capstone.__version__, 'pefile_version': pefile.__version__,
        'method': 'byte-anchored raw scan + disasm_lite detail=False decoding of hits '
                  'and bounded caller ranges; no detail=True, no whole-section decode',
        'text_base': text_base, 'text_bytes': text_len,
    },
    'pe': {'image_base': ib, 'sections': sections, 'bounded_reads': bounded_pe_reads},
    'functions': functions,
    'token_census': {
        ('0x%x' % v): {
            'kind': 'positive' if v in REAL_TOKENS else 'negative-fake',
            'raw_occurrences': census[v]['raw_occurrences'],
            'count': census[v]['count'], 'rows': census[v]['rows'],
        } for v in ALL_TOKENS
    },
    'writes_to_0xb782c8': {'count': len(slot_writes), 'rows': slot_writes},
    'call_xrefs': {
        ('0x%x' % v): {
            'raw_e8_matches': xrefs[v][0], 'count': len(xrefs[v][1]),
            'addresses': [r['address'] for r in xrefs[v][1]],
            'first20': [r['address'] for r in xrefs[v][1][:20]],
            'rows': xrefs[v][1],
        } for v in (THUNK, SETTER)
    },
    'controls': {'positive': pos, 'negative': neg, 'all_pass': all_controls},
    'conclusion': conclusion,
}

with open(JSON_OUT, 'w', encoding='utf-8') as fh:
    json.dump(result, fh, indent=2)
    fh.write('\n')

print('R317-B SINGLE-RUN EVIDENCE')
print('SHA256 expected=%s got=%s %s' % (EXPECTED_SHA256, sha, pos['hash']))
print('capstone=%s pefile=%s' % (capstone.__version__, pefile.__version__))
print('SECTIONS')
for s in sections:
    print('  %-8s VA=%08x RVA=%08x VSIZE=%08x RAW=%08x RSIZE=%08x' % (
        s['name'], s['va'], s['rva'], s['virtual_size'], s['raw_ptr'], s['raw_size']))
print('ANCHORS (bounded 16-byte PE reads)')
for va, r in bounded_pe_reads.items():
    print('  %s sec=%-7s off=%s dword=%s bytes=%s' % (
        va, r['section'], r['off'], r['dword'], r['bytes16']))
print('FUNCTIONS (bounded disasm_lite ranges)')
for k in ('A', 'B'):
    f = functions[k]
    print('  %s start=%08x (%s) ret=%08x bytes=%s insns=%d' % (
        k, f['declared_start'], f['first_row']['bytes'] if f['first_row'] else 'NONE',
        f['declared_ret'], f['ret_bytes'], f['instruction_count']))
    print('    refs_0x7d06e8=%s refs_0x7d06be=%s refs_0xb782c8=%s refs_0xb782c4=%s '
          'writes_0xb782c8=%s' % (
              f['refs_0x7d06e8'], f['refs_0x7d06be'], f['refs_0xb782c8'],
              ['0x%x' % a for a in f['refs_0xb782c4']], f['writes_0xb782c8']))
    for c in f['call_targets']:
        print('    call %08x %-14s %-30s target=%s' % (
            c['address'], c['bytes'], c['op_str'],
            ('0x%x' % c['target']) if c['target'] else c['kind']))
    print('    ARG SETUP AND CALL SITE')
    for r in f['arg_setup']:
        print('      %08x %-14s %s %s' % (
            r['address'], r['bytes'], r['mnemonic'], r['op_str']))
print('TOKEN CENSUS')
for v in ALL_TOKENS:
    c = census[v]
    print('  0x%08x %-14s raw=%d decoded=%d addrs=%s' % (
        v, 'positive' if v in REAL_TOKENS else 'negative-fake',
        c['raw_occurrences'], c['count'],
        ','.join('0x%x' % r['row']['address'] for r in c['rows'][:20])))
print('WRITES TO 0xb782c8 count=%d' % len(slot_writes))
for r in slot_writes:
    print('  %08x %-14s %s %s' % (
        r['row']['address'], r['row']['bytes'], r['row']['mnemonic'], r['row']['op_str']))
for v in (THUNK, SETTER):
    print('DIRECT CALL XREFS 0x%x raw=%d decoded=%d' % (v, xrefs[v][0], len(xrefs[v][1])))
    print('  first20=%s' % ','.join('0x%x' % r['address'] for r in xrefs[v][1][:20]))
    for r in xrefs[v][1][:20]:
        print('  %08x %-14s %s' % (r['address'], r['bytes'], r['op_str']))
print('CONTROLS')
for k, v in pos.items():
    print('  POS %-22s %s' % (k, v))
for k, v in neg.items():
    print('  NEG %-22s %s' % (k, v))
print('ALL_CONTROLS_PASS', all_controls)
print('CONCLUSION', json.dumps(conclusion, sort_keys=True))
print('WROTE', JSON_OUT, os.path.getsize(JSON_OUT))
