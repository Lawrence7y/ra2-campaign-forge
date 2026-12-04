#!/usr/bin/env python3
"""R317 Card A: pool allocator 0x7cfb13 evidence, one-shot and self-controlled.

Single invocation measures PE anchors, streams the target function with
capstone disasm_lite, censuses exact dword tokens with fake negatives, verifies
setup-pair roles, outbound calls, direct call xrefs, and emits evidence.json.

No backticks appear in this file or in any emitted text.
"""
import hashlib
import json
import os
import struct
import sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTJ = os.path.join(HERE, 'evidence.json')
EXPECT_EXE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

FN_START = 0x7CFB13
FN_END = 0x7CFE1C          # exclusive; 0x7cfe1b c3 is the bounding ret
COLD1 = 0x7CFE1C
COLD2 = 0x7CFECD
HEAPALLOC_IAT = 0x7E1278
HEAPALLOC_PAT = bytes.fromhex('ff1578127e00')
GLOBAL_ALLOC = 0x7C946E
LOCK_HELPERS = [0x7CD9F5, 0x7CDA56]
REAL_TOKENS = [0x87C584, 0xB78B9C, 0x7E1278, 0x7C946E, 0x7CD9F5, 0x7CDA56]
FAKE_TOKENS = [0x87C585, 0xB78B9D, 0x7E1279]
SETUP_ADDRS = [0x7CF762, 0x7CF778]
CTX_LO, CTX_HI = 0x7CF700, 0x7D4000   # bounded 12.7 KB context window


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def hexb(bs):
    return bytes(bs).hex()


def i32le(bs):
    return struct.unpack('<i', bs)[0]


raw = open(EXE, 'rb').read()
exe_hash = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

sections = {}
for s in pe.sections:
    name = s.Name.decode('utf8', 'replace').rstrip('\0')
    sections[name] = {
        'name': name,
        'virtual_address': s.VirtualAddress,
        'virtual_size': s.Misc_VirtualSize,
        'pointer_to_raw_data': s.PointerToRawData,
        'size_of_raw_data': s.SizeOfRawData,
    }

idat = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('ascii', 'replace')
    for imp in entry.imports:
        if imp.name:
            imports[imp.address] = {
                'dll': dll,
                'name': imp.name.decode('ascii', 'replace'),
            }

text = sections['.text']
txt_lo = ib + text['virtual_address']
txt_hi = txt_lo + min(text['virtual_size'], text['size_of_raw_data'])


def va2off(va):
    rva = va - ib
    for name in ('.text', '.rdata', '.data', '.rsrc', '.detour'):
        s = sections.get(name)
        if s is None:
            continue
        if s['virtual_address'] <= rva < s['virtual_address'] + max(s['virtual_size'], s['size_of_raw_data']):
            return s['pointer_to_raw_data'] + rva - s['virtual_address']
    return None


def sweep(lo, hi):
    """Bounded disasm_lite sweep. No detail decoding anywhere."""
    start, end = va2off(lo), va2off(hi)
    rows, pos = [], start
    for a, size, mn, op in md.disasm_lite(raw[start:end], lo):
        rows.append({
            'address': a,
            'bytes': hexb(raw[pos:pos + size]),
            'mnemonic': mn,
            'op_str': op,
        })
        pos += size
    return rows


def e8_xrefs(dest):
    """Scan raw E8 rel32 bytes in .text; no full decode of the section."""
    out = []
    start = text['pointer_to_raw_data']
    end = start + text['size_of_raw_data'] - 5
    i = start
    while True:
        i = raw.find(b'\xe8', i, end)
        if i < 0:
            break
        rel = i32le(raw[i + 1:i + 5])
        from_addr = txt_lo + i - start
        if from_addr + 5 + rel == dest:
            out.append({
                'address': from_addr,
                'bytes': hexb(raw[i:i + 5]),
                'op_str': hex(dest),
            })
        i += 1
    return out


def pattern_xrefs(pattern):
    out = []
    start = text['pointer_to_raw_data']
    end = start + text['size_of_raw_data'] - len(pattern)
    i = raw.find(pattern, start, end)
    while i >= 0:
        out.append({'address': txt_lo + i - start, 'bytes': hexb(raw[i:i + len(pattern)])})
        i = raw.find(pattern, i + 1, end)
    return out


# Function body and its bounding ret.
body_rows = sweep(FN_START, FN_END)
fn_last = body_rows[-1]
ret_rows = [r for r in body_rows if r['mnemonic'].startswith('ret')]
assert fn_last['address'] == 0x7CFE1B and fn_last['mnemonic'] == 'ret' and fn_last['bytes'] == 'c3'
assert len(ret_rows) == 1

# Context sweep for token attribution, includes setup pair and cold helpers.
ctx_rows = sweep(CTX_LO, CTX_HI)
by_addr = {r['address']: r for r in ctx_rows}
body_addrs = {r['address'] for r in body_rows}


def ctx_at(addr):
    for r in ctx_rows:
        n = len(bytes.fromhex(r['bytes']))
        if r['address'] <= addr < r['address'] + n:
            return r
    return None


# All direct call edges in the function body.
call_rows = [r.copy() for r in body_rows if r['mnemonic'] == 'call']
call_targets = sorted(set(int(r['op_str'], 16) for r in call_rows))

# Exact dword token census. Fake tokens are byte neighbours and must be zero
# under the identical raw byte-level search predicate.
def token_hits(token):
    pat = struct.pack('<I', token)
    lo, hi = va2off(CTX_LO), va2off(CTX_HI)
    hits = []
    i = raw.find(pat, lo, hi)
    while i >= 0:
        addr = CTX_LO + i - lo
        c = ctx_at(addr)
        hits.append({
            'address': hex(addr),
            'token': hex(token),
            'bytes': hexb(raw[i:i + 4]),
            'in_function_body': addr in body_addrs,
            'instruction': c,
        })
        i = raw.find(pat, i + 1, hi)
    return hits

token_census = {}
for t in REAL_TOKENS + FAKE_TOKENS:
    rows = token_hits(t)
    token_census[hex(t)] = {
        'expected': 'real' if t in REAL_TOKENS else 'fake_negative',
        'count': len(rows),
        'in_body_count': sum(1 for r in rows if r['in_function_body']),
        'rows': rows,
    }

# Setup pair roles: 0x7cf762 reads 0x87c584, 0x7cf778 writes 0x87c584.
setup_pair = []
for a in SETUP_ADDRS:
    r = by_addr[a]
    setup_pair.append({
        'address': a,
        'bytes': r['bytes'],
        'mnemonic': r['mnemonic'],
        'op_str': r['op_str'],
        'global': hex(0x87C584),
        'role': 'read threshold' if a == 0x7CF762 else 'write threshold',
    })

# Relocated HeapAlloc IAT call operands across the whole .text section.
iat_refs = pattern_xrefs(HEAPALLOC_PAT)
for r in iat_refs:
    r['op_str'] = 'dword ptr [0x7e1278]'

# Direct call xrefs to 0x7cfb13 and fake-target negative controls.
xref_fn = e8_xrefs(FN_START)
xref_fake_minus1 = e8_xrefs(FN_START - 1)
xref_fake_plus1 = e8_xrefs(FN_START + 1)
xref_cold1 = e8_xrefs(COLD1)
xref_cold2 = e8_xrefs(COLD2)

# Corpus integrity control: hash-only, no 1.39M-row re-decode.
tsv_hash = sha256(TSV) if os.path.exists(TSV) else None

controls = {
    'POS-1 exe_sha256_expected': exe_hash == EXPECT_EXE,
    'POS-2 tsv_sha256_expected': tsv_hash == EXPECT_TSV,
    'POS-3 function_bounding_ret': len(ret_rows) == 1 and fn_last['address'] == 0x7CFE1B and fn_last['bytes'] == 'c3',
    'POS-4 threshold_read_0x7cf762': any(
        x['address'] == 0x7CF762 and x['bytes'] == 'a184c58700' for x in setup_pair),
    'POS-5 threshold_write_0x7cf778': any(
        x['address'] == 0x7CF778 and x['bytes'] == 'a384c58700' for x in setup_pair),
    'POS-6 heapalloc_iat_text_refs_ge_5': len(iat_refs) >= 5,
    'POS-7 0x7cfb13_has_3_call_xrefs': len(xref_fn) == 3,
    'POS-8 0x87c584_seen_by_setup_pair': token_census[hex(0x87C584)]['count'] >= 2,
    'NEG-1 fake_token_0x87c585': token_census[hex(0x87C585)]['count'] == 0,
    'NEG-2 fake_token_0xb78b9d': token_census[hex(0xB78B9D)]['count'] == 0,
    'NEG-3 fake_token_0x7e1279': token_census[hex(0x7E1279)]['count'] == 0,
    'NEG-4 fake_call_target_0x7cfb12': len(xref_fake_minus1) == 0,
    'NEG-5 fake_call_target_0x7cfb14': len(xref_fake_plus1) == 0,
    'NEG-6 global_alloc_not_called_by_fn': 0x7C946E not in call_targets,
    'NEG-7 heapalloc_iat_not_in_fn': token_census[hex(0x7E1278)]['in_body_count'] == 0,
    'NEG-8 helper_0x7cd9f5_not_in_fn': token_census[hex(0x7CD9F5)]['in_body_count'] == 0,
    'NEG-9 helper_0x7cda56_not_in_fn': token_census[hex(0x7CDA56)]['in_body_count'] == 0,
}
all_pass = all(v is True for v in controls.values())

result = {
    'task': 'R317-A',
    'target': EXE,
    'sha256': exe_hash,
    'expected_sha256': EXPECT_EXE,
    'image_base': hex(ib),
    'import_directory': {'virtual_address': idat.VirtualAddress, 'size': idat.Size},
    'idata_note': 'no .idata section; import descriptors and IAT live in .rdata',
    'sections': sections,
    'heapalloc_iat': {
        'address': hex(HEAPALLOC_IAT),
        'symbol': imports.get(HEAPALLOC_IAT),
        'text_refs': iat_refs,
        'text_ref_count': len(iat_refs),
    },
    'function': {
        'start': hex(FN_START),
        'prologue_bytes_32': hexb(raw[va2off(FN_START):va2off(FN_START) + 32]),
        'bounding_ret': fn_last,
        'ret_rows': ret_rows,
        'body_instruction_count': len(body_rows),
        'body_size_bytes': (fn_last['address'] + len(bytes.fromhex(fn_last['bytes']))) - FN_START,
        'instructions': body_rows,
        'call_rows': call_rows,
        'call_targets': [hex(t) for t in call_targets],
    },
    'token_census': token_census,
    'setup_pair': setup_pair,
    'direct_call_xrefs_to_fn': {
        'count': len(xref_fn),
        'first_20': xref_fn[:20],
        'all': xref_fn,
        'fake_minus1_count': len(xref_fake_minus1),
        'fake_plus1_count': len(xref_fake_plus1),
    },
    'cold_helper_xrefs': {
        hex(COLD1): xref_cold1,
        hex(COLD2): xref_cold2,
    },
    'controls': controls,
    'controls_all_pass': all_pass,
    'tsv_sha256': tsv_hash,
    'tsv_expected_sha256': EXPECT_TSV,
}

with open(OUTJ, 'w', encoding='utf8') as fh:
    json.dump(result, fh, indent=2, sort_keys=False)
    fh.write('\n')

print('R317-A EVIDENCE SUMMARY')
print('exe_sha256', exe_hash, 'match', exe_hash == EXPECT_EXE)
print('tsv_sha256', tsv_hash, 'match', tsv_hash == EXPECT_TSV)
print('image_base', hex(ib), 'import_directory', hex(idat.VirtualAddress), hex(idat.Size))
for name in ('.text', '.rdata', '.data', '.rsrc', '.detour'):
    if name in sections:
        s = sections[name]
        print('section', name, 'VA', hex(s['virtual_address']),
              'RawPtr', hex(s['pointer_to_raw_data']),
              'VSize', hex(s['virtual_size']),
              'RawSize', hex(s['size_of_raw_data']))
print(result['idata_note'])
print('heapalloc_iat', hex(HEAPALLOC_IAT), imports.get(HEAPALLOC_IAT))
print('prologue_32', result['function']['prologue_bytes_32'])
print('function_start', hex(FN_START), 'body_insn_count', len(body_rows),
      'body_size_bytes', result['function']['body_size_bytes'])
print('bounding_ret', hex(fn_last['address']), fn_last['bytes'], fn_last['mnemonic'])
for c in call_rows:
    print('call_edge', hex(c['address']), c['bytes'], c['op_str'])
print('call_targets', [hex(t) for t in call_targets])
print('heapalloc_text_refs', len(iat_refs), [hex(r['address']) for r in iat_refs])
for t in REAL_TOKENS + FAKE_TOKENS:
    c = token_census[hex(t)]
    print('token', hex(t), c['expected'], 'count', c['count'], 'in_body', c['in_body_count'],
          'at', [r['address'] for r in c['rows']])
for x in setup_pair:
    print('setup', hex(x['address']), x['bytes'], x['mnemonic'], x['op_str'],
          x['role'], 'vs', x['global'])
xd = result['direct_call_xrefs_to_fn']
print('call_xrefs_to_fn', xd['count'], [hex(r['address']) for r in xd['first_20']])
print('fake_call_targets', xd['fake_minus1_count'], xd['fake_plus1_count'])
print('cold_helper_xrefs', {k: [hex(r['address']) for r in v] for k, v in result['cold_helper_xrefs'].items()})
for k, v in controls.items():
    print('control', k, v)
print('all_controls_pass', all_pass)
print('wrote', OUTJ, 'bytes', os.path.getsize(OUTJ))
if not all_pass:
    sys.exit(2)
