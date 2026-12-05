#!/usr/bin/env python3
"""R323 lead rule-D independent recomputation, one TSV pass plus bounded reads."""
import hashlib, json, re, struct
from pathlib import Path
import pefile

BASE = Path('/home/t628/projects/ra2-campaign-forge')
PEP = BASE / 'ra2bench/gamemd.exe'
TSP = BASE / '_r281_lead/insn.tsv'
SJP = BASE / 'out/reverse/symbols.json'
OUT = BASE / '_r323/lead/ruleD_final.json'
EXPECT_SHA = {
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'symbols': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()

sha_out = {k: sha(p) for k, p in (('pe', PEP), ('tsv', TSP), ('symbols', SJP))}
tok_targets = [0x7D4B92, 0x7D5A2E, 0x7D4B93, 0x7D5A2F, 0x7ED94C, 0x7ED92C, 0x7ED94D,
               0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4, 0x87CB99, 0x87CB9D, 0x87CBA1, 0x87CBA5]
edge_targets = [0x7D4B92, 0x7D5A2E, 0x595CE0, 0x595CE1, 0x5AD9F0]
exact_addresses = ['7d482c', '7d48bd', '7d4975', '7d4a7b', '7d58f0', '7d5903',
                   '7d4b92', '7d5a2e', '595cf4', '595d04', '595d5f', '595d78',
                   '595dc2', '595ddb', '596274']
tokens = {f'0x{v:x}': [] for v in tok_targets}
edges = {f'0x{v:x}': [] for v in edge_targets}
rows_by_addr = {}
address_order = []
row_count = 0
with open(TSP, 'r', encoding='utf-8', errors='replace') as stream:
    for line in stream:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        addr, raw, mnemonic, operands = parts[0], parts[1], parts[2], '\t'.join(parts[3:])
        row_count += 1
        row = {'addr': addr, 'bytes': raw, 'mnemonic': mnemonic, 'operands': operands}
        if addr in exact_addresses:
            rows_by_addr[addr] = row
        address_order.append(addr)
        low_ops = operands.lower()
        for value in tok_targets:
            if f'0x{value:x}' in low_ops:
                tokens[f'0x{value:x}'].append(row)
        if mnemonic in ('call', 'jmp') and re.fullmatch(r'(?:e8|e9)[0-9a-f]{8}', raw.lower()):
            data = bytes.fromhex(raw)
            rel = int.from_bytes(data[1:5], 'little', signed=True)
            target = (int(addr, 16) + len(data) + rel) & 0xFFFFFFFF
            key = f'0x{target:x}'
            if key in edges:
                edges[key].append({'src': addr, 'kind': raw[:2], 'row': row})

def strict_body(start_addr, cap=256):
    try:
        start = address_order.index(start_addr)
    except ValueError:
        return []
    out = []
    for addr in address_order[start:]:
        out.append(rows_by_addr.get(addr, {'addr': addr}))
        if addr in rows_by_addr and rows_by_addr[addr]['mnemonic'] == 'ret':
            break
        if len(out) >= cap:
            break
    return out

# Keep all rows for the exact ranges, not only sampled addresses.
all_rows = []
with open(TSP, 'r', encoding='utf-8', errors='replace') as stream:
    for line in stream:
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 4:
            all_rows.append({'addr': parts[0], 'bytes': parts[1], 'mnemonic': parts[2], 'operands': '\t'.join(parts[3:])})

def body_at(addr, cap=256):
    idx = next(i for i, r in enumerate(all_rows) if r['addr'] == addr)
    out = []
    for row in all_rows[idx:]:
        out.append(row)
        if row['mnemonic'] == 'ret' or len(out) >= cap:
            break
    return out

body_4b92 = body_at('7d4b92')
body_5a2e = body_at('7d5a2e')
body_482c = body_at('7d482c')
body_4975 = body_at('7d4975')
body_58f0 = body_at('7d58f0')
body_595ce0 = body_at('595ce0', 512)

def caller_slice(start, call_addr):
    idx = next(i for i, r in enumerate(all_rows) if r['addr'] == start)
    out = []
    for row in all_rows[idx:]:
        out.append(row)
        if row['addr'] == call_addr:
            break
        if row['mnemonic'] == 'ret' or len(out) >= 256:
            break
    return out

slice_48bd = caller_slice('7d482c', '7d48bd')
slice_4a7b = caller_slice('7d4975', '7d4a7b')
slice_5903 = caller_slice('7d58f0', '7d5903')

pe = pefile.PE(str(PEP), fast_load=True)
pe_data = pe.__data__
base = pe.OPTIONAL_HEADER.ImageBase

def read_va(va, size):
    rva = va - base
    for section in pe.sections:
        if section.VirtualAddress <= rva < section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData):
            offset = section.PointerToRawData + (rva - section.VirtualAddress)
            return pe_data[offset:offset + size]
    return None

pe_dwords = {f'0x{v:x}': struct.unpack('<I', read_va(v, 4))[0] for v in (0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4)}
anchors = {f'0x{v:x}': read_va(v, 32).hex() for v in (0x7d4b92, 0x7d5a2e, 0x7d48bd, 0x7d4a7b, 0x7d5903,
                                                      0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4, 0x595ce0,
                                                      0x595d04, 0x595d78, 0x595ddb, 0x82bb0c, 0x829abc, 0x82bb24)}
sym = json.load(open(SJP, 'r', encoding='utf-8'))
vtable_slots = {f'0x{v:x}': [hex(x) for x in struct.unpack('<8I', read_va(v, 32))] for v in (0x7ED94C, 0x7ED92C)}
vfuncs = {}
for name, info in sym['classes'].items():
    va = info.get('vtable_va')
    if va in ('007ED94C', '007ED92C'):
        vfuncs[va] = {'name': name, 'vfuncs': info.get('vfuncs')}

def ops_containing(rows, *needles):
    return [r for r in rows if any(n in r['operands'].lower() for n in needles)]

checks = []
def check(name, condition):
    checks.append({'name': name, 'pass': bool(condition)})

check('sha_pe', sha_out['pe'] == EXPECT_SHA['pe'])
check('sha_tsv', sha_out['tsv'] == EXPECT_SHA['tsv'])
check('sha_symbols', sha_out['symbols'] == EXPECT_SHA['symbols'])
check('rows', row_count == 1392706)
check('edge_4b92_sources', {r['src'] for r in edges['0x7d4b92']} == {'7d48bd', '7d4a7b'})
check('edge_5a2e_source', {r['src'] for r in edges['0x7d5a2e']} == {'7d5903'})
check('fake_helper_zero', not tokens['0x7d4b93'] and not tokens['0x7d5a2f'] and tokens['0x7d4b93'] == [] and tokens['0x7d5a2f'] == [])
check('global_token_counts', [len(tokens[f'0x{v:x}']) for v in (0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4)] == [4, 4, 2, 3])
check('fake_globals_zero', all(not tokens[f'0x{v:x}'] for v in (0x87CB99, 0x87CB9D, 0x87CBA1, 0x87CBA5)))
check('body_482c_ret', body_482c[-1]['mnemonic'] == 'ret')
check('body_4975_ret', body_4975[-1]['mnemonic'] == 'ret')
check('body_58f0_ret', body_58f0[-1]['mnemonic'] == 'ret')
check('call_48bd', rows_by_addr['7d48bd']['operands'] == '0x7d4b92')
check('call_4a7b', rows_by_addr['7d4a7b']['operands'] == '0x7d4b92')
check('call_5903', rows_by_addr['7d5903']['operands'] == '0x7d5a2e')
check('slice_4a7b_no_base_count', not ops_containing(slice_4a7b, '0x87cba0', '0x87cba4'))
check('body_4a7b_no_record_field4', not ops_containing(body_4975, '[eax + 4]', '[edx + 4]'))
check('cardA_H2', not (all(ops_containing(s, '0x87cba0', '0x87cba4') for s in (slice_48bd, slice_4a7b, slice_5903))))
check('vptr_7ed94c_one', [r['addr'] for r in tokens['0x7ed94c']] == ['595cf4'])
check('vptr_7ed92c_four', len(tokens['0x7ed92c']) == 4)
check('fake_vptr_zero', not tokens['0x7ed94d'])
check('edge_595ce0_sole', [r['src'] for r in edges['0x595ce0']] == ['596274'])
check('fake_595ce1_zero', not edges['0x595ce1'])
check('call_595d5f', rows_by_addr['595d5f']['operands'] == 'dword ptr [eax + 8]' and rows_by_addr['595d5f']['mnemonic'] == 'call')
check('call_595dc2', rows_by_addr['595dc2']['operands'] == 'dword ptr [edx + 8]' and rows_by_addr['595dc2']['mnemonic'] == 'call')
check('vfunc_slot8', vfuncs['007ED94C']['vfuncs'][1] == '005ACA60' and vfuncs['007ED92C']['vfuncs'][1] == '005ACA60' and vtable_slots['0x7ed94c'][1] == '0x5aca60' and vtable_slots['0x7ed92c'][1] == '0x5aca60')
push_sites = [r for r in body_595ce0 if r['bytes'] == '6840010000' and r['mnemonic'] == 'push']
check('three_push_140', [r['addr'] for r in push_sites] == ['595d04', '595d78', '595ddb'])
check('findfirst_arg', any(r['addr'] == '595d1c' and r['operands'] == '0x82bb0c' for r in body_595ce0))
check('findfirst_iat', any(r['addr'] == '595d21' and '0x7e1208' in r['operands'] for r in body_595ce0))
check('findnext_iat', any(r['addr'] == '595d82' and '0x7e120c' in r['operands'] for r in body_595ce0))
check('vector_store', any(r['addr'] == '595d75' and 'dword ptr [ecx + eax*4]' in r['operands'] for r in body_595ce0))
check('vector_store_minus4', any(r['addr'] == '595f26' and 'dword ptr [ecx + eax*4 - 4]' in r['operands'] for r in body_595ce0))
check('record_field_reads', any(r['addr'] == '595e3b' and '[ecx + 0x10]' in r['operands'] for r in body_595ce0) and any(r['addr'] == '595e5f' and '[ecx + 0xc]' in r['operands'] for r in body_595ce0))
check('pe_dwords', [pe_dwords[f'0x{v:x}'] for v in (0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4)] == [3, 7, 120, 10])
check('pe_anchors_32', all(len(bytes.fromhex(v)) == 32 for v in anchors.values()))
check('strings', 'rmcache\\*.mmp'.encode() in bytes.fromhex(anchors['0x82bb0c']) and b'RandMap.img' in bytes.fromhex(anchors['0x829abc']) and b'RandomMap' in bytes.fromhex(anchors['0x82bb24']))

out = {
    'sha': sha_out, 'rows': row_count, 'pe_dwords': pe_dwords, 'anchors': anchors,
    'tokens': {k: [r['addr'] for r in v] for k, v in tokens.items()},
    'edges': {k: [r['src'] for r in v] for k, v in edges.items()},
    'bodies': {'7d4b92': len(body_4b92), '7d5a2e': len(body_5a2e), '7d482c': len(body_482c),
               '7d4975': len(body_4975), '7d58f0': len(body_58f0), '595ce0': len(body_595ce0)},
    'slices': {'7d48bd': len(slice_48bd), '7d4a7b': len(slice_4a7b), '7d5903': len(slice_5903)},
    'symbols': vfuncs, 'vtable_slots': vtable_slots, 'push_sites': [r['addr'] for r in push_sites],
    'checks': checks, 'pass': sum(1 for c in checks if c['pass']), 'fail': sum(1 for c in checks if not c['pass']),
}
with open(OUT, 'w', encoding='utf-8') as stream:
    json.dump(out, stream, ensure_ascii=False, indent=2)
print('OUT', OUT, 'PASS', out['pass'], 'FAIL', out['fail'], 'rows', row_count)
for c in checks:
    if not c['pass']:
        print('FAIL', c['name'])
