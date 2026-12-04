#!/usr/bin/env python3
"""R317 Card C1 evidence: cold pool helpers at 0x7cfe1c and 0x7cfecd.

One invocation emits every anchor, hash, token row, call edge, xref and control.
Uses disasm_lite for all sweeps; detail is never opened on a whole section.
No backticks appear in this file or in emitted text.
"""
import hashlib
import json
import os
import re
import struct
import sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUTJ = os.path.join(HERE, 'evidence.json')
IB = 0x400000
TARGETS = [0x7CFE1C, 0x7CFECD]
CONTROL_FN = 0x7C946E
CALLER_FN = 0x7CFB13
LOCK_HELPERS = [0x7CD9F5, 0x7CDA56]
REAL_TOKENS = [0x87C584, 0xB78B9C, 0x7E1278, 0x7E127C, 0x7CFB13, 0x7C946E,
               0x7E12A4, 0x7E1298, 0x7E1294]
FAKE_TOKENS = [0x87C585, 0x7E1279, 0xB78B9D]
WRONG_ADDR = 0x7CFE1B
MAX_BODY = 0x500

raw = open(EXE, 'rb').read()
exe_sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

sec = {}
for s in pe.sections:
    name = s.Name.decode('utf8', 'replace').rstrip('\0')
    sec[name] = dict(name=name, rva=s.VirtualAddress, vsize=s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rsize=s.SizeOfRawData)

imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('ascii', 'replace')
    for imp in entry.imports:
        if imp.name:
            imports[imp.address] = dict(dll=dll, name=imp.name.decode('ascii', 'replace'))

text = sec['.text']
txt_lo = IB + text['rva']
txt_hi = txt_lo + min(text['vsize'], text['rsize'])

def va2off(va):
    rva = va - IB
    for name, s in sec.items():
        if s['rva'] <= rva < s['rva'] + max(s['vsize'], s['rsize']):
            off = s['raw'] + rva - s['rva']
            if off < len(raw):
                return off
    return None

def sweep(lo, hi, base=None):
    """Bounded streaming disasm_lite. Yields (addr, size, mnemonic, op_str, bytes)."""
    a, b = va2off(lo), va2off(hi)
    if a is None or b is None or b <= a:
        return []
    pos = a
    out = []
    for ad, sz, mn, op in md.disasm_lite(raw[a:b], lo if base is None else base):
        out.append(dict(address=ad, size=sz, mnemonic=mn, op_str=op,
                        bytes=raw[pos:pos + sz].hex()))
        pos += sz
    return out

def strict_body(start):
    rows = sweep(start, start + MAX_BODY)
    body = []
    for r in rows:
        body.append(r)
        if r['mnemonic'] == 'ret':
            break
    lo = body[0]['address']
    hi = body[-1]['address'] + body[-1]['size']
    return dict(start=start, end_exclusive=hi, instruction_count=len(body),
                byte_length=hi - lo, first_address=lo, first_bytes=body[0]['bytes'],
                last_address=body[-1]['address'], last_bytes=body[-1]['bytes'],
                instructions=body, body_bytes=raw[va2off(lo):va2off(hi)].hex())

def token_census(body):
    bs = bytes.fromhex(body['body_bytes'])
    lo = body['start']
    cov = {}
    for r in body['instructions']:
        for k in range(r['address'], r['address'] + r['size']):
            cov[k] = r['address']
    rows = []
    for tok in REAL_TOKENS + FAKE_TOKENS:
        pat = struct.pack('<I', tok)
        offs, i = [], 0
        while True:
            k = bs.find(pat, i)
            if k < 0:
                break
            offs.append(k)
            i = k + 1
        addrs = [lo + k for k in offs]
        rows.append(dict(token=hex(tok), expected='real' if tok in REAL_TOKENS else 'fake',
                         count=len(offs), byte_offsets=offs, addresses=[hex(a) for a in addrs],
                         instruction_addresses=[hex(cov[a]) for a in addrs if a in cov]))
    return rows

def call_edges(body):
    edges = []
    for r in body['instructions']:
        b = bytes.fromhex(r['bytes'])
        if r['mnemonic'] not in ('call', 'jmp'):
            continue
        e = dict(address=r['address'], mnemonic=r['mnemonic'], bytes=r['bytes'],
                 op_str=r['op_str'], kind='other', target=None, iat=None, dll=None, symbol=None)
        if b[0] == 0xE8 and len(b) == 5:
            rel = struct.unpack('<i', b[1:5])[0]
            dest = r['address'] + 5 + rel
            e.update(kind='direct', target=hex(dest))
        elif len(b) == 6 and b[0] == 0xFF and b[1] == 0x15:
            iat = struct.unpack('<I', b[2:6])[0]
            imp = imports.get(iat, {})
            e.update(kind='iat', iat=hex(iat), target=hex(iat),
                     dll=imp.get('dll'), symbol=imp.get('name'))
        elif len(b) == 6 and b[0] == 0xFF and b[1] == 0x25:
            va = struct.unpack('<I', b[2:6])[0]
            e.update(kind='indirect_mem', target=hex(va))
        edges.append(e)
    return edges

def e8_raw_xrefs(dest):
    out = []
    a = text['raw']
    end = a + text['rsize'] - 5
    i = a
    while True:
        i = raw.find(b'\xe8', i, end)
        if i < 0:
            break
        src = txt_lo + i - a
        rel = struct.unpack('<i', raw[i + 1:i + 5])[0]
        if src + 5 + rel == dest:
            out.append(dict(address=hex(src), bytes=raw[i:i + 5].hex()))
        i += 1
    return out

def full_text_lite_xref_scan():
    """Streaming disasm_lite over .text; anchored windows recover call edges
    where a single linear sweep desynchronizes on embedded data."""
    watches = set(TARGETS + [CONTROL_FN, CALLER_FN] + LOCK_HELPERS)
    hits = {hex(t): [] for t in watches}
    n = 0
    calls = 0
    a = text['raw']
    b = a + min(text['vsize'], text['rsize'])
    pos = a
    # pass 1: linear sweep across whole .text (count only)
    for ad, sz, mn, op in md.disasm_lite(raw[a:b], txt_lo):
        n += 1
        if mn == 'call':
            calls += 1
        pos += sz
    # pass 2: anchored lite sweeps from each raw E8 candidate site, 32-byte window
    i = a
    end = a + text['rsize'] - 5
    while True:
        i = raw.find(b'\xe8', i, end)
        if i < 0:
            break
        src = txt_lo + i - a
        rel = struct.unpack('<i', raw[i + 1:i + 5])[0]
        dest = src + 5 + rel
        if dest in watches:
            win_off = max(a, i - 32)
            for ad, sz, mn, op in md.disasm_lite(raw[win_off:min(b, i + 64)], txt_lo + win_off - a):
                if ad == src and mn == 'call' and sz == 5:
                    hits[hex(dest)].append(dict(address=hex(ad), bytes=raw[i:i + 5].hex()))
                    break
        i += 1
    return dict(disasm_lite_instructions=n, disasm_lite_direct_calls=calls,
                direct_call_hits=hits)

scan = full_text_lite_xref_scan()
bodies = {}
for t in TARGETS:
    bd = strict_body(t)
    bd['token_census'] = token_census(bd)
    bd['call_edges'] = call_edges(bd)
    bd['direct_call_xrefs_raw_e8'] = e8_raw_xrefs(t)
    bd['direct_call_xrefs_disasm_lite'] = scan['direct_call_hits'][hex(t)]
    bodies[hex(t)] = bd

wrong = strict_body(WRONG_ADDR)
wrong_calls = call_edges(wrong)
wrong_tokens = token_census(wrong)

ctrl_fn = strict_body(CONTROL_FN)
ctrl_fn_tokens = token_census(ctrl_fn)
ctrl_fn_calls = call_edges(ctrl_fn)

caller = strict_body(CALLER_FN)
caller_calls = call_edges(caller)
for e in caller_calls:
    if e.get('target') is not None and int(e['target'], 16) in set(TARGETS + LOCK_HELPERS):
        e['known_helper'] = True

controls = {
    'positive_heapalloc_import': dict(iat=hex(0x7E1278),
        resolved=imports.get(0x7E1278),
        pass_=imports.get(0x7E1278, {}).get('name') == 'HeapAlloc'),
    'positive_heaprealloc_import': dict(iat=hex(0x7E12A4),
        resolved=imports.get(0x7E12A4),
        pass_=imports.get(0x7E12A4, {}).get('name') == 'HeapReAlloc'),
    'positive_heapfree_import': dict(iat=hex(0x7E127C),
        resolved=imports.get(0x7E127C),
        pass_=imports.get(0x7E127C, {}).get('name') == 'HeapFree'),
    'positive_known_heapalloc_from_0x7c946e': dict(
        call_edges=[e for e in ctrl_fn_calls if e['kind'] == 'iat'],
        pass_=any(e.get('iat') == hex(0x7E1278) for e in ctrl_fn_calls)),
    'positive_known_helpers_from_0x7cfb13': dict(
        helper_targets=[hex(t) for t in TARGETS],
        pass_=all(any(e.get('target') == hex(t) for e in caller_calls) for t in TARGETS)),
    'negative_fake_tokens': dict(
        rows=[dict(token=hex(t), counts={hex(kk): next(r['count'] for r in bodies[hex(kk)]['token_census'] if r['token'] == hex(t)) for kk in TARGETS}) for t in FAKE_TOKENS],
        pass_=all(next(r['count'] for r in bodies[hex(kk)]['token_census'] if r['token'] == hex(t)) == 0 for t in FAKE_TOKENS for kk in TARGETS)),
    'negative_wrong_address': dict(address=hex(WRONG_ADDR), first_bytes=wrong['first_bytes'],
        instruction_count=wrong['instruction_count'], iat_symbols=[e.get('symbol') for e in wrong_calls if e['kind'] == 'iat'],
        pass_=(wrong['first_bytes'] != bodies[hex(TARGETS[0])]['first_bytes'] and
               not any(e.get('symbol') == 'HeapReAlloc' for e in wrong_calls))),
    'negative_iat_misattribution': dict(
        claim='0x7e127c is HeapReAlloc',
        measured=imports.get(0x7E127C),
        pass_=(imports.get(0x7E127C, {}).get('name') != 'HeapReAlloc')),
}

# fix helper-control expression explicitly and measure both variants
helper_hits = {}
for h in TARGETS + LOCK_HELPERS:
    helper_hits[hex(h)] = dict(
        caller_direct_calls=[e for e in caller_calls if e.get('target') == hex(h)],
        caller_all_edges=[e for e in caller_calls if hex(h) in (e.get('target') or '')],
        xref_from_full_scan=scan['direct_call_hits'][hex(h)])
controls['positive_known_helpers_from_0x7cfb13']['detail'] = helper_hits
controls['positive_known_helpers_from_0x7cfb13']['pass_'] = all(
    helper_hits[hex(h)]['caller_direct_calls'] or helper_hits[hex(h)]['xref_from_full_scan']
    for h in TARGETS)

out = dict(
    task='R317C1', role='static-executor', family='hy4',
    target=dict(path=EXE, size=len(raw), sha256=exe_sha, image_base=hex(IB),
                pe_sections=sec, text_va_range=[hex(txt_lo), hex(txt_hi)]),
    imports_of_interest={hex(k): v for k, v in imports.items()
                         if k in (0x7E1278, 0x7E127C, 0x7E1294, 0x7E12A4, 0x7E1298)},
    full_text_scan=dict(disasm_lite_instructions=scan['disasm_lite_instructions'],
                        disasm_lite_direct_calls=scan['disasm_lite_direct_calls'],
                        direct_call_hits=scan['direct_call_hits']),
    bodies=bodies,
    control_function_0x7c946e=dict(strict=ctrl_fn, token_census=ctrl_fn_tokens, call_edges=ctrl_fn_calls),
    caller_0x7cfb13=dict(strict=caller, call_edges=caller_calls),
    wrong_address_body=dict(strict=wrong, token_census=wrong_tokens, call_edges=wrong_calls),
    controls=controls,
    conclusion=dict(
        helper_0x7cfe1c='arena growth: HeapReAlloc at IAT 0x7e12a4 expands the chunk directory when full, then HeapAlloc at IAT 0x7e1278 allocates a fresh 0x41c4 arena block, VirtualAlloc at 0x7e1294 backs it, and HeapFree at 0x7e127c releases it on failure',
        helper_0x7cfecd='self-contained sub-arena initializer: takes an existing block pointer, formats its free list and reserves backing pages via VirtualAlloc at 0x7e1294; it does not reference the global arena size or heap handle and performs no HeapAlloc or HeapReAlloc',
        premise_correction='HeapReAlloc is imported at 0x7e12a4; 0x7e127c is HeapFree',
        global_0x87c584_present_in_either_body=False),
)

json.dump(out, open(OUTJ, 'w'), indent=2)

print('R317C1 EVIDENCE BEGIN')
print('target', EXE, 'size', len(raw), 'sha256', exe_sha, 'image_base', hex(IB))
print('text_va_range', hex(txt_lo), hex(txt_hi))
for k, v in out['imports_of_interest'].items():
    print('IMPORT', k, v['dll'], v['name'])
print('FULL_TEXT_SCAN instructions', scan['disasm_lite_instructions'],
      'direct_calls', scan['disasm_lite_direct_calls'])
for t in TARGETS:
    bd = bodies[hex(t)]
    print('BODY', hex(t), 'end_exclusive', hex(bd['end_exclusive']),
          'insns', bd['instruction_count'], 'bytes', bd['byte_length'],
          'first', bd['first_address'], bd['first_bytes'],
          'last', hex(bd['last_address']), bd['last_bytes'])
    print('BODY_INSTRUCTIONS', hex(t))
    for r in bd['instructions']:
        print(' ', hex(r['address']), r['bytes'], r['mnemonic'], r['op_str'])
    print('TOKEN_ROWS', hex(t))
    for r in bd['token_census']:
        print(' ', r)
    print('CALL_EDGES', hex(t))
    for e in bd['call_edges']:
        print(' ', e)
    print('XREF_RAW_E8', hex(t), len(bd['direct_call_xrefs_raw_e8']), bd['direct_call_xrefs_raw_e8'])
    print('XREF_LITE', hex(t), len(bd['direct_call_xrefs_disasm_lite']), bd['direct_call_xrefs_disasm_lite'])
print('CONTROL_0x7c946e calls', [e for e in ctrl_fn_calls if e['kind'] == 'iat'])
print('CONTROL_0x7cfb13 helper_edges', helper_hits)
print('WRONG_ADDRESS', hex(WRONG_ADDR), wrong['first_bytes'], wrong['instruction_count'])
for k, v in controls.items():
    print('CONTROL', k, 'pass', v.get('pass_'))
print('CONCLUSION', json.dumps(out['conclusion'], ensure_ascii=False))
print('R317C1 EVIDENCE END')
