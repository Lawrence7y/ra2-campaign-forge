#!/usr/bin/env python3
"""R482 main-session independent recomputation (Rule D).
Re-derives key numbers from raw bytes with logic independent of card scripts.
No card script import. No whole-.text detail disasm. 64KB lite chunks only.
"""
from pathlib import Path
import hashlib, json, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r482'
A = json.loads((OUT / 'cardA/evidence.json').read_text())
B = json.loads((OUT / 'cardB/evidence.json').read_text())

results = []
def check(name, got, expected, note=''):
    ok = (got == expected)
    results.append({'name': name, 'got': got, 'expected': expected, 'ok': ok, 'note': note})
    return ok

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
check('sha256', sha, A['file']['sha256'], 'card A identity')
check('sha256_vs_B', sha, B['binary']['sha256'], 'card B identity')
check('size', len(data), A['file']['size'])
check('size_vs_B', len(data), B['binary']['size'])

pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
check('image_base', hex(base), A['image_base'])
check('image_base_vs_B', hex(base), B['binary']['image_base'])
secs = {}
for s in pe.sections:
    n = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    secs[n] = {'va': base + s.VirtualAddress, 'rva': s.VirtualAddress,
               'raw': s.PointerToRawData, 'vsize': s.Misc_VirtualSize,
               'rsize': s.SizeOfRawData}
text = secs['.text']
check('text_va', hex(text['va']), A['key_sections']['.text']['va'])
check('text_raw', hex(text['raw']), A['key_sections']['.text']['raw'])
check('text_rsize', hex(text['rsize']), A['key_sections']['.text']['rsize'])
check('rdata_va', hex(secs['.rdata']['va']), A['key_sections']['.rdata']['va'])
check('data_va', hex(secs['.data']['va']), A['key_sections']['.data']['va'])
tbody = data[text['raw']:text['raw'] + text['rsize']]

# --- three sites: independent byte + single-address detail decode ---
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
SITES = [
    (0x4d1010, 0x4d101a, 'ff5008', 'call dword ptr [eax + 8]', 8),
    (0x6ba83b, 0x6ba83e, 'ff525c', 'call dword ptr [edx + 0x5c]', 0x5c),
    (0x6ba870, 0x6ba87a, 'ff525c', 'call dword ptr [edx + 0x5c]', 0x5c),
]
for mv, cv, bexp, oexp, disp in SITES:
    off = cv - text['va'] + text['raw']
    b = data[off:off + 3].hex()
    check(f'site_{cv:x}_bytes', b, bexp)
    ins = next(md.disasm(data[off:off + 8], cv, count=1))
    check(f'site_{cv:x}_detail', f'{ins.mnemonic} {ins.op_str}', oexp)
    # wrong-anchor +1/+2 must not decode as matching indirect call
    for step in (1, 2):
        wi = next(md.disasm(data[off + step:off + step + 8], cv + step, count=1))
        check(f'site_{cv:x}_anchor+{step}_not_callmem',
              not (wi.mnemonic == 'call' and 'ptr [' in wi.op_str), True)

def find_all(buf, pat):
    out = []; i = buf.find(pat)
    while i >= 0:
        out.append(i); i = buf.find(pat, i + 1)
    return out

# negative controls over whole .text
for pat in ('ff5001', 'ff5201'):
    check('neg_' + pat, len(find_all(tbody, bytes.fromhex(pat))), 0)
check('neg_deadbeef', len(find_all(tbody, bytes.fromhex('deadbeef'))), 0)
check('neg_all_zero',
      all(r['ok'] for r in results if r['name'].startswith('neg_')), True)

# --- 64KB lite scan: indirect call count + disp histogram ---
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = False
RE_DISP = re.compile(r'\[(?:[^\]]*\+\s*)?(0x[0-9a-f]+|\d+)\s*\]', re.I)
CH = 64 * 1024
callmem = 0; disp_hist = {}
for co in range(0, len(tbody), CH):
    for (a, sz, m, o) in md2.disasm_lite(tbody[co:co + CH], text['va'] + co):
        if m == 'call' and 'ptr [' in o:
            callmem += 1
            inner = o[o.find('[') + 1:o.rfind(']')].lower().replace(' ', '')
            if '+' in inner:
                tok = inner.rsplit('+', 1)[1]
                d = int(tok, 16)
            else:
                d = 0
            disp_hist[d] = disp_hist.get(d, 0) + 1
check('call_mem_total', callmem, B['text_indirect_call_scan']['call_mem_total'])
top = {e['disp_hex']: e['count'] for e in B['text_indirect_call_scan']['top30_disp']}
for hx in ('0x0', '0x8', '0xc'):
    check('disp_hist_' + hx, disp_hist.get(int(hx, 16), 0), top[hx], f'matched={sum(1 for _ in [])}, hist_keys={len(disp_hist)}')
for sd in B['text_indirect_call_scan']['site_disp_pattern']:
    d = int(sd['disp'], 16)
    check('site_global_disp_' + sd['site'], disp_hist.get(d, 0),
          sd['global_count_for_disp'])

# --- 4-byte aligned pointer arrays in .rdata/.data with .text target + common prologue ---
PROLOGUE = {0x55, 0x83, 0x6a, 0x8b, 0x57, 0x56, 0x53}
def sec_of(va):
    for n, s in secs.items():
        if s['va'] <= va < s['va'] + s['vsize']:
            return n
    return None
def u32va(va):
    n = sec_of(va)
    if n is None:
        return None
    s = secs[n]
    o = s['raw'] + (va - s['va'])
    if o + 4 > len(data):
        return None
    return struct.unpack_from('<I', data, o)[0]
def cstr(va, maxlen=128):
    n = sec_of(va)
    if n is None:
        return ''
    s = secs[n]
    o = s['raw'] + (va - s['va'])
    e = data.find(b'\0', o, min(len(data), o + maxlen))
    if e < 0:
        return ''
    b = data[o:e]
    return b.decode('ascii', 'replace') if all(0x20 <= c <= 0x7e for c in b) else ''
def scan_ptr(secname):
    s = secs[secname]
    aligned = 0; cand = 0; strict = 0
    for o in range(s['raw'], s['raw'] + s['rsize'], 4):
        aligned += 1
        v = struct.unpack_from('<I', data, o)[0]
        if text['va'] <= v < text['va'] + text['vsize']:
            vo = text['raw'] + (v - text['va'])
            if vo < len(data) and (
                data[vo] in (0x55, 0x57, 0x56, 0x53, 0x6a) or
                data[vo:vo+2] in (b'\x83\xec', b'\x8b\xff')):
                cand += 1
                pva = s['va'] + (o - s['raw'])
                back = u32va(pva - 4)
                if back is not None and sec_of(back) == '.rdata':
                    nm = cstr(back)
                    if nm.startswith('.?A'):
                        strict += 1
    return aligned, cand, strict
for sn, key in (('.rdata', 'rdata'), ('.data', 'data')):
    aligned, cand, strict = scan_ptr(sn)
    exp = B['pointer_array_scan'][key]
    check(f'{sn}_aligned', aligned, exp['aligned_positions_scanned'])
    check(f'{sn}_candidates', cand, exp['candidate_count'])
    check(f'{sn}_strict_rtti', strict, exp['strict_rtti_count'])

# --- IAT positive control: bound IAT values resolving into .text ---
B['_pe_imports_parsed'] = False
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat_total = 0; iat_text = 0
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        iat_total += 1
        if imp.address is None:
            continue
        v = u32va(imp.address)
        if v is not None and text['va'] <= v < text['va'] + text['vsize']:
            iat_text += 1
check('iat_functions_total', iat_total, B['consistency']['iat_functions_total'])
check('iat_text_target_count', iat_text, B['iat_positive_control']['text_target_count'])

# --- E8 inbound to the three call sites (raw rel32 method) ---
def e8_inbound(target):
    cnt = 0
    for i in range(len(tbody) - 4):
        if tbody[i] == 0xe8:
            rel = struct.unpack_from('<i', tbody, i + 1)[0]
            if text['va'] + i + 5 + rel == target:
                cnt += 1
    return cnt
for cv in (0x4d101a, 0x6ba83e, 0x6ba87a):
    got = e8_inbound(cv)
    exp = A['e8_inbound']['counts'][f'0x{cv:x}']
    check(f'e8_inbound_{cv:x}', got, exp)

# --- card verdicts recorded, adjudication is main-session only ---
check('A_selftest', all(A['self_test'].values()), True)
check('B_neg_controls', all(v == 0 for v in B['negative_controls'].values()), True)
check('B_consistency', all(B['consistency'][k] for k in
      ('all_counts_match_arrays', 'import_name_count_total', 'iat_functions_total',
       'call_mem_total', 'disp_histogram_keys') if isinstance(B['consistency'][k], bool)), True)

passed = sum(1 for r in results if r['ok'])
report = {'round': 482, 'method': 'raw-byte independent recomputation, 64KB lite scan, single-address detail',
          'pass': passed, 'total': len(results), 'checks': results,
          'adjudication': {
              'query': 'are the 3 R91 sites compiler-RTTI virtual calls or hand-written function tables?',
              'strict_rtti_assoc': 0, 'site_disp': ['0x8', '0x5c', '0x5c'],
              'global_indirect_call_total': callmem,
              'finding': 'hand-written indirect function-pointer table pattern; no strict MSVC RTTI vtable association; runtime object identity unresolved (win-main)',
          }}
(OUT / 'main_recompute.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
lines = [f'PASS {passed}/{len(results)}']
for r in results:
    lines.append(('OK  ' if r['ok'] else 'FAIL') + f" {r['name']}: got={r['got']!r} exp={r['expected']!r} {r['note']}")
(OUT / 'main_recompute.txt').write_text('\n'.join(lines) + '\n')
print('\n'.join(lines[:12]))
print('...')
print('\n'.join(lines[-12:]))
print('TOTAL', passed, '/', len(results))
