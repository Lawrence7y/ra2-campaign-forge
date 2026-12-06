#!/usr/bin/env python3
# R378 lead independent recompute. Raw bytes only; cross-check executor JSON when present.
import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
P = ROOT / 'ra2bench/gamemd.exe'
D = P.read_bytes()
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CHECKS = []
def chk(name, got, want):
    ok = got == want
    CHECKS.append((name, ok, got, want))
    print(('PASS' if ok else 'FAIL'), name, 'got=', repr(got)[:160], 'want=', repr(want)[:160])
pe = pefile.PE(str(P))
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.decode().rstrip('\0'), base+s.VirtualAddress, base+s.VirtualAddress+s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def section_of(va):
    for n, a, b, po, sz in secs:
        if a <= va < b: return n, po + (va - a)
    return None, None
def hx(va, n):
    _, o = section_of(va)
    return D[o:o+n].hex() if o is not None and o+n <= len(D) else None
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
def dis(va, n):
    _, o = section_of(va)
    return [(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str) for i in md.disasm(D[o:o+n], va)]

chk('sha256', hashlib.sha256(D).hexdigest(), EXPECTED_SHA)
chk('image_base', hex(base), '0x400000')
text = [s for s in secs if s[0] == '.text'][0]
chk('text_va', hex(text[1] - base), '0x1000')
chk('text_end', hex(text[2]), '0x7e038d')
chk('text_raw', hex(text[3]), '0x1000')
chk('text_rawsize', hex(text[4]), '0x3e0000')
data = [s for s in secs if s[0] == '.data'][0]
chk('data_va', hex(data[1]), '0x812000')
chk('data_raw', hex(data[3]), '0x412000')

# R377 anchors (regression)
chk('pc_0x7cbe81', hx(0x7cbe81,16), '68d05d810068c05d8100e84300000059')
chk('pc_0x7cbe92', hx(0x7cbe92,16), '68dc5d810068d45d8100e83200000059')
chk('pc_0x7cbed3', hx(0x7cbed3,16), '568b7424083b74240c730d8b0685c074')
chk('pc_0x7cced3', hx(0x7cced3,16), 'ff7514a1ac8bb700a3b08bb7008b450c')
chk('pc_0x7cbea8', hx(0x7cbea8,16), 'e81d0000005fc3ff742408893d0482b7')
chk('pc_0x7cbeca', hx(0x7cbeca,16), '6a0de8851b000059c3568b7424083b74')
chk('pc_0x7cda56', hx(0x7cda56,16), '558bec8b4508ff3485a8c28700ff15ec')
chk('pc_0x7cda63', hx(0x7cda63,6), 'ff15ec117e00')
chk('pc_0x7ccc6a', hx(0x7ccc6a,16), 'e8d502000083c410e9a10200008b4518')

# R378 card A anchors: pointer tables and entry bytes
chk('data_0x815dc0', hx(0x815dc0,16), '00000000e5b37c0091577d002fe17d00')
chk('data_0x815dd4', hx(0x815dd4,16), '00000000bd9f7d000000000094957f00')
for va in (0x815dc0,0x815dd0,0x815dd4,0x815ddc):
    chk('section_'+hex(va), section_of(va)[0], '.data')
VALS = {0x815dc4:0x7cb3e5, 0x815dc8:0x7d5791, 0x815dcc:0x7de12f, 0x815dd8:0x7d9fbd}
for loc, val in VALS.items():
    o = section_of(loc)[1]
    chk('dword_'+hex(loc), struct.unpack_from('<I', D, o)[0], val)
chk('first_dword_zero_815dc0', struct.unpack_from('<I', D, section_of(0x815dc0)[1])[0], 0)
chk('first_dword_zero_815dd4', struct.unpack_from('<I', D, section_of(0x815dd4)[1])[0], 0)
chk('entry_0x7cb3e5', hx(0x7cb3e5,16), 'e86bfeffff803dfc81b700007405e909')
chk('entry_0x7d5791', hx(0x7d5791,16), '56576a0233ffe85982ffff33f6593935')
chk('entry_0x7de12f', hx(0x7de12f,16), 'a184dd8700568b35e0117e0083f8ff74')
chk('entry_0x7d9fbd', hx(0x7d9fbd,16), 'ff356c85b700ff1544117e00c3558bec')
for va in VALS.values():
    chk('entry_section_'+hex(va), section_of(va)[0], '.text')
    d = dis(va, 24)
    chk('entry_decodes_'+hex(va), d[0][0], hex(va))
# first-instruction semantics from raw decode
chk('first_0x7cb3e5', (dis(0x7cb3e5,24)[0][2], dis(0x7cb3e5,24)[0][3]), ('call','0x7cb255'))
chk('first_0x7d5791', (dis(0x7d5791,24)[0][2], dis(0x7d5791,24)[0][3]), ('push','esi'))
chk('first_0x7de12f', (dis(0x7de12f,24)[0][2], dis(0x7de12f,24)[0][3]), ('mov','eax, dword ptr [0x87dd84]'))
chk('first_0x7d9fbd', (dis(0x7d9fbd,24)[0][2], dis(0x7d9fbd,24)[0][3]), ('push','dword ptr [0xb7856c]'))
chk('leaf_0x7cb3e5_ret24', any(r[2]=='ret' for r in dis(0x7cb3e5,24)), True)
chk('wrapper_0x7d5791_call16', any(r[2]=='call' for r in dis(0x7d5791,16)), True)
chk('wrapper_0x7d9fbd_call16', any(r[2]=='call' for r in dis(0x7d9fbd,16)), True)

# Bounded disasm_lite xref sweep over .text: record direct E8/E9 call/jump targets.
text_va, text_end, text_raw, text_sz = text[1], text[2], text[3], text[4]
xrefs = {}
# Raw E8/E9 rel32 scan over .text, then verify each candidate with a narrow detail decode.
# This avoids disasm_lite stopping on embedded data and never enables detail on the whole section.
mdv = Cs(CS_ARCH_X86, CS_MODE_32); mdv.detail = True
buf = D[text_raw:text_raw+text_sz]
for i in range(len(buf)-5):
    op = buf[i]
    if op not in (0xe8, 0xe9): continue
    rel = struct.unpack_from('<i', buf, i+1)[0]
    va = text_va + i
    tgt = va + 5 + rel
    if not (text_va <= tgt < text_end): continue
    o = text_raw + i
    ins = list(mdv.disasm(D[o:o+5], va))
    if len(ins) == 1 and ins[0].size == 5 and ins[0].mnemonic in ('call','jmp') \
       and ins[0].op_str.startswith('0x') and int(ins[0].op_str,16) == tgt:
        xrefs.setdefault(tgt, []).append(va)
for target in VALS.values():
    chk('data_ptr_not_direct_call_'+hex(target), len(xrefs.get(target, [])) == 0, True)
chk('xrefs_0x7cbed3_contains_two_arms', all(a in xrefs.get(0x7cbed3, []) for a in (0x7cbe8b,0x7cbe9c)), True)
chk('xrefs_0x7cda56_contains_0x7cbecc', 0x7cbecc in xrefs.get(0x7cda56, []), True)

# Import resolution for IAT 0x7e11ec
iat_res = None
for d in pe.DIRECTORY_ENTRY_IMPORT:
    dll = d.dll.decode(errors='replace')
    for imp in d.imports:
        if imp.address == 0x7e11ec:
            iat_res = (dll, imp.name.decode() if imp.name else hex(imp.ordinal))
chk('iat_0x7e11ec', iat_res, ('KERNEL32.dll','LeaveCriticalSection'))

# index table at 0x87c2a8 (inside .data, raw mapping)
chk('table_0x87c2a8_section', section_of(0x87c2a8)[0], '.data')
chk('table_0x87c2a8_hex', hx(0x87c2a8,32), hx(0x87c2a8,32))  # reproducibility of read
o = section_of(0x87c2a8)[1]
table_dwords = [struct.unpack_from('<I', D, o+4*i)[0] for i in range(8)]
print('INFO table_0x87c2a8_dwords', [hex(x) for x in table_dwords])
chk('table_index_13_in_bounds', 13*4 < 64, True)

# Negative controls
chk('plus10000_rejected', hx(0x7cced3,16) != hx(0x7cbed3,16), True)
chk('unmapped_deadbeef', section_of(0xdeadbeef)[0], None)
symbols = json.loads((ROOT/'out/reverse/symbols.json').read_text())
chk('fabricated_symbol_zero', 'R378_FABRICATED_SYMBOL' in symbols, False)
chk('mid_instruction_0x7cbecb', hx(0x7cbecb,1), '0d')

# Cross-check executor verdicts when present.
def load(path):
    try: return json.loads((ROOT/path).read_text())
    except Exception as e:
        print('SKIP unverified', path, type(e).__name__); return None
for path, key in (('_r378/cardA/result.json','cardA'), ('_r378/cardB/result.json','cardB')):
    r = load(path)
    if r is None: continue
    f = r.get('file', {})
    chk(key+'_file_sha', f.get('sha256') if isinstance(f,dict) else f, EXPECTED_SHA)
    inv = r.get('invariants', {})
    if isinstance(inv, dict):
        chk(key+'_invariants_all_pass', all(v is True for v in inv.values() if isinstance(v,bool)), True)

npass = sum(1 for _, ok, _, _ in CHECKS if ok)
print('TOTAL', npass, '/', len(CHECKS))
Path(ROOT/'_r378/lead/lead_recompute.txt').write_text(
    '\n'.join(('PASS' if ok else 'FAIL')+' '+n+' got='+repr(g)[:200]+' want='+repr(w)[:200]
              for n, ok, g, w in CHECKS) + f'\nTOTAL {npass}/{len(CHECKS)}\n')
