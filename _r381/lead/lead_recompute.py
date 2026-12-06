import json, hashlib, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

root = Path('/home/t628/projects/ra2-campaign-forge')
b = (root / 'ra2bench/gamemd.exe').read_bytes()
pe = pefile.PE(data=b)
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def off(va):
    for s in pe.sections:
        lo = s.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= va < hi:
            return s.PointerToRawData + (va - lo)
    raise ValueError(hex(va))

checks = []
def chk(name, ok, detail=''):
    checks.append({'name': name, 'status': 'PASS' if ok else 'FAIL', 'detail': detail})

sha = hashlib.sha256(b).hexdigest()
chk('file_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
chk('image_base', pe.OPTIONAL_HEADER.ImageBase == 0x400000, hex(pe.OPTIONAL_HEADER.ImageBase))
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
data = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.data')
chk('text_section', text.VirtualAddress + 0x400000 == 0x401000 and text.SizeOfRawData == 0x3e0000)
chk('data_section', data.VirtualAddress + 0x400000 == 0x812000 and data.SizeOfRawData == 0x6c000)

pos = {
    0x7cbdaf: 'a1b8be870085c07402ffd068bc5d8100',
    0x7cbe1c: '57e89f0000006a015f393d0482b70075',
    0x7cbed3: '568b7424083b74240c730d8b0685c074',
    0x7cbdba: '68bc5d810068a85d8100e80a01000068a45d810068002081',
    0x7cca34: '558bec51518b450c535657bfa48bb700',
    0x7ccb2e: '558bec0fbe4508535683f85a570f8fcf',
    0x7ccf44: '558bec5133c0573905b08bb7008945fc',
    0x7ccffc: '558bec51538b5d085657803b000f84a0',
}
for va, hx in pos.items():
    chk('pos_' + hex(va), b[off(va):off(va)+len(hx)//2].hex() == hx)

# Negative controls: unmapped VA and fabricated symbol name.
try:
    off(0xdeadbeef)
    chk('neg_deadbeef_unmapped', False)
except ValueError:
    chk('neg_deadbeef_unmapped', True)
sym = (root / 'out/reverse/symbols.json').read_text(errors='replace')
chk('neg_fabricated_symbol_zero_hits', 'R381_FABRICATED_NEVER_EXISTS' not in sym)

# Card A facts: five push sites and four walker call sites.
targets = {0x815dbc: 'A2', 0x815da8: 'A1', 0x815da4: 'A0', 0x815dc0: 'B0', 0x815dd4: 'B1'}
push_hits = []
for va in range(0x401000, 0x7e038d):
    o = off(va)
    if b[o] == 0x68:
        imm = struct.unpack_from('<I', b, o+1)[0]
        if imm in targets:
            d = list(md.disasm(b[o:o+8], va))
            if d and d[0].mnemonic == 'push' and d[0].op_str == hex(imm):
                push_hits.append((hex(va), hex(imm)))
expected_push = [('0x7cbdba','0x815dbc'),('0x7cbdbf','0x815da8'),('0x7cbdc9','0x815da4'),('0x7cbe86','0x815dc0'),('0x7cbe97','0x815dd4')]
chk('five_push_sites', push_hits == expected_push, str(push_hits))
walker = 0x7cbed3
walker_calls = []
for va in range(0x401000, 0x7e038d):
    o = off(va)
    if b[o] == 0xe8:
        dest = (va + 5 + struct.unpack_from('<i', b, o+1)[0]) & 0xffffffff
        if dest == walker:
            d = list(md.disasm(b[o:o+5], va))
            if d and d[0].mnemonic == 'call':
                walker_calls.append(hex(va))
chk('four_walker_calls', walker_calls == ['0x7cbdc4','0x7cbdd3','0x7cbe8b','0x7cbe9c'], str(walker_calls))

bss = [0xb78bac, 0xb78bb0]
raw = {g: [] for g in bss}
for va in range(0x401000, 0x7e038d):
    o = off(va)
    for g in bss:
        if b[o:o+4] == struct.pack('<I', g):
            raw[g].append(va)
chk('bss_raw_counts', {hex(k): len(v) for k,v in raw.items()} == {'0xb78bac':19,'0xb78bb0':20}, str({hex(k):len(v) for k,v in raw.items()}))
detail_ok = {}
for g, vas in raw.items():
    good = 0
    for va in vas:
        for s in range(va-15, va+1):
            d = list(md.disasm(b[off(s):off(s)+20], s))
            if d and d[0].address <= va < d[0].address + d[0].size and ('[0x%x]' % g) in d[0].op_str:
                good += 1
                break
    detail_ok[hex(g)] = good
chk('bss_detail_all', detail_ok == {'0xb78bac':19,'0xb78bb0':20}, str(detail_ok))

families = {0x7cca34: 'A', 0x7ccb2e: 'B', 0x7ccf44: 'C', 0x7ccffc: 'D'}
frefs = {k: [] for k in families}
for va in range(0x401000, 0x7e038d):
    o = off(va)
    if b[o] == 0xe8:
        dest = (va + 5 + struct.unpack_from('<i', b, o+1)[0]) & 0xffffffff
        if dest in families:
            d = list(md.disasm(b[o:o+5], va))
            if d and d[0].mnemonic == 'call':
                frefs[dest].append(hex(va))
expected_frefs = {
    '0x7cca34': ['0x7cca2b'],
    '0x7ccb2e': ['0x7ccaf1','0x7cd2c1'],
    '0x7ccf44': ['0x7ccc6a'],
    '0x7ccffc': ['0x7ccdb6','0x7cceb4'],
}
chk('four_family_direct_xrefs', {hex(k): v for k,v in frefs.items()} == expected_frefs, str({hex(k):v for k,v in frefs.items()}))

# Cross-check against subagent artifacts, not treated as authority.
a = json.loads((root/'_r381/cardA/result.json').read_text())
bres = json.loads((root/'_r381/cardB/result.json').read_text())
chk('cardA_verdict_h1', a['hypothesis_verdict']['verdict'] == 'H1')
chk('cardA_push_provenance_count', len(a['five_table_push_provenance']) == 5)
chk('cardB_verdict_h1', bres['verdict'] == 'H1')
chk('cardB_bss_access_count', len(bres['bss_access_instructions']) == 39)
chk('cardB_all_invariants_pass', all(x['status']=='PASS' for x in bres['invariants']))

result = {
    'round': 381,
    'checks': checks,
    'all_pass': all(x['status']=='PASS' for x in checks),
    'sha256': sha,
    'push_hits': push_hits,
    'walker_calls': walker_calls,
    'bss_detail_ok': detail_ok,
    'family_direct_xrefs': {hex(k): v for k,v in frefs.items()},
}
out = root/'_r381/lead/lead_recompute.py.out.json'
out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
print(json.dumps(result, ensure_ascii=False, indent=2))
sys.exit(0 if result['all_pass'] else 1)
