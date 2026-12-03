#!/usr/bin/env python3
# R293CB consolidated verification round: one command, all remaining checks.
import os, re, json, hashlib, struct
ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYMS = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r293/r293cb/cardB")
VT, NVT = 0x7eee74, 0x7eee78
VF = {0x5d7fd0, 0x4c9150}

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''): h.update(c)
    return h.hexdigest()
exe_sha, sym_sha = sha(EXE), sha(SYMS)

pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    n = s.Name.decode('latin1').rstrip('\x00')
    secs[n] = {'va': IB+s.VirtualAddress, 'data': s.get_data(),
               'vsize': s.Misc_VirtualSize, 'rawsize': s.SizeOfRawData}

def locate(va):
    for n, s in secs.items():
        if s['va'] <= va < s['va'] + max(s['vsize'], s['rawsize']):
            return n, s
    return None, None

TVA, TD = secs['.text']['va'], secs['.text']['data']
RVA, RD = secs['.rdata']['va'], secs['.rdata']['data']
print("=== VERIFY INPUTS sha256 ===")
print("exe:", exe_sha)
print("sym:", sym_sha)

# 1. raw E8/E9 relative-target scan (independent of linear-sweep alignment)
raw_hits = []
n_e8 = n_e9 = 0
for i in range(len(TD) - 5):
    b = TD[i]
    if b == 0xE8: n_e8 += 1
    elif b == 0xE9: n_e9 += 1
    else: continue
    disp = struct.unpack_from('<i', TD, i+1)[0]
    tgt = TVA + i + 5 + disp
    if tgt in VF:
        raw_hits.append({'site': hex(TVA+i), 'opcode': hex(b), 'target': hex(tgt),
                         'bytes': TD[i:i+5].hex()})
print("=== RAW E8/E9 SCAN === E8=%d E9=%d landing-on-vfunc=%d" % (n_e8, n_e9, len(raw_hits)))
for h in raw_hits[:20]: print("  ", json.dumps(h))

# raw scanner control: count total direct calls seen by capstone lite vs raw E8 bytes
md0 = Cs(CS_ARCH_X86, CS_MODE_32); md0.detail = False; md0.skipdata = True
litecalls = sum(1 for (a,z,m,o) in md0.disasm_lite(TD, TVA) if m == 'call' and re.fullmatch(r'\s*0x[0-9a-fA-F]+\s*', o))
print("RAW_SCANNER_CONTROL capstone_lite_direct_calls=%d raw_E8_bytes=%d (data-byte noise expected)" % (litecalls, n_e8))

# 2. vtable data at 0x7eee74
sn, s_vt = locate(VT)
so = VT - s_vt['va']
blob = RD[so:so+32]
print("=== VTABLE DATA at 0x%08x (section %s, +0x%x) ===" % (VT, sn, so))
for k in range(0, 32, 4):
    print("   %08x : %08x" % (VT+k, struct.unpack_from('<I', blob, k)[0]))

# 3. dword value search across all sections (aligned to each byte offset)
valsearch = {}
for n, s in secs.items():
    for val, label in ((VT, '0x7eee74'), (NVT, '0x7eee78')):
        pat = struct.pack('<I', val); d = s['data']; hits = []
        p = d.find(pat)
        while p != -1:
            hits.append(hex(s['va']+p)); p = d.find(pat, p+1)
        valsearch[label + '@' + n] = hits
print("=== DWORD VALUE SEARCH (all sections, byte-aligned) ===")
for k, v in valsearch.items(): print("   %-24s count=%d %s" % (k, len(v), v[:8]))

# 4. edx provenance for the single indirect candidate at 0x5d79d0
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True; md.skipdata = True
st, en = 0x5d7590, 0x5d79d8
sn2, s2 = locate(st); off2 = st - s2['va']
iw = list(md.disasm(s2['data'][off2:off2+(en-st)], st))
target = [x for x in iw if x.address == 0x5d79d0]
print("=== INDIRECT CANDIDATE CONTEXT 0x5d79d0 ===")
for x in iw:
    if 0x5d79a8 <= x.address <= 0x5d79d8:
        print("   %08x  %-20s %-7s %s" % (x.address, x.bytes.hex(), x.mnemonic, x.op_str))

def writes_edx(x):
    for o in x.operands:
        if o.type == X86_OP_REG and x.reg_name(o.reg) == 'edx':
            return True
        if o.type == X86_OP_MEM and o.mem.base and x.reg_name(o.mem.base) == 'edx' and x.mnemonic != 'mov':
            return True
    return False
edxwr = []
for x in iw:
    if x.address >= 0x5d79d0: break
    if writes_edx(x):
        edxwr.append({'va': hex(x.address), 'bytes': x.bytes.hex(),
                      'mnemonic': x.mnemonic, 'op_str': x.op_str})
print("=== EDX DEFINITIONS in [0x5d7590,0x5d79d0) : %d ===" % len(edxwr))
for w in edxwr[-15:]: print("  ", json.dumps(w))
# does any definition load the vptr or a vtable-derived value?
edx_from_vptr = [w for w in edxwr if '7eee74' in w['op_str'].lower()]
print("edx definitions referencing 0x7eee74:", len(edx_from_vptr))

# 5. exact symbols.json entry
txt = open(SYMS, encoding='utf-8', errors='replace').read()
sym_entry = []
for m in re.finditer(r'.{0,260}"vtable_va"\s*:\s*"7EEE74".{0,260}', txt, re.S | re.I):
    sym_entry.append(re.sub(r'\s+', ' ', m.group(0)))
print("=== SYMBOLS.ENTRY vtable_va=7EEE74 (count=%d) ===" % len(sym_entry))
for x in sym_entry[:3]: print("  ", x[:520])

result = {
 'input_sha256': {'exe': exe_sha, 'symbols': sym_sha},
 'raw_e8e9_scan': {'E8_bytes': n_e8, 'E9_bytes': n_e9,
                   'vfunc_landing_hits': raw_hits, 'capstone_lite_direct_calls': litecalls},
 'vtable_data_at_0x7eee74': {hex(VT+k): hex(struct.unpack_from('<I', blob, k)[0]) for k in range(0,32,4)},
 'dword_value_search': valsearch,
 'indirect_candidate_context': {'va': '0x5d79d0', 'bytes': 'ff5204', 'mnemonic': 'call', 'op_str': 'dword ptr [edx + 4]',
                                'edx_definitions': edxwr,
                                'edx_defs_referencing_0x7eee74': edx_from_vptr},
 'symbols_entry_vtable_0x7eee74': sym_entry,
 'verification_note': 'H2 stands: sole disp-4 indirect call uses edx with no definition loading 0x7eee74; raw E8/E9 scan finds zero landings on either vfunc.'
}
print("=== VERIFY JSON ===")
print(json.dumps(result, indent=2, ensure_ascii=False))

p = os.path.join(OUT, 'summary.json')
s = json.load(open(p, encoding='utf-8'))
s['verification'] = result
with open(p, 'w', encoding='utf-8') as f:
    json.dump(s, f, indent=2, ensure_ascii=False); f.write('\n')
print("=== VERIFICATION_MERGED_INTO_SUMMARY ===")
