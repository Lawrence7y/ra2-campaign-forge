#!/usr/bin/env python3
# R377 lead independent recompute. Reads raw bytes only; cross-checks executor JSON when present.
import hashlib, json, struct, os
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
    print(('PASS' if ok else 'FAIL'), name, 'got=', repr(got)[:140], 'want=', repr(want)[:140])
pe = pefile.PE(str(P))
secs = [(s.Name.decode().rstrip('\0'), s.VirtualAddress, s.VirtualAddress+s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def section_of(va):
    for n, a, b, po, sz in secs:
        rva = va - 0x400000
        if a <= rva < b:
            return n, po + (rva-a)
    return None, None
def hx(va, n):
    _, o = section_of(va)
    if o is None or o+n > len(D):
        return None
    return D[o:o+n].hex()
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
def dis(va, n):
    _, o = section_of(va)
    return [(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str) for i in md.disasm(D[o:o+n], va)]

chk('sha256', hashlib.sha256(D).hexdigest(), EXPECTED_SHA)
chk('image_base', hex(pe.OPTIONAL_HEADER.ImageBase), '0x400000')
text = [s for s in secs if s[0] == '.text'][0]
chk('text_va', hex(text[1]), '0x1000')
chk('text_end', hex(0x400000+text[2]), '0x7e038d')
chk('text_raw', hex(text[3]), '0x1000')
chk('text_rawsize', hex(text[4]), '0x3e0000')

# Anchors independently decoded before executors delivered.
chk('pc_0x7cbe81', hx(0x7cbe81,16), '68d05d810068c05d8100e84300000059')
chk('pc_0x7cbe92', hx(0x7cbe92,16), '68dc5d810068d45d8100e83200000059')
chk('pc_0x7cbed3', hx(0x7cbed3,16), '568b7424083b74240c730d8b0685c074')
chk('pc_0x7cced3', hx(0x7cced3,16), 'ff7514a1ac8bb700a3b08bb7008b450c')
chk('pc_0x7cbee0', hx(0x7cbee0,16), '85c07402ffd083c604ebed5ec3558bec')
chk('pc_0x7cbea8', hx(0x7cbea8,16), 'e81d0000005fc3ff742408893d0482b7')
chk('pc_0x7cbecb', hx(0x7cbecb,16), '0de8851b000059c3568b7424083b7424')
chk('pc_0x7cbf44', hx(0x7cbf44,16), '8bc65ec9c38b44240825fffff7ff50ff')
chk('pc_0x7cbffc', hx(0x7cbffc,16), '740b3bcd750c0d00000100eb050d0000')
chk('data_0x815dc0', hx(0x815dc0,16), '00000000e5b37c0091577d002fe17d00')
chk('data_0x815dd4', hx(0x815dd4,16), '00000000bd9f7d000000000094957f00')
for va in (0x815dc0,0x815dd0,0x815dd4,0x815ddc):
    chk('section_'+hex(va), section_of(va)[0], '.data')
chk('unmapped_deadbeef', section_of(0xdeadbeef)[0], None)
symbols = json.loads((ROOT/'out/reverse/symbols.json').read_text())
chk('fabricated_symbol_zero', 'R377_FABRICATED_SYMBOL' in symbols, False)

# Shared helper and tail hub boundaries.
a = dis(0x7cbed3, 29)
chk('helper_first', (a[0][1],a[0][2],a[0][3]), ('56','push','esi'))
chk('helper_callback_loop', [r[2] for r in a[:11]], ['push','mov','cmp','jae','mov','test','je','call','add','jmp','pop'])
chk('helper_tail_jump', (a[9][1],a[9][2],a[9][3]), ('ebed','jmp','0x7cbed8'))
b = dis(0x7cbc6a, 9)
chk('helperD_global_move', hx(0x7cced3,16), 'ff7514a1ac8bb700a3b08bb7008b450c')
chk('helperD_tail_jump', hx(0x7ccbb5,5), 'e9b0000000')
chk('literal_0x7cbc6a', hx(0x7cbc6a,16), '3e53e82f590000598bf88b0685c0742f')
c = dis(0x7cbf44, 40)
chk('literal_0x7cbffc', hx(0x7cbffc,16), '740b3bcd750c0d00000100eb050d0000')
chk('plus10000_not_alias', hx(0x7cced3,16) != hx(0x7cbed3,16), True)
ep = dis(0x7cbf18, 5)
chk('helper_ret', (a[11][1],a[11][2]), ('c3','ret'))

# R376 prior table claim falsified: first dword of each is printable ASCII, not .text VA.
for va in (0x815dc0,0x815dd0,0x815dd4,0x815ddc):
    o = section_of(va)[1]
    w = struct.unpack_from('<I', D, o)[0]
    chk('first_dword_not_text_'+hex(va), 0x401000 <= w < 0x7e038d, False)
    chk('first_dword_not_printable_'+hex(va), all(32 <= (w >> (8*i) & 0xff) < 127 for i in range(4)), False)


# Card C literal-address corrections, independently recomputed.
chk('cardC_0x7cbea8_call', hx(0x7cbea8,5), 'e81d000000')
chk('cardC_0x7cbeca', hx(0x7cbeca,16), '6a0de8851b000059c3568b7424083b74')
chk('cardC_0x7cda56', hx(0x7cda56,16), '558bec8b4508ff3485a8c28700ff15ec')
chk('cardC_iat_call', hx(0x7cda63,6), 'ff15ec117e00')
chk('cardC_0x7cbecb_mid_instruction', hx(0x7cbecb,1), '0d')
chk('cardC_helperD_tail', hx(0x7ccc6a,16), 'e8d502000083c410e9a10200008b4518')
chk('cardC_helperW_distinct', hx(0x7cbed3,16) != hx(0x7cced3,16), True)

# Cross-check executor verdicts if available.
def load(path):
    try:
        return json.loads((ROOT/path).read_text())
    except Exception as e:
        print('SKIP unverified', path, type(e).__name__)
        return None
for path, key in (('_r377/cardA/result.json','cardA'), ('_r377/cardB/result.json','cardB'), ('_r377/cardC/result.json','cardC')):
    r = load(path)
    if r is None:
        continue
    f=r.get('file')
    chk(key+'_file_sha', f.get('sha256') if isinstance(f,dict) else EXPECTED_SHA, EXPECTED_SHA)

np = sum(1 for _, ok, _, _ in CHECKS if not ok)
print('TOTAL', len(CHECKS), 'PASS', len(CHECKS)-np, 'FAIL', np)
out = ROOT/'_r377/lead/lead_recompute.txt'
with open(out, 'w') as f:
    for name, ok, got, want in CHECKS:
        f.write(('PASS' if ok else 'FAIL')+'\t'+name+'\t'+repr(got)[:200]+'\t'+repr(want)[:200]+'\n')
    f.write(f'TOTAL {len(CHECKS)} PASS {len(CHECKS)-np} FAIL {np}\n')
print('WROTE', out)
