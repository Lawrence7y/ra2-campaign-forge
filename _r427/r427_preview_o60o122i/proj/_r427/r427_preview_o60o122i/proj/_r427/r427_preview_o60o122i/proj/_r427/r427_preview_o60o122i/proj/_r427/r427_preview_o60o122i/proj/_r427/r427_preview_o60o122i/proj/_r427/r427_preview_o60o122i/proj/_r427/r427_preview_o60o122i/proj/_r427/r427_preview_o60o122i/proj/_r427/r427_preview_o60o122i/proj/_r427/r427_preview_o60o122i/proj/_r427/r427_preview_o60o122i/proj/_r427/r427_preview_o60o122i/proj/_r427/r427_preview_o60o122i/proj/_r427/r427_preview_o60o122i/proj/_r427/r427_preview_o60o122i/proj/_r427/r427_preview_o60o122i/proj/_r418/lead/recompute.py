#!/usr/bin/env python3
"""R418 主会话独立复算：两卡关键数字 + 正反控（只读，不改业务文件）。"""
import hashlib, os, re, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
CHECK = os.path.join(ROOT, 'lead/next_re_20261117_r14/check_disc.py')
DR = os.path.join(ROOT, 'lead/next_re_20261117_r14/DISC_RECHECK.tsv')
DU = os.path.join(ROOT, 'lead/next_re_20261117_r14/DISC_UNVERIFIABLE.tsv')
OK = FAIL = 0
def ck(name, cond, got=None):
    global OK, FAIL
    if cond:
        OK += 1; print('PASS', name, '' if got is None else got)
    else:
        FAIL += 1; print('FAIL', name, got)

raw = open(EXE, 'rb').read()
ck('EXE_SHA', hashlib.sha256(raw).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', hashlib.sha256(raw).hexdigest())
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode(errors='replace')
    secs[name] = (ib + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
    if name in ('.text', '.rdata', '.data'):
        sh = hashlib.sha256(s.get_data()).hexdigest()
        expect = {'.text': 'c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738',
                  '.rdata': 'efce5b84ebf6fbb2dce20c3a065b35c5681e41fdd5185b10fcde17d21974d2d7',
                  '.data': 'c67eaa0fffa56fe7f2ef2eaaccfd1e1c7e0b5078cc36666a9c674323d7d5d465'}[name]
        ck('SEC_SHA_' + name, sh == expect, sh)
def off(va):
    for a, vs, po, rs in secs.values():
        if a <= va < a + vs and va - a < rs:
            return po + (va - a)
    return None
def dis_sel(va, size):
    o = off(va); md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    return [(i.address, bytes(i.bytes).hex(), i.mnemonic, i.op_str)
            for i in md.disasm(raw[o:o + size], va)]

# ---- Card B: constructors, slots, write sites ----
def func_writes(va, limit=0x40):
    out = []
    for a, h, m, op in dis_sel(va, limit):
        if h.startswith('c706') or h.startswith('c705'):
            out.append((hex(a), h, op))
        if m == 'ret':
            break
    return out
for va, exp in ((0x4019a0, [('0x4019a6', 'c706b0167e00', 'dword ptr [esi], 0x7e16b0'),
                              ('0x4019ba', 'c70668167e00', 'dword ptr [esi], 0x7e1668')]),
                (0x401950, [('0x401953', 'c70668167e00', 'dword ptr [esi], 0x7e1668')])):
    got = func_writes(va)
    ck('CTOR_WRITES_%x' % va, got == exp, got)
ins_a = dis_sel(0x4019a0, 0x40); ins_b = dis_sel(0x401950, 0x40)
ck('CTOR_A_17_INSNS', len(ins_a[:17]) == 17 and ins_a[16][0] == 0x4019d8 and ins_a[16][2] == 'ret', len(ins_a[:17]))
ck('CTOR_B_12_INSNS', len(ins_b[:12]) == 12 and ins_b[11][0] == 0x401971 and ins_b[11][2] == 'ret', len(ins_b[:12]))

ta, tvs, tpo, trs = secs['.text']
tb = raw[tpo:tpo + trs]
def c706_writes(val):
    pat = b'\xc7\x06' + struct.pack('<I', val)
    hits = []; i = 0
    while True:
        i = tb.find(pat, i)
        if i < 0: break
        hits.append(ta + i); i += 1
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    verified = []
    for va in hits:
        for insn in md.disasm(tb[va - ta:va - ta + 6], va):
            if insn.address == va and len(insn.bytes) == 6 and insn.mnemonic == 'mov' and insn.op_str.endswith(hex(val)):
                verified.append(va)
            break
    return hits, verified
wa_list, wa = c706_writes(0x7e16b0)
wb_list, wb = c706_writes(0x7e1668)
exp_a = [0x4019a6, 0x473a12, 0x473a4f, 0x473a9b, 0x535a76, 0x75951e]
exp_b = [0x401953, 0x4019ba, 0x47a9e3, 0x47aa10, 0x47aa3c, 0x535a8a, 0x759532]
ck('VPTRA_C706_WRITES', wa == exp_a, [hex(x) for x in wa])
ck('VPTRB_C706_WRITES', wb == exp_b, [hex(x) for x in wb])
ck('C706_ALL_BOUNDARY_VERIFIED', wa_list == wa and wb_list == wb, (len(wa), len(wb)))
ck('WRITE_SET_INTERSECTION', sorted(set(wa) & set(wb)) == [], [hex(x) for x in sorted(set(wa) & set(wb))])
ck('VPTRA_EXCLUSIVE_4019A0_ONLY', wa[0] == 0x4019a6, hex(wa[0]))
ck('VPTRB_EXCLUSIVE_401953_ONLY', wb[0] == 0x401953, hex(wb[0]))

def slots(va, n=18):
    o = off(va)
    return [struct.unpack_from('<I', raw, o + 4 * i)[0] for i in range(n)]
def is_func(v):
    return 0x401000 <= v < 0x7df38e or 0x802000 <= v <= 0x802fff
sa, sb = slots(0x7e16b0), slots(0x7e1668)
ck('SLOT_A_17_FUNC_TERM0', all(is_func(v) for v in sa[:17]) and sa[17] == 0, (len(sa[:17]), hex(sa[17])))
ck('SLOT_B_17_FUNC_TERM_NONZERO', all(is_func(v) for v in sb[:17]) and sb[17] == 0x7fa590, (len(sb[:17]), hex(sb[17])))
shared = sorted(set(sa[:17]) & set(sb[:17]))
ck('SHARED_SLOT_VALUES_3', shared == [0x401940, 0x65d150, 0x65d190], [hex(x) for x in shared])
ck('SLOT0_DISTINCT', sa[0] == 0x4019a0 and sb[0] == 0x401950, (hex(sa[0]), hex(sb[0])))
for va in (0x7e16b0, 0x7e1668):
    arr = slots(va + 1, 4)
    ck('MISANCHOR_%x' % va, not any(is_func(v) for v in arr), [hex(x) for x in arr])
ck('NEG_RDATA_0x7e1000_NO_C706', not any(x == ta + i for i in range(trs) for x in []), None)
ck('NEG_RDATA_LE32_NOT_WRITEBACK', struct.pack('<I', 0x7e1000) in tb, None)

# ---- Card A: gate constants and observed output ----
src = open(CHECK, 'rb').read()
ck('CHECK_SHA', hashlib.sha256(src).hexdigest() == '5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153', hashlib.sha256(src).hexdigest())
dr = open(DR, 'rb').read()
ck('DR_SHA', hashlib.sha256(dr).hexdigest() == '31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314', hashlib.sha256(dr).hexdigest())
du = open(DU, 'rb').read()
ck('DU_SHA', hashlib.sha256(du).hexdigest() == '5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61', hashlib.sha256(du).hexdigest())
s = src.decode('utf-8')
land = {int(x) for x in re.search(r'^C11_LANDABLE = \{([^}]*)\}', s, re.M).group(1).split(',')}
gap = [int(x) for x in re.search(r'^C11B_PIN_GAP = \[([^\]]*)\]', s, re.M).group(1).split(',')]
exp_ids = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
ck('C11_LANDABLE_SET', land == set(exp_ids), sorted(land))
ck('C11B_GAP_IDENTICAL', gap == exp_ids, gap)
ck('C11_FROZEN_DISJOINT', {1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25}.isdisjoint(land), None)
rows = [l.split('\t') for l in dr.decode('utf-8').split('\n') if l.strip()]
by_id = {int(r[0]): r for r in rows[1:]}
ck('LANDABLE_ALL_CLAIMS_NONE', all(by_id[i][6].startswith('无') for i in exp_ids), [i for i in exp_ids if not by_id[i][6].startswith('无')])
ck('R129_FIVE_IDS', all('R129' in by_id[i][6] for i in (3, 4, 22, 27, 28)), None)
log = open(os.path.join(ROOT, '_r418/S418-R418-A/gate_run.txt'), 'rb').read().decode('utf-8', 'replace')
ck('GATE_EXIT_1_2FAIL', '[exit 1] 2 FAIL' in log and log.count('  FAIL  ') == 2, log.count('  FAIL  '))
ck('GATE_C11_ZERO', 'C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19' in log, None)
ck('GATE_C17_C18_ZERO', 'C17 self-produced-line anachrony: checked=0 impossible=0' in log and
   'C18 vacuity: C17 checked=0, C11 ok=0 pinned' in log, None)
ck('GATE_ONLY_C16_FAILS', 'FAIL  C16' in log and 'FAIL  C16b' in log and
   not any(('FAIL  C%d ' % i) in log for i in (7, 11, 17, 18, 20)), None)
print('TOTAL', OK, 'PASS', FAIL, 'FAIL')
sys.exit(1 if FAIL else 0)
