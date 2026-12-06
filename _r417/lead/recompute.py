#!/usr/bin/env python3
"""R417 主会话独立复算：两卡关键数字 + 正反控。只读，不改业务文件。"""
import hashlib, os, re, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
CHECK = os.path.join(ROOT, 'lead/next_re_20261117_r14/check_disc.py')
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

# ---- Card A: constructor ----
ins = dis_sel(0x4019a0, 0x3b)
ck('CTOR_INSN_COUNT', len(ins) == 17, len(ins))
ck('CTOR_FIRST', ins[0][1:] == ('56', 'push', 'esi') if len(ins) else False, ins[0] if ins else None)
ck('CTOR_RET', ins[-1][0] == 0x4019d8 and ins[-1][2] == 'ret' and ins[-1][3] == '4', ins[-1] if ins else None)
by = {a: (h, m, o) for a, h, m, o in ins}
ck('CTOR_VPTR_A_WRITE', by.get(0x4019a6) == ('c706b0167e00', 'mov', 'dword ptr [esi], 0x7e16b0'), by.get(0x4019a6))
ck('CTOR_VPTR_B_WRITE', by.get(0x4019ba) == ('c70668167e00', 'mov', 'dword ptr [esi], 0x7e1668'), by.get(0x4019ba))
mid = [a for a in range(0x4019a6, 0x4019ba) if a in by]
ck('CTOR_NO_ESI_MUTATION_BETWEEN_WRITES',
   not any(re.match(r'^(?:mov|add|sub|xchg)\s+esi\b', by[a][2]) for a in mid),
   [(hex(a), by[a]) for a in mid])
ck('CTOR_FINAL_VPTR_B', by.get(0x4019ba) is not None and
   not any(h.startswith('c706') and a > 0x4019ba for a, (h, m, o) in by.items()), None)
ck('CTOR_SECOND_WRITE_SAME_SLOT', by.get(0x4019b8) == ('8bce', 'mov', 'ecx, esi') and
   all('[esi]' in by[a][2] for a in (0x4019a6, 0x4019ba)), None)

# c706 writes: raw bytes.find over .text, verify each hit as a 6-byte instruction at boundary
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
ck('C706_HIT_VERIFIED_A', wa_list == wa, (len(wa_list), len(wa)))
ck('C706_HIT_VERIFIED_B', wb_list == wb, (len(wb_list), len(wb)))

# slot structure
def slots(va, n=24):
    o = off(va)
    return [struct.unpack_from('<I', raw, o + 4 * i)[0] for i in range(n)]
def eff_count(arr):
    c = 0
    for x in arr:
        if 0x401000 <= x < 0x7df38e or 0x802000 <= x <= 0x802fff: c += 1
        else: break
    return c
sa, sb = slots(0x7e16b0), slots(0x7e1668)
ck('VPTRA_17_SLOTS_TERM0', eff_count(sa) == 17 and sa[17] == 0, (eff_count(sa), hex(sa[17])))
ck('VPTRB_17_SLOTS_TERM_NONZERO', eff_count(sb) == 17 and sb[17] == 0x7fa590, (eff_count(sb), hex(sb[17])))
for va in (0x7e16b0, 0x7e1668):
    arr = slots(va + 1, 4)
    ck('MISANCHOR_%x' % va, eff_count(arr) == 0, [hex(x) for x in arr])
ck('VPTRB_SHARES_SLOTS_WITH_A', sb[1] == sa[1] and sb[3] == sa[3] and sb[4] == sa[4], (hex(sb[1]), hex(sb[3]), hex(sb[4])))

# teardown body reference control
td = dis_sel(0x7cbe1c, 0x80)
tdbytes = b''.join(bytes.fromhex(h) for a, h, m, o in td)
ck('TEARDOWN_LOOP_MOV', any(a == 0x7cbe56 and m == 'mov' and op == 'eax, dword ptr [0xb78bc0]' for a, h, m, op in td), None)
ck('TEARDOWN_CALL_EAX', any(a == 0x7cbe73 and m == 'call' and op == 'eax' for a, h, m, op in td), None)
for v in (0x4019a0, 0x7e16b0, 0x7e1668):
    ck('TEARDOWN_NO_REF_%x' % v, struct.pack('<I', v) not in tdbytes, None)

# template constructors
for va, exp in ((0x535a70, 0x535a76), (0x759510, 0x75951e)):
    seq = dis_sel(va, 0x40)
    ck('REUSE_WRITES_A_%x' % va, any(a == exp and '0x7e16b0' in o for a, h, m, o in seq), None)
    ck('REUSE_WRITES_B_%x' % va, any('0x7e1668' in o for a, h, m, o in seq), None)

# ---- Card B: gate table ----
src = open(CHECK, 'rb').read()
ck('CHECK_SHA', hashlib.sha256(src).hexdigest() == '5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153',
   hashlib.sha256(src).hexdigest())
s = src.decode('utf-8')
m = re.search(r'^C16_FLOORS = \{\n(.*?)^\}', s, re.M | re.S)
ck('C16_TABLE_FOUND', m is not None, None)
tab = {int(a): int(b) for a, b in re.findall(r'(\d+):\s*(\d+)', m.group(1))}
ck('C16_ENTRIES_403', len(tab) == 403, len(tab))
ck('C16_ID348', tab.get(348) == 13708, tab.get(348))
ck('C16_ID350', tab.get(350) == 12676, tab.get(350))
norm = '\n'.join('%d:%d' % (k, tab[k]) for k in sorted(tab))
nsha = hashlib.sha256(norm.encode()).hexdigest()
const = re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]+)'", s).group(1)
ck('C16_SHA_SELF_CONSISTENT', nsha == const, (nsha[:16], const[:16]))
need = list(range(416, 582)) + list(range(583, 694))
ck('NEED277_COUNT', len(need) == 277, len(need))
ck('NEED277_ALL_ABSENT', all(k not in tab for k in need), sum(k in tab for k in need))
ck('NEG_ID_999999_ABSENT', 999999 not in tab, None)

# section bodies from R14_COMMON with same gate algorithm
r14 = open(os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'), 'rb').read()
bodies = {}
cur = None
buf = []
for line in r14.decode('utf-8').split('\n'):
    mm = re.match(r'^##\s+2\.(\d+)\b', line)
    if mm:
        if cur is not None:
            bodies[cur] = '\n'.join(buf).encode('utf-8')
        cur = int(mm.group(1)); buf = [line]
    elif cur is not None:
        buf.append(line)
if cur is not None:
    bodies[cur] = '\n'.join(buf).encode('utf-8')
ck('R14_BODY_348', len(bodies.get(348, b'')) == 13706, len(bodies.get(348, b'')))
ck('R14_BODY_350', len(bodies.get(350, b'')) == 12664, len(bodies.get(350, b'')))
ck('R14_NEED277_PRESENT', all(k in bodies for k in need), sum(k not in bodies for k in need))

# gate log observed
log = open(os.path.join(ROOT, '_r417/S417-R417-B/gate_run.txt'), 'rb').read().decode('utf-8', 'replace')
ck('GATE_FAIL_COUNT', '[exit 1] 2 FAIL' in log and log.count('  FAIL  ') == 2, log.count('  FAIL  '))
ck('GATE_C16_HOLLOW', '[(348, 13706, 13708), (350, 12664, 12676)]' in log, None)
ck('GATE_C16B_287', 'C16b unpinned sections 287 > 2' in log, None)
ck('GATE_PIN_OK', 'C16d floor-table pin: 73e67ae6616d9bb8 (OK)' in log, None)

print('TOTAL', OK, 'PASS', FAIL, 'FAIL')
sys.exit(1 if FAIL else 0)
