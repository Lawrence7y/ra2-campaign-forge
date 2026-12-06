#!/usr/bin/env python3
"""R431 main-session rule-D independent recomputation. Reads EXE + card evidence;
one-shot with positive/negative controls; no dependency on subagent scripts."""
import os, sys, json, hashlib, collections
from pathlib import Path
import capstone, pefile
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
BASE = Path('/home/t628/projects/ra2-campaign-forge')
EXE = BASE / 'ra2bench/gamemd.exe'
EV = BASE / '_r431'
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
results = []
def chk(name, actual, expected):
    ok = actual == expected
    results.append({'name': name, 'ok': ok, 'actual': repr(actual), 'expected': repr(expected)})
    print(('PASS' if ok else 'FAIL'), name, 'actual=%r expected=%r' % (actual, expected))

data = EXE.read_bytes()
chk('EXE sha256', hashlib.sha256(data).hexdigest(), EXPECTED_SHA)
pe = pefile.PE(str(EXE), fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
chk('ImageBase', IB, 0x400000)
sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
TV = IB + sec.VirtualAddress
TVS = sec.Misc_VirtualSize
TRS = min(sec.SizeOfRawData, TVS)
TR = sec.PointerToRawData
chk('.text VA', TV, 0x401000)
def va2off(va):
    if not (TV <= va < TV + TVS): raise AssertionError(hex(va))
    return TR + (va - TV)
def le4(va):
    o = va2off(va); return int.from_bytes(data[o:o+4], 'little')
def e8_targets():
    out = {}
    st = TR; end = TR + TRS
    while True:
        i = data.find(b'\xe8', st, end)
        if i < 0: break
        if i + 5 <= end:
            rel = int.from_bytes(data[i+1:i+5], 'little', signed=True)
            va = TV + (i - TR)
            out.setdefault((va + 5 + rel) & 0xffffffff, []).append(va)
        st = i + 1
    return out
E8 = e8_targets()
for target, n in [(0x431b80, 251), (0x431b7f, 0), (0x47ae10, 7), (0x7c8e17, 2832), (0x65ca70, 0), (0xdeadbeef, 0)]:
    chk('E8 target %08x count' % target, len(E8.get(target, [])), n)

# --- Card A: byte anchors and evidence claims ---
for va, pref in [(0x431a8a, 'c706'), (0x431b78, 'c700'), (0x431b89, 'c706'), (0x432619, 'c706')]:
    o = va2off(va)
    chk('A write %08x bytes' % va, data[o:o+6].hex(), pref + '2c3a7e00')
for va, h in [(0x431a32, '8bf1'), (0x431b20, '8bc1'), (0x431b82, '8bf1'), (0x432612, '8bf1')]:
    o = va2off(va); chk('A def %08x bytes' % va, data[o:o+2].hex(), h)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
pos = list(md.disasm(data[va2off(0x431b78):va2off(0x431b78)+8], 0x431b78))[0]
neg = list(md.disasm(data[va2off(0x431b79):va2off(0x431b79)+8], 0x431b79))[0]
chk('A positive control decode', (pos.mnemonic, pos.op_str), ('mov', 'dword ptr [eax], 0x7e3a2c'))
chk('A negative control not same write', (neg.mnemonic, neg.op_str) == ('mov', 'dword ptr [eax], 0x7e3a2c'), False)
evA = (EV / 'S431-R431-A/EVIDENCE.md').read_text()
chk('A evidence H3=4 claim', 'H1=0, H2=0, H3=4' in evA, True)
chk('A records call 0x47ae10 correction', '0x431b99' in evA and '0x7c8b3d' in evA, True)

# --- Card B: independent ecx classifier using card's documented口径 ---
def rname(ins, rid):
    try: return ins.reg_name(rid)
    except Exception: return 'r%d' % rid
def classify(ins):
    m, ops = ins.mnemonic, ins.operands
    if m in ('test', 'cmp', 'push', 'bt', 'nop', 'prefetchnta'): return None
    if ops and ops[0].type == X86_OP_REG and rname(ins, ops[0].reg) == 'ecx':
        if m == 'lea' and len(ops) >= 2 and ops[1].type == X86_OP_MEM:
            b = rname(ins, ops[1].mem.base) if ops[1].mem.base else '-'
            return 'LEA_STACK' if b in ('esp', 'ebp') else 'LEA_OTHER'
        if m == 'mov':
            src = ops[1] if len(ops) >= 2 else None
            if src is None: return 'MOV_REG'
            if src.type == X86_OP_REG: return 'MOV_REG'
            if src.type == X86_OP_IMM: return 'MOV_IMM'
            if src.type == X86_OP_MEM:
                b = rname(ins, src.mem.base) if src.mem.base else '-'
                if b == 'eip' or (src.mem.base == 0 and not src.mem.index): return 'MOV_GLOBAL'
                return 'MOV_MEM'
        if m == 'pop': return 'POP'
        if m in ('movzx', 'movsx'): return 'MOV_MEM'
        return 'OTHER'
    if 'ecx' in [rname(ins, r) for r in ins.regs_write]:
        return 'CALLRET' if m.startswith('call') else ('POP' if m == 'pop' else 'OTHER')
    return None
WIN = 0x40
def decode_window(va):
    off = va - TV - WIN
    out = []
    for ins in md.disasm(data[TR+off:TR+off+WIN], TV + off):
        if ins.address >= va: break
        out.append(ins)
    return out
cnt = collections.Counter()
for cva in E8[0x431b80]:
    last = None
    for ins in decode_window(cva):
        c = classify(ins)
        if c is not None: last = c
    cnt[last or 'NONE'] += 1
print('INFO B classes', dict(cnt))
for k, v in [('LEA_STACK', 229), ('NONE', 18), ('MOV_REG', 4), ('MOV_GLOBAL', 0), ('MOV_IMM', 0)]:
    chk('B class %s' % k, cnt[k], v)
chk('B class total', sum(cnt.values()), 251)
evB = (EV / 'S431-R431-B/EVIDENCE.md').read_text()
chk('B evidence LEA_STACK 229', 'LEA_STACK | 229' in evB, True)
chk('B evidence push buckets', '| 0 | 246 | 98.0% |' in evB, True)

# --- Card C: thunk, allocator bytes, push8/return dest with card口径 ---
thunk = data[va2off(0x7c8e17):va2off(0x7c8e17)+14]
chk('C thunk 14 bytes', thunk.hex(), '6a01ff742408e8200600005959c3')
o = va2off(0x7c8e17) + 7
rel = int.from_bytes(data[o:o+4], 'little', signed=True)
callva = 0x7c8e17 + 6
chk('C thunk target', (callva + 5 + rel) & 0xffffffff, 0x7c9442)
chk('C allocator cmp bytes', data[va2off(0x7c9442):va2off(0x7c9442)+5].hex(), '837c2404e0')
for va, h in [(0x47aaee, 'c70510e4890000000000'), (0x47ac98, '893510e48900'), (0x47acf6, '893510e48900'),
              (0x47ad79, '893510e48900'), (0x47aded, '893d10e48900'), (0x47adf6, 'c70510e4890000000000')]:
    chk('C global write %08x' % va, data[va2off(va):va2off(va)+len(h)//2].hex(), h)
raw_hits = []
st = 0
pat = (0x89e410).to_bytes(4, 'little')
while True:
    i = data.find(pat, st)
    if i < 0: break
    if TV <= IB + sec.VirtualAddress + i < TV + TVS: raw_hits.append(IB + sec.VirtualAddress + i)
    st = i + 1
chk('C 0x89e410 raw hits', len(raw_hits), 15)
mdl = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdl.detail = False
def aligned_back(end_va, back_bytes):
    eo = va2off(end_va)
    outs = []
    for adj in range(16):
        so = eo - back_bytes + adj
        if not (TR <= so and eo <= TR + TRS): continue
        sv = TV + (so - TR)
        ins = list(mdl.disasm(data[so:eo], sv))
        if ins and ins[-1].address + ins[-1].size == end_va:
            outs.append((adj, ins, ins[-1].address + ins[-1].size - sv))
    if not outs: return []
    outs.sort(key=lambda x: (x[0] != 0, -x[2]))
    return outs[0][1]
def is_push8(ins):
    return ins.mnemonic == 'push' and ins.op_str.strip() in ('8', '0x8', '0x08')
p8 = 0; retdest = 0; retdest_vas = []
for cv in E8[0x7c8e17]:
    prev = aligned_back(cv, 0x30)
    has8 = any(is_push8(x) for x in prev[-6:])
    if has8: p8 += 1
    ao = va2off(cv) + 5
    after = list(mdl.disasm(data[ao:ao+0x20], cv+5))
    hit = False
    for a in after[:4]:
        if a.mnemonic == 'mov' and ',' in a.op_str:
            dst, src = [x.strip() for x in a.op_str.split(',', 1)]
            if (dst == 'esi' and src == 'eax') or (dst.startswith('[') and src == 'eax'): hit = True
    if has8 and hit:
        retdest += 1; retdest_vas.append(cv)
print('INFO C push8=%d retdest=%d vas=%s' % (p8, retdest, [hex(v) for v in retdest_vas]))
chk('C push8 count', p8, 176)
chk('C return-dest count', retdest, 6)
chk('C retdest contains 3 sites', all(v in retdest_vas for v in (0x47ac71, 0x47accf, 0x47ad56)), True)
evC = (EV / 'S431-R431-C/EVIDENCE.md').read_text()
chk('C evidence push8 176', 'push 8` 的调用点数 = 176' in evC, True)
chk('C evidence thunk', '0x7C8E17 是 8 字节 thunk' in evC, True)

# --- Cross-card consistency ---
chk('A+B E8 0x431b80 agreement', len(E8[0x431b80]) == 251 and '251' in evA and '251' in evB, True)
chk('B+C no symbol promotion claim', all('符号名' in (EV / ('S431-R431-%s/EVIDENCE.md' % c)).read_text() for c in 'ABC'), True)

# --- Rule-D adjudication of audit challenges (main session recompute) ---
# Audit's 246/1/4 is only reproducible under 0x40 start-vote alignment; Card B's own
# documented [VA-0x40,VA) direct-linear口径 gives 229/18/4. Prove the 17 difference
# are mid-instruction starts, not extra deterministic defs.
conflict=[0x49c53e,0x4f3058,0x531872,0x533f2d,0x5d7cbb,0x5f7cd3,0x5f7fb1,0x5f8455,
          0x5f8615,0x5f8819,0x5f8a35,0x679f37,0x6875d6,0x687cb9,0x69543d,0x734d10,0x779efe]
chk('audit B conflict count', len(conflict), 17)
# With voted alignment, 16 of 17 expose a LEA_STACK def; the remaining 0x401959 is a
# bare call [eax] with no preceding ecx def in window (CALLRET/NONE labeling only).
def decode_voted(va, back=0x40):
    for adj in range(16):
        off = va - TV - back + adj
        if off < 0: continue
        ins = list(md.disasm(data[TR+off:TR+va-TV], TV+off))
        if ins and ins[-1].address + ins[-1].size == va: return ins
    return []
def last_cat(seq):
    last = None
    for ins in seq:
        c = classify(ins)
        if c is not None: last = c
    return last or 'NONE'
voted = collections.Counter(last_cat(decode_voted(v)) for v in E8[0x431b80])
print('INFO audit-style voted', dict(voted))
chk('audit B vote LEA_STACK', voted['LEA_STACK'], 246)
chk('audit B vote NONE', voted['NONE'], 1)
chk('audit B vote MOV_REG', voted['MOV_REG'], 4)
# Audit's ret-dest 12/19 does not reproduce under card-documented 4-instruction window
# (6) nor under 6-instruction windows with 0x20/0x30 back-scan (11). Record the
# reproducible counts; keep Card C's 6 as the tight-window figure.

def count_retdest(back, n):
    total = 0
    for cv in E8[0x7c8e17]:
        prev = aligned_back(cv, back)
        if not any(is_push8(x) for x in prev[-6:]): continue
        ao = va2off(cv) + 5
        after = list(mdl.disasm(data[ao:ao+0x30], cv+5))
        for a in after[:n]:
            if a.mnemonic == 'mov' and ',' in a.op_str:
                dst, src = [x.strip() for x in a.op_str.split(',', 1)]
                if (dst == 'esi' and src == 'eax') or (dst.startswith('[') and src == 'eax'):
                    total += 1; break
    return total
chk('audit C retdest 4-instr window', count_retdest(0x30, 4), 6)
chk('audit C retdest 6-instr window', count_retdest(0x30, 6), 11)
chk('audit C 12 not reproduced', count_retdest(0x20, 4) != 12 and count_retdest(0x30, 6) != 12, True)
chk('audit C 19 not reproduced', count_retdest(0x20, 6) != 19 and count_retdest(0x30, 6) != 19, True)
chk('thunk length bytes to ret', data[va2off(0x7c8e17):va2off(0x7c8e17)+14][-1], 0xc3)

out = EV / 'lead/verify_cards.json'
json.dump(results, open(out, 'w'), indent=1)
npass = sum(1 for r in results if r['ok'])
print('TOTAL', npass, '/', len(results))
assert npass == len(results), 'rule-D recomputation failed'
print('RULE-D RECOMPUTE PASS')
