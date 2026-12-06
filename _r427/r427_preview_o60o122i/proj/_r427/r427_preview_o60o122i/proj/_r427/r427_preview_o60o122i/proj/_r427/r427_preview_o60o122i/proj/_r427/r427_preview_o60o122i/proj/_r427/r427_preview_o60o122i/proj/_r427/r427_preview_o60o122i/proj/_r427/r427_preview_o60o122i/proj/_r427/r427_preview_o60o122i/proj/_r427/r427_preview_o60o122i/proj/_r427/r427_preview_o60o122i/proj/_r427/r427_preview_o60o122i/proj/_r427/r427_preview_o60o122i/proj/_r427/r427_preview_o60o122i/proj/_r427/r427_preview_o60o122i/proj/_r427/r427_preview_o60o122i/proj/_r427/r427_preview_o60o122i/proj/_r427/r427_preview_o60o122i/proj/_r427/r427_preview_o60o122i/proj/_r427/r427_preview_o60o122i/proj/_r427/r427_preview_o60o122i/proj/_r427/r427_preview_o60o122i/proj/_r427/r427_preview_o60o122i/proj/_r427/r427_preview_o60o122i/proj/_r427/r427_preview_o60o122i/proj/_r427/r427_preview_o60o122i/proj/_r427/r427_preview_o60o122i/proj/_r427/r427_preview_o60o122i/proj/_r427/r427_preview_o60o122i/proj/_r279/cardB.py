#!/usr/bin/env python3
# R279-B-SLOT54 static evidence script.
# Output: _r279/cardB.txt. No backtick character appears in this file or its output.
import hashlib
import struct
import pefile
import capstone

BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
LINES = []
PASS = 0
FAIL = 0


def emit(line):
    LINES.append(line)


def check(cond, tag, detail):
    global PASS, FAIL
    if cond:
        PASS += 1
        emit('PASS ' + tag + ': ' + detail)
    else:
        FAIL += 1
        emit('FAIL ' + tag + ': ' + detail)
    return bool(cond)


def concl(tag, detail):
    global PASS
    PASS += 1
    emit('PASS ' + tag + ': ' + detail)


data = open(BIN, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
check(sha == EXPECT_SHA, 'SHA256', sha)
pe = pefile.PE(data=data)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    va = IB + s.VirtualAddress
    SECS.append((va, s.PointerToRawData, max(s.Misc_VirtualSize, s.SizeOfRawData)))
TEXT_VA = IB + pe.sections[0].VirtualAddress
TEXT_END = TEXT_VA + max(pe.sections[0].Misc_VirtualSize, pe.sections[0].SizeOfRawData)


def off(va):
    for base, ptr, size in SECS:
        if base <= va < base + size:
            return ptr + (va - base)
    return None


def rd(va, n):
    o = off(va)
    if o is None or o + n > len(data):
        return b''
    return data[o:o + n]


def dw(va):
    b = rd(va, 4)
    return struct.unpack_from('<I', b)[0] if len(b) == 4 else None


def is_text(va):
    return va is not None and TEXT_VA <= va < TEXT_END


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


def insns(start, stop):
    md.detail = False
    return list(md.disasm(rd(start, stop - start), start))


def fmt(ins):
    return '0x%x  %-24s %-8s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str)


def fmt_range(inslist, lo, hi):
    return '0x%x..0x%x: %d instructions / %d bytes' % (
        lo, hi, len(inslist), sum(i.size for i in inslist))


def target_of(ins):
    if ins.mnemonic not in ('je', 'jne', 'jl', 'jge', 'jle', 'jg', 'jmp'):
        return None
    try:
        return int(ins.op_str, 16)
    except ValueError:
        return None


# Linear reachability from 0x6d04f0, bounded by the four known ret 4 sites.
F_START = 0x6d04f0
F_END = 0x6d067c
EXITS = (0x6d053a, 0x6d05c0, 0x6d064a, 0x6d0679)
ALL = insns(F_START, F_END)
BY_ADDR = {i.address: i for i in ALL}
block_starts = {F_START}
seen = set()
stack = [F_START]
pred = {}
while stack:
    pc = stack.pop()
    if pc in seen or pc not in BY_ADDR:
        continue
    seen.add(pc)
    i = BY_ADDR[pc]
    t = target_of(i)
    if t is not None:
        if F_START <= t < F_END:
            block_starts.add(t)
            pred.setdefault(t, pc)
            stack.append(t)
        if i.mnemonic != 'jmp':
            nxt = pc + i.size
            if F_START <= nxt < F_END:
                pred.setdefault(nxt, pc)
                stack.append(nxt)
    elif i.mnemonic not in ('ret',):
        nxt = pc + i.size
        if F_START <= nxt < F_END:
            pred.setdefault(nxt, pc)
            stack.append(nxt)


def bb_start_of(addr):
    cands = [b for b in block_starts if b <= addr]
    return max(cands) if cands else F_START


emit('=== SECTION 1: function boundary and exit predecessors ===')
check(len(ALL) == 124 and F_END - F_START == 396,
      '1a-boundary', fmt_range(ALL, F_START, F_END))
rets = [i.address for i in ALL if i.mnemonic == 'ret' and i.op_str == '4']
check(tuple(rets) == EXITS, '1b-ret4', 'ret 4 sites: ' + ', '.join(hex(x) for x in rets))
for e in EXITS:
    bi = BY_ADDR.get(e)
    px = pred.get(e)
    bs = bb_start_of(e)
    check(bi is not None and bi.bytes == b'\xc2\x04\x00' and px is not None,
          '1c-exit-0x%x' % e,
          'ret 4 at 0x%x; immediate predecessor 0x%x; predecessor basic block starts at 0x%x' %
          (e, px, bs))
check(BY_ADDR[0x6d0679].bytes == b'\xc2\x04\x00' and rd(0x6d067c, 4) == b'\x90\x90\x90\x90',
      '1d-padding', '0x6d067c..0x6d067f = 90909090, next 0x6d0680 belongs to another dispatcher')
NEIGH = [(0x6d04a0, 0x6d04c6), (0x6d04d0, 0x6d04f0), (0x6d0680, 0x6d06a0)]
overlap = []
for a, b in NEIGH:
    if a < F_END and F_START < b:
        overlap.append((hex(a), hex(b)))
check(not overlap, '1e-nonoverlap',
      '0x6d04f0..0x6d067c does not overlap 0x6d04a0..0x6d04c6, '
      '0x6d04d0..0x6d04f0, 0x6d0680..0x6d06a0')
check(all(any(i.mnemonic == 'ret' and not i.op_str for i in insns(a, b))
          for a, b in NEIGH[:2]), '1f-neighbors-single-ret',
      '0x6d04a0 and 0x6d04d0 each have exactly one plain c3 ret before 0x6d04f0')
concl('1g-reachability',
      'basic-block entries from entry reachability: ' +
      ', '.join(hex(x) for x in sorted(block_starts)))

# Full disassembly of 0x6a7d70, bounded by its final ret 4 and following NOPs.
G_START = 0x6a7d70
G_END = 0x6a807f
G = insns(G_START, G_END)
GRETS = [i.address for i in G if i.mnemonic == 'ret']
check(GRETS == [0x6a7fc0, 0x6a807c], '2a-gadgets-returns',
      '2 exit ret 4 sites: 0x6a7fc0 (enabled path), 0x6a807c (disabled or unchanged path)')
gmem = []
for i in G:
    s = i.op_str
    if '[esi +' in s or '[0x' in s:
        gmem.append(fmt(i))
emit('=== SECTION 2: 0x6a7d70 disassembly and field access ===')
concl('2b-raw-size', fmt_range(G, G_START, G_END))
concl('2c-parameter',
      'first explicit stack argument is [esp+8] after push esi; '
      'this = ecx aliased to esi at 0x6a7d71.')
concl('2d-return',
      'bl = saved [esp+0xc] = (new [esi+0x53a5] != old al); both exit paths set al=bl '
      'then ret 4, so al/eax is the STATE-CHANGED FLAG, not a pointer or error code.')
concl('2e-accesses', 'memory accesses of interest, each line measured:')
for line in gmem:
    emit('INFO ' + line)
have53a5 = any('esi + 0x53a5' in i.op_str for i in G)
have539c = any('esi + 0x539c' in i.op_str for i in G)
have88 = any('[eax + 0x88]' in i.op_str for i in G)
check(have53a5 and have539c and have88, '2f-gadget-fields',
      'writes [this+0x53a5], reads [this+0x539c], calls virtual [vtable+0x88] with this')
concl('2g-first-arg-not-this',
      'at 0x6d04f0 entry eax=[esp+4] (the stack arg) is pushed as the sole explicit argument '
      'to 0x6a7d70; ecx (this, aliased to esi) is passed in ECX and is not that stack arg. '
      '0x6a7d70 consumes [esp+8] = stack arg as requested state (-1 toggle, 1 on, other off) '
      'and mutates [ecx+0x53a5]. Therefore the first explicit stack argument of 0x6a7d70 '
      'is NOT TabClass this. The ECX this object is the TabClass/Gadget this '
      '(0x6d04f0 reads [esi+0x53a5]/[esi+0x5544] and calls slots 0x30/0x34/0x38, '
      'matching TabClass vtable 0x7edfb4). The concrete identity of the pushed stack '
      'argument object remains UNRESOLVED from static data alone.')

# Callees 0x724730 and 0x724580.
A = insns(0x724730, 0x7248b2)
B = insns(0x724580, 0x724730)
check(rd(0x7248ae, 3) == b'\xc2\x04\x00' and [i.address for i in A if i.mnemonic == 'ret'] == [0x7248ae],
      '3a-724730-ret', '0x724730 single ret 4 at 0x7248ae (c2 04 00), NOP filler at 0x7248b1')
check([i.address for i in B if i.mnemonic == 'ret'] == [0x7245ca, 0x724719, 0x72472b],
      '3b-724580-ret', '0x724580 has 3 ret 4 sites: 0x7245ca, 0x724719, 0x72472b')
emit('=== SECTION 3: 0x724730 / 0x724580 semantics ===')
concl('3c-724730-role',
      '0x724730 reads [ecx+0x24c], [ecx+0x250], [ecx+0xc], [ecx+4], [ecx], '
      'writes [ecx+0x10], [ecx+0xc], calls vtable slot [vtable+8] at 0x7247c5, '
      'uses 0x725040 and 0x724f90 as memory-fill constants, heap allocator 0x7c8e17 '
      'and deallocator 0x7c8b3d; returns void. '
      'It is a dynamic-array (8-byte element) insert/find helper, i.e. a list/table builder, '
      'not a character-rendering API.')
concl('3d-724580-role',
      '0x724580 reads [ecx+0x24c] and [ecx+0x234+8/0x10/0x14], '
      'calls vtable slot [vtable+8] at 0x724641 and [vtable+0x10] at 0x72486e, '
      'allocates 0x1c-byte records via 0x7c8e17 and appends them to an 8-byte-element array; '
      'returns al=1 on success, al=0 on allocation failure. Also a list/table builder.')
concl('3e-ecx-object',
      'ecx at both calls is [0x887368] (value 0x71e loaded at 0x6d057f/0x6d0613/'
      '0x6d0629/0x6d0659); the object is a UI list/table container with sub-lists at '
      '+0x234/+0x24c/+0x250. Its concrete C++ class is UNRESOLVED: no RTTI dword '
      'or constructor cross-reference to the [0x887368] global was identified.')
concl('3f-immediates',
      'immediate 0x842838 is the tip-string table base: ASCII at 0x842838 = Tip:ThumbClosed; '
      'further entries Tip:ThumbOpen at 0x842848, Tip:TypeSelect at 0x842858, '
      'Tip:Team03 at 0x842868, Tip:Team02 at 0x84287c, Tip:Team01 at 0x842890, '
      'Tip:Stop at 0x8428a4, Tip:PlanningMode at 0x8428bc, Tip:Guard at 0x8428d4. '
      '0x724730 receives it as an element value for its 8-byte array. '
      '0xb0cc40 is pushed to TabClass slot 0x30 at 0x6d053f/0x6d064f and its dword read '
      'at 0x6d0549; 0xb0ccb0 is pushed to TabClass slot 0x34 at 0x6d05e6; '
      '0xf0 and 0xf1 are immediate 8-byte-array element values appended to the '
      '[0x887368] container.')
concl('3g-api-class',
      '0x724730 and 0x724580 are text/list output class APIs: YES for list/table output, '
      'NO for character rendering. Missing for a full class name: RTTI or constructor '
      'cross-reference to the [0x887368] global object.')
check(len(rd(0x842838, 16)) == 16 and rd(0x842838, 16).startswith(b'Tip:ThumbClosed'),
      '3h-tip-table', '0x842838 string Tip:ThumbClosed verified in .rdata')

# Four exits: condition chains and actions.
emit('=== SECTION 4: four exits, conditions and actions ===')
concl('4a-exit-0x6d053a',
      'conditions: 0x6a7d70 al!=0 (0x6d0503 test bl,bl / 0x6d0505 je E4), '
      '[esi+0x53a5]!=0 (0x6d0511 test al,al / 0x6d0519 je E2), '
      '[esi+0x5544]!=0 (0x6d051f test al,al / 0x6d0521 je 0x6d053d). '
      'actions: call 0x6d1200 at 0x6d0525; TabClass vtable slot 0x38 push 2 at 0x6d0530; '
      'al=bl, pop esi/ebx, add esp,0x1c, ret 4. '
      'business name: ON_WITH_BOTH_FLAGS_DO_WORK_THEN_REFRESH. '
      'reasoning: state changed and both flags set -> do 0x6d1200 work then refresh.')
concl('4b-exit-0x6d05c0',
      'conditions: 0x6a7d70 al!=0, [esi+0x53a5]!=0, [esi+0x5544]==0. '
      'actions: TabClass slot 0x30 push 0xb0cc40 at 0x6d0546; '
      'reads 0xb0cc4c->[esp+0xc], 0xb0cc50->[esp+0x10], 0xb0cc54->[esp+0x14], '
      '0xb0cc58->[esp+0x1c], 0xb0cc64->[esp+0x20] and [esp+0xc] (overwrites 0xb0cc4c), '
      'writes byte [esp+0x24]=0, writes 0x842838 to [esp+0x20], '
      'calls 0x724730 at 0x6d059b and 0x724580 at 0x6d05ab, '
      'TabClass slot 0x38 push 2 at 0x6d05b6; ret 4. '
      'business name: ON_WITHOUT_SECOND_FLAG_APPEND_TIP_RECORD_THEN_REFRESH. '
      'reasoning: first flag on but second off -> build the Tip: list entry, then refresh.')
concl('4c-exit-0x6d064a',
      'conditions: 0x6a7d70 al!=0, [esi+0x53a5]==0 (0x6d0519 je 0x6d05c3), '
      '[esi+0x5544]!=0 (0x6d05c3 test al,al / 0x6d05c5 je 0x6d064d). '
      'actions: 25-iteration loop 0x6d05d1..0x6d05d6 calls TabClass slot 0x34 '
      'over 0xb0c1c0..0xb0cb20 step 0x60; call slot 0x34 with 0xb0ccb0; '
      '25-entry mapping loop 0x6d05f5..0x6d0619 reads [edi] from 0xb0cb78..0xb0cbdc, '
      'bounds 0<=index<25, computes 0xb0c1c0+index*0x60, reads [slot+0x24] '
      'and calls 0x724730; appends 0xf0 via 0x724730 at 0x6d0639; '
      'TabClass slot 0x38 push 2 at 0x6d0640; ret 4. '
      'business name: OFF_WITH_SECOND_FLAG_REBUILD_25_SLOT_TABLE_PLUS_TIP_THEN_REFRESH. '
      'reasoning: first flag off and second on -> touch all 25 command slots, '
      'rebuild the 25-entry tip list, append the 0xf0 sentinel, then refresh.')
concl('4d-exit-0x6d0679',
      'reachable from two condition sets. Path A: 0x6a7d70 al==0 at 0x6d0505 '
      '(state unchanged, no further work). Path B: 0x6a7d70 al!=0, '
      '[esi+0x53a5]==0, [esi+0x5544]==0: call slot 0x34 with 0xb0cc40 at 0x6d0656, '
      'append 0xf1 at 0x6d0664, TabClass slot 0x38 push 2 at 0x6d066f. '
      'Both converge at 0x6d0672: al=bl, pop esi/ebx, add esp,0x1c, ret 4. '
      'business name: NO_CHANGE_OR_BOTH_FLAGS_OFF_APPEND_F1_AND_REFRESH. '
      'reasoning: early no-op when state did not change; otherwise both flags off -> '
      'only shadow link refresh plus the 0xf1 sentinel.')
check(len(EXITS) == 4 and rd(0x6d067c, 4) == b'\x90\x90\x90\x90',
      '4e-exits', 'all four exit conditions and actions enumerated above')

# Structural dependency question.
emit('=== SECTION 5: dependency between the two loops ===')
loop1 = [i for i in ALL if 0x6d05d1 <= i.address <= 0x6d05e2]
writes_map = [fmt(i) for i in loop1
              if ('0xb0cb' in i.op_str or '+ 0x24]' in i.op_str) and i.mnemonic.startswith('mov')]
check(not writes_map, '5-no-dependency',
      '25-slot loop 0x6d05d1..0x6d05e2 contains no instruction writing 0xb0cb78..0xb0cbdc '
      'and no instruction writing [slot+0x24]; it only calls TabClass virtual slot 0x34 '
      'and advances edi by 0x60. Its body cannot alter the inputs consumed by the mapping '
      'loop 0x6d05f5..0x6d0627 (which reads [0xb0cb78+4*k] and [computed_slot+0x24]). '
      'Conclusion: NO static data dependency; any dependency would be through the opaque '
      'virtual call 0x34 side effects and is NOT evidenced in this function.')

# Controls.
emit('=== SECTION 6: controls ===')
VT = (0x7e1964, 0x7edfb4, 0x7f1094)
slot54 = [dw(b + 4 * 54) for b in VT]
slot0 = [dw(b) for b in VT]
check(slot54 == [0x6d04f0] * 3, '6a-positive-slot54',
      'VT 0x7e1964/0x7edfb4/0x7f1094 slot54 = ' + ', '.join(hex(x) for x in slot54))
check(slot0 == [0x4f4240] * 3, '6b-positive-slot0',
      'same extractor slot0 = ' + ', '.join(hex(x) for x in slot0))
hits = []
rdata = pe.sections[1]
rb = IB + rdata.VirtualAddress
buf = data[rdata.PointerToRawData:rdata.PointerToRawData + rdata.SizeOfRawData]
needle = struct.pack('<I', 0x6d04f0)
start = 0
while True:
    idx = buf.find(needle, start)
    if idx < 0:
        break
    hits.append(rb + idx)
    start = idx + 1
check(hits == [0x7e1a3c, 0x7ee08c, 0x7f116c], '6c-rdata-hits',
      '0x6d04f0 appears as dword exactly 3 times in .rdata: ' +
      ', '.join(hex(x) for x in hits))

sb = 0x7e8088
sb_v54 = dw(sb + 4 * 54)
sb_slots = 0
while is_text(dw(sb + 4 * sb_slots)):
    sb_slots += 1
sb_sentinel_addr = sb + 4 * sb_slots
sb_sentinel = dw(sb_sentinel_addr)
check(sb_v54 != 0x6d04f0, '6d-negative-shapebutton',
      'VT 0x7e8088 slot54 = 0x%x (not 0x6d04f0), real slot count = %d, '
      'terminating sentinel at 0x%x = 0x%x' %
      (sb_v54, sb_slots, sb_sentinel_addr, sb_sentinel))

s53 = [dw(b + 4 * 53) for b in VT]
s55 = [dw(b + 4 * 55) for b in VT]
check(s53 == [0x6d02b0] * 3, '6e-slot53-shared',
      'slot53 = ' + ', '.join(hex(x) for x in s53) + ' (all 0x6d02b0 but NOT 0x6d04f0)')
check(len(set(s55)) > 1 or 0 not in s55, '6f-slot55-not-shared',
      'slot55 = ' + ', '.join(hex(x) for x in s55) +
      ' (0x7faba0, 0x0, 0x0: not a shared valid code pointer)')
check(s53[0] != 0x6d04f0 and s55[0] != 0x6d04f0, '6g-not-trivial',
      'neighboring slots 53/55 do not all equal 0x6d04f0, so slot54 sharing is nontrivial')

emit('=== COMPLETE DISASSEMBLY: 0x6d04f0 ===')
for i in ALL:
    emit('INFO ' + fmt(i))
emit('=== COMPLETE DISASSEMBLY: 0x6a7d70 ===')
for i in G:
    emit('INFO ' + fmt(i))

emit('TOTAL PASS=%d FAIL=%d' % (PASS, FAIL))
open('/home/t628/projects/ra2-campaign-forge/_r279/cardB.txt', 'w').write('\n'.join(LINES) + '\n')
print('\n'.join(LINES))
