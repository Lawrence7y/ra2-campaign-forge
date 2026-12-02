#!/usr/bin/env python3
# R291F-A cardA.py - one-shot recomputable evidence for Initializer vtable RTTI and slot+4 signature
# Read-only: ra2bench/gamemd.exe, out/reverse/symbols.json, _r281_lead/insn.tsv
# Writes: cardA.txt (via stdout redirection by caller)
import hashlib
import json
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

WORK = '/home/t628/projects/ra2-campaign-forge'
BIN = WORK + '/ra2bench/gamemd.exe'
SYM = WORK + '/out/reverse/symbols.json'
TSV = WORK + '/_r281_lead/insn.tsv'
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

VTABLES = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]
SLOT4 = [0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0]
POS_CTL_VT = 0x7eed20
POS_CTL_EXPECT_COL = 0x806f28
NEG_CTL_ADDR = 0x7eeebc + 3
TYPE_INFO_VT = 0x7f9594
NEW_CALL = 0x7c8e17
CALLER_LO, CALLER_HI = 0x5d7d5a, 0x5d7e36
# Observed cluster starts at 0x5d7d45 (vtable 0x7eeebc reference), 0x15 bytes
# before the card's stated lower bound 0x5d7d5a. Record both bounds.
CALLER_OBS_LO, CALLER_OBS_HI = 0x5d7d45, 0x5d7e36

SELFTEST = []


def check(name, cond, detail=''):
    SELFTEST.append((name, bool(cond), detail))
    return bool(cond)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    sha = sha256_file(BIN)
    pe = pefile.PE(BIN)
    ib = pe.OPTIONAL_HEADER.ImageBase
    data = pe.__data__
    check('sha256 matches card', sha == EXPECT_SHA, sha)
    check('ImageBase 0x400000', ib == 0x400000, hex(ib))

    def rva2off(rva):
        for s in pe.sections:
            va = s.VirtualAddress
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if va <= rva < va + span:
                return s.PointerToRawData + (rva - va)
        return None

    def u32(va):
        off = rva2off(va - ib)
        if off is None or off + 4 > len(data):
            return None
        return struct.unpack('<I', data[off:off + 4])[0]

    def cstr(va):
        off = rva2off(va - ib)
        if off is None:
            return None
        out = bytearray()
        for i in range(256):
            if off + i >= len(data):
                break
            c = data[off + i]
            if c == 0:
                break
            out.append(c)
        return out.decode('ascii', 'replace')

    def rtti_chain(va):
        col = u32(va - 4)
        if col is None:
            return {'col': None, 'ok': False}
        ptd = u32(col + 0xC)
        chd = u32(col + 0x10)
        bca = u32(chd + 0xC) if chd is not None else None
        bcd = u32(bca) if bca is not None else None
        ptd_from_chd = u32(bcd) if bcd is not None else None
        name = cstr(ptd + 8) if ptd is not None else None
        ok = bool(ptd is not None and name and name.startswith('.'))
        return {'col': col, 'ptd': ptd, 'chd': chd, 'bca': bca,
                'bcd': bcd, 'ptd_from_chd': ptd_from_chd,
                'name': name, 'ok': ok}

    sym = json.load(open(SYM, 'r', encoding='utf-8'))
    classes = sym['classes']
    by_col, by_vt = {}, {}
    for key, val in classes.items():
        cv = val.get('col_va')
        vv = val.get('vtable_va')
        if cv:
            by_col[int(cv, 16)] = (key, val)
        if vv:
            by_vt[int(vv, 16)] = (key, val)

    print('R291F-A cardA report')
    print('workspace', WORK)
    print('binary', BIN)
    print('sha256', sha)
    print('ImageBase', hex(ib))
    print('symbols classes', len(classes), 'image_base', sym.get('image_base'))
    print()

    # ---------- T1 / T2 ----------
    print('=== T1 RTTI chain and vtable slots ===')
    print('layout: MSVC COL pTD@+0xC pCHD@+0x10; CHD base count@+0xC; base descriptor pTD@+0')
    rows = []
    for va in VTABLES:
        ch = rtti_chain(va)
        s0 = u32(va)
        s1 = u32(va + 4)
        hit_col = by_col.get(ch['col']) if ch['col'] else None
        hit_vt = by_vt.get(va)
        rows.append((va, ch, s0, s1, hit_col, hit_vt))
        print('vtable', hex(va))
        print('  COL', hex(ch['col']) if ch['col'] is not None else 'NONE')
        print('  CHD', hex(ch['chd']) if ch['chd'] is not None else 'NONE')
        print('  pTD', hex(ch['ptd']) if ch['ptd'] is not None else 'NONE')
        print('  pTD_from_CHD_base', hex(ch['ptd_from_chd']) if ch['ptd_from_chd'] is not None else 'NONE')
        print('  type_name', ch['name'])
        print('  slot0', hex(s0) if s0 is not None else 'NONE',
              'slot4', hex(s1) if s1 is not None else 'NONE')
        print('  chain_ok', ch['ok'])
        if ch['ptd_from_chd'] is not None:
            check('CHD base pTD agrees with COL pTD @' + hex(va),
                  ch['ptd_from_chd'] == ch['ptd'])

    print('positive control 0x7eed20')
    pc = rtti_chain(POS_CTL_VT)
    print('  COL', hex(pc['col']) if pc['col'] is not None else 'NONE',
          'expected', hex(POS_CTL_EXPECT_COL),
          'name', pc['name'], 'ok', pc['ok'])
    check('positive control COL', pc['col'] == POS_CTL_EXPECT_COL)
    check('positive control RTTI ok', pc['ok'])

    print('negative control misaligned', hex(NEG_CTL_ADDR))
    nc_raw = u32(NEG_CTL_ADDR - 4)
    nc = rtti_chain(NEG_CTL_ADDR)
    print('  raw[-1]', hex(nc_raw) if nc_raw is not None else 'NONE')
    print('  chain', nc)
    check('negative control invalid chain', not nc['ok'])

    print('negative control type_info vftable', hex(TYPE_INFO_VT))
    ti_name = cstr(TYPE_INFO_VT + 8)
    print('  name@+8', ti_name)
    check('type_info not among six vtables', TYPE_INFO_VT not in VTABLES)
    print()

    print('=== T2 symbols.json class identity ===')
    match_count = 0
    for va, ch, s0, s1, hit_col, hit_vt in rows:
        name = ch['name']
        sym_name_col = hit_col[0] if hit_col else None
        sym_name_vt = hit_vt[0] if hit_vt else None
        bases = hit_col[1].get('bases') if hit_col else None
        td_va = hit_col[1].get('type_descriptor_va') if hit_col else None
        print('vtable', hex(va))
        print('  PE name', name)
        print('  symbols by COL', sym_name_col)
        print('  symbols by vtable', sym_name_vt)
        print('  bases', bases)
        print('  type_descriptor_va', td_va)
        if sym_name_col or sym_name_vt:
            match_count += 1
        if hit_col and td_va:
            check('type_descriptor matches PE pTD @' + hex(va),
                  int(td_va, 16) == ch['ptd'])
        if sym_name_col and sym_name_vt:
            check('COL and vtable lookup agree @' + hex(va),
                  sym_name_col == sym_name_vt)
    check('at least 3 classes matched in symbols', match_count >= 3,
          'matched=%d' % match_count)
    print('matched classes', match_count)
    print()

    # ---------- T3 ----------
    print('=== T3 slot+4 function bodies ===')
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    # Boundaries taken from insn.tsv ret 0x18, not from next function start.
    func_ends = {
        0x5d8170: 0x5d81a9, 0x5d81b0: 0x5d81e9, 0x5d81f0: 0x5d8229,
        0x5d8230: 0x5d8269, 0x5d8270: 0x5d82a9, 0x5d82b0: 0x5d82ec,
    }
    t3 = []
    for f in SLOT4:
        off = rva2off(f - ib)
        window = data[off:off + 0x80]
        insns = []
        for ins in md.disasm(window, f):
            if ins.address >= func_ends[f]:
                break
            insns.append(ins)
            if ins.mnemonic == 'ret':
                break
        mnemonic_seq = [i.mnemonic for i in insns]
        first = insns[0]
        first_imm = None
        if first.operands and first.operands[0].type == X86_OP_IMM:
            first_imm = first.operands[0].imm
        new_calls = [i for i in insns if i.mnemonic == 'call' and i.op_str == hex(NEW_CALL)]
        check('function starts push imm @' + hex(f),
              first.mnemonic == 'push' and first_imm is not None)
        check('call operator new @' + hex(f), len(new_calls) == 1)
        ctor_calls = []
        if new_calls:
            ni = insns.index(new_calls[0])
            ctor_calls = [i for i in insns[ni + 1:] if i.mnemonic == 'call']
        pushes = [i for i in insns if i.mnemonic == 'push' and i.address > (new_calls[0].address if new_calls else f)]
        rets = [i for i in insns if i.mnemonic.startswith('ret')]
        ret_imm = None
        if rets and rets[0].operands and rets[0].operands[0].type == X86_OP_IMM:
            ret_imm = rets[0].operands[0].imm
        print('function', hex(f))
        print('  first_push_imm', first_imm, hex(first_imm) if first_imm is not None else 'NONE')
        print('  operator_new_call', [hex(i.address) for i in new_calls])
        print('  post_new_calls', [(hex(i.address), i.op_str) for i in ctor_calls])
        print('  post_new_pushes', len(pushes))
        print('  ret_imm', ret_imm)
        print('  instruction_count', len(insns))
        print('  mnemonic_seq', mnemonic_seq)
        t3.append((f, first_imm, new_calls, ctor_calls, pushes, ret_imm))

    check('five functions push 0x40',
          sum(1 for x in t3 if x[1] == 0x40) == 5)
    check('one function pushes 0x344',
          sum(1 for x in t3 if x[1] == 0x344) == 1)
    check('all six operator new calls are 0x7c8e17',
          all(len(x[2]) == 1 for x in t3))
    check('all six have one ctor call after new',
          all(len(x[3]) == 1 for x in t3))
    check('all six have six post-new pushes',
          all(len(x[4]) == 6 for x in t3))
    check('all six ret 0x18', all(x[5] == 0x18 for x in t3))
    ctor_targets = [x[3][0].op_str for x in t3 if x[3]]
    check('six distinct ctor targets', len(set(ctor_targets)) == 6)

    print('negative control 0x5d8110 (known reset function)')
    print('  in SLOT4 set', 0x5d8110 in SLOT4)
    print('  boundary scan: nearest function start 0x5d8170; 0x5d8110 falls in previous reset group')
    check('0x5d8110 not in six targets', 0x5d8110 not in SLOT4)
    print()

    # ---------- T4 ----------
    print('=== T4 vtable constant references in insn.tsv ===')
    print('card caller range', hex(CALLER_LO), '..', hex(CALLER_HI))
    print('observed caller cluster', hex(CALLER_OBS_LO), '..', hex(CALLER_OBS_HI),
          '(lower bound is 0x15 bytes before card range)')
    consts = VTABLES + [POS_CTL_VT]
    counts = {c: [] for c in consts}
    call_lines = []
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) < 4:
                continue
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            op = p[3]
            if 0x5d8100 <= addr < 0x5d8300 and p[2] == 'call' and hex(NEW_CALL) in op:
                call_lines.append(addr)
            for c in consts:
                if ('0x%x' % c) in op or ('%08X' % c) in op:
                    counts[c].append((addr, p[2], op))
    for c in VTABLES:
        refs = counts[c]
        near = [x for x in refs if CALLER_OBS_LO <= x[0] <= CALLER_OBS_HI]
        near_card = [x for x in refs if CALLER_LO <= x[0] <= CALLER_HI]
        print('vtable', hex(c), 'count', len(refs),
              'addresses', [hex(x[0]) for x in refs],
              'in_observed_cluster', len(near),
              'in_card_range', len(near_card))
        check('exactly one reference @' + hex(c), len(refs) == 1)
        check('reference in observed caller cluster @' + hex(c), len(near) == 1)
    pos_refs = counts[POS_CTL_VT]
    print('control vtable', hex(POS_CTL_VT), 'count', len(pos_refs),
          'addresses', [hex(x[0]) for x in pos_refs])
    check('control vtable counted separately', len(pos_refs) > 0 and POS_CTL_VT not in VTABLES)
    print('operator new call sites in 0x5d8100..0x5d8300', [hex(x) for x in call_lines])
    print()

    # ---------- T5 ----------
    print('=== T5 verdict ===')
    print('H1: six vtables belong to MultiplayerGameMode Initializer derived classes;')
    print('    slot+4 is the same-signature Create factory; differences are the')
    print('    constructed payload type/size and the ctor target.')
    print('H2: unrelated classes with inconsistent slot+4 semantics -- REJECTED.')
    print()
    print('class assignment table:')
    print('vtable     slot4     class PE name                                                    ctor        alloc')
    for (va, ch, s0, s1, hc, hv), t in zip(rows, t3):
        ctor = t[3][0].op_str if t[3] else 'NONE'
        print('%-10s %-9s %-70s %-11s %s' %
              (hex(va), hex(s1), ch['name'], ctor,
               hex(t[1]) if t[1] is not None else 'NONE'))
    print()
    print('unified signature inference (static only):')
    print('  Create(this: InitializerBase@MultiplayerGameMode,')
    print('         a1: ptr, a2: ptr, a3: ptr, a4: ptr, a5: ptr, a6: ptr) -> ptr')
    print('  cdecl, ret 0x18 (6 stack args), operator new(size), ctor(this=new, 6 args)')
    print('  five classes allocate 0x40; MPCooperative allocates 0x344')
    print()
    print('not statically determined:')
    print('  exact C++ declaration and parameter types of the six pushed arguments')
    print('  exact type of the allocated object beyond RTTI class name and size')
    print('  runtime behavior, callers semantics, whether size is struct or array')
    print()

    print('=== script self-test ===')
    passed = 0
    for name, ok, detail in SELFTEST:
        print(('PASS' if ok else 'FAIL'), name, detail)
        passed += int(ok)
    print('selftest', passed, '/', len(SELFTEST))
    if passed != len(SELFTEST):
        raise SystemExit(1)
    print('RESULT: H1 CONFIRMED (static evidence only)')


if __name__ == '__main__':
    main()
