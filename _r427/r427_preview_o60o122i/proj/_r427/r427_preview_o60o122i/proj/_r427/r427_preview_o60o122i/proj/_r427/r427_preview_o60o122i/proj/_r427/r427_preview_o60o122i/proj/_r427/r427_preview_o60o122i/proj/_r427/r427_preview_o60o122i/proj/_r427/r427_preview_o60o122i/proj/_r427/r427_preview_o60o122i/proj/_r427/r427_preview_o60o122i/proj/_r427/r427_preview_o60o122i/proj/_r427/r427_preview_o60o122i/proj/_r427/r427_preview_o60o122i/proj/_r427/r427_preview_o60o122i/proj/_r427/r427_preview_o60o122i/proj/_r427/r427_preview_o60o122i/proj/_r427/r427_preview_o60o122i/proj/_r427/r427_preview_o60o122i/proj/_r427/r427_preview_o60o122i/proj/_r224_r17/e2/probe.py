#!/usr/bin/env python3
# R224 E2 probe: three CRT heap-adjacent functions, static-only, one-shot.
import sys, os, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile
from capstone import CS_AC_READ, CS_AC_WRITE
from capstone.x86 import (X86_OP_REG, X86_OP_IMM, X86_OP_MEM,
                          X86_REG_EAX, X86_REG_AX, X86_REG_AL, X86_REG_AH)

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
FUNCS = [
    (0x7cf7e8, 264, 0x7cfb12, [0x7c9406, 0x7d0fd8, 0x7d101c]),
    (0x7cfb13, 275, 0x7cfe1b, [0x7c9484, 0x7d0fb6, 0x7d33ab]),
    (0x7cffc8, 259, 0x7d02bd, [0x7d0fa5]),
]
CALLERS = {}
for e, n, r, cs in FUNCS:
    for c in cs:
        CALLERS[c] = e
BOOK_LO, BOOK_HI = 0xb78b80, 0xb78bb0
NOTABLE = {
    'HeapAlloc', 'HeapReAlloc', 'HeapFree', 'HeapCreate', 'HeapDestroy',
    'HeapSize', 'HeapValidate', 'GetProcessHeap', 'VirtualAlloc',
    'VirtualFree', 'RtlSizeHeap', 'RtlAllocateHeap', 'RtlReAllocateHeap',
    'RtlFreeHeap', 'malloc', 'free', 'realloc', 'calloc',
}
EAX_WR = {X86_REG_EAX, X86_REG_AX, X86_REG_AL, X86_REG_AH}

out = []
def p(s=""):
    out.append(str(s))

# ---------- import table ----------
iat = {}
try:
    pe = pefile.PE(L.PATH, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    n_imp = 0
    for de in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        dll = de.dll.decode('latin1') if isinstance(de.dll, bytes) else str(de.dll)
        for imp in de.imports:
            nm = imp.name.decode('latin1') if getattr(imp, 'name', None) else ('ordinal#%s' % imp.ordinal)
            iat[imp.address & 0xffffffff] = '%s!%s' % (dll, nm)
            n_imp += 1
    p("IMPORT_TABLE: entries=%d" % n_imp)
except Exception as ex:
    p("IMPORT_TABLE: WARN parse failed: %r" % ex)

# ---------- helpers ----------
def opdesc(i, op):
    if op is None:
        return '?'
    if op.type == X86_OP_REG:
        try:
            return i.reg_name(op.reg)
        except Exception:
            return 'reg#%d' % op.reg
    if op.type == X86_OP_IMM:
        return hex(op.imm & 0xffffffff)
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.base:
            parts.append(i.reg_name(m.base))
        if m.index:
            parts.append(i.reg_name(m.index) + ('*%d' % m.scale if m.scale != 1 else ''))
        if m.disp:
            parts.append('%+#x' % (m.disp & 0xffffffff if m.disp >= 0 else m.disp))
        return '[' + '+'.join(parts if parts else ['0']) + ']'
    return '?'

def fmt_insn(i):
    return '%08x  %-20s %-8s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str)

def direct_target(i):
    raw = L.bytes_at(i.address, i.size)
    if len(raw) >= 5 and raw[0] == 0xE8:
        rel = int.from_bytes(raw[1:5], 'little', signed=True)
        return (i.address + i.size + rel) & 0xffffffff
    if i.operands and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm & 0xffffffff
    return None

def call_class(i):
    if not i.operands:
        return ('OTHER', None)
    op = i.operands[0]
    if op.type == X86_OP_MEM:
        m = op.mem
        base_name = i.reg_name(m.base) if m.base else ''
        index_name = i.reg_name(m.index) if m.index else ''
        slot = (m.disp & 0xffffffff) if (m.base == 0 and m.index == 0) else None
        return ('MEM', slot, 'ptr[%s%s%s%s]' % (
            base_name, '+' + index_name if index_name else '',
            ('+%#x' % m.disp) if m.disp >= 0 else ('%#x' % m.disp),
            ' direct' if slot is not None else ''))
    if op.type == X86_OP_IMM:
        return ('IMM', direct_target(i), 'rel32')
    if op.type == X86_OP_REG:
        return ('REG', None, i.reg_name(op.reg))
    return ('OTHER', None, '?')

def branch_target(i):
    if i.operands and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm & 0xffffffff
    return None

def is_eax_write(i):
    try:
        _, wr = i.regs_access()
    except Exception:
        return False
    return any(r in EAX_WR for r in wr)

def cfg_window(call_site):
    # Prefer containing function anchored by push ebp / mov ebp,esp.
    lo = max(L.TLO, call_site - 2048)
    tried = 0
    for a in range(call_site - 1, lo - 1, -1):
        if L.u8(a) != 0x55:
            continue
        i1 = L._insn(a + 1)
        if not (i1 and i1.mnemonic == 'mov' and 'ebp' in i1.op_str and 'esp' in i1.op_str):
            continue
        tried += 1
        if tried > 60:
            break
        ins = L.cfg(a, cap=6000)
        addrs = [x.address for x in ins]
        if call_site in addrs:
            return ins, addrs.index(call_site), 'push-ebp CFG @%#x' % a, True
    # Fallback: align <=25 instrs before call from several starts; pick the one
    # with the longest decoded chain (closest to 25), then verify contiguity.
    cands = []
    start_lo = max(L.TLO, call_site - 320)
    for start in range(start_lo, call_site):
        chain = []
        a = start
        for _ in range(60):
            ii = L._insn(a)
            if ii is None or ii.address > call_site:
                break
            if ii.address == call_site:
                if len(chain) <= 25:
                    cands.append((len(chain), start, chain, ii))
                break
            chain.append(ii)
            a = ii.address + ii.size
    if cands:
        _, chosen_start, chain, ci = max(cands, key=lambda x: x[0])
        after = []
        a = ci.address + ci.size
        for _ in range(25):
            ii = L._insn(a)
            if ii is None:
                break
            after.append(ii)
            a = ii.address + ii.size
        src = 'linear-align @%#x (n_before=%d)' % (chosen_start, len(chain))
        return chain + [ci] + after, len(chain), src, True
    # Last resort: rough linear start, mark alignment unknown.
    rough = max(L.TLO, call_site - 200)
    seq = []
    a = rough
    idx = None
    for _ in range(120):
        ii = L._insn(a)
        if ii is None:
            break
        seq.append(ii)
        if ii.address == call_site:
            idx = len(seq) - 1
            break
        a = ii.address + ii.size
    if idx is None:
        return [], None, 'NO-WINDOW', False
    a = call_site + seq[idx].size
    for _ in range(25):
        ii = L._insn(a)
        if ii is None:
            break
        seq.append(ii)
        a = ii.address + ii.size
    return seq, idx, 'rough-linear (alignment UNKNOWN)', False

# ---------- header + selftest ----------
p('=' * 78)
p('R224 E2 PROBE :: three CRT-heap-adjacent functions')
p('binary=%s' % L.PATH)
p('sha256=%s' % L.SHA)
p('=' * 78)
p('SELFTEST')
sha_ok = (L.SHA == EXPECT_SHA)
p('  SHA expect=%s actual=%s -> %s' % (EXPECT_SHA, L.SHA, 'PASS' if sha_ok else 'FAIL'))
selftest = {}
for e, n, r, _ in FUNCS:
    st = L.stats(e)
    selftest[e] = st
    ok = (st.get('insns') == n and st.get('rets') == [hex(r)])
    p('  stats(%#x): insns=%s bytes=%s ret=%s rets=%s -> %s' %
      (e, st.get('insns'), st.get('bytes'), st.get('ret'), st.get('rets'), 'PASS' if ok else 'FAIL'))
    real = L._insn(e)
    anti = L._insn(e + 1)
    p('  anti(%#x): real=%s' % (e + 1, fmt_insn(real) if real else 'UNKNOWN'))
    p('             +1  =%s' % (fmt_insn(anti) if anti else 'UNKNOWN'))
    same = bool(real and anti and real.mnemonic == anti.mnemonic and real.op_str == anti.op_str)
    p('             first-insn identical? %s' % ('YES (recorded)' if same else 'NO'))
p('')

# ---------- A: stats ----------
p('=' * 78)
p('A. L.stats PER FIELD')
for e, _, _, _ in FUNCS:
    st = selftest[e]
    p('  entry=%#x' % e)
    for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last'):
        p('    %-6s = %s' % (k, st.get(k)))
p('')

# ---------- B + C + D ----------
all_insns = {}
for e, _, _, _ in FUNCS:
    ins = L.cfg(e)
    all_insns[e] = ins
    addrs = [x.address for x in ins]
    aset = set(addrs)

    p('=' * 78)
    p('B. FULL INSTRUCTION LIST %#x (%d insns)' % (e, len(ins)))
    for start in range(0, len(ins), 100):
        end = min(start + 100, len(ins))
        p('  --- insns[%d:%d] ---' % (start, end))
        for i in ins[start:end]:
            p('  ' + fmt_insn(i))
    p('')

    # C. basic blocks
    leaders = {addrs[0]} if addrs else set()
    ext_branches = []
    for i in ins:
        if i.mnemonic in L.JCC or i.mnemonic == 'jmp':
            t = branch_target(i)
            if t is not None:
                if t in aset:
                    leaders.add(t)
                else:
                    ext_branches.append((i.address, t))
            if i.mnemonic in L.JCC:
                nxt = i.address + i.size
                if nxt in aset:
                    leaders.add(nxt)
        if i.mnemonic in ('ret', 'retf', 'call'):
            nxt = i.address + i.size
            if nxt in aset:
                leaders.add(nxt)
    ls = sorted(leaders)
    p('C. BASIC BLOCKS %#x' % e)
    p('  total_blocks=%d external_branch_targets=%s' %
      (len(ls), ', '.join('%#x->%#x' % x for x in ext_branches) if ext_branches else 'none'))
    for bi, st in enumerate(ls):
        en = ls[bi + 1] if bi + 1 < len(ls) else (ins[-1].address + ins[-1].size if ins else st)
        blk = [x for x in ins if st <= x.address < en]
        if not blk:
            continue
        last = blk[-1]
        if last.mnemonic in ('ret', 'retf'):
            et = 'ret'
        elif last.mnemonic in L.JCC:
            et = 'jcc'
        elif last.mnemonic == 'jmp':
            et = 'jmp'
        else:
            et = u'顺序落入'
        p('  BB%02d start=%#x end=%#x n=%d exit=%s last=%s %s %s' %
          (bi, st, en, len(blk), et, hex(last.address), last.mnemonic, last.op_str))
    p('')

    # D1/D2
    p('D1/D2. CALLS %#x' % e)
    mem_sites, imm_sites, reg_sites, other_sites = [], [], [], []
    notable_here = []
    for i in ins:
        if i.mnemonic != 'call':
            continue
        cls, val, form = call_class(i)
        if cls == 'MEM':
            slot = val
            if slot is None:
                res = 'slot=UNKNOWN(%s) form=%s' % (i.op_str, form)
            else:
                imp = iat.get(slot)
                sd = L.dword(slot)
                sec = L.sec_of(slot)
                res = 'slot=%#x iat=%s static_dword=%s slot_sec=%s form=%s' % (
                    slot, imp if imp else 'UNKNOWN(%s)' % i.op_str,
                    hex(sd) if sd is not None else 'UNKNOWN', sec or 'UNKNOWN', form)
                if imp:
                    short = imp.split('!', 1)[1]
                    if short in NOTABLE:
                        notable_here.append((i.address, imp))
            mem_sites.append(i)
            p('  INDIRECT site=%#x %s | raw=%s' % (i.address, res, i.op_str))
        elif cls == 'IMM':
            t = val
            sec = L.sec_of(t) if t is not None else None
            imm_sites.append(i)
            p('  DIRECT   site=%#x target=%s target_sec=%s form=%s | raw=%s' %
              (i.address, hex(t) if t is not None else 'UNKNOWN', sec or 'UNKNOWN', form, i.op_str))
        elif cls == 'REG':
            reg_sites.append(i)
            p('  REG-INDIRECT site=%#x reg=%s (not dword ptr [slot], not rel32) | raw=%s' %
              (i.address, form, i.op_str))
        else:
            other_sites.append(i)
            p('  OTHER    site=%#x form=%s raw=%s' % (i.address, form, i.op_str))
    call_total = sum(1 for x in ins if x.mnemonic == 'call')
    summed = len(mem_sites) + len(imm_sites)
    p('  SELF-CONSISTENCY D1(dword-ptr slot=%d)+D2(rel32=%d)=%d call_total=%d '
      'other_call_forms(REG=%d,OTHER=%d) account=%d -> %s' %
      (len(mem_sites), len(imm_sites), summed, call_total,
       len(reg_sites), len(other_sites), summed + len(reg_sites) + len(other_sites),
       'PASS' if summed + len(reg_sites) + len(other_sites) == call_total else 'FAIL'))
    if summed + len(reg_sites) + len(other_sites) != call_total:
        for x in other_sites:
            p('  DIFF other-call %s' % fmt_insn(x))
    if notable_here:
        for a, imp in notable_here:
            p('  NOTABLE_IMPORT site=%#x %s' % (a, imp))
    else:
        p('  NOTABLE_IMPORT none')
    p('')

    # D3
    p('D3. IMMEDIATE COMPARES %#x' % e)
    ncmp = 0
    for i in ins:
        if i.mnemonic != 'cmp':
            continue
        ims = [op for op in i.operands if op.type == X86_OP_IMM]
        if not ims:
            continue
        ncmp += 1
        vals = [op.imm & 0xffffffff for op in ims]
        flag = ' <<<FOCUS' if any(v in (0x204, 0x144, 0x20, 0x3f, 0x80, 0x7f) for v in vals) else ''
        p('  site=%#x imm=%s raw=%s%s' %
          (i.address, ','.join(hex(v) for v in vals), i.op_str, flag))
    p('  total_cmp_with_imm=%d' % ncmp)
    p('')

    # D4
    p('D4. BOOKKEEPING dword ACCESS [0xb78b80,0xb78bb0) %#x' % e)
    accessed = set()
    for i in ins:
        for op in i.operands:
            if op.type != X86_OP_MEM or op.size != 4:
                continue
            m = op.mem
            if not (m.base == 0 and m.index == 0):
                continue
            a = m.disp & 0xffffffff
            if not (BOOK_LO <= a < BOOK_HI):
                continue
            accessed.add(a)
            rw = []
            if op.access & CS_AC_READ:
                rw.append('R')
            if op.access & CS_AC_WRITE:
                rw.append('W')
            if not rw:
                rw.append('?')
            others = [opdesc(i, o) for o in i.operands if o is not op]
            p('  site=%#x slot=%#x rw=%s mnem=%s other_operands=%s raw=%s' %
              (i.address, a, ''.join(rw), i.mnemonic,
               ','.join(others) if others else '-', i.op_str))
    p('  accessed_slots=%d' % len(accessed))
    p('  --- static slot table ---')
    for a in range(BOOK_LO, BOOK_HI, 4):
        dv = L.dword(a)
        p('    slot=%#x value=%s sec=%s accessed_here=%s' %
          (a, hex(dv) if dv is not None else 'UNKNOWN', L.sec_of(a) or 'UNKNOWN',
           'yes' if a in accessed else 'no'))
    p('')

    # D5
    p('D5. RETURN PATHS %#x' % e)
    for idx, i in enumerate(ins):
        if i.mnemonic not in ('ret', 'retf'):
            continue
        found = None
        for j in range(idx - 1, -1, -1):
            if is_eax_write(ins[j]):
                found = ins[j]
                break
        p('  ret=%#x last_eax_write=%s' %
          (i.address, fmt_insn(found) if found else 'UNKNOWN'))
    p('')

# ---------- E: callers ----------
p('=' * 78)
p('E. CALLER CONTEXT (25 before / 25 after; push+mov+call lines)')
for cs in sorted(CALLERS):
    exp = CALLERS[cs]
    win, idx, src, aligned = cfg_window(cs)
    raw = L.bytes_at(cs, 5)
    tgt = None
    if len(raw) >= 5 and raw[0] == 0xE8:
        rel = int.from_bytes(raw[1:5], 'little', signed=True)
        tgt = (cs + 5 + rel) & 0xffffffff
    p('  CALLER %#x expected_target=%#x actual_target=%s match=%s window_src=%s aligned=%s' %
      (cs, exp, hex(tgt) if tgt is not None else 'UNKNOWN',
       'PASS' if tgt == exp else 'FAIL', src, aligned))
    if idx is None or not win:
        p('    WINDOW UNKNOWN')
        p('')
        continue
    before = win[max(0, idx - 25):idx]
    ci = win[idx]
    after = win[idx + 1:idx + 26]
    p('    window=%#x..%#x n_before=%d n_after=%d push_count_before=%d' %
      (win[0].address, win[-1].address, len(before), len(after),
       sum(1 for x in before if x.mnemonic.startswith('push'))))
    for tag, seq in (('B', before), ('C', [ci]), ('A', after)):
        for x in seq:
            if x.address == cs or x.mnemonic.startswith('push') or x.mnemonic == 'mov':
                p('    %s %s' % (tag, fmt_insn(x)))
    p('')

# ---------- conclusion ----------
seen_imports = []
for e, _, _, _ in FUNCS:
    for i in all_insns[e]:
        if i.mnemonic != 'call':
            continue
        cls, val, _form = call_class(i)
        if cls == 'MEM' and val is not None and val in iat:
            nm = iat[val]
            if nm not in seen_imports:
                seen_imports.append(nm)
n_mem = sum(1 for e, _, _, _ in FUNCS for i in all_insns[e]
            if i.mnemonic == 'call' and call_class(i)[0] == 'MEM')
n_imm = sum(1 for e, _, _, _ in FUNCS for i in all_insns[e]
            if i.mnemonic == 'call' and call_class(i)[0] == 'IMM')
n_reg = sum(1 for e, _, _, _ in FUNCS for i in all_insns[e]
            if i.mnemonic == 'call' and call_class(i)[0] == 'REG')
n_book = 0
for e, _, _, _ in FUNCS:
    for i in all_insns[e]:
        for op in i.operands:
            if op.type == X86_OP_MEM and op.size == 4 and op.mem.base == 0 and op.mem.index == 0:
                a = op.mem.disp & 0xffffffff
                if BOOK_LO <= a < BOOK_HI:
                    n_book += 1
p('=' * 78)
p('F. MEASURED FACTS SUMMARY')
p('  insns=%s' % [selftest[e].get('insns') for e, _, _, _ in FUNCS])
p('  rets=%s' % [selftest[e].get('rets') for e, _, _, _ in FUNCS])
p('  indirect_call_sites=%d direct_call_sites=%d reg_indirect_call_sites=%d book_dword_access_sites=%d' % (n_mem, n_imm, n_reg, n_book))
p('  resolved_IAT_targets=%s' % (sorted(seen_imports) if seen_imports else 'none'))
p('CONCLUSION: 三函数实测 insns=%s、rets=%s，IAT 间接调用 %d 处、直接 rel32 调用 %d 处、寄存器间接调用 %d 处、0xb78b80 区段 dword 访问 %d 处；结构特征描述为“含固定簿记槽读写的多分支例程”，语义未定名。' %
  ([selftest[e].get('insns') for e, _, _, _ in FUNCS],
   [selftest[e].get('rets') for e, _, _, _ in FUNCS], n_mem, n_imm, n_reg, n_book))

with open('/home/t628/projects/ra2-campaign-forge/_r224_r17/e2/out.txt', 'w', encoding='utf-8') as f:
    f.write('\n'.join(out) + '\n')
print('WROTE out.txt lines=%d bytes=%d' % (len(out), sum(len(s) + 1 for s in out)))
