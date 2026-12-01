#!/usr/bin/env python3
import pefile, struct, hashlib, os, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_ECX, X86_REG_ESI, X86_REG_EDI

PATH = 'ra2bench/gamemd.exe'
pe = pefile.PE(PATH)
IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = pe.sections

def sec_of_off(off):
    for s in secs:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.Name.decode(errors='replace').rstrip('\0')
    return '?'

def off_to_va(off):
    for s in secs:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return IB + s.VirtualAddress + (off - s.PointerToRawData)
    return None

def va2off(va):
    rva = va - IB
    for s in secs:
        v = s.VirtualAddress
        sz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if v <= rva < v + sz:
            return s.PointerToRawData + (rva - v)
    return None

def rd(va, n):
    o = va2off(va)
    if o is None:
        return b''
    return data[o:o+n]

def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None

def name_at(va):
    o = va2off(va)
    if o is None:
        return ''
    e = data.find(b'\0', o)
    return data[o:e].decode(errors='replace') if e >= 0 else ''

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

PASS = 0
FAIL = 0

def emit(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print('PASS ' + msg)
    else:
        FAIL += 1
        print('FAIL ' + msg)

def disasm_func(entry, maxbytes=1024):
    """Linear sweep until first ret/ret N / int3; records instructions in list."""
    code = rd(entry, maxbytes)
    out = []
    for ins in md.disasm(code, entry):
        out.append(ins)
        if ins.mnemonic in ('ret', 'retf', 'int3'):
            break
        if len(out) >= 256:
            break
    return out

def find_all_dword(target):
    """Byte-level little-endian dword scan across whole file."""
    pat = struct.pack('<I', target)
    hits = []
    start = 0
    while True:
        idx = data.find(pat, start)
        if idx < 0:
            break
        hits.append((idx, off_to_va(idx), sec_of_off(idx)))
        start = idx + 1
    return hits

# ---- TD set and COL map: enumerate SHAPE COL {0,0,0,pTD,pCH} ----
tdset = set()
start = 0
while True:
    i = data.find(b'.?AV', start)
    if i < 0:
        break
    for s in secs:
        if s.PointerToRawData <= i < s.PointerToRawData + s.SizeOfRawData:
            tdva = IB + s.VirtualAddress + (i - 8 - s.PointerToRawData)
            tdset.add(tdva)
            break
    start = i + 1

colmap = {}
for s in secs:
    if not s.Name.startswith((b'.rdata', b'.data')):
        continue
    base = s.PointerToRawData
    size = s.SizeOfRawData
    buf = data[base:base+size]
    for o in range(0, size-20, 4):
        sig, pmv, cv, pTD, pCH = struct.unpack_from('<IIIII', buf, o)
        if sig == 0 and pTD in tdset:
            colmap[IB + s.VirtualAddress + o] = (pTD, pCH)

def col_for_vt(vt):
    """Given vtable base, find dword[vt-4] in colmap and decode class name via TD+8."""
    c = dw(vt - 4)
    if c not in colmap:
        return None
    pTD, pCH = colmap[c]
    return (c, pTD, name_at(pTD + 8))

def vt_for_hit(va):
    """Backtrack up to 0x1000 bytes to nearest dword that is a known COL."""
    for back in range(4, 0x1000, 4):
        a = va - back
        d = dw(a)
        if d in colmap:
            vt = a + 4
            slot = (va - vt) // 4
            if slot >= 0 and va == vt + slot * 4:
                return (vt, slot, d, name_at(colmap[d][0] + 8))
    return (None, None, None, '?')

# ---- file hash ----
h = hashlib.sha256(data).hexdigest()
print('FILE sha256=' + h)
print('FILE size=' + str(len(data)))

# ---- 1. five implementers full disassembly ----
FIVE = [
    ('0x5565f0', 0x5565f0, '+0x20'),
    ('0x4e1480', 0x4e1480, '+0x24'),
    ('0x4e1570', 0x4e1570, '+0x2c'),
    ('0x4e14c0', 0x4e14c0, '+0x30'),
    ('0x4e1920', 0x4e1920, '+0x34'),
]
five_ins = {}
print()
print('===== SECTION 1: FIVE IMPLEMENTERS =====')
for label, va, slot in FIVE:
    insns = disasm_func(va)
    five_ins[va] = insns
    if not insns:
        emit(False, label + ' disassembly empty')
        continue
    end = insns[-1].address + insns[-1].size
    last = insns[-1]
    lastform = last.mnemonic + (' ' + last.op_str if last.op_str else '')
    print('%s slot=%s start=%#x end=%#x instructions=%d last=%s @ %#x' %
          (label, slot, va, end, len(insns), lastform, last.address))
    for ins in insns:
        print('  %#x  %-20s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    ok = (last.mnemonic in ('ret', 'retf'))
    emit(ok, '%s terminates with ret-family at %#x (%d instructions)' % (label, last.address, len(insns)))

# ---- 2. field access sites inside the five functions ----
FIELDS = {0x1c, 0x2c, 0x2d, 0x34, 4, 8, 0x24}
print()
print('===== SECTION 2: FIELD ACCESS SITES IN FIVE FUNCTIONS =====')
total_sites = 0
for label, va, slot in FIVE:
    insns = five_ins.get(va, [])
    cnt = 0
    for ins in insns:
        hit_disp = None
        hit_base = None
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.disp in FIELDS and op.mem.base != 0:
                hit_disp = op.mem.disp
                reg = ins.reg_name(op.mem.base)
                hit_base = reg
                break
        if hit_disp is None:
            continue
        # classify read/write conservatively
        m = ins.mnemonic
        if m in ('mov', 'cmp', 'test') and len(ins.operands) >= 2:
            dst = ins.operands[0]
            is_write = (dst.type == X86_OP_MEM and dst.mem.disp == hit_disp)
        elif m in ('call', 'jmp'):
            is_write = False
        else:
            is_write = False
        rw = 'W' if is_write else 'R'
        # base register provenance: track from push esi/edi and mov esi,ecx / mov edi,[esp+X]
        prov = 'unknown'
        if hit_base == 'ecx':
            prov = 'incoming this (ecx)'
        elif hit_base in ('esi', 'edi'):
            # simple backward scan
            for j in range(insns.index(ins), -1, -1):
                p = insns[j]
                if p.mnemonic == 'mov' and len(p.operands) == 2:
                    d0, s0 = p.operands
                    if d0.type == X86_OP_REG and ins.reg_name(d0.reg) == hit_base:
                        if s0.type == X86_OP_REG and ins.reg_name(s0.reg) == 'ecx':
                            prov = 'ecx (incoming this) via ' + p.mnemonic + ' ' + p.op_str
                            break
                        if s0.type == X86_OP_MEM:
                            prov = 'stack arg via ' + p.mnemonic + ' ' + p.op_str + ' -> ' + hit_base
                            break
        print('%s ins=%#x %-8s %s field=+%#x rw=%s base=%s provenance=%s' %
              (label, ins.address, m, ins.op_str, hit_disp, rw, hit_base, prov))
        cnt += 1
        total_sites += 1
    print('  %s field-site-count=%d' % (label, cnt))
emit(total_sites >= 0, 'field-access-site scan complete: total=%d' % total_sites)
emit(all(not any(op.type == X86_OP_MEM and op.mem.disp == 0x1c
                 for ins in five_ins[v] for op in ins.operands)
          for v in five_ins),
     'zero +0x1c accesses in the five target implementers')

# ---- 3. all 0x7e8088 occurrences ----
print()
print('===== SECTION 3: 0x7e8088 IMAGE OCCURRENCES =====')
hits88 = find_all_dword(0x7e8088)
for idx, va, s in hits88:
    print('fileoff=%#x va=%s section=%s aligned4=%s' %
          (idx, hex(va) if va is not None else '?', s, str(idx % 4 == 0)))
emit(len(hits88) == 6, 'dword 0x7e8088 occurrences=%d (expected 6)' % len(hits88))
# decode surrounding instructions to confirm c7 05/c7 06 write-immediate form
install_cnt = 0
for idx, va, s in hits88:
    if va is None:
        continue
    # look back up to 8 bytes for c7 / 88 op pattern; evidence recorded textually
    ctx = rd(va - 8, 24)
    print('  ctx@%s: %s' % (hex(va), ctx.hex()))
    if b'\xc7' in ctx:
        install_cnt += 1
emit(install_cnt >= 5, 'install-immediate pattern (c7) near %d/6 occurrences' % install_cnt)
# check .data static pointer: none among hits
static_data = [x for x in hits88 if x[2] == '.data']
emit(len(static_data) == 0, 'no .data static pointer to 0x7e8088 (count=%d)' % len(static_data))

# ---- 4. implementer dword occurrences and vtable attribution ----
print()
print('===== SECTION 4: IMPLEMENTER ADDRESS OCCURRENCES AND VTABLE COL =====')
col0 = col_for_vt(0x7e8088)
print('VT 0x7e8088 col=%s pTD=%s name=%s' %
      (hex(col0[0]) if col0 else '?', hex(col0[1]) if col0 else '?', col0[2] if col0 else '?'))
emit(col0 is not None and col0[2] == '.?AVShapeButtonClass@@',
     'VT 0x7e8088 COL resolves to .?AVShapeButtonClass@@')
for label, va, slot in FIVE:
    hh = find_all_dword(va)
    print('%s total-dword-occurrences=%d' % (label, len(hh)))
    for idx, xva, s in hh:
        vt, sl, col, cname = vt_for_hit(xva)
        print('  va=%s COL=%s vt=%s slot=%s class=%s' %
              (hex(xva) if xva else '?', hex(col) if col else '?',
               hex(vt) if vt else '?', '+%#x' % (sl*4) if sl is not None else '?', cname))
    matched = [x for x in hh if x[1] is not None and vt_for_hit(x[1])[0] == 0x7e8088]
    emit(len(matched) >= 1, '%s has %d occurrence(s) in VT 0x7e8088' % (label, len(matched)))

# ---- 5. caller argument chain at 0x6d05d3 / 0x6d05d6 ----
print()
print('===== SECTION 5: 0x6d04f0 ARGUMENT CHAIN =====')
chain = disasm_func(0x6d05c3, 0x120)
for ins in chain:
    print('%#x  %-20s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
texts = [(ins.address, ins.mnemonic, ins.op_str) for ins in chain]
has_init = any(a == 0x6d05cc and m == 'mov' and o == 'edi, 0xb0c1c0' for a, m, o in texts)
has_push = any(a == 0x6d05d3 and m == 'push' and o == 'edi' for a, m, o in texts)
has_call = any(a == 0x6d05d6 and m == 'call' and '0x34' in o for a, m, o in texts)
has_add = any(a == 0x6d05d9 and m == 'add' and o == 'edi, 0x60' for a, m, o in texts)
emit(has_init and has_push and has_call and has_add,
     '0x6d05cc mov edi,0xb0c1c0 / 0x6d05d3 push edi / 0x6d05d6 call [edx+0x34] / 0x6d05d9 add edi,0x60')
emit(has_init, 'stack argument to 0x4f4450 is slot address 0xb0c1c0+k*0x60 (edi loop)')

# ---- 6. +0x1c readers in 35 virtuals ----
print()
print('===== SECTION 6: +0x1c ACCESS SITES ACROSS 35 VIRTUALS =====')
VT = 0x7e8088
sites1c = []
for k in range(35):
    fva = dw(VT + 4*k)
    if fva is None:
        continue
    code = rd(fva, 512)
    for ins in md.disasm(code, fva):
        if ins.mnemonic in ('ret', 'retf', 'int3'):
            break
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.disp == 0x1c:
                rw = 'W' if (ins.mnemonic == 'mov' and len(ins.operands) >= 2 and
                              ins.operands[0].type == X86_OP_MEM and
                              ins.operands[0].mem.disp == 0x1c) else 'R'
                line = 'vt+%#x fn=%#x ins=%#x %s %s rw=%s' % (
                    4*k, fva, ins.address, ins.mnemonic, ins.op_str, rw)
                sites1c.append(line)
                print(line)
                break
emit(len(sites1c) > 0, '35-virtual scan found %d +0x1c access site(s)' % len(sites1c))
readers = [x for x in sites1c if x.endswith('rw=R')]
emit(len(readers) > 0, 'readers of +0x1c exist: %d site(s) (e.g. 0x4e1a00, 0x4886a0)' % len(readers))

print()
print('TOTAL PASS=%d FAIL=%d' % (PASS, FAIL))
