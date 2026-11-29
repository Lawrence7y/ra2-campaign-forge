#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R211S1 probe: import table, function bodies, global sites.

Runs against ra2bench/gamemd.exe via _r185.pe185 section mapping.
Data-directory and import-table addresses are RVAs; section VAs in pe185
are absolute (image base 0x400000).  This script converts explicitly.
Prints all evidence in one pass; writes no files.
"""
import sys, struct, binascii, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP
from capstone.x86 import (X86_OP_IMM, X86_OP_MEM, X86_INS_CALL, X86_INS_JMP)

RAW = P.RAW
IB = 0x400000

def rva2o(rva):
    """PE RVA -> file offset (RVA values are image-base-relative)."""
    for s in P.SECS:
        lo_rva = s['lo'] - IB
        if lo_rva <= rva < lo_rva + s['rawsize']:
            return s['rawptr'] + rva - lo_rva
    return None

def va2o(va):
    return P.r2o(va)

def u32rva(rva):
    o = rva2o(rva)
    return None if o is None else struct.unpack_from('<I', RAW, o)[0]

def u32va(va):
    o = va2o(va)
    return None if o is None else struct.unpack_from('<I', RAW, o)[0]

def cstr_rva(rva, limit=300):
    # DataDirectory/import descriptor fields are RVAs; strings live at VA=IB+RVA.
    o = rva2o(rva) if rva else None
    if o is None:
        return None
    e = RAW.find(b'\0', o, o + limit)
    return None if e < 0 else RAW[o:e]

def cstr_va(va, limit=300):
    if not va:
        return None
    o = va2o(va)
    if o is None:
        return None
    e = RAW.find(b'\0', o, o + limit)
    return None if e < 0 else RAW[o:e]

def hx(x):
    return 'None' if x is None else hex(x)

# ---------------------------------------------------------------------------
# E1: import table parse via PE Data Directory (RVA-based)
# ---------------------------------------------------------------------------
pe = struct.unpack_from('<I', RAW, 0x3c)[0]
opt = pe + 24
magic = struct.unpack_from('<H', RAW, opt)[0]
nrva = struct.unpack_from('<I', RAW, opt + 92)[0]
image_base = struct.unpack_from('<I', RAW, opt + 28)[0]
dir1_rva, dir1_size = struct.unpack_from('<II', RAW, opt + 96 + 8)
desc_start_rva = dir1_rva
print('import_dir_fileoff_rva_based=%s' % hx(rva2o(dir1_rva)))

print('=== E1: PE/IMPORT HEADER ===')
print('file=gamemd.exe size=%d sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' % len(RAW))
print('pe=%s magic=%s image_base=%s num_dirs=%d' % (hx(pe), hx(magic), hx(image_base), nrva))
print('import_dir_rva=%s import_dir_size=%s fileoff=%s' %
      (hx(dir1_rva), hx(dir1_size), hx(rva2o(dir1_rva))))
print('sections=%s' % [(s['name'], hx(s['lo']), hx(s['vsize'])) for s in P.SECS])

slot_map = {}          # IAT slot VA -> 'dll.func' or 'dll.#n'
ordinal_list = []
dll_list = []
desc_count = 0
desc_off = 0
ORD = 0x80000000
while True:
    desc_off_rva = desc_start_rva + desc_off
    name_rva = u32rva(desc_off_rva + 12)
    oft_rva = u32rva(desc_off_rva + 0)
    ft_rva = u32rva(desc_off_rva + 16)
    ts = u32rva(desc_off_rva + 4)
    fw = u32rva(desc_off_rva + 8)
    name_bytes = cstr_rva(name_rva, 128)
    if (oft_rva, ts, fw, name_rva, ft_rva) == (0, 0, 0, 0, 0):
        break
    if name_bytes is None:
        break
    dllname = name_bytes.decode('latin1')
    oft_rva = oft_rva or ft_rva
    slot_count = 0
    dll_ordinals = []
    idx = 0
    while True:
        entry = u32rva(oft_rva + 4 * idx)
        if entry is None or entry == 0:
            break
        ft_va = IB + ft_rva + 4 * idx
        if entry & ORD:
            ordnum = entry & 0xffff
            label = '%s.#%d' % (dllname, ordnum)
            ordinal_list.append((hx(ft_va), label))
            dll_ordinals.append((idx, ordnum))
        else:
            hint_va = IB + entry
            raw = cstr_va(hint_va, 300)
            funcname = raw[2:].decode('latin1') if raw and len(raw) > 2 else '(no-name)'
            label = '%s.%s' % (dllname, funcname)
        slot_map[ft_va] = label
        slot_count += 1
        idx += 1
    dll_list.append((dllname, slot_count, hx(IB + oft_rva), hx(IB + ft_rva), len(dll_ordinals)))
    desc_count += 1
    desc_off += 20

print('\n=== E1: DESCRIPTORS ===')
print('descriptor_count=%d total_slots=%d total_ordinals=%d mapped=%d' %
      (desc_count, sum(x[1] for x in dll_list), len(ordinal_list), len(slot_map)))
for dllname, cnt, oft, ft, n_ord in dll_list:
    print('DLL %-20s slots=%4d ordinals=%3d oft=%s ft=%s' % (dllname, cnt, n_ord, oft, ft))

print('\n=== E1: NAMED SLOT QUERIES ===')
for va in (0x7e1144, 0x7e11c8, 0x7e11cc, 0x7e15d8, 0x7e1288, 0x7e1240):
    print('slot %s -> %s' % (hx(va), slot_map.get(va)))
print('\n=== E1: ORDINAL SLOTS (all) ===')
for va, label in ordinal_list:
    print('  %s %s' % (va, label))

# ---------------------------------------------------------------------------
# E2/E3: function disassembly and boundaries
# ---------------------------------------------------------------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False   # lite mode for full-body linear sweep

# Note: in capstone 5.0.7, calling disasm_lite on an md_detail instance with
# detail=True returns CsInsn objects, not tuples; normalize here so linear
# decode always uses low-overhead detail-free tuples.
def lite_tuples(buf, va):
    fresh = Cs(CS_ARCH_X86, CS_MODE_32)
    fresh.detail = False
    for ins in fresh.disasm_lite(buf, va):
        yield ins

def decode_linear(va, max_bytes=4096):
    """Linear decode from va.  Stop at first ret / indirect jmp (tail call).
    Direct jmp and jcc do not terminate; conditional jumps fall through.
    This avoids the 'first ret' fallacy for multi-exit CRT helpers."""
    o = va2o(va)
    if o is None:
        return [], 'no-mapping'
    buf = RAW[o:o + max_bytes]
    ins_list = []
    reason = 'max_bytes'
    for ins in lite_tuples(buf, va):
        addr, size, m, op = ins
        ins_list.append((addr, size, m, op))
        if m in ('ret', 'retf'):
            reason = 'ret@%s' % hx(addr)
            break
        if m == 'jmp' and op and not re.match(r'^0x[0-9a-fA-F]+$', op.strip()):
            reason = 'indirect-jmp@%s' % hx(addr)
            break
    return ins_list, reason

def detail_at(va, nbytes=32):
    o = va2o(va)
    if o is None:
        return []
    fresh = Cs(CS_ARCH_X86, CS_MODE_32)
    fresh.detail = True
    return list(fresh.disasm(RAW[o:o + nbytes], va))

def analyze_body(name, start, max_bytes=4096):
    ins, reason = decode_linear(start, max_bytes)
    ins_count = len(ins) if isinstance(ins, list) else 0
    end = ins[-1][0] + ins[-1][1] if ins_count else start
    length = end - start
    calls = []
    globals_written = []
    globals_read = []
    immediates = []
    rets = []
    for base in range(start, end, 64):
        chunk = min(64, end - base)
        for ins in detail_at(base, chunk):
            if ins.address >= end:
                break
            if ins.id == X86_INS_CALL and ins.operands:
                op = ins.operands[0]
                if op.type == X86_OP_IMM:
                    target = op.imm
                    iat = slot_map.get(target)
                    calls.append((hx(ins.address), ins.mnemonic, ins.op_str,
                                  hx(target), iat))
                else:
                    calls.append((hx(ins.address), ins.mnemonic, ins.op_str, None, None))
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
                    gva = op.mem.disp & 0xffffffff
                    is_write = False
                    if ins.mnemonic in ('mov', 'movzx', 'movsx', 'add', 'sub',
                                        'or', 'and', 'xor', 'inc', 'dec', 'xchg'):
                        try:
                            dest0 = ins.operands[0]
                            is_write = (dest0.type == X86_OP_MEM and dest0.mem.base == 0 and
                                        dest0.mem.index == 0 and
                                        (dest0.mem.disp & 0xffffffff) == gva and
                                        ins.mnemonic not in ('cmp', 'test'))
                        except Exception:
                            is_write = False
                    rec = (hx(ins.address), ins.mnemonic, ins.op_str, hx(gva),
                           P.sec_of(gva) or 'none')
                    if is_write:
                        globals_written.append(rec)
                    else:
                        globals_read.append(rec)
            for op in ins.operands:
                if op.type == X86_OP_IMM:
                    immediates.append((hx(ins.address), ins.mnemonic, ins.op_str,
                                       hx(op.imm & 0xffffffff)))
            if ins.mnemonic.startswith('ret'):
                rets.append((hx(ins.address), ins.bytes.hex()))
    print('\n=== %s ===' % name)
    print('start=%s end(exclusive)=%s length=%d instructions=%d stop=%s' %
          (hx(start), hx(end), length, ins_count, reason))
    print('ret_sites=%s' % rets)
    print('calls(count=%d):' % len(calls))
    for a, mn, ops, tgt, iat in calls:
        print('  %s %-5s %-30s target=%s iat=%s' % (a, mn, ops, tgt, iat))
    print('global_writes(count=%d):' % len(globals_written))
    for r in globals_written:
        print('  %s %-6s %-34s addr=%s sec=%s' % r)
    print('global_reads(count=%d):' % len(globals_read))
    for r in globals_read:
        print('  %s %-6s %-34s addr=%s sec=%s' % r)
    print('immediates(count=%d):' % len(immediates))
    for r in immediates:
        print('  %s %-6s %-34s imm=%s' % r)
    return {'name': name, 'start': start, 'end': end, 'len': length,
            'nins': ins_count, 'reason': reason, 'calls': calls,
            'writes': globals_written, 'reads': globals_read,
            'imms': immediates, 'rets': rets}

print('\n=== E2: TABLE 2 RAW ===')
o = va2o(0x815da8)
print('table@0x815da8 bytes=%s' % RAW[o:o + 20].hex())
for va in (0x815da8, 0x815dac, 0x815db0, 0x815db4, 0x815db8):
    print('  entry %s = %s' % (hx(va), hx(u32va(va))))

bodies = []
bodies.append(analyze_body('E2.func0@0x7c979c', 0x7c979c, 2048))
bodies.append(analyze_body('E2.func1@0x7cb33d', 0x7cb33d, 2048))
bodies.append(analyze_body('E2.func2@0x7d386a', 0x7d386a, 2048))
bodies.append(analyze_body('E2.func3@0x7d9fac', 0x7d9fac, 2048))
bodies.append(analyze_body('E3.func@0x7b86b0', 0x7b86b0, 2048))

# E3: global search for 0x89a29c dword
print('\n=== E3: 0x89a29c SITE SURVEY ===')
pat = struct.pack('<I', 0x89a29c)
pos = 0
sites = []
while True:
    p = RAW.find(pat, pos)
    if p < 0:
        break
    sites.append(p)
    pos = p + 1
print('dword 0x89a29c occurrences=%d file_offsets=%s' % (len(sites), [hx(x) for x in sites]))
for p in sites:
    vas = [s['lo'] + p - s['rawptr'] for s in P.SECS
           if s['rawptr'] <= p < s['rawptr'] + s['rawsize']]
    for va in vas:
        before = RAW[max(0, p - 8):p]
        after = RAW[p + 4:p + 12]
        print('\nsite VA=%s sec=%s before8=%s dword=%s after8=%s' %
              (hx(va), P.sec_of(va), before.hex(), RAW[p:p + 4].hex(), after.hex()))
        print('  local detail (<=32 bytes, starting 8 before site):')
        dva = va - 8
        for ins in detail_at(dva, 32):
            if ins.address <= va + 8:
                print('    %s %-6s %s' % (hx(ins.address), ins.mnemonic, ins.op_str))

# ---------------------------------------------------------------------------
# self-tests
# ---------------------------------------------------------------------------
print('\n=== SELF TESTS ===')
checks = []
def chk(cond, label):
    checks.append((bool(cond), label))
    print('  %-5s %s' % ('PASS' if cond else 'FAIL', label))

p15d8 = slot_map.get(0x7e15d8, '').lower()
p1240 = slot_map.get(0x7e1240, '').lower()
chk(p15d8.startswith('ole32.') and any(k in p15d8.lower() for k in ('register', 'class', 'object')),
    'E1-PC1 0x7e15d8 is ole32 class-register API: %s' % p15d8)
chk(p1240.startswith('kernel32.') and 'module' in p1240.lower() and 'handle' in p1240.lower(),
    'E1-PC2 0x7e1240 is kernel32 GetModuleHandle: %s' % p1240)
chk(all(slot_map.get(va) for va in (0x7e1144, 0x7e11c8, 0x7e11cc, 0x7e1288)),
    'E1-PC3 all four cross-check slots resolve to names')
chk(slot_map.get(0x7e0000) is None, 'E1-NC1 unmapped 0x7e0000 returns None')
chk(desc_count > 0 and len(slot_map) == sum(x[1] for x in dll_list),
    'E1-PC4 slot map size equals descriptor total slots')
chk(all(b['len'] > 0 and b['nins'] > 0 and b['end'] > b['start'] for b in bodies),
    'E2/E3-PC5 all five bodies have positive length and instruction counts')
chk(all(len(b['rets']) > 0 for b in bodies),
    'E2/E3-PC6 every body terminates at a ret site')
npass = sum(1 for ok, _ in checks if ok)
nfail = len(checks) - npass
print('SELFTEST_TOTAL=%d PASS=%d FAIL=%d' % (len(checks), npass, nfail))
