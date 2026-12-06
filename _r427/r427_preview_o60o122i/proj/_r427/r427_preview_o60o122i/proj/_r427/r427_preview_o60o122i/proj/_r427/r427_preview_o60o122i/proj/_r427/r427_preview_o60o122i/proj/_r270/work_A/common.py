#!/usr/bin/env python3
# R270-A common analysis: table read, per-function capstone parse, normalization.
import struct, hashlib, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
OUT = BASE + '/_r270/work_A'
IMAGEBASE = 0x400000
DATA_VA = 0x812000
TABLE_END = 0x815da0  # last valid dword (index 3944); 0x815da4 is terminating zero
TEXT_VA = 0x401000
TEXT_END = 0x7e1000
DATA_LO = 0x7e1000
DATA_HI = 0xc00000

pe = pefile.PE(SAMPLE)
secs = {}
for s in pe.sections:
    secs[s.Name.decode('latin1').rstrip('\x00')] = s
tsec = secs['.text']
dsec = secs['.data']
with open(SAMPLE, 'rb') as f:
    f.seek(tsec.PointerToRawData)
    TEXT = f.read(tsec.SizeOfRawData)
    f.seek(dsec.PointerToRawData)
    DATA = f.read(dsec.SizeOfRawData)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def read_table():
    # DATA buffer already starts at PointerToRawData == VirtualAddress of .data
    off = DATA_VA - IMAGEBASE - dsec.VirtualAddress
    n = (TABLE_END - DATA_VA) // 4 + 1
    return list(struct.unpack_from('<%dI' % n, DATA, off))


TAB = read_table()
ENTRIES = TAB[1:]
assert TAB[0] == 0 and len(ENTRIES) == 3944, 'table sanity failed'
assert all(ENTRIES[i] < ENTRIES[i + 1] for i in range(len(ENTRIES) - 1)), 'not increasing'
assert all(TEXT_VA <= v < TEXT_END for v in ENTRIES), 'entry outside .text'
ENTRY_SET = set(ENTRIES)


def func_insns(entry, maxbytes=0x4000):
    idx = entry - IMAGEBASE - tsec.VirtualAddress
    if idx < 0 or idx >= len(TEXT):
        return []
    code = TEXT[idx:idx + maxbytes]
    out = []
    for ins in md.disasm(code, entry):
        out.append(ins)
        if ins.mnemonic.startswith('ret') or ins.mnemonic in ('int3', 'iret', 'retf'):
            break
    return out


def func_size(insns, entry):
    if not insns:
        return 0
    return insns[-1].address + insns[-1].size - entry


def norm(insns, mask=True):
    key = []
    for ins in insns:
        ops = []
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                v = op.imm
                if mask and DATA_LO <= v < DATA_HI:
                    ops.append(('I', 'D'))
                elif TEXT_VA <= v < TEXT_END:
                    ops.append(('I', 'T', hex(v)))
                else:
                    ops.append(('I', hex(v)))
            elif op.type == X86_OP_MEM:
                m = op.mem
                b, i, d = m.base, m.index, m.disp
                if mask and b == 0 and i == 0 and DATA_LO <= d < DATA_HI:
                    ops.append(('M', 'D'))
                elif b == 0 and i == 0 and TEXT_VA <= d < TEXT_END:
                    ops.append(('M', 'T', hex(d)))
                else:
                    ops.append(('M', b, i, d, m.scale, m.segment))
            else:
                ops.append(('R', op.reg))
        key.append((ins.mnemonic, tuple(ops)))
    return tuple(key)


X87_STORE_MNEMOS = {'fst','fstp','fbstp','fist','fistp','fbstp','fisttp'}

def abs_writes(insns):
    # capstone 5.0.7 mislabels x87 store内存操作数为 READ; use mnemonic override.
    ws = []
    for ins in insns:
        for op in ins.operands:
            if (op.type == X86_OP_MEM
                    and op.mem.base == 0 and op.mem.index == 0
                    and DATA_LO <= op.mem.disp < DATA_HI
                    and (bool(op.access & CS_AC_WRITE) or ins.mnemonic in X87_STORE_MNEMOS)):
                ws.append(op.mem.disp)
    return ws


def abs_reads(insns):
    ws = []
    for ins in insns:
        for op in ins.operands:
            if (op.type == X86_OP_MEM
                    and op.mem.base == 0 and op.mem.index == 0
                    and DATA_LO <= op.mem.disp < DATA_HI
                    and bool(op.access & 1)
                    and ins.mnemonic not in X87_STORE_MNEMOS):
                ws.append(op.mem.disp)
    return ws


def text_calls(insns):
    out = []
    for ins in insns:
        if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM:
            v = ins.operands[0].imm
            if TEXT_VA <= v < TEXT_END:
                out.append(v)
    return out


def disasm_text(entry):
    insns = func_insns(entry)
    lines = []
    for ins in insns:
        lines.append('%08x  %-20s  %-8s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return '\n'.join(lines)


if __name__ == '__main__':
    print('SHA256', sha256_file(SAMPLE))
    print('TABLE_DWORDS', len(TAB), 'SENTINEL', hex(TAB[0]))
    print('HEAD', [hex(x) for x in TAB[:6]])
    print('TAIL', [hex(x) for x in TAB[-6:]])
    print('ENTRY_MIN', hex(min(ENTRIES)), 'ENTRY_MAX', hex(max(ENTRIES)))
    print('DATA_RAW_LIMIT', hex(IMAGEBASE + dsec.VirtualAddress + dsec.SizeOfRawData))
