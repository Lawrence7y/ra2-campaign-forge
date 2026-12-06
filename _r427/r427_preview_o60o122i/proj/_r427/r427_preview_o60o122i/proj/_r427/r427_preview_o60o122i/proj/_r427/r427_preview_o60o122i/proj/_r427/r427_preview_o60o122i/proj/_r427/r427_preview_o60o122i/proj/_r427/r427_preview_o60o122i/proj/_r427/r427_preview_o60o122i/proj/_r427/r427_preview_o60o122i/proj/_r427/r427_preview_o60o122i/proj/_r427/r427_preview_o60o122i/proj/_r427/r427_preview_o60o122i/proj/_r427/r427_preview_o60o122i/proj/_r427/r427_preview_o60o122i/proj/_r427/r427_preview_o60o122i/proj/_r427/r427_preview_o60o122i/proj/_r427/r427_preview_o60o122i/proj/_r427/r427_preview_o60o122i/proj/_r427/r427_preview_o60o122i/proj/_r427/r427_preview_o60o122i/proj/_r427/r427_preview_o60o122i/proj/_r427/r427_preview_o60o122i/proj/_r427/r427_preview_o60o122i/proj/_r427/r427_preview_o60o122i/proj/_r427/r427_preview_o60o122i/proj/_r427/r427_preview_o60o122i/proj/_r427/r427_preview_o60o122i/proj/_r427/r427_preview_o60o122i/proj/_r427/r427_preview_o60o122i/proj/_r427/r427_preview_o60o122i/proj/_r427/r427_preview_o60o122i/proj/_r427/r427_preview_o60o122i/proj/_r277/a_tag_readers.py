# a_tag_readers.py -- R277: who reads the 0x727444 tag, and what is the record it guards?
import sys, struct, json
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_ESP, X86_REG_EBP

def load(p):
    pe = pefile.PE(p, fast_load=True)
    d = open(p, 'rb').read()
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.Name.rstrip(b'\0').decode('latin1'), ib + s.VirtualAddress,
             s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    def va2off(va):
        for nm, base, vsz, raw, rsz in secs:
            if base <= va < base + vsz and va - base < rsz:
                return raw + (va - base)
        return None
    def off2va(off):
        for nm, base, vsz, raw, rsz in secs:
            if raw <= off < raw + rsz:
                return base + (off - raw)
        return None
    return pe, d, secs, va2off, off2va, ib

def fstart(d, off, lo_limit):
    """walk back over int3/cc padding to find function entry"""
    i = off
    while i > lo_limit and d[i-1] == 0xCC:
        i -= 1
    return i

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

for path, tagoff in (("ra2bench/XYR.dll", 0x24e83), ("ra2bench/xwis.dll", 0x33033)):
    pe, d, secs, va2off, off2va, ib = load(path)
    print("="*78); print("MODULE", path, "ib=%08x" % ib)
    occ = [i for i in range(len(d)-4) if d[i:i+4] == struct.pack('<I', 0x727444)]
    print("dword 0x727444 occurrences:", [hex(x) for x in occ])
    for o in occ:
        va = off2va(o)
        text_sec = [s for s in secs if s[0] == '.text'][0]
        tlo, thi = text_sec[3], text_sec[3] + text_sec[4]
        if not (tlo <= o < thi):
            print("  off %06x VA %08x NOT in .text (no reader)" % (o, va)); continue
        cmpstart = None
        for k in range(2, 10):        # cmp dword [reg+disp8], imm32 = 81 /7 ...
            c = o - k
            if c >= 0 and d[c] == 0x81 and 0x78 <= d[c+1] <= 0x7f:
                cmpstart = c
                break
        assert cmpstart is not None, d[o-10:o+6].hex()
        fs = fstart(d, cmpstart, tlo)
        fva, cva = off2va(fs), off2va(cmpstart)
        print("\n  --- reader @VA %08x (file %06x) in function start VA %08x (file %06x) ---" % (cva, cmpstart, fva, fs))
        print("  prologue bytes: " + d[fs:fs+12].hex())
        code = d[fs:fs+0x400]
        n = 0
        for ins in md.disasm(code, fva):
            mark = ''
            if ins.address == cva: mark = '   <== cmp [reg+4],0x727444'
            # annotate absolute refs into image
            ann = ''
            for op in ins.operands:
                if op.type == X86_OP_IMM and ib <= op.imm < ib + 0x800000:
                    ann += ' imm->%08x' % op.imm
            print("    %08x: %-7s %-28s%s%s" % (ins.address, ins.mnemonic, ins.op_str, ann, mark))
            n += 1
            if ins.mnemonic == 'ret' and n > 8:
                break
