import sys
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
from lib_r220 import *
import pefile

pe = pefile.PE(PATH, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
print("file size", len(L._DATA), "SizeOfImage", hex(pe.OPTIONAL_HEADER.SizeOfImage))
for s in pe.sections:
    v = IB + s.VirtualAddress
    print("  %-9s VA %#x vend %#x rawend %#x" % (s.Name.rstrip(b'\x00').decode(), v, v + s.Misc_VirtualSize, v + s.SizeOfRawData))
print()
for va in (0xb78230, 0x87c2a4, 0xb78204, 0xb78500, 0xb781ec, 0xb78200):
    inraw = any((IB+s.VirtualAddress) <= va < (IB+s.VirtualAddress+s.SizeOfRawData) for s in pe.sections)
    invirt = any((IB+s.VirtualAddress) <= va < (IB+s.VirtualAddress+s.Misc_VirtualSize) for s in pe.sections)
    print("  %#x file_backed=%s in_virtual=%s filebytes=%r" % (va, inraw, invirt, bytes_at(va, 4).hex()))

def covering(s):
    a = s - 10
    while a <= s:
        ii = L._insn(a)
        if ii and ii.address <= s < ii.address + ii.size:
            return "%#x:%s %s" % (ii.address, ii.mnemonic, ii.op_str)
        a += 1
    return "%#x:?" % s

print()
print("refs_dword in .text:")
for val in (0xb78230, 0x87c2a4, 0xb78204, 0xb781ec, 0xb781f0):
    sites = refs_dword(val)
    print("  %#x n=%d %s" % (val, len(sites), [covering(x) for x in sites[:10]]))
print()
print("span strict 0x7d461e->ret:", hex(0x7d4686 + 1 - 0x7d461e))
for e in (0x7c9430, 0x7c93e8, 0x7cd9f5, 0x7cda56):
    ins = cfg(e)
    print("%#x: insns=%d rets=%s calls=%s" % (e, len(ins),
          [hex(i.address) for i in ins if i.mnemonic == 'ret'],
          [(hex(i.address), i.op_str) for i in ins if i.mnemonic == 'call']))
