import struct, math, pefile, re
EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            o = pr + (va - rva); return data[o:o + n]
    return b''
def D(va): return struct.unpack('<d', rd(va, 8))[0]
def F(va): return struct.unpack('<f', rd(va, 4))[0]
def U(va): return struct.unpack('<I', rd(va, 4))[0]
print('0x7e1748 dbl=%r f32=%r u32=%08x' % (D(0x7e1748), F(0x7e1748), U(0x7e1748)))
print('0x7e4900 dbl=%r  (sqr2?)' % D(0x7e4900))
print('sqrt(2)=%r' % math.sqrt(2))
print('0x7e1708 dbl=%r  0x7e1710 dbl=%r' % (D(0x7e1708), D(0x7e1710)))
T = 0x8650bc
vals = [F(T + 4 * i) for i in range(0, 32)]
print('table 0x8650bc first 8:', vals[:8])
pred_sqrt = [math.sqrt(1 + i / 8192.0) for i in range(8)]
print('pred sqrt(1+i/8192):    ', pred_sqrt)
print('--- 8192-entry check: max |v - sqrt(1+i/8192)| over sampled indices')
import random
random.seed(7)
idx = list(range(0, 8192, 97))
err = max(abs(F(T + 4 * i) - math.sqrt(1 + i / 8192.0)) for i in idx)
print('   max abs err = %.3e' % err)
pred2 = [1 + i / 8192.0 for i in idx]
err2 = max(abs(F(T + 4 * i) - (1 + i / 8192.0)) for i in idx)
print('   max abs err vs linear 1+i/8192 = %.3e' % err2)
# end of table / next data
print('--- bytes after 8192 entries: 0x%08x' % (T + 4 * 8192))
print('   F(0x8650b8)=%r  F(0x8650bc)=%r  F(0x8650b4)?=%r' % (F(0x8650b8), F(0x8650bc), F(0x8650b4)))
# test whether it's a float->fixed pipeline: check 0x822d80 CW
print('CW 0x822d80 = %08x  RC=%d' % (U(0x822d80), (U(0x822d80) >> 10) & 3))
# tan via table 0x85d0a4 verification (R263 claim) on a few indices
TAN = 0x85d0a4
for i in (0, 1, 2, 512, 1024, 1707):
    got = F(TAN + 4 * i)
    ref = math.tan(2 * math.pi * i / 4096.0)
    signed = i if i < 2048 else i - 4096
    print('  tan idx %4d got=%r ref(tan 2pi i/4096)=%r ref(tan(pi*i/2048))=%r' % (i, got, ref, math.tan(math.pi * signed / 2048.0)))
