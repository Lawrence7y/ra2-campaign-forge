"""R295 m02: resolve ASCII literals by VA from gamemd.exe (read-only, small window reads only)."""
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')

class Va:
    def __init__(self, exe=EXE):
        self.pe = pefile.PE(exe, fast_load=True)
        self.img = self.pe.OPTIONAL_HEADER.ImageBase
        self.secs = []
        for s in self.pe.sections:
            self.secs.append((self.img + s.VirtualAddress, s.Misc_VirtualSize,
                              s.PointerToRawData, s.SizeOfRawData,
                              s.Name.rstrip(b'\x00').decode()))
        self.fh = open(exe, 'rb')

    def read(self, va, n):
        for va0, vs, raw, rsz, name in self.secs:
            if va0 <= va < va0 + max(vs, rsz):
                off = raw + (va - va0)
                self.fh.seek(off)
                return self.fh.read(n)
        return None

    def cstr(self, va, maxlen=160):
        b = self.read(va, maxlen)
        if not b:
            return None
        z = b.find(b'\x00')
        if z < 0:
            z = len(b)
        return b[:z]

    def wide(self, va, maxlen=320):
        b = self.read(va, maxlen)
        if not b:
            return None
        out = []
        for i in range(0, len(b) - 1, 2):
            c = b[i] | (b[i + 1] << 8)
            if c == 0:
                break
            out.append(chr(c) if 32 <= c < 127 else '.')
        return ''.join(out)

if __name__ == '__main__':
    V = Va()
    for arg in sys.argv[1:]:
        va = int(arg, 16)
        print('%06x ascii=%r wide=%r' % (va, V.cstr(va), V.wide(va)))
