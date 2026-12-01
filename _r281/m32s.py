import sys; sys.path.insert(0,'_r279')
from n_util import rd
def s(va,n=128):
    d=rd(va,n); return d.split(b'\0')[0].decode('latin1') if d else None
for va in (0x825f70,0x826064,0x826058,0x826760,0x81c320,0x81c314,0x826828,0x826688,0x81c210,0x81c200,0x81c2b4,0x825d44):
    print(hex(va),repr(s(va)))
