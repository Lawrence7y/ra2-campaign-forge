import pefile, struct
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
def rva2off(va):
    r = va - IB
    for s in pe.sections:
        if s.VirtualAddress <= r < s.VirtualAddress + s.SizeOfRawData:
            return s.PointerToRawData + (r - s.VirtualAddress)
    return None
data = open('ra2bench/gamemd.exe','rb').read()
def rd(va, n):
    o = rva2off(va)
    return data[o:o+n] if o is not None else b''
tbl_off = rva2off(0x812000)
n = (0x815da4-0x812000)//4
entries = list(struct.unpack_from('<%dI'%n, data, tbl_off))
print("entries", n)
for i in range(44, 160):
    va = entries[i]
    b = rd(va, 8)
    print("idx%-5d 0x%08x  %s" % (i, va, b.hex()))
# second table
t2 = struct.unpack_from('<4I', data, rva2off(0x815da8))
print("table2:", [hex(x) for x in t2])
