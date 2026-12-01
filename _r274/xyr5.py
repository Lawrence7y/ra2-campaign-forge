import pefile,struct
d=open('ra2bench/XYR.dll','rb').read()
pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def cstr(va):
    o=pe.get_offset_from_rva(va-ib)
    e=d.index(b'\0',o); return d[o:e].decode('latin1')
for va in (0x10041604,0x10041614,0x1004162c,0x10041640,0x10041658,0x10041778,0x10041794,0x100417a0,0x100417a8,0x100417b0,0x100417b8,0x100417c0,0x100417c8,0x100451e4,0x100456e4,0x100456fc,0x100456d0,0x100456b0):
    try: print(hex(va), repr(cstr(va)))
    except Exception as e: print(hex(va),'ERR',e)
print('--- wide/ascii around 0x10041770..0x10041800 ---')
o=pe.get_offset_from_rva(0x10041770-ib); print(d[o:o+0xb0])
print('--- 0x100451d0..0x10045220 ---')
o=pe.get_offset_from_rva(0x100451d0-ib); print(d[o:o+0x60])
print('--- 0x100456d0..0x10045740 ---')
o=pe.get_offset_from_rva(0x100456d0-ib); print(d[o:o+0x70])
