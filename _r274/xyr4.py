import pefile,struct,re
from capstone import *
d=open('ra2bench/XYR.dll','rb').read()
pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def vread(va,n): o=pe.get_offset_from_rva(va-ib); return d[o:o+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,label):
    print('--- %s @ %#x ---'%(label,va))
    for ins in md.disasm(vread(va,n),va):
        print('  %#08x %-22s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
for a in (0x1002a690,0x1002a770,0x1002baC0,0x1002ffe0,0x100365a0,0x10038750,0x10030040):
    try: dis(a,0x50,'site')
    except Exception as e: print('ERR',hex(a),e)
print('=== ASCII strings in XYR >=5 ===')
pat=re.compile(rb'[\x20-\x7e]{5,}')
for m in pat.finditer(d):
    s=m.group().decode()
    print('  %#x %s'%(ib+pe.get_rva_from_offset(m.start()),s))
