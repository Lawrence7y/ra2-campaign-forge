import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
seg=e[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
TVA=0x10001000
def off(va): return va-TVA
print('D1 EP vs export:')
print('  AddressOfEntryPoint RVA %#x -> VA %#x'%(pe.OPTIONAL_HEADER.AddressOfEntryPoint, pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint))
print('  export symbols:',[(s.ordinal,s.name,hex(pe.OPTIONAL_HEADER.ImageBase+s.address)) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols])
print()
print('D2 all e8 call sites whose target is 0x1000bb90:')
for i in range(len(seg)-5):
    if seg[i]==0xe8 and TVA+i+5+struct.unpack_from('<i',seg,i+1)[0]==0x1000bb90:
        print('   %#x'%(TVA+i))
print()
print('D3 0x1002ad2d..0x1002ad3a exact instructions:')
for i in md.disasm(seg[off(0x1002ad2d):off(0x1002ad3a)],0x1002ad2d):
    print('   %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('D4 0x727444 writers (mov/push/cmp) in XYR and xwis:')
for p,base in (('ra2bench/XYR.dll',None),('ra2bench/xwis.dll',None)):
    b=open(p,'rb').read(); q=pefile.PE(data=b,fast_load=False)
    s=b[q.sections[0].PointerToRawData:q.sections[0].PointerToRawData+q.sections[0].SizeOfRawData]
    kinds={}
    for i in range(len(s)-5):
        v=struct.unpack_from('<I',s,i+1)[0]
        if v==0x727444:
            op=s[i]
            kinds.setdefault(hex(op),[]).append(0x10001000+i)
        if s[i]==0x81 and i+6<len(s) and struct.unpack_from('<I',s,i+2)[0]==0x727444:
            kinds.setdefault('81/imm32',[]).append(0x10001000+i)
    print('  ',p,{k:[hex(x) for x in v] for k,v in kinds.items()})
print()
print('D5 stride=0 loop bound check: 0x10025ef3..0x10025f03')
for i in md.disasm(seg[off(0x10025ef3):off(0x10025f03)],0x10025ef3):
    print('   %#010x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
