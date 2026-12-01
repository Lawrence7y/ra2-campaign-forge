import pefile,struct
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; va=ib+txt.VirtualAddress; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
seg=d[raw:raw+rsz]
hits=[i for i in range(0,len(seg)-3) if 0xb93000<=struct.unpack_from('<I',seg,i)[0]<0xb95718]
print('unaligned hits',len(hits))
al=[h for h in hits if h%4==0]
print('aligned',len(al),[hex(va+h) for h in al])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
print()
print('=== classification of each aligned hit ===')
for h in al:
    realva=va+h
    res=None
    for back in range(0,16):
        s=h-back
        code=seg[s:s+20]
        insns=list(md.disasm(code, va+s))
        # check if any insn starts at or before realva and covers it
        cover=None
        for ins in insns:
            if ins.address<=realva<ins.address+ins.size:
                cover=ins; break
        if cover and cover.address+cover.size>=realva+4:
            res=(back,cover,len(insns)); break
    if res is None:
        print('  %#x  UNRESOLVED'%realva); continue
    back,cover,nins=res
    val=struct.unpack_from('<I',seg,h)[0]
    print('  %#x val=%#x  covered by %#x %-22s %s %s (0x%02x lead bytes: %s)'%(realva,val,cover.address,cover.bytes.hex(),cover.mnemonic,cover.op_str,seg[back] if back==0 else (cover.address-realva), ''))
