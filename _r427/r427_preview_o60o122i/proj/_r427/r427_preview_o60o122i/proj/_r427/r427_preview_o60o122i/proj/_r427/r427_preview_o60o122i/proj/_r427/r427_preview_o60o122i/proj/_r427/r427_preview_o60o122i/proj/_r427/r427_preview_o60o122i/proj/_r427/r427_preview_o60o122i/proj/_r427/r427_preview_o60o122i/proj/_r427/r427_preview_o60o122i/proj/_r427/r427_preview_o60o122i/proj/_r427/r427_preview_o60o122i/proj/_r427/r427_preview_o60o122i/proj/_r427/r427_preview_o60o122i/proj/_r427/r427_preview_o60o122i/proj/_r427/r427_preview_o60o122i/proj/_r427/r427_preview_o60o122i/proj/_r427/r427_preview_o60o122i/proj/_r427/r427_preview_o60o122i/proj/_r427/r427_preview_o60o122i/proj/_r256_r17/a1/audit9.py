import struct,json
import pefile,capstone
PE='ra2bench/gamemd.exe'; pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections: secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
tva,tvsz,traw=secs['.text']; tx=data[traw:traw+tvsz]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
# C1 cross-check: full-buffer disasm_lite (streaming, no detail)
n=0; last=None
for i in md.disasm_lite(tx,tva): n+=1; last=i[0]+i[1]
print('== C1 == full-buffer disasm_lite ninstr',n,'covered_end',hex(last),'text_end',hex(tva+tvsz))
# chunked 64KB with rebase of straddler
CH=0x10000; pos=0; nc=0
while pos<len(tx):
    base=tva+pos; buf=tx[pos:pos+CH]; le=None
    for a,s,m,o in md.disasm_lite(buf,base): nc+=1; le=a+s
    if le is None: break
    pos=(le-base) if le<base+len(buf) else (base+len(buf)-tva)
    if pos<=base-tva and le>=base+len(buf): pos=(le-base)
print('   chunked 64KB ninstr',nc)
def off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
print('== C10 full function disasm 0x6d1770 .. 0x6d17c5 ==')
for i in md.disasm(data[off(0x6d1770):off(0x6d1770)+0x56],0x6d1770):
    print(f'   {i.address:#x}: {i.bytes.hex(" "):<16} {i.mnemonic} {i.op_str}')
print('   bytes@0x4c9150:',data[off(0x4c9150):off(0x4c9150)+8].hex(' '))
# does 0x6d1770 end within region?
