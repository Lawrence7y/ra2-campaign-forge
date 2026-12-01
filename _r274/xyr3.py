import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read()
pe=pefile.PE(data=d,fast_load=False)
ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(ib+s.VirtualAddress, ib+s.VirtualAddress+s.Misc_VirtualSize, s.PointerToRawData) for s in pe.sections]
def rva2off(rva):
    return pe.get_offset_from_rva(rva)
def vread(va,n):
    o=rva2off(va-ib); return d[o:o+n]
# target IAT slots of interest
targets={0x1003f0c0:'GetModuleHandleW',0x1003f0c4:'GetProcAddress',0x1003f098:'VirtualProtect',
         0x1003f0b4:'VirtualAlloc',0x1003f12c:'CreateThread',0x1003f180:'GetModuleFileNameA',
         0x1003f148:'IsDebuggerPresent',0x1003f0c8:'LoadLibraryExW',0x1003f1cc:'freeaddrinfo',
         0x1003f1d0:'getaddrinfo',0x1003f1ec:'WSAStartup',0x1003f1bc:'connect',0x1003f1c8:'WSASocketW',
         0x1003f1d4:'WSASend',0x1003f138:'GetModuleHandleExW'}
text=pe.sections[0]
tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]
tbase=ib+text.VirtualAddress
hits={}
for i in range(len(tb)-5):
    v=struct.unpack_from('<I',tb,i)[0]
    if v in targets:
        hits.setdefault(v,[]).append(tbase+i)
print('=== IAT ref hits (linear 4-byte scan of .text) ===')
for v,addrs in sorted(hits.items()):
    print('%-22s @%#x  count=%d'%(targets[v],v,len(addrs)), [hex(a) for a in addrs[:8]])
print()
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,label):
    print('--- %s @ %#x ---'%(label,va))
    code=vread(va,n)
    for ins in md.disasm(code,va):
        print('  %#08x %-24s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
dis(0x10029060,120,'TLS callback')
