import pefile,struct,re
from capstone import *
d=open('ra2bench/XYR.dll','rb').read()
pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(rva): return pe.get_offset_from_rva(rva)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def dis(rva,n,label,limit=60):
    print('--- %s @ RVA %#x ---'%(label,rva))
    c=0
    for ins in md.disasm(d[off(rva):off(rva)+n], ib+rva):
        print('  %#010x %-20s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); c+=1
        if c>=limit: break
dis(0x14d0,0x10,'export ?X@@YAXXZ')
dis(0x31b76,0x70,'DllMain reason==1 body')
dis(0x28c40,0x90,'TLS cb target 0x10028c40')
print()
print('=== suspicious strings (url/ip/reg/dll names) ===')
pat=re.compile(rb'[\x20-\x7e]{6,}')
seen=set()
kw=(b'.dll',b'.exe',b'http',b'\\\\.\\',b'SOFTWARE',b'Connect',b'connect',b'socket',b'XCC',b'cncnet',b'xyr',b'XYR',b'XWIS',b'xwis',b'port',b'Port',b'server',b'Server',b'token',b'key',b'Key')
for m in pat.finditer(d):
    s=m.group()
    if any(k in s for k in kw):
        rva=pe.get_rva_from_offset(m.start())
        if rva in seen: continue
        seen.add(rva)
        print('  %#010x %s'%(ib+rva,s.decode('latin1')))
