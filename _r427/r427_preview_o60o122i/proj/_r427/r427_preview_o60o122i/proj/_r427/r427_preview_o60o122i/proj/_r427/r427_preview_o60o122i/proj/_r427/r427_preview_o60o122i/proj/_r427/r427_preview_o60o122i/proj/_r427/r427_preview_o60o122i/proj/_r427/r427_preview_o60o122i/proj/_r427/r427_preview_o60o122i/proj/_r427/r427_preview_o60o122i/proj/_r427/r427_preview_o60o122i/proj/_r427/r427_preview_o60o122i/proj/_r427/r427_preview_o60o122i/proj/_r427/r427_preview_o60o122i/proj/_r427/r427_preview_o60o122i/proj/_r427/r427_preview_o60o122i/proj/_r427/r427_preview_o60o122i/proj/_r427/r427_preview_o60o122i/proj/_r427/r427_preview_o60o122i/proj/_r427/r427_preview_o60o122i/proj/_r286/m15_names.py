import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return data[o:o+n] if o is not None else None
def cstr(va):
    o=va2off(va); e=data.find(b'\0',o); return data[o:e].decode('latin1')
print('=== 0x8427cc / 0x8427d0 area (dwords) ===')
for va in range(0x8427c0,0x842800,4):
    v=struct.unpack('<I',data[va2off(va):va2off(va)+4])[0]
    print('  %08x = %08x'%(va,v))
print('=== cstr at 0x8427cc-4 region: interpret as count? and the pointer array 0x8427d0..0x8427fc ===')
n=(0x8427fc-0x8427d0)//4
for i in range(n):
    p=struct.unpack('<I',data[va2off(0x8427d0+4*i):va2off(0x8427d0+4*i)+4])[0]
    s=''
    try: s=cstr(p) if sec_of(p) else '<noback>'
    except Exception as e: s='<err>'
    print('  [%2d] %08x -> %08x "%s"'%(i,0x8427d0+4*i,p,s))
print('=== the compare strings used at each store site ===')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1,label=''):
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
dis(0x6cfe80,0x6cfed8,'0x6cfe80..0x6cfed8 (first lookup + store to 0xb0cd24)')
dis(0x6cff3b,0x6cffd8,'0x6cff3b..0x6cffd8 (second lookup)')
print('=== strings near 0x8256e4 ===')
for va in (0x8256e4,0x8256f0,0x842838,0x8427cc):
    try: print('  %08x "%s"'%(va,cstr(va)))
    except: print('  %08x <no>'%va)
