import pefile, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def cstr(va):
    o=va2off(va); e=data.find(b'\0',o); return data[o:e].decode('latin1')
# direct: search for the name strings, then find type descriptors pointing at them
names=[b'.?AVTabClass@@',b'.?AVNoticeSink@@',b'.?AVObjectClass@@']
for nm in names:
    off=data.find(nm)
    print('%s at file %06x -> VA %08x'%(nm.decode(),off,0x400000+ (off if off<0x3e1000 else off)))
# map file offset to VA
def off2va(o):
    for n,vb,vs,pr,rs in secs:
        if pr<=o<pr+rs: return vb+(o-pr)
for nm in names:
    off=data.find(nm)
    if off>=0: print('  %s -> VA %08x sec=%s'%(nm.decode(),off2va(off),sec_of(off2va(off))[0]))
print('=== find TypeDescriptor (vtbl ptr, spare, name ptr) for TabClass ===')
off=data.find(b'.?AVTabClass@@')
va=off2va(off)
tb=struct.pack('<I',va); occ=[]; o=0
while True:
    i=data.find(tb,o)
    if i<0: break
    occ.append(i); o=i+1
for o in occ:
    v=off2va(o); print('  name ptr used at %08x sec=%s (td candidate %08x)'%(v,sec_of(v)[0],v-8))
    # dump 24 bytes from td
    td=v-8
    print('    td bytes:', ' '.join('%08x'%struct.unpack_from('<I',data,va2off(td)+4*i)[0] for i in range(5)))
print('=== vtable 0x7eb9d4-4: dump dwords before to find COL-like triple ===')
for k in range(-3,1):
    va=0x7eb9d4+4*k
    print('  %08x = %08x'%(va,struct.unpack('<I',data[va2off(va):va2off(va)+4])[0]))
