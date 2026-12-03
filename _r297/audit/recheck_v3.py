import hashlib
d=open('ra2bench/gamemd.exe','rb').read()
NEEDLE=bytes([0x20,0x8d,0x7c,0x00])
print('needle',NEEDLE.hex(' '),'len',len(NEEDLE))
hits=[]; i=0
while True:
    i=d.find(NEEDLE,i)
    if i<0: break
    hits.append(i); i+=1
print('total_hits',len(hits))
# section map from PE header, independent of pefile
import struct
pe_off=struct.unpack_from('<I',d,0x3c)[0]
nsec=struct.unpack_from('<H',d,pe_off+6)[0]
opt=pe_off+24
magic=struct.unpack_from('<H',d,opt)[0]
ib=struct.unpack_from('<I',d,opt+28)[0]
print('pe_off',hex(pe_off),'nsec',nsec,'magic',hex(magic),'image_base',hex(ib))
secs=[]
base=opt+struct.unpack_from('<H',d,pe_off+20)[0]
for k in range(nsec):
    o=base+40*k
    name=d[o:o+8].rstrip(b'\0').decode()
    vsz,va,rsz,rp=struct.unpack_from('<IIII',d,o+8)
    secs.append((name,va,vsz,rp,rsz))
for s in secs: print('SEC %-8s va=%08x vsz=%08x ptr=%08x rsz=%08x'%s)
def off2va(off):
    for name,va,vsz,rp,rsz in secs:
        if rp and rp<=off<rp+rsz: return ib+va+off-rp,name
    return None,'UNMAPPED'
for h in hits:
    va,sec=off2va(h)
    print('off=%08x va=%s sec=%s'%(h, hex(va) if va else 'UNMAPPED', sec))
print('mapped',sum(1 for h in hits if off2va(h)[0]))
# control: needle that does not exist
print('ctrl_absent', d.find(bytes([0xde,0xad,0xbe,0xef])))
# control: count of E8 opcode dwords pointing at 0x7c8d20 handled elsewhere; here count literal push imm form
PUSH=bytes([0x68,0x20,0x8d,0x7c,0x00])
n=0; i=0
while True:
    i=d.find(PUSH,i)
    if i<0: break
    n+=1; i+=1
print('push_imm32_7c8d20_count',n)
