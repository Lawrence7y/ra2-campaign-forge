import struct,pefile,subprocess,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def B(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): o=pr+(va-rva); return data[o:o+n]
def f32(va): return struct.unpack('<f',B(va,4))[0]
import math
print('=== sin table candidate at 0x85d0a4 ===')
base=0x85d0a4
vals=[f32(base+4*i) for i in range(8)]
print('  first 8:',['%.8f'%v for v in vals])
print('  expect sin(2*pi*i/4096):',['%.8f'%math.sin(2*math.pi*i/4096) for i in range(8)])
# find period: look for a repeat of 0.0 after 4096 entries
z=[i for i in range(0,9000) if abs(f32(base+4*i))<1e-9]
print('  exact-zero indices (first 6):',z[:6])
print('  value at idx 1024 (expect 1.0):',f32(base+4*1024),' idx 3072 (expect -1):',f32(base+4*3072))
print('  value at idx 2048 (expect 0):',f32(base+4*2048))
print('  max |v| over 4096:',max(abs(f32(base+4*i)) for i in range(4096)))
print('  table bytes 0x85d0a4..0x85d0a4+4096*4 =',hex(0x85d0a4+4096*4))
print()
print('=== 0x4cade0 body ===')
o=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x4cade0','--stop-address=0x4cae50',EXE],capture_output=True,text=True).stdout
print(o[o.find('004cade0'):][:1200])
print('=== 0x5b2d60 body (writes 0xabefc0) ===')
o=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x5b2d60','--stop-address=0x5b2d90',EXE],capture_output=True,text=True).stdout
print(o[o.find('005b2d60'):][:900])
print('=== immediate occurrences of 0x5b46e0 and 0x5b3b10 in .text (push/imm) ===')
TXT=[s for s in secs if s[0]=='.text'][0]; text=data[TXT[3]:TXT[3]+TXT[2]]; tbase=TXT[1]
for t in (0x5b46e0,0x5b3b10,0x5b3ac0):
    pat=struct.pack('<I',t); idx=[];s=0
    while True:
        i=text.find(pat,s)
        if i<0: break
        idx.append(tbase+i); s=i+1
    print('   %08x imm occurrences: %s'%(t,['%08x'%x for x in idx]))
