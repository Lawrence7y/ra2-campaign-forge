import struct,pefile,json,re
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',rdva(va,4))[0]
# GenericList layout hypothesis from ctor 0x5b3ac0 body order and dtor 0x5b46e0
print("== ctor 0x5b3ac0 immediate writes (order as executed) ==")
seq=[(0x5b3acc,0xabefe4,'0'),(0x5b3ad2,0xabefdc,'0x7e1b0c'),(0x5b3ad7,0xabefe8,'0x7e1b0c'),
     (0x5b3adc,0xabefec,'0'),(0x5b3ae2,0xabeff0,'&0xabefdc'),(0x5b3aec,0xabefe0,'&0xabefe8'),
     (0x5b3af6,0xabefd8,'0x7edf38')]
for a,slot,val in seq: print('  %08x -> slot %08x = %s'%(a,slot,val))
base=0xabefd8
print("== hypothesis: object base = 0xabefd8, 0x1c bytes ==")
for off in range(0,0x1c,4):
    s=base+off
    print('   +0x%02x  %08x'%(off,s))
print("== reading dtor 0x5b46e0 field offsets (esi=this) ==")
# disassemble dtor text already known; list offsets used relative to edi
import subprocess
out=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x5b46e0','--stop-address=0x5b4794',EXE],capture_output=True,text=True).stdout
offs=set()
for ln in out.splitlines():
    m=re.search(r'0x([0-9a-f]+)\(%e[a-z]{2}\)',ln)
    if m: offs.add(int(m.group(1),16))
print('   disp offsets touched by dtor:',sorted(hex(o) for o in offs))
print('   max offset = 0x%02x => object size at least 0x%02x'%(max(offs),max(offs)+4))
# same for GenericList dtor 0x40e3e0
out2=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x40e3e0','--stop-address=0x40e4a0',EXE],capture_output=True,text=True).stdout
offs2=set()
for ln in out2.splitlines():
    m=re.search(r'0x([0-9a-f]+)\(%e[a-z]{2}\)',ln)
    if m: offs2.add(int(m.group(1),16))
print('   GenericList dtor 0x40e3e0 offsets:',sorted(hex(o) for o in offs2))
print("== BlowStraw vtable 0x7edf40 usage: who stores it ==")
print("   (from dump) 0x5b3da1 movl $0x7edf40,0xb8(%esp) -> stack temp, not static")
print("== 0x7edf38 (List<MixFileClass*>) vs 0xabefd8: symbol xref check ==")
print("   ctor 0x5b3ac0 stores 0x7edf38 at 0xabefd8, then 0x5b3b10 (init callback) replaces with 0x7e1b04")
print("== Are there other statics holding 0x7edf38? scan .data raw ==")
for nm,rva,vs,pr,rs in secs:
    if nm!='.data': continue
    b=data[pr:pr+rs]
    hits=[rva+i for i in range(0,len(b)-3) if struct.unpack_from('<I',b,i)[0]==0x7edf38]
    print('   .data raw hits:',['%08x'%h for h in hits])
    hits2=[rva+i for i in range(0,len(b)-3) if struct.unpack_from('<I',b,i)[0]==0x7e1b04]
    print('   .data raw hits for 0x7e1b04:',['%08x'%h for h in hits2][:10], 'count',len(hits2))
