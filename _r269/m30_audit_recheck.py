import re,struct
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-f]{6,8}):\t(.*)$')
ins=[(int(m.group(1),16),m.group(2).strip()) for l in lines for m in [pat.match(l)] if m]
idx={a:i for i,(a,_) in enumerate(ins)}
print("=== AUDIT A3: is VA 0x87e8b8 file-backed? (auditor says NO, and card B mis-read .rsrc) ===")
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
for s in pe.sections:
    n=s.Name.rstrip(b'\0').decode(); va=IB+s.VirtualAddress
    if va<=0x87e8b8<va+s.Misc_VirtualSize:
        off=0x87e8b8-va
        print("  0x87e8b8 in %s, off=%#x, RawSize=%#x -> filebacked=%s"%(n,off,s.SizeOfRawData,off<s.SizeOfRawData))
print("  what lives at raw offset 0x47e8b8?")
for s in pe.sections:
    if s.PointerToRawData<=0x47e8b8<s.PointerToRawData+s.SizeOfRawData:
        print("    %s -> that section's VA = %#x"%(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress+(0x47e8b8-s.PointerToRawData)))
print("\n=== AUDIT A4: where is 0x42aa17, and is %esi from %ecx? ===")
def show(va,n=8):
    k=idx[va]
    for j in range(k,min(k+n,len(ins))):
        print("    %x: %s"%(ins[j][0],ins[j][1]))
    print("    ---")
print("  0x42a6d0 tail (looking for its ret):")
k=idx[0x42a6d0]; ret=None
for j in range(k,k+3000):
    if re.match(r'ret',ins[j][1]): ret=ins[j][0]; break
print("    first ret after 0x42a6d0 is at %#x"%ret)
show(ret-6,8)
print("  0x42aa17 context:")
show(0x42aa17,6)
print("  is 0x42aa17 inside 0x42a900..? find 0x42a900's ret:")
k=idx[0x42a900]; ret2=None
for j in range(k,k+3000):
    if re.match(r'ret',ins[j][1]): ret2=ins[j][0]; break
print("    0x42a900 first ret at %#x ; 0x42aa17 inside = %s"%(ret2,0x42a900<=0x42aa17<=ret2))
print("\n=== AUDIT A6: table length 1025 vs 2048/4096 ===")
DV,DR=0x812000,0x412000
T=[struct.unpack_from('<f',d,0x85d0a4-DV+DR+4*k)[0] for k in range(0,4200)]
import math
print("  T[1024]=%r float32(tan(pi/2))=%r"%(T[1024],struct.unpack('<f',struct.pack('<f',math.tan(math.pi/2)))[0]))
print("  is T[1025] == -T[1023]? %r vs %r"%(T[1025],-T[1023]))
mirror=sum(1 for k in range(1025,2048) if abs(T[k]+T[2048-k])<1e-6*max(1,abs(T[k])))
print("  mirror check over k=1025..2047: %d/1023 match -T[2048-k]"%mirror)
print("  first k where T stops being tan-like (past 2048):")
for k in (2047,2048,2049):
    print("    k=%-5d T=%r"%(k,T[k]))
