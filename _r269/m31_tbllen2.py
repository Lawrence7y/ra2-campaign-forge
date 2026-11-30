import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def T(k): return struct.unpack_from('<f',d,0x85d0a4-DV+DR+4*k)[0]
print("== table 0x85d0a4 full-period check: is it 2048 or 4096 long? ==")
print("  T[0]=%r T[2048]=%r  (equal? %s)"%(T(0),T(2048),abs(T(0)-T(2048))<1e-12))
print("  T[k] vs tan(k*2pi/4096) for k across the whole period:")
bad=[]
for k in range(0,2048):
    e=math.tan(k*2*math.pi/4096)
    if abs(T(k)-e) > 1e-6*max(1,abs(e)): bad.append(k)
print("   k=0..2047 within 1e-6 rel: %d/2048 (bad first: %s)"%(2048-len(bad),bad[:5]))
print("  T[1024]=%r is the pi/2 POLE (tan singular), shared by both interpretations"%T(1024))
print("  => table covers a FULL period 2pi in 2048 steps => 2048 entries + pole cell")
print("\n  decisive: does a reader index past 2047? check 0x4cad50's mask width:")
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
i=[k for k,l in enumerate(lines) if l.strip().startswith('4cad50:')][0]
for l in lines[i:i+14]: print("   ",l.strip())
print("\n  index = trunc(x*651.8986469044033) then and 0x80000fff => keeps bits 0..11 => 0..4095")
print("  but for x in a quarter period the index stays 0..1024, so the mask is only a sign stripper")
