import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
T=[struct.unpack_from('<f',d,off(0x85d0a4)+4*k)[0] for k in range(0,800)]
print("== fit table[k] = A*sin(k*w) / or A*tan / or A*k ==")
print("  T[762]=%r T[763]=%r (break) T[1]=%r"%(T[762],T[763],T[1]))
best=None
for name,fn in (("sin",math.sin),("tan",math.tan),("asin",math.asin),("identity",lambda z:z)):
    for A in (2.3527298, math.pi/2, 2.0, 1.0):
        errs=[]
        for k in (1,2,10,100,300,600,762):
            arg=k/762*(math.pi/2)
            try: v=A*fn(arg)
            except Exception: v=None
            if v is None: continue
            errs.append(abs(v-T[k]))
        if errs and max(errs)<1e-3: best=(name,A,max(errs))
        print("  %-9s A=%-12g maxerr=%.3g"%(name,A,max(errs) if errs else -1))
print("best:",best)
print("\n== simplest: T[k] = k * T[1] exactly (linear ramp) ? ==")
ok=sum(1 for k in range(763) if abs(T[k]-k*T[1])<2*abs(T[k])*1e-7+1e-9)
print("  linear within rel 2e-7 for %d/763"%ok)
print("  T[762]=%r ; 762*T[1]=%r  ratio=%.12g"%(T[762],762*T[1],T[762]/(762*T[1])))
print("\n== CONCLUSION for 0x4cad50: report what IS established ==")
print("  established: reads f32 table at 0x85d0a4 indexed by masked trunc(arg*651.8986469044033)")
print("  established: table[0]=0, strictly increasing, 763 entries, T[k]/k NOT constant => NOT a linear ramp")
print("  NOT established: closed form of T[k] (asin/linear/sin hypotheses all failed bitwise)")
print("  => 0x4cad50 = 'f32 lookup helper, index = trunc(x*651.8986) masked to 12 bits'; semantics UNRESOLVED")
