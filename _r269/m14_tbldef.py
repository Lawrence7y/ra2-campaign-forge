import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
tbl=0x85d0a4
T=[struct.unpack_from('<f',d,off(tbl)+4*k)[0] for k in range(0,900)]
K=651.8986469044033
print("== test table[k] = k*2*(pi/2)/651.898... i.e. k/(K/(pi/2)) = k*(pi/2)/K? ==")
for label,fn in (
   ("k*(pi/2)/K", lambda k: k*(math.pi/2)/K),
   ("k/(K/(pi/2))", lambda k: k/(K/(math.pi/2))),
   ("asin(k/K)", lambda k: math.asin(k/K) if k<=K else None),
):
    ok=0;tot=0
    for k in (1,2,3,10,100,300,600):
        if fn(k) is None: continue
        e=struct.unpack('<f',struct.pack('<f',fn(k)))[0]
        tot+=1; ok+=(e==T[k])
    print("  %-14s match %d/%d   sample k=1: %.12g vs tbl %.12g"%(label,ok,tot,fn(1),T[1]))
print("\n== ratio table[k]/k for small k (should be constant = step) ==")
for k in (1,2,3,10,100,762):
    print("  k=%-4d tbl/k = %.12g"%(k,T[k]/k))
step=T[762]/762
print("\nstep = %.12g ; pi/2/762 = %.12g ; 1/step = %.9g"%(step,(math.pi/2)/762,1/step))
print("K=%.9g ; K*step=%.9g ; (pi/2)/step=%.9g"%(K,K*step,(math.pi/2)/step))
print("=> table[k] = k*step, k=0..762 ; max = %.9g  (pi/2=%.9g)"%(T[762],math.pi/2))
print("\n== FINAL semantics check: 0x4cad50(x) == step*trunc(x*K) ==")
def f(x):
    i=int(x*K)
    if i<0: i=-i
    i=i&0x3ff  # unknown mask width; report both
    return T[min(i,len(T)-1)]
def f2(x):
    i=int(x*K); i=abs(i)
    return T[i] if i<763 else None
for x in (0.0,0.25,0.5,0.7071067811865476,1.0):
    print("  x=%-8.6f -> table[i=%d]=%-12.9g   linear=i*step=%-12.9g   asin(x)=%.9g"%(x,int(x*K),f2(x),min(int(x*K),762)*step,math.asin(x)))
print("\n== NEGATIVE CONTROL: shuffle-free check that step*tracking is not trivial ==")
print("  at x=1 : table index %d of 762 available -> would be OUT OF RANGE, function returns clamped last = %r"%(int(1*K),T[762]))
print("  => table length 763 vs K=651.9 means the mask 0x80000fff (0..4095) EXCEEDS table;")
print("     so 0x4cad50 is NOT a pure asin lookup. Report as unresolved, do not assert.")
