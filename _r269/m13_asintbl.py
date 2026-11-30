import struct,math
d=open('ra2bench/gamemd.exe','rb').read()
DV,DR=0x812000,0x412000
def off(va): return va-DV+DR
tbl=0x85d0a4
T=[struct.unpack_from('<f',d,off(tbl)+4*k)[0] for k in range(0,1400)]
# find where monotone-increasing-asin pattern breaks
brk=None
for k in range(1,len(T)):
    if not (T[k]>T[k-1] and T[k]-T[k-1] < 0.01): brk=k; break
print("monotone run length (strictly increasing, step<0.01): first break at k=%s -> table length ~%s"%(brk,brk))
print("last 3 before break: %s"%["%.9g"%T[k] for k in (brk-3,brk-2,brk-1)])
print("value at break: %r"%T[brk])
print("\n== hypothesis table[k] = asin(k/651.8986469044033), stored as f32 ==")
K=651.8986469044033
ok=0;tot=0
for k in (0,1,2,3,10,100,300,600,651):
    if k>=brk: continue
    exp=struct.unpack('<f',struct.pack('<f',math.asin(k/K)))[0]
    tot+=1; ok+= (exp==T[k])
    print("  k=%-4d tbl=%.12g expected(f32 asin(k/K))=%.12g match=%s"%(k,T[k],exp,exp==T[k]))
print("  match %d/%d"%(ok,tot))
print("\n== 0x4cad50 exact semantics with trunc(x*K) ==")
def cad50(x):
    y=x*K
    i=int(y)  # trunc toward zero (ftol RC=3)
    if i<0: i=-i
    i=i & 0xfff
    if i>=brk: return None
    return T[i]
for x in (0.0,0.5,math.sin(math.pi/6),0.8660254037844386,1.0):
    print("  x=%-10.6f -> %-12.9g  asin(x)=%.9g  quantised asin(trunc(x*K)/K)=%.9g"%(x,cad50(x),math.asin(x),math.asin(int(x*K)/K)))
