# R279 main: refute R278's claim that the 8bce/ff5224 sequence lies inside 0x4f4450
import n_util as U
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
RD_LO,RD_HI=U.SECS[1][1],U.SECS[1][1]+U.SECS[1][4]
res=[]
def chk(n,c,d=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
print("== 1. byte-level map 0x4f43f0..0x4f44a0 ==")
print(" raw:", U.rd(0x4f43f0,0xb0).hex())
ins=U.txt(0x4f43f0,0xb0)
for a,b,m,o in ins:
    print(f"  {a:#08x} {b:<18s} {m} {o}")
    if a>0x4f44a0: break
print("\n== 2. function boundaries: first instruction of each function ==")
# walk: a function starts after a ret (with padding)
starts=[]; cur=0x4f43f0
for a,b,m,o in U.txt(0x4f43f0,0xb0):
    if a==cur: starts.append(a)
    if m.startswith('ret'):
        cur=a+len(bytes.fromhex(b))
        while U.u8(cur)==0x90: cur+=1
print("  function start candidates:", [hex(x) for x in starts])
chk("0x4f4450 and 0x4f4463 are separate functions",
    0x4f4450 in starts and 0x4f4463 in starts, str([hex(x) for x in starts]))
print("\n== 3. which vtable slots point at 0x4f4450 / 0x4f4462 / 0x4f4410 / 0x4f43f0 ==")
def tbl(vt):
    L=0
    while True:
        v=U.u32(vt+4*L)
        if v is None or not(TEXT_LO<=v<TEXT_HI): break
        L+=1
    return L
refs={0x4f4450:[],0x4f4463:[],0x4f4410:[],0x4f43f0:[]}
va=RD_LO+4
while va+4<=RD_HI:
    v=U.u32(va)
    if v in refs:
        b=va
        while True:
            p=U.u32(b-4)
            if p is None or not(TEXT_LO<=p<TEXT_HI): break
            b-=4
        col=U.u32(b-4)
        nm=""
        if col and U.u32(col+0xc):
            td=U.u32(col+0xc); n=U.rd(td+8,80)
            if n: nm=n.split(b'\0')[0].decode('latin1')
        refs[v].append((va,b,(va-b)//4,nm))
    va+=4
for k,v in refs.items():
    print(f"  {k:#x}: {len(v)} slot(s)")
    for site,base,slot,nm in v[:8]:
        print(f"      site={site:#x} table={base:#x} slot={slot} class={nm}")
print("\n== 4. the TabClass main view (0x7edfb4) slot map 10..20 ==")
vt=0x7edfb4
for s in range(10,21):
    print(f"  slot {s:2d} (+{s*4:#04x}) = {U.u32(vt+s*4):#010x}")
print("\n== 5. is 0x4f4463 reachable from TabClass main view at all ==")
chk("0x4f4463 not in TabClass main view",
    all(U.u32(vt+4*s)!=0x4f4463 for s in range(tbl(vt))), "checked slots 0..%d"%(tbl(vt)-1))
print("\nTOTAL PASS=%d FAIL=%d"%(sum(1 for _,c in res if c),sum(1 for _,c in res if not c)))
