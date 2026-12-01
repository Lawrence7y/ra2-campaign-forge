import re,pefile
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
exe=open('ra2bench/gamemd.exe','rb').read()
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
secs=[(s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n=96):
    for v,vs,pr,rs in secs:
        if v<=va<v+max(vs,rs):
            off=pr+(va-v); lo=pr+rs
            if off>=lo: return None
            return exe[off:min(off+n,lo)]
    return None
def win(lo,hi):
    for a,b,m,o in rows:
        if lo<=a<=hi: print(a,b,m,o)
print("== 0x530860..0x5308f0 (vector 0x884da8 use) ==")
win('530860','5308f0')
print("\n== 0x69a1f0 head ==")
win('69a1f0','69a230')
print("\n== strings 0x83f4f0/0x83f4f4/0x83f504/0x886980 ==")
for va in (0x83f4f0,0x83f4f4,0x83f504,0x886980):
    d=rd(va,128); print(hex(va), repr(d.split(b'\0')[0] if d else None))
print("\n== push strings in 0x52c2e0..0x52c620 ==")
for a,b,m,o in rows:
    if '52c200'<=a<='52c620' and m=='push' and o.startswith('0x'):
        va=int(o,16); d=rd(va,96)
        if d:
            z=d.split(b'\0')[0]
            if z and all(32<=c<127 for c in z): print(a,hex(va),repr(z))
