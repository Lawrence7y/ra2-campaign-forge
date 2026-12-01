import re,struct
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
exe=open('ra2bench/gamemd.exe','rb').read()
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
secs=[(s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
IMG=pe.OPTIONAL_HEADER.ImageBase
def rd(va,n=64):
    for v,vs,pr,rs,nm in secs:
        if v<=va<v+max(vs,rs):
            off=pr+(va-v)
            lo=pr+rs
            if off>=lo: return None
            return exe[off:min(off+n,lo)]
    return None
push=re.compile(r'^push (0x[0-9a-f]{6,8})$')
out=[]
for a,b,m,o in rows:
    if '530460'<=a<='531280':
        mm=push.match(m+' '+o)
        if mm:
            va=int(mm.group(1),16)
            d=rd(va,96)
            if d:
                z=d.split(b'\0')[0]
                if z and all(32<=c<127 for c in z):
                    out.append((a,hex(va),z.decode()))
print("== push string/imm in 0x530460..0x531280 ==")
for a,va,s in out: print(a,va,repr(s))
print("\n== guard strings pushed near 0x52c946 ==")
for a,b,m,o in rows:
    if '52c8e0'<=a<='52c980':
        mm=push.match(m+' '+o)
        if mm:
            va=int(mm.group(1),16); d=rd(va,96)
            print(a,hex(va),repr(d.split(b'\0')[0] if d else None))
