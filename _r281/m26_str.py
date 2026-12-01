import sys,re
sys.path.insert(0,'_r279')
from n_util import rd,u32
P='_r281/insn2.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def s(va):
    d=rd(va,128); return d.split(b'\0')[0].decode('latin1') if d else None
for va in (0x82668c,0x82665c,0x826650,0x826644,0x826638,0x82662c,0x826668,0x826604,0x826614,0x826790,0x82672c,0x826748,0x826754,0x826760):
    print(hex(va),repr(s(va)))
print("\n== 0x530000 head ==")
for a,b,m,o in rows:
    if '530000'<=a<='530040': print(a,b,m,o)
print("\n== 0x5302a0..0x530304 ==")
for a,b,m,o in rows:
    if '530290'<=a<='53030c': print(a,b,m,o)
print("\n== 0x406d40..0x406d90 ==")
for a,b,m,o in rows:
    if '406d40'<=a<='406d94': print(a,b,m,o)
