import sys,re
sys.path.insert(0,'_r279')
from n_util import rd
P='_r281/insn2.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={}
want={'5304ff','530680','530709','530f60','531090','531240'}
for i,(a,b,m,o) in enumerate(rows):
    if a in want: ix[a]=i
tgt=[a for a,b,m,o in rows if m in('call','jmp') and o=='0x406d40']
print("callers 0x406d40:",tgt)
def s(va,n=96):
    d=rd(va,n); return d.split(b'\0')[0].decode('latin1') if d else None
def show(st,n=16):
    i=ix[st]
    for a,b,m,o in rows[i:i+n]: print("  ",a,b,m,o)
print("\n== 0x5304ff second stage ==");show('5304ff',12)
print("\n== 0x530680 ==");show('530680',8)
print("\n== 0x530709 ==");show('530709',8)
for st in ('530f60','531090','531240'):
    print("\n== block",st,"==")
    i=ix[st]
    for a,b,m,o in rows[i:i+34]:
        if m=='push' and o.startswith('0x8'):
            print("   ",a,m,o,repr(s(int(o,16))))
        elif '0x884e2c' in o or o in ('0x5b3c20','0x4a4ac0'): print("   ",a,m,o)
for va in (0x825f70,0x826064,0x826058,0x826760,0x81c320,0x81c314,0x826828):
    print(hex(va),repr(s(va,128)))
