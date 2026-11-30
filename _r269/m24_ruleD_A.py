import struct,re
d=open('ra2bench/gamemd.exe','rb').read()
RV,RR=0x7e1000,0x3e1000; DV,DR=0x812000,0x412000
def dd(va): return struct.unpack_from('<d',d,va-RV+RR)[0]
def ff(va): return struct.unpack_from('<f',d,va-RV+RR)[0]
def df(va): return struct.unpack_from('<f',d,va-DV+DR)[0]
print("== Rule D recompute of card A's four corrections ==")
print("A1 0x4cade0 operands (card A says 0x8610b4 / 0x8650b8 / 0x7e897c, NOT 0x859094/0x7e2ac8/0x7e8978):")
for va in (0x8650b8,0x8610b4,0x7e897c):
    print("   %#010x  f32=%-20r  bytes=%s"%(va,df(va) if va>=DV else ff(va),(d[va-DV+DR:va-DV+DR+4] if va>=DV else d[va-RV+RR:va-RV+RR+4]).hex()))
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
i=[k for k,l in enumerate(lines) if l.strip().startswith('4cade0:')][0]
print("   actual 0x4cade0 disassembly:")
for l in lines[i:i+22]: print("     ",l.strip())
print("\nA2 0x7e17a0 vs 0x7e1770 bytes:")
print("   0x7e1770 = %s"%d[0x7e1770-RV+RR:0x7e1770-RV+RR+8].hex())
print("   0x7e17a0 = %s"%d[0x7e17a0-RV+RR:0x7e17a0-RV+RR+8].hex())
print("   equal: %s"%(d[0x7e1770-RV+RR:0x7e1770-RV+RR+8]==d[0x7e17a0-RV+RR:0x7e17a0-RV+RR+8]))
print("\nA3 0x40ad90 vs 0x40b350 semantic isomorphism (card A: same body, different target slot):")
def body(va,n=12):
    k=[j for j,l in enumerate(lines) if l.strip().startswith('%x:'%va)][0]
    return [lines[j].split('\t',1)[1].strip() for j in range(k,k+n)]
b1=body(0x40ad90); b2=body(0x40b350)
for x,y in zip(b1,b2):
    print("   %-42s | %-42s %s"%(x,y,"SAME" if x==y else "diff"))
print("\nA4 0x87f5b0 / 0x87f5e0 occurrence counts (card A negative control):")
for va in (0x87f5b0,0x87f5e0,0x87f550,0x87f5a8,0x87f5c0):
    print("   %#010x -> %d"%(va,sum(1 for l in lines if '0x%x'%va in l)))
