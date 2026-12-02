import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
i=bisect.bisect_left(ks,0x5295f0)
body=[]
for k in ks[i:]:
    body.append(k)
    if INS[k][0]=='ret': break
print("0x5295f0 body insns:",len(body),"end",hex(body[-1]))
print("=== tail 24 ===")
for k in body[-24:]:
    print("  %08x %-26s %s %s"%(k," ".join("%02x"%b for b in rd(k,8)),INS[k][0],INS[k][1]))
print("=== all returns ===")
for k in body:
    if INS[k][0]=='ret': print("  ret @ %08x  prev:%s"%(k,INS[body[body.index(k)-1]][1]))
print("=== all string-literal pushes inside ===")
for k in body:
    mn,op=INS[k]
    if mn=='push' and op.startswith('0x'):
        v=int(op,16)
        if 0x800000<=v<0x900000:
            b=rd(v,32); s=b.split(b'\x00')[0].decode('latin1','replace')
            print("  %08x push %08x %r"%(k,v,s))
print("=== calls inside ===")
for k in body:
    if INS[k][0]=='call': print("  %08x call %s"%(k,INS[k][1]))
print()
print("=== callers of 0x5295f0 ===")
cal=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x5295f0']
print("  n=%d"%len(cal), ' '.join('%x'%a for a in cal[:30]))
