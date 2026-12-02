import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== enclosing function of 0x5f02f8 / 0x5f031a ===")
import re
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
i=bisect.bisect_right(CALLT,0x5f031a)-1
fn=CALLT[i]; print("  fn entry:",hex(fn))
j=bisect.bisect_left(ks,fn); body=[]
for k in ks[j:]:
    body.append(k)
    if INS[k][0]=='ret': break
print("  body insns:",len(body),"end",hex(body[-1]))
print("  literals:")
for k in body:
    if INS[k][0]=='push' and INS[k][1].startswith('0x'):
        v=int(INS[k][1],16)
        if 0x800000<=v<0x900000:
            s=cs(v,40)
            if any(c.isalpha() for c in s): print("    %08x %r"%(k,s))
print("  field writes (dword/byte [reg+..], imm or reg) inside:")
for k in body:
    mn,op=INS[k]
    if mn=='mov' and op.startswith(('dword ptr [e','byte ptr [e')) and ',' in op:
        print("    %08x %s %s"%(k,mn,op))
print()
print("=== full disasm 0x5f02a0..0x5f0330 ===")
for a,sz,mn,op in dis(0x5f0290,0xa0):
    print("  %08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
