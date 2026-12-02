import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=64):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
# walk instructions of 0x500b40 up to first ret, capturing push literals preceding calls
i=bisect.bisect_left(ks,0x500b40)
window=[]
for k in ks[i:]:
    window.append(k)
    if INS[k][0]=='ret': break
print("function 0x500b40 length (insns):",len(window),' last',hex(window[-1]))
print()
print("=== pushes of .data literals + following call ===")
for idx,k in enumerate(window):
    mn,op=INS[k]
    if mn=='push' and op.startswith('0x'):
        try: v=int(op,16)
        except: continue
        if 0x800000<=v<0x900000:
            s=cs(v)
            nxt=window[idx+1:idx+3]
            calls=[(hex(x),INS[x][1]) for x in nxt if INS[x][0]=='call']
            print("  %08x push %08x %-22r next=%s" % (k,v,s,calls))
print()
print("=== all calls in 0x500b40 with 6-insn context of field writes ===")
for k in window:
    mn,op=INS[k]
    if mn in ('call',) or (mn=='mov' and op.startswith('byte ptr [ebx +') or (mn=='mov' and op.startswith('dword ptr [ebx +'))):
        print("  %08x %s %s"%(k,mn,op))
