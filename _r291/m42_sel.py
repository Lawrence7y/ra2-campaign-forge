import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ''))
print("=== S1 loop1 selection criterion: pick min [house+0x53], not 'index 0' ===")
for k in ks:
    if 0x687f66<=k<=0x687f97:
        print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
chk('S1.1 [esp+0x10] init -1 at 0x687f66', INS[0x687f66][1]=='dword ptr [esp + 0x10], 0xffffffff')
chk('S1.2 candidate accepted when edx==-1 (0x687f7a/0x687f7d) or when [ebx+0x53] < edx (0x687f81/0x687f84)',
    INS[0x687f7a][1]=='edx, -1' and INS[0x687f7d][1]=='0x687f86'
    and INS[0x687f81][1]=='dword ptr [ebx + 0x53], edx' and INS[0x687f84][1]=='0x687f8f')
chk('S1.3 it stores the running min value into edx (0x687f8c) and the index into [esp+0x10] (0x687f88)',
    INS[0x687f8c][1]=='edx, dword ptr [edx + 0x53]' and INS[0x687f88][1]=='dword ptr [esp + 0x10], eax')
print()
print("=== S2 who else reads [house+0x53] (the selection key) ===")
h=[a for a in ks if '+ 0x53]' in INS[a][1]]
print("   count=%d"%len(h))
for a in h[:14]: print("    %08x fn? %s %s"%(a,INS[a][0],INS[a][1]))
print()
print("=== S3 0x4fce00 (called right after building each house) signature/uses ===")
i=bisect.bisect_left(ks,0x4fce00)
for k in ks[i:i+18]: print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
print()
print("=== S4 +0x56f4 cleared at 0x68ad25 for the player house ===")
chk('S4.1 0x68ad25 zeroes [ecx+0x56f4] where ecx=[0xa83d4c]',
    INS[0x68ad1f][1]=='ecx, dword ptr [0xa83d4c]' and INS[0x68ad25][1]=='dword ptr [ecx + 0x56f4], 0')
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
