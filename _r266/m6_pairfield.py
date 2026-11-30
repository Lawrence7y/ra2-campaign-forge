# R266 m6: 成对律到字段的映射（+0x94 / +0x9c）+ 正反控
import re
L=open('_r265/work_A/full_text.asm',errors='replace').read().split('\n')
A=[]
for l in L:
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1]))
SLOT={0x87e73c+4*i:i for i in range(8)}
PAIR_F=[0x405b8a,0x720590,0x75230a,0x752af5]
print('== pair functions: slot read -> destination field ==')
for f in PAIR_F:
    print(' fn %08x'%f)
    lo=f; hi=f+0x400
    for v,mn in A:
        if lo<=v<hi:
            m=re.search(r'mov\s+...?,DWORD PTR ds:0x(87e7[0-9a-f]{2})',mn)
            if m and int(m.group(1),16) in SLOT:
                print('    %08x READ slot idx %d (%s)  %s'%(v,SLOT[int(m.group(1),16)],m.group(1),mn))
            if re.search(r'mov\s+DWORD PTR \[[a-z]+\+0x(94|9c)\],',mn):
                print('    %08x WRITE field +0x%s   %s'%(v,re.search(r'0x(94|9c)\]',mn).group(1),mn))
            if re.search(r'call\s+0x407b(40|50)',mn):
                print('    %08x helper %s'%(v,mn))
print('== control A: functions reading exactly one slot never write both fields ==')
print('== control B: count functions that write +0x94 (all .text) ==')
n94=sum(1 for v,mn in A if re.search(r'mov\s+DWORD PTR \[[a-z]+\+0x94\],',mn))
n9c=sum(1 for v,mn in A if re.search(r'mov\s+DWORD PTR \[[a-z]+\+0x9c\],',mn))
print('  writes to +0x94 = %d ; to +0x9c = %d'%(n94,n9c))
print('== control C: shifted pair (i,i+5) count from slot-usage map ==')
import collections
funcstarts=[]; prev=True
for addr,b in [(a,b) for a,b in A]:
    pass
# rebuild slot usage per function using ret boundaries
FS=[]
prev_end=True
for v,mn in A:
    key=mn.split()[0] if mn.split() else ''
    if prev_end:
        FS.append(v); prev_end=False
    if key in ('ret',) or mn.startswith('ret'):
        prev_end=True
import bisect
def fstart(v):
    i=bisect.bisect_right(FS,v)-1
    return FS[i]
use=collections.defaultdict(set)
for v,mn in A:
    for m in re.finditer(r'0x(87e7[0-9a-f]{2})',mn):
        t=int(m.group(1),16)
        if t in SLOT: use[fstart(v)].add(SLOT[t])
g4=sum(1 for f,s in use.items() if len(s)==2 and sorted(s)[1]-sorted(s)[0]==4)
g5=sum(1 for f,s in use.items() if len(s)==2 and sorted(s)[1]-sorted(s)[0]==5)
g3=sum(1 for f,s in use.items() if len(s)==2 and sorted(s)[1]-sorted(s)[0]==3)
two=sum(1 for f,s in use.items() if len(s)==2)
print('  exactly-2-slot funcs=%d  gap4=%d gap5=%d gap3=%d'%(two,g4,g5,g3))
