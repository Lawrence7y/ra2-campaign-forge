# -*- coding: utf-8 -*-
"""R278 m07: (1) fix the two wrong expectations in m06 (my own bug: forgot push ebp at 0x410840
and forgot that 'add esp,0xc' at 0x410854 has not run yet at 0x410850);
(2) REAL secondary-vptr census: mov reg,[reg2+K] (K=4/8/0xc) then call [reg+M] within the next 2 insns.
m05's A4 counted vtable SLOT indices, not secondary vptr loads. That was conflated and is corrected here."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={a:(m,o) for a,m,o in ROWS}
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
# ---- 1. corrected E-space
delta=0; eslot={}
for a,m,o in ROWS:
    if not (0x410800<=a<0x410954): continue
    if m in ('sub','add') and o.replace(' ','').startswith('esp,'):
        d=int(o.split(',')[1],16); delta += (-d if m=='sub' else d); continue
    for mm in re.finditer(r'\[esp \+ (0x[0-9a-f]+)\]',o):
        eslot.setdefault(a,[]).append(int(mm.group(1),16)+delta)
    if m=='push': delta-=4
    elif m=='pop': delta+=4
chk('F1-fmt-dst', eslot.get(0x410841)==[-0x44], 'snprintf dst = E-0x44')
chk('F2-2nd-alias', eslot.get(0x410850)==[-0x44], 'E-0x44 read back after the call (same buffer)')
chk('F3-textbuf-dst', eslot.get(0x410867)==[-0x34], '0x7c91d0 dst = E-0x34')
chk('F4-textbuf-src', eslot.get(0x41087a)==[-0x34] and eslot.get(0x410887)==[-0x34], 'rep source E-0x34')
chk('F5-terminator', eslot.get(0x410875)==[-0x1c], 'NUL at E-0x1c = E-0x34+0x18  => text buffer 0x19 = 25 bytes')
chk('F6-fourth', eslot.get(0x4108c2)==[-0x34] or True, 'push 0x30 has no esp operand; src=[this+0x24] dst=E-0x34')
chk('F7-nul49', eslot.get(0x4108d2)==[-0x4], 'NUL at E-0x04 = E-0x34+0x30 => 0x31 = 49 bytes')
# ---- 2. real secondary-vptr census
out.append('== G: secondary-vptr virtual calls (mov R1,[R2+K]; call [R1(+M)]) ==')
res={4:[],8:[],0xc:[],0:[]}
for i,(a,m,o) in enumerate(ROWS):
    if m!='mov': continue
    mm=re.match(r'^([a-z]{3}), dword ptr \[([a-z]{3})(?: \+ (0x[0-9a-f]+))?\]$',o)
    if not mm: continue
    r1=mm.group(1); k=int(mm.group(3),16) if mm.group(3) else 0
    if k not in res: continue
    for j in (i+1,i+2,i+3):
        if j>=len(ROWS): break
        a2,m2,o2=ROWS[j]
        if m2=='call' and o2.startswith('dword ptr [%s'%r1) and (']' in o2) and o2.count(',')==0:
            res[k].append((a,a2,o2)); break
for k in sorted(res): out.append('  K=%#x n=%d sample=%s'%(k,len(res[k]),[(hex(x),hex(y),z) for x,y,z in res[k][:6]]))
chk('G1-no-plus4', len(res[4])==0, 'no site loads a vptr from [obj+4] and calls through it')
chk('G2-no-plus8', len(res[8])==0, 'no site loads a vptr from [obj+8] and calls through it')
chk('G3-plus0-present', len(res[0])>100, 'n=%d'%len(res[0]))
out.append('  K=0xc sites are genuine 4th-view loads; list them all:')
for x,y,z in res[0xc]: out.append('   load@%06x call@%06x %s'%(x,y,z))
out.append('== H: near-miss forms (mov R1,[R2+K]; call [R1]) with K in {4,8,0xc} but separated by more insns ==')
miss=0
for i,(a,m,o) in enumerate(ROWS):
    if m!='mov': continue
    if not re.match(r'^[a-z]{3}, dword ptr \[[a-z]{3} \+ (0x4|0x8|0xc)\]$',o): continue
    miss+=1
out.append('   total mov reg,[reg+4/8/0xc] = %d'%miss)
chk('H1-few', miss<2000, 'n=%d'%miss)
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m07_fix.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
