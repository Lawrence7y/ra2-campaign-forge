"""R250 m13: per-POSITION install coverage.  For each of the 1214 COL position records
(class, mdisp, vtable) is there at least one object-register store 'mov [obj+mdisp], vtable'?
This is the object-model closure at position granularity (R249's all-or-nothing law was
per CLASS at 781/173, not per position).
Controls: (a) require D == mdisp exactly (C2 shift D+4 must collapse);
          (b) stack-register stores do not count (already shown 9.2% by chance)."""
import sys, collections, json
R250='/home/t628/projects/ra2-campaign-forge'
exec(open(R250+'/_r250_r17/m/m12_final.py').read().split("print('instr")[0])
single=[s for s in stores if s[2][0]=='reg']
OBJset=(('esi','edi','eax','ebx','ecx','edx'))
inst=collections.defaultdict(set)
for a,imm,f in single:
    if f[1] in OBJset: inst[imm].add(f[2])
nstk=collections.defaultdict(set)
for a,imm,f in single:
    if f[1] in ('esp','ebp'): nstk[imm].add(f[2])
pos=[]
for c,vs in VTS.items():
    td=COLS[c]['td']; off=COLS[c]['mdisp']
    for v in vs: pos.append((td,off,c,v))
print('COL positions %d ; classes %d'%(len(pos),len({p[0] for p in pos})))
ok=sum(1 for td,off,c,v in pos if off in inst.get(v,()))
bad=[(nm(td),off) for td,off,c,v in pos if off not in inst.get(v,())]
print('POSITION covered by an exact object-reg install: %d / %d = %.2f%%'%(ok,len(pos),100.0*ok/len(pos)))
print('uncovered %d ; sample %s'%(len(bad),sorted(bad)[:8]))
byoff=collections.defaultdict(lambda:[0,0])
for td,off,c,v in pos:
    byoff[off][1]+=1
    if off in inst.get(v,()): byoff[off][0]+=1
for off in sorted(byoff):
    a,b=byoff[off]
    if b>=1: print('   offset %-6s covered %3d / %3d = %5.1f%%'%(hex(off),a,b,100.0*a/b))
for sh,lbl in ((4,'C2 D+4'),(-4,'C2 D-4')):
    o2=sum(1 for td,off,c,v in pos if (off+sh) in inst.get(v,()))
    print('   %s: %d / %d = %.2f%%'%(lbl,o2,len(pos),100.0*o2/len(pos)))
stk=sum(1 for td,off,c,v in pos if off in nstk.get(v,()))
print('   stack-register only coverage: %d / %d = %.2f%%'%(stk,len(pos),100.0*stk/len(pos)))
# per class: all positions covered?
per=collections.defaultdict(lambda:[0,0])
for td,off,c,v in pos:
    per[td][1]+=1
    if off in inst.get(v,()): per[td][0]+=1
full=sum(1 for a,b in per.values() if a==b); none=sum(1 for a,b in per.values() if a==0)
part=sum(1 for a,b in per.values() if 0<a<b)
print('\nPER CLASS (%d classes): all positions covered %d ; none %d ; partial %d'
      %(len(per),full,none,part))
json.dump(dict(pos_total=len(pos),pos_ok=ok,full=full,none=none,part=part,
   byoff={str(k):v for k,v in byoff.items()}),open('cover.json','w'))
print('wrote cover.json')
