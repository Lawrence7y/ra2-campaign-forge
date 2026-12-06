"""R250 m16: the residue that the honest statistic leaves on the table.
OBJECT-register installs with D != 0 number 1029 and 861 are exact (83.67%).  What are
the 168 that are not?  Two candidate explanations:
  E1 the store is a re-install through a SECONDARY base (reg already advanced by a
     method call / vtable slot), so D is relative to a sub-object, not the object root;
  E2 D is a class member offset that happens to hold an owner pointer (containment).
Discriminating observation: E1 predicts the 168 have a claim offset of 0 for their vtable
(the vtable is a PRIMARY vtable) AND D values are small even offsets; E2 predicts nothing.
Control: same decomposition on the 861 matched (they should be predominantly mdisp == D).
OOM: reuses the m14 sweep pattern; single pass, disasm_lite 64KB."""
import sys, collections, json
R250='/home/t628/projects/ra2-campaign-forge'
exec(open(R250+'/_r250_r17/m/m14_auditverify.py').read().split("print('V0 instr")[0])
OBJ=('esi','edi','eax','ebx','ecx','edx')
obj=[s for s in stores if s[2][0]=='reg' and s[2][1] in OBJ]
nz=[s for s in obj if s[2][2]!=0]
good=[s for s in nz if s[2][2] in claim[s[1]]]
bad=[s for s in nz if s[2][2] not in claim[s[1]]]
print('OBJECT D!=0 %d ; matched %d (%.2f%%) ; residue %d'%(len(nz),len(good),100.0*len(good)/len(nz),len(bad)))
print('\nM1 claim offset of the stored vtable:')
for lbl,sub in (('matched',good),('residue',bad)):
    c=collections.Counter(tuple(sorted(claim[s[1]])) for s in sub)
    print('  %-8s n=%4d  claim offsets: %s'%(lbl,len(sub),c.most_common(6)))
print('\nM2 residue D histogram:',[(hex(k),v) for k,v in collections.Counter(s[2][2] for s in bad).most_common(14)])
print('M3 matched D histogram:',[(hex(k),v) for k,v in collections.Counter(s[2][2] for s in good).most_common(8)])
print('\nM4 residue: is D a multiple of 4? %d/%d'%(sum(1 for s in bad if s[2][2]%4==0),len(bad)))
print('M5 residue D range: min %d max %d'%(min(s[2][2] for s in bad),max(s[2][2] for s in bad)))
print('\nM6 E1 test: fraction of residue whose vtable claim offset == 0: %d/%d = %.1f%%'
      %(sum(1 for s in bad if 0 in claim[s[1]]),len(bad),
        100.0*sum(1 for s in bad if 0 in claim[s[1]])/len(bad)))
print('   same for matched: %d/%d = %.1f%%'%(sum(1 for s in good if 0 in claim[s[1]]),len(good),
      100.0*sum(1 for s in good if 0 in claim[s[1]])/len(good)))
print('   baseline: all 1214 vtables have claim=={own mdisp}; share with 0: %d/1214 = %.1f%%'
      %(sum(1 for v in claim if 0 in claim[v]),100.0*sum(1 for v in claim if 0 in claim[v])/len(claim)))
# how many residue sites sit in the SAME instruction sequence as a matched one?
byfunc=collections.defaultdict(lambda:[0,0])
for s in nz:
    byfunc[s[0]>>10][0 if s in good else 1]+=0
print('\nM7 residue by owning class (vtable owner td) top10:')
vtoff={}
for c,vs in VTS.items():
    for v in vs: vtoff[v]=(COLS[c]['td'],COLS[c]['mdisp'])
print('  ',[(nm(vtoff[s[1]][0])[:24],hex(s[2][2])) for s in bad[:10]])
json.dump(dict(nz=len(nz),good=len(good),bad=len(bad),
  bad_D={hex(k):v for k,v in collections.Counter(s[2][2] for s in bad).items()},
  bad_zero_claim=sum(1 for s in bad if 0 in claim[s[1]])),open('edge.json','w'))
print('wrote edge.json')
