import json,struct,collections,random,re
import pefile
PE='ra2bench/gamemd.exe'; pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections: secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
def off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
d32=lambda va: struct.unpack_from('<I',data,off(va))[0]
m7=json.load(open('_r255_r17/m7.json')); m8=json.load(open('_r256_r17/m8_sites.json'))
vo={e['V']:e['voff'] for e in m7}
m5=json.load(open('_r256_r17/m5_viol.json'))
print('== C8 detail == voff of 35 voff-4 hits:',collections.Counter(vo[int(x,16)] for x in m5['viol']))
print('   all m7 voff==0x5518:',[(hex(e['V']),e['col'],e['slots'],e['bcdnames'][:1]) for e in m7 if e['voff']==21784])
print('   n tables voff==4:',sum(1 for e in m7 if e['voff']==4))
print('   COL+4 dword check for the 4 voff=4 tables:')
for v in [0x7e2288,0x7eb03c,0x7f5200,0x7f5c54]:
    print('    ',hex(v),'col',hex(d32(v-4)),'col+4',d32(d32(v-4)+4))
per=collections.defaultdict(list)
for r in m8: per[r['imm']].append(r['disp'])
nz=[e for e in m7 if e['voff']!=0]; z=[e for e in m7 if e['voff']==0]
print('== C11 discriminating tests ==')
def hr(lst,f): 
    x=[e for e in lst if f(e)]; return (len(x), sum(1 for e in x if e['voff'] in per.get(e['V'],[])))
print('   hit-rate by site-count bucket (nz):')
for lo,hi in [(1,1),(2,2),(3,3),(4,4),(5,5),(6,99)]:
    n,h=hr(nz,lambda e,lo=lo,hi=hi: lo<=len(per.get(e['V'],[]))<=hi)
    print(f'      sites {lo}-{hi}: n={n} hit={h} {100*h/max(n,1):.1f}%')
print('   hit-rate by site-count bucket (z, disp0 criterion):')
for lo,hi in [(1,1),(2,2),(3,3),(4,4),(5,5),(6,99)]:
    x=[e for e in z if lo<=len(per.get(e['V'],[]))<=hi]
    h=sum(1 for e in x if 0 in per[e['V']])
    print(f'      sites {lo}-{hi}: n={len(x)} hit={h} {100*h/max(len(x),1):.1f}%')
strict=sum(1 for e in nz if per.get(e['V']) and all(d==e['voff'] for d in per[e['V']]))
anyh=sum(1 for e in nz if e['voff'] in per.get(e['V'],[]))
mode=sum(1 for e in nz if per.get(e['V']) and collections.Counter(per[e['V']]).most_common(1)[0][0]==e['voff'])
print('   nz: any==voff',anyh,'ALL sites==voff',strict,'voff is modal disp',mode)
# non-esp-only null for z
nesp=collections.defaultdict(list)
for r in m8:
    if r['reg']!='esp': nesp[r['imm']].append(r['disp'])
nz2=[e for e in nz if nesp.get(e['V'])]; z2=[e for e in z if nesp.get(e['V'])]
print('   nz tables with >=1 non-esp site',len(nz2),'hit(any disp incl esp)',sum(1 for e in nz2 if e['voff'] in per[e['V']]),
      'hit non-esp only',sum(1 for e in nz2 if e['voff'] in nesp[e['V']]))
print('   z tables with >=1 non-esp site',len(z2),'hit non-esp disp0',sum(1 for e in z2 if 0 in nesp[e['V']]),
      '%.2f%%'%(100*sum(1 for e in z2 if 0 in nesp[e['V']])/len(z2)))
# permutation null using per-table sites but only non-esp, 10 seeds
vo=[e['voff'] for e in nz]; random.seed(99); r7=[]
for _ in range(10): r7.append(round(100*sum(1 for e,v in zip(nz,random.sample(vo,len(vo))) if v in nesp.get(e['V'],[]))/len(nz),2))
print('   nz shuffle null (non-esp sites only) 10 seeds',r7,'mean %.2f'%(sum(r7)/10))
# same-shape negative: swap V identities among z tables (same voff=0) -> trivially 0; instead test cross-table: does disp0 exist for random table?
print('   p(disp0 present) for a random table id: %.2f%%'%(100*sum(1 for e in m7 if 0 in per.get(e['V'],[]))/len(m7)))
