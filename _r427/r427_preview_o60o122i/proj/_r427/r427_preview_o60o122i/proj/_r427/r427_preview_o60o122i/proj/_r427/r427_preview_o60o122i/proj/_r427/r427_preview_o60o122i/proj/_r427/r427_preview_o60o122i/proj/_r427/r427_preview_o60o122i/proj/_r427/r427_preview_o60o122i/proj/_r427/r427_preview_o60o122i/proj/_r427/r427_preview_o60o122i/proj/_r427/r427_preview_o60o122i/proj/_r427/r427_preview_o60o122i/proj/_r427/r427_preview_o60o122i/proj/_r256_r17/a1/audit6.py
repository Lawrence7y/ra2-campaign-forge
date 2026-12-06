import json,struct,re,collections
import pefile,capstone
PE='ra2bench/gamemd.exe'; pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections: secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
tva,tvsz,traw=secs['.text']; tx=data[traw:traw+tvsz]; rva,rvsz,rraw=secs['.rdata']
def off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
m8=json.load(open('_r256_r17/m8_sites.json')); m7=json.load(open('_r255_r17/m7.json'))
# --- C3: re-derive capstone op_str for all m8 records
pat=re.compile(r'((?:[+-])\s*(0x[0-9a-fA-F]+|\d+))\s*\]')
hexf=dec=none=0; dex=[]; hexs=[]
for r in m8:
    op=None
    for ins in md.disasm(bytes.fromhex(r['raw']),r['a']): op=ins.op_str; break
    m=pat.search(op or '')
    if not m: none+=1; continue
    tok=m.group(2)
    if tok.startswith('0x'):
        hexf+=1
        if len(hexs)<2: hexs.append((hex(r['a']),op))
    else:
        dec+=1
        if len(dex)<3: dex.append((hex(r['a']),op))
print('== C3 restated ==  HEX-disp recs',hexf,' DEC-disp recs',dec,' no-disp',none)
print('  decimal ex',dex); print('  hex ex',hexs)
# --- .rdata 0x5518 pattern inspection
i=data.find(b'\x18\x55\x00\x00',rraw); out=[]
while i>=0:
    va=rva+(i-rraw)
    if va<rva+rvsz: out.append(va)
    i=data.find(b'\x18\x55\x00\x00',i+1)
print('== .rdata 18 55 00 00 sites ==',[hex(x) for x in out])
for x in out: print('   ',hex(x),data[off(x)-8:off(x)+12].hex(' '))
# --- C6 gap decomposition
per=collections.defaultdict(list); srcr=collections.defaultdict(list)
for r in m8: per[r['imm']].append(r['disp']); srcr[r['imm']].append(r['reg'])
z=[e for e in m7 if e['voff']==0]
gap=[e for e in z if 0 not in per.get(e['V'],[])]
nosit=[e for e in gap if not per.get(e['V'])]; hassite=[e for e in gap if per.get(e['V'])]
print('== C6 gap ==',len(gap),'= no-site',len(nosit),'+ site-but-no-disp0',len(hassite))
c=collections.Counter()
for e in hassite:
    regs=set(srcr[e['V']])
    c['esp-only' if regs=={'esp'} else ('esp-mixed' if 'esp' in regs else 'non-esp')]+=1
print('   base-reg profile of 53 site-but-no-disp0:',dict(c))
d=collections.Counter()
for e in hassite: d[min(per[e['V']])]+=1
print('   min-literal-disp histogram (top12):',d.most_common(12))
# --- non-zero-vo table disp0 rate for comparison (i.e., does every nz table also have disp 0 sites?)
nz=[e for e in m7 if e['voff']!=0]
print('   nz tables having a disp==0 site:',sum(1 for e in nz if 0 in per.get(e['V'],[])),'/',len(nz))
print('   z  tables having a disp==0 site:',sum(1 for e in z if 0 in per.get(e['V'],[])),'/',len(z))
# --- base-reg pre-offset (C5 class) prevalence: m9 cls bias==voff
m9=json.load(open('_r256_r17/m9_composite.json'))['recs']
vo={e['V']:e['voff'] for e in m7}
bias_eq=[r for r in m9 if r.get('cls')=='bias' and r.get('bias') is not None and r['bias']+r['disp']==vo.get(r['imm'],-1)]
print('== composite == recs',len(m9),'cls=bias',sum(1 for r in m9 if r.get('cls')=='bias'),
      'bias+disp==voff',len(bias_eq))
print('   distinct tables covered by bias sites:',len({r['imm'] for r in bias_eq}))
