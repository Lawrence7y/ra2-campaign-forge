import json,struct,re,random,collections
import pefile,capstone
PE='ra2bench/gamemd.exe'; pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections: secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
tva,tvsz,traw=secs['.text']; tx=data[traw:traw+tvsz]
def off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
# ---- C9 fixed alignment: prefer earliest start that yields instr covering hit
hits=[]; i=tx.find(b'\x18\x55\x00\x00')
while i>=0: hits.append(tva+i); i=tx.find(b'\x18\x55\x00\x00',i+1)
print('== C9 == hits',len(hits))
for h in hits:
    best=None
    for back in range(10,-1,-1):
        s=h-back
        if s<tva: continue
        got=None
        for ins in md.disasm(tx[s-tva:s-tva+16],s):
            if ins.address==s: got=ins
            break
        if got and s+got.size>h and got.size<=10 and got.mnemonic in ('mov','lea'):
            best=got; break
    print('  hit',hex(h),'aligned',hex(best.address) if best else None,'|',(best.mnemonic+' '+best.op_str) if best else None,'|',best.bytes.hex(' ') if best else None)
# other sections for 0x5518
for nm,(v0,vs,pr) in secs.items():
    if nm=='.text': continue
    seg=data[pr:pr+vs]; c=seg.count(b'\x18\x55\x00\x00')
    print('   section',nm,'0x5518-pattern count',c)
# ---- C3 trap quantification on m8 raw bytes
m8=json.load(open('_r256_r17/m8_sites.json'))
dec=hexf=none=0; dec_ex=[]; hex_ex=[]
for r in m8:
    b=bytes.fromhex(r['raw'])
    for ins in md.disasm(b,r['a']):
        op=ins.op_str
        m=re.search(r'((?:[+-])\s*(0x[0-9a-fA-F]+|\d+))\]$',op)
        if not m: none+=1
        elif m.group(2).startswith('0x'): hexf+=1
        else:
            dec+=1
            if len(dec_ex)<3: dec_ex.append((hex(r['a']),op,r['raw']))
        if m and m.group(2).startswith('0x') and len(hex_ex)<2: hex_ex.append((hex(r['a']),op))
        break
print('== C3 == m8',len(m8),'op_str with HEX disp',hexf,'with DECIMAL disp',dec,'no disp token',none)
print('   decimal examples',dec_ex); print('   hex examples',hex_ex)
m7=json.load(open('_r255_r17/m7.json')); vo={e['V']:e['voff'] for e in m7}
# how many of the decimal-disp records belong to nz tables with disp==voff (would be lost by 0x-only parser)
lost=sum(1 for r in m8 if r['disp'] and r['disp']==vo.get(r['imm'],None) and r['disp']<10)
print('   records where disp==voff and 1<=disp<10 (lost by 0x-only parser):',lost)
# ---- z-table shuffle control + coverage
per=collections.defaultdict(list)
for r in m8: per[r['imm']].append(r['disp'])
z=[e for e in m7 if e['voff']==0]; nz=[e for e in m7 if e['voff']!=0]
allv=[e['voff'] for e in z]
random.seed(7); rz=[sum(1 for e,v in zip(z,random.sample(allv,len(allv))) if v in per.get(e['V'],[])) for _ in range(5)]
print('== z control == shuffled-voff hits per 5 runs (out of %d):'%len(z),rz,'=%.2f%%'%(100*sum(rz)/5/len(z)))
print('   z with sites',sum(1 for e in z if per.get(e['V'])),'hit0',sum(1 for e in z if 0 in per.get(e['V'],[])),
      'hit0/with-sites %.2f%%'%(100*sum(1 for e in z if 0 in per.get(e['V'],[]))/max(1,sum(1 for e in z if per.get(e['V'])))))
print('   nz with sites',sum(1 for e in nz if per.get(e['V'])),'all',len(nz))
# global disp-popularity: baseline prob random site disp==0
allrec=[r['disp'] for r in m8]
print('   global disp==0 share %.2f%%'%(100*allrec.count(0)/len(allrec)),
      ' disp<10 distinct',sorted(set(d for d in allrec if d<10)))
# expected hit if disp drawn from global empirical dist
cnt=collections.Counter(allrec); tot=len(allrec)
exp=sum(cnt.get(e['voff'],0)/tot for e in z)/len(z)*100
print('   expected z hit-rate under global-disp-dist null: %.2f%%'%exp)
expnz=sum(cnt.get(e['voff'],0)/tot for e in nz)/len(nz)*100
print('   expected nz hit-rate under same null: %.2f%%'%expnz)
