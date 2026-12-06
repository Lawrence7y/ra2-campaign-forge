import json,struct,random,collections,re
import pefile,capstone
PE='ra2bench/gamemd.exe'; pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections: secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
tva,tvsz,traw=secs['.text']; tx=data[traw:traw+tvsz]
def off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
d32=lambda va: struct.unpack_from('<I',data,off(va))[0]
m7=json.load(open('_r255_r17/m7.json')); m8=json.load(open('_r256_r17/m8_sites.json'))
m9=json.load(open('_r256_r17/m9_composite.json'))
# ---- C9 independent byte search for disp 0x5518
pat=b'\x18\x55\x00\x00'; hits=[]
i=tx.find(pat)
while i>=0:
    hits.append(tva+i); i=tx.find(pat,i+1)
print('== C9 raw occurrences of 18 55 00 00 in .text:',len(hits))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
ctx=[]
for h in hits:
    lo=h-8
    best=None
    for back in range(0,11):
        s=h-back
        if s<tva: break
        seg=tx[s-tva:s-tva+16]
        for ins in md.disasm(seg,s):
            if ins.address==s and s+ins.size>h and ins.size<=10:
                best=ins; break
        if best: break
    ctx.append((h,best.address if best else None,(best.mnemonic+' '+best.op_str) if best else None, best.bytes.hex(' ') if best else None))
for c in ctx: print('  ',hex(c[0]),'insn@',hex(c[1]) if c[1] else None,'|',c[2],'|',c[3])
# ---- C4 / C6 / C7 / C8
per=collections.defaultdict(list)
for r in m8: per[r['imm']].append(r['disp'])
nz=[e for e in m7 if e['voff']!=0]; z=[e for e in m7 if e['voff']==0]
hit_nz=[e for e in nz if e['voff'] in per.get(e['V'],[])]
miss_nz=[e for e in nz if e['voff'] not in per.get(e['V'],[])]
hit_z=[e for e in z if 0 in per.get(e['V'],[])]
print('== C4 ==','nz',len(nz),'hit',len(hit_nz),f'{100*len(hit_nz)/len(nz):.2f}%','miss',[(hex(e['V']),e['voff']) for e in miss_nz])
print('== C6 ==','z',len(z),'hit0',len(hit_z),f'{100*len(hit_z)/len(z):.2f}%')
print('   z tables with NO sites at all', sum(1 for e in z if not per.get(e['V'])))
print('   nz tables with NO sites at all', sum(1 for e in nz if not per.get(e['V'])))
# ---- C7 negative control: permute voffs among nz tables
random.seed(1234); res=[]
vo=[e['voff'] for e in nz]
for t in range(10):
    p=vo[:]; random.shuffle(p)
    c=sum(1 for e,v in zip(nz,p) if v in per.get(e['V'],[]))
    res.append(round(100*c/len(nz),2))
print('== C7 == shuffles(seed1234)',res,'mean',round(sum(res)/len(res),2))
# ---- C8 offset controls
def cov(d):
    c=0
    for e in nz:
        if e['voff']+d in per.get(e['V'],[]): c+=1
    return c
print('== C8 ==','+1',cov(1),'+2',cov(2),'+4',cov(4),'+8',cov(8),'-4',cov(-4),f'({100*cov(-4)/len(nz):.2f}%)','-8',cov(-8),'+12',cov(12))
# which tables hit at voff-4
m4=[hex(e['V']) for e in nz if e['voff']-4 in per.get(e['V'],[])]
print('   voff-4 hits n',len(m4),m4[:40])
# C11 discrimination: distribution of #distinct disps per table, dedupe effect
def nd(e): return len(set(per.get(e['V'],[])))
print('== C11 ==','mean distinct disps/table  nz',round(sum(nd(e) for e in nz)/len(nz),2),' z',round(sum(nd(e) for e in z)/len(z),2))
print('   mean sites/table nz',round(sum(len(per.get(e['V'],[])) for e in nz)/len(nz),2),' z',round(sum(len(per.get(e['V'],[])) for e in z)/len(z),2))
print('   z tables where disp0 absent but sites exist', sum(1 for e in z if per.get(e['V']) and 0 not in per[e['V']]))
print('   residual miss 0x7ea7f4 recs',[(hex(r['a']),r['reg'],r['disp'],r.get('cls'),r.get('src')) for r in m9['recs'] if r['imm']==0x7ea7f4])
