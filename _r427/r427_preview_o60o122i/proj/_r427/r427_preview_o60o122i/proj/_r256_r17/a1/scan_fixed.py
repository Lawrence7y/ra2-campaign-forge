import json,re,time,sys
import pefile,capstone
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open('ra2bench/gamemd.exe','rb').read()
secs={s.Name.rstrip(b'\x00').decode():(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData) for s in pe.sections}
tva,tvsz,traw=secs['.text']; tx=data[traw:traw+tvsz]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
m7=json.load(open('_r255_r17/m7.json')); V={e['V'] for e in m7}
pat=re.compile(r'^dword ptr \[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (0x[0-9a-f]+)$')
CH=0x10000; pos=0; n=0; stores=[]; t0=time.time(); last=None; gnone=0
while pos<len(tx):
    base=tva+pos; buf=tx[pos:pos+CH]; last=None; got=0
    for a,s,m,o in md.disasm_lite(buf,base):
        n+=1; last=a+s; got+=1
        if m=='mov':
            g=pat.match(o)
            if g and int(g.group(4),16) in V:
                d=0 if g.group(2) is None else (int(g.group(3),16) if g.group(2)=='+' else -int(g.group(3),16))
                stores.append((a,g.group(1),d,int(g.group(4),16)))
    if last is None:
        gnone+=1; pos += 1; continue
    pos += (last-base) if last < base+len(buf) else CH
print('NINSTR',n,'empty_chunks',gnone,'LASTVA',hex(last or 0),'stores',len(stores),'esp',sum(1 for s in stores if s[1]=='esp'),
      'non_esp',sum(1 for s in stores if s[1]!='esp'),'secs',round(time.time()-t0,1))
json.dump([[a,r,d,i] for a,r,d,i in stores],open('_r256_r17/a1/a1_lite.json','w'))
m8=json.load(open('_r256_r17/m8_sites.json'))
s8={(r['a'],r['reg'],r['disp'],r['imm']) for r in m8}; sl=set(stores)
print('m8',len(m8),'m8_only',len(s8-sl),'lite_only',len(sl-s8),'common',len(s8&sl))
print('  m8_only',[(hex(x[0]),x[1],x[2],hex(x[3])) for x in list(s8-sl)[:6]])
print('  lite_only',[(hex(x[0]),x[1],x[2],hex(x[3])) for x in list(sl-s8)[:6]])
import collections
per=collections.defaultdict(set)
for a,r,d,i in stores: per[i].add(d)
nz=[e for e in m7 if e['voff']!=0]; z=[e for e in m7 if e['voff']==0]
hitnz=sum(1 for e in nz if e['voff'] in per.get(e['V'],()))
hit0=sum(1 for e in z if 0 in per.get(e['V'],()))
print('C4 nz',len(nz),'hit',hitnz,'%.2f%%'%(100*hitnz/len(nz)),'miss',[hex(e['V']) for e in nz if e['voff'] not in per.get(e['V'],())])
print('C6 z',len(z),'hit0',hit0,'%.2f%%'%(100*hit0/len(z)))
alld0={e['V'] for e in nz if per.get(e['V']) and per[e['V']]=={0}}
m5=json.load(open('_r256_r17/m5_viol.json')); viol={int(x,16) for x in m5['viol']}
print('nz all-sites-disp0',len(alld0),'==m5viol',alld0==viol,'diff',len(alld0^viol))
print('zero-store tables',sum(1 for e in m7 if not per.get(e['V'])))
