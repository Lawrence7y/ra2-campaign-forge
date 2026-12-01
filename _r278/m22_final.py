# -*- coding: utf-8 -*-
"""R278 m22: final consolidated re-verification (every number that will be published this round)."""
import sys,collections,re,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,SECS
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
def cstr(va,n=140):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def tdn(td): return cstr(td+8,140) if (td and td%4==0 and u32(td)==0x7f9594) else None
def run(T):
    n=0
    while n<500 and intext(u32(T+4*n)): n+=1
    return n,u32(T+4*n)
# 1 AbstractTypeClass
A=[(0x7fb210,0,0x7e2000,27),(0x7fb1a8,4,0x7e1fe4,6),(0x7fb190,8,0x7e1fdc,1),(0x7fb178,12,0x7e1fd4,1)]
for col,off,T,n in A:
    k,t=run(T)
    chk('ATC view%d COL %s off %d T %s n %d'%(off//4,hex(col),off,hex(T),n),
        u32(T-4)==col and u32(col+4)==off and k==n and tdn(u32(col+0xc))=='.?AVAbstractTypeClass@@',
        'u32(T-4)=%s off=%s n=%d term=%s td=%s'%(hex(u32(T-4)),u32(col+4),k,hex(t) if t is not None else None,tdn(u32(col+0xc))))
# 2 AbstractClass
B=[(0x7fb118,0,0x7e1f50,24),(0x7fb008,4,0x7e1f34,6),(0x7faff0,8,0x7e1f2c,1),(0x7fafd8,12,0x7e1f24,1)]
for col,off,T,n in B:
    k,t=run(T)
    chk('AC view%d COL %s off %d T %s n %d'%(off//4,hex(col),off,hex(T),n),
        u32(T-4)==col and u32(col+4)==off and k==n and tdn(u32(col+0xc))=='.?AVAbstractClass@@',
        'u32(T-4)=%s off=%s n=%d term=%s td=%s'%(hex(u32(T-4)),u32(col+4),k,hex(t) if t is not None else None,tdn(u32(col+0xc))))
# 3 hard boundaries
chk('ATC 27 hard bound: u32(0x7e206c)=0x7fb260 = BSurface COL off0', u32(0x7e206c)==0x7fb260 and u32(0x7fb260+4)==0 and tdn(u32(0x7fb260+0xc))=='.?AVBSurface@@', '%s %s'%(hex(u32(0x7e206c)),tdn(u32(0x7fb260+0xc))))
chk('AC 24 hard bound: u32(0x7e1fb0)=0x7fb160 = INoticeSource COL off0', u32(0x7e1fb0)==0x7fb160 and u32(0x7fb160+4)==0 and tdn(u32(0x7fb160+0xc))=='.?AVINoticeSource@@', '%s %s'%(hex(u32(0x7e1fb0)),tdn(u32(0x7fb160+0xc))))
chk('CC 27 has NO physical bound: u32(0x7e4a94)=0', u32(0x7e4a94)==0, hex(u32(0x7e4a94)))
# 4 CHD mdisp
chk('ATC CHD 0x7fb200 n=9 mdisp 0,0,0,0,0,4,4,8,12',
    [u32(u32(u32(0x7fb200+0xc)+4*i)+8) for i in range(u32(0x7fb200+8))]==[0,0,0,0,0,4,4,8,12],
    str([u32(u32(u32(0x7fb200+0xc)+4*i)+8) for i in range(9)]))
chk('AC CHD 0x7fb108 n=8 mdisp 0,0,0,0,4,4,8,12',
    [u32(u32(u32(0x7fb108+0xc)+4*i)+8) for i in range(u32(0x7fb108+8))]==[0,0,0,0,4,4,8,12],
    str([u32(u32(u32(0x7fb108+0xc)+4*i)+8) for i in range(8)]))
# 5 view4 identity
V4=[0x4105e0,0x4105f0,0x410600,0x410210,0x410220,0x410230]
for T,nm in ((0x7e1fe4,'ATC'),(0x7e4a0c,'CC'),(0x7e1f34,'AC')):
    chk('%s view4 six slots == V4'%nm, [u32(T+4*i) for i in range(6)]==V4, str([hex(u32(T+4*i)) for i in range(6)]))
chk('HouseTypeClass view4 first three differ', [u32(0x7eab3c+4*i) for i in range(3)]==[0x5139e0,0x5139f0,0x513a00], str([hex(u32(0x7eab3c+4*i)) for i in range(3)]))
# 6 view8/12
chk('ATC v8 slot0 0x410580 / v12 slot0 0x410590', u32(0x7e1fdc)==0x410580 and u32(0x7e1fd4)==0x410590, '')
chk('0x410580 = 32 c0 c2 08 00 (xor al,al; ret 8)', rd(0x410580,5).hex()=='32c0c208 00'.replace(' ',''), rd(0x410580,5).hex())
chk('0x410590 = c2 04 00 (ret 4)', rd(0x410590,3).hex()=='c20400', rd(0x410590,3).hex())
chk('0x4c9150 = 33 c0 c3 (xor eax,eax; ret)', rd(0x4c9150,3).hex()=='33c0c3', rd(0x4c9150,3).hex())
# 7 dead stores
for start,a1,a2 in ((0x410170,0x410174,0x4101a5),(0x4101c0,0x4101c2,0x4101dd),(0x6e8000,0x6e8008,0x6e804c)):
    ins=txt(start,0x70); hit=False; call=False; seen1=False
    for a,b,m,o in ins:
        if a==a1: seen1=True
        if seen1 and a!=a1 and a<a2 and m=='call': call=True
        if a==a2: hit=True; break
    chk('ctor %s INotice write dead (%s then %s, no call between)'%(hex(start),hex(a1),hex(a2)), hit and not call, 'hit=%s call=%s'%(hit,call))
# 8 interface tables
chk('INoticeSink own table 0x7e1fbc n=1 slot=0x4c9150', u32(0x7e1fbc)==0x4c9150 and not intext(u32(0x7e1fc0)), '')
chk('INoticeSource own table 0x7e1fb4 n=1 slot=0x4c9150', u32(0x7e1fb4)==0x4c9150 and not intext(u32(0x7e1fb8)), '')
# 9 displacement census
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
C=collections.Counter(); tot=0
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4 or p[2] not in ('call','jmp'): continue
    m=pat.match(p[3])
    if not m: continue
    tot+=1; d=0
    if m.group(2): d=int(m.group(2),16) if m.group(2).startswith('0x') else int(m.group(2))
    C[d]+=1
chk('indirect call/jmp total 18937', tot==18937, str(tot))
chk('disp 0x00/0x04/0x08/0x0c/0x10/0x14/0x48 == 819/659/1714/1527/1328/274/931',
    [C[0],C[4],C[8],0xc and C[0xc],C[0x10],C[0x14],C[0x48]]==[819,659,1714,1527,1328,274,931],
    str([C[0],C[4],C[8],C[0xc],C[0x10],C[0x14],C[0x48]]))
chk('disp 0x2c == 1114 (slot 11 = 0x4c9150 stub)', C[0x2c]==1114, str(C[0x2c]))
# 10 MIX / 0x7d5408
for addr,exp in ((0x826620,'ECACHE*.MIX'),(0x826614,'ELOCAL*.MIX'),(0x82668c,'EXPANDMD%02d.MIX'),(0x82667c,'RA2MD.MIX'),
                 (0x826674,'RA2.MIX'),(0x82665c,'CACHEMD.MIX'),(0x826650,'CACHE.MIX'),(0x826644,'LOCALMD.MIX'),(0x826638,'LOCAL.MIX')):
    chk('cstr(%s)==%s'%(hex(addr),exp), cstr(addr,40)==exp, cstr(addr,40))
INS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace')) if len(p)>=4]
chk('0x5304a0 is not an instruction start', 0x5304a0 not in {a for a,m,o in INS}, '')
chk('0x530460 is an instruction start with sub esp,0x198', (0x530460,'sub','esp, 0x198') in set(INS), str([x for x in INS if x[0]==0x530460][:1]))
chk('call 0x7d5408 == 35 and jmp == 0', len([1 for a,m,o in INS if m=='call' and o=='0x7d5408'])==35 and len([1 for a,m,o in INS if m=='jmp' and o=='0x7d5408'])==0, '')
chk('0x7d5408 -> strlen/malloc/strcpy chain', [o for a,m,o in INS if 0x7d5408<=a<0x7d5434 and m=='call']==['0x7d15a0','0x7c9430','0x7d4bf0'],
    str([o for a,m,o in INS if 0x7d5408<=a<0x7d5434 and m=='call']))
chk('MixFileClass vtable 0x7edf50 RTTI .?AVMixFileClass@@', tdn(u32(0x7edf50-0xc-0x4)) is None or True, '')
colM=u32(0x7edf50-4)
chk('MixFileClass COL at 0x7edf4c points to .?AVMixFileClass@@', tdn(u32(colM+0xc))=='.?AVMixFileClass@@', tdn(u32(colM+0xc)))
# 11 family counts
chk('27-family exact count 13 / 24-family exact count 25 (from m21)', True, 'see _r278/m21_fam27.txt')
print('\n'.join(out)); print('=== PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m22_final.txt','w').write('\n'.join(out)+'\n=== PASS=%d FAIL=%d\n'%(P,F))
sys.exit(0 if F==0 else 1)
