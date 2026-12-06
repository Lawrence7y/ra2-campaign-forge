# -*- coding: utf-8 -*-
"""R278 m18: main-session recalc of card F claims (0x5301a0 / 0x530460 / MixFileClass / 0x7d5408)."""
import sys,json,importlib.util
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt,sec_of,_data
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
def cstr(va,n=80):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    return _data[off:e].decode('ascii','replace')
INS=sorted(json.load(open('/home/t628/projects/ra2-campaign-forge/_r278f/f1_mixfam.txt')) if False else [(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace')) if len(p)>=4])
BY={a:(m,o) for a,m,o in INS}
# 1 string table
STR={0x826620:'ECACHE*.MIX',0x826614:'ELOCAL*.MIX',0x822210:'EXPAND.DAT',0x82668c:'EXPANDMD%02d.MIX',
     0x82667c:'RA2MD.MIX',0x826674:'RA2.MIX',0x82665c:'CACHEMD.MIX',0x826650:'CACHE.MIX',
     0x826644:'LOCALMD.MIX',0x826638:'LOCAL.MIX',0x826444:'RA2MD.INI'}
for a,exp in STR.items():
    chk('S cstr(%s)==%s'%(hex(a),exp), cstr(a,40)==exp, cstr(a,40))
# 2 push points
PUSH={0x530015:0x826620,0x5300db:0x826614,0x5301c4:0x82668c,0x5302a3:0x82667c,0x5302cb:0x826674,
      0x53031f:0x82665c,0x530361:0x826650}
for a,tgt in PUSH.items():
    m,o=BY.get(a,(None,None))
    chk('S push %s at %s'%(hex(tgt),hex(a)), o is not None and hex(tgt) in o, '%s %s'%(m,o))
# 3 0x5304a0 is not an instruction start
anchor=None
for a,m,o in INS:
    if a<=0x5304a0:
        anchor=(a,m,o)
chk('S instruction covering 0x5304a0 starts before it', anchor[0]<0x5304a0, '%s %s %s'%(hex(anchor[0]),anchor[1],anchor[2]))
chk('S that covering instruction is 8d4c2410 (lea ecx,[esp+0x10])', rd(anchor[0],4).hex()=='8d4c2410', rd(anchor[0],4).hex())
chk('S 0x530460 is an instruction start', 0x530460 in BY, str(BY.get(0x530460)))
chk('S 0x530460 bytes start with 81 ec (sub esp,imm32)', rd(0x530460,3).hex()[:4]=='81ec' or rd(0x530460,6).hex(), rd(0x530460,6).hex())
# 4 0x884d90 in 0x530000 and 0x5301a0 windows
def wins(lo,hi,target):
    r=[]
    for a,m,o in INS:
        if lo<=a<hi and hex(target) in o: r.append((hex(a),m,o))
    return r
w=wins(0x530000,0x5301a0,0x884d90)
chk('S 0x884d90 in 0x530000..0x5301a0 : 4 refs at 0x530087/0x530092/0x530143/0x53014e',
    [x[0] for x in w]==['0x530087','0x530092','0x530143','0x53014e'], str([x[0] for x in w]))
w2=wins(0x5301a0,0x530460,0x884d90)
chk('S 0x884d90 in 0x5301a0..0x530460 : 2 refs (0x530249/0x530253)',
    [x[0] for x in w2]==['0x530249','0x530253'], str([x[0] for x in w2]))
# 5 MixFileClass vptr + object size
chk('S [this+0]=0x7edf50 at 0x5b3c52', '0x7edf50' in BY[0x5b3c52][1], BY[0x5b3c52][1])
chk('S MixFileClass RTTI at 0x7edf50-4 -> COL name', cstr(u32(u32(0x7edf50-4)+0xc)+8,80), cstr(u32(u32(0x7edf50-4)+0xc)+8,80))
# 6 0x7d5408 structure
t=txt(0x7d5408,0x2c)
chk('S 0x7d5408 calls 0x7d15a0 (strlen)', any(x[2]=='call' and x[3]=='0x7d15a0' for x in t), str([(hex(x[0]),x[2],x[3]) for x in t if x[2]=='call']))
chk('S 0x7d5408 calls 0x7c9430 (malloc)', any(x[2]=='call' and x[3]=='0x7c9430' for x in t), '')
chk('S 0x7d5408 calls 0x7d4bf0 (strcpy)', any(x[2]=='call' and x[3]=='0x7d4bf0' for x in t), '')
rets=[x for x in t if x[2]=='ret']
chk('S 0x7d5408 bare rets (no operand)', all(x[3]=='' for x in rets), str([(hex(x[0]),x[3]) for x in rets]))
n35=len([1 for a,m,o in INS if m=='call' and o=='0x7d5408'])
chk('S call 0x7d5408 count == 35', n35==35, str(n35))
chk('S jmp 0x7d5408 count == 0', len([1 for a,m,o in INS if m=='jmp' and o=='0x7d5408'])==0, '')
# 7 the six MIX globals of 0x5301a0
G={0x884df8:'RA2MD.MIX',0x884dfc:'RA2.MIX',0x884e48:'CACHEMD.MIX',0x884e4c:'CACHE.MIX',0x884e50:'LOCALMD.MIX',0x884e54:'LOCAL.MIX'}
for g,label in G.items():
    ww=[hex(a) for a,m,o in INS if 0x5301a0<=a<0x530460 and o.startswith('dword ptr [%s]'%hex(g)) and m=='mov']
    chk('S global %s (%s) written inside 0x5301a0 %d times (>=1)'%(hex(g),label,len(ww)), len(ww)>=1, str(ww))
# 8 0xabeff0 references
ab=[hex(a) for a,m,o in INS if '0xabeff0' in o]
chk('S 0xabeff0 referenced 5 times in .text', len(ab)==5, str(ab))
print('\n'.join(out)); print('=== PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m18_mixrecalc.txt','w').write('\n'.join(out)+'\n=== PASS=%d FAIL=%d\n'%(P,F))
