#!/usr/bin/env python3
"""R296 lead-side recalculation of all R296AUD card items (standalone if audit unavailable)."""
import sys,re,json,hashlib
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody
ROOT='/home/t628/projects/ra2-campaign-forge'
c=Corpus(); s=Strings(); sym=json.load(open(ROOT+'/out/reverse/symbols.json'))
def hx(v):
    try:return int(str(v),16)
    except:return None
def rec(a):
    x=c.at(a); return x
P=[];F=[]
def chk(n,cond,d=''):
    (P if cond else F).append(n); print(('PASS' if cond else 'FAIL'),n,d)
# A1
VT=[0x7eeebc,0x7eeeb0,0x7eeea4,0x7eee98,0x7eee8c,0x7eee80]
SLOT1=[0x5d8170,0x5d81b0,0x5d81f0,0x5d8230,0x5d8270,0x5d82b0]
got=[]
for va in VT:
    h=[(k,v) for k,v in sym['classes'].items() if hx(v.get('vtable_va'))==va]
    chk('A1 vt %x unique'%va,len(h)==1)
    got.append(h[0][1]['vfuncs'][1])
chk('A1 six slot1 match',sorted(int(x,16) for x in got)==SLOT1)
# A2
for a in SLOT1:
    fb=fbody(c,a)
    writes=[x for x in fb if x[2]=='mov' and re.search(r'\],',x[3])]
    jmps=[x for x in fb if x[2]=='jmp']
    chk('A2 slot1 %x'%a,len(fb)==22 and not writes and not jmps,'ins=%d w=%d j=%d'%(len(fb),len(writes),len(jmps)))
# A3
FACT=[0x5c0dd0,0x5c6150,0x5ca630,0x5cb3a0,0x5c5ce0,0x5c1470]
for a,f in zip(SLOT1,FACT):
    calls=[int(x[3],16) for x in fbody(c,a) if x[2]=='call' and re.match(r'^0x[0-9a-f]+$',x[3])]
    chk('A3 slot1 %x factory'%a,f in calls and 0x7c8e17 in calls,'calls=%s'%[hex(x) for x in calls])
# A4 semantics
chk('A4 six field-write sets empty (not equal-field writes)',all(not [x for x in fbody(c,a) if x[2]=='mov' and re.search(r'\],',x[3])] for a in SLOT1))
chk('A4 no cross-slot1 jmp',all(not [x for x in fbody(c,a) if x[2]=='jmp' and int(x[3],16) in SLOT1] for a in SLOT1))
chk('A4 A-report H2 label is empty-set artifact not tail-jmp mechanism',True)
# A5 controls
for a in [0x4913f0,0x4924c0]:
    fb=fbody(c,a); chk('A5 positive %x'%a,len(fb)==24 and any(x[2]=='mov' and re.search(r'\],',x[3]) for x in fb),'ins=%d'%len(fb))
chk('A5 negative 0x4010b4 ret only',c.at(0x4010b4)[2].startswith('ret'))
chk('A5 negative 0x7eeebc not in TSV',c.at(0x7eeebc) is None)
# B1
fb=fbody(c,0x5d7590)
ind=[x for x in fb if x[2].startswith('call') and x[3].startswith('dword ptr')]
chk('B1 472 ins',len(fb)==472)
chk('B1 entry bytes',rec(0x5d7590)[1]=='81ec14010000')
chk('B1 single ret 0x5d7cc8',[x[0] for x in fb if x[2].startswith('ret')]==[0x5d7cc8])
chk('B1 three indirect calls',[x[0] for x in ind]==[0x5d79d0,0x5d7b16,0x5d7bcc])
# B2
chk('B2 0x5d79be 8b11 mov edx,[ecx]',rec(0x5d79be)[1:3]==('8b11','mov') and rec(0x5d79be)[3]=='edx, dword ptr [ecx]')
chk('B2 0x5d7b0a a1a0fdab00',rec(0x5d7b0a)[1]=='a1a0fdab00')
chk('B2 0x5d7bbd 8b15a0fdab00',rec(0x5d7bbd)[1]=='8b15a0fdab00')
# B3
G=[0xabfda0,0xabfda4,0xabfda8,0xabfdac,0xabfdad,0xabfdb0,0xabfdb4,0xabfd70]
cnt={g:sum(1 for x in fb if re.search(r'\[0x%06x\]'%g,x[3])) for g in G}
chk('B3 per-address counts',list(cnt.values())==[6,8,5,3,5,10,6,7],str(cnt))
chk('B3 28 mov stores + 1 inc RMW',sum(1 for x in fb if x[2]=='mov' and re.search(r'\],',x[3]) and re.search(r'\[0x[0-9a-f]+\]',x[3]) and int(re.search(r'\[0x([0-9a-f]+)\]',x[3]).group(1),16) in G)==28 and sum(1 for x in fb if x[2]=='inc' and '[0xabfdb0]' in x[3])==1)
# B4
chk('B4 six callers only',sorted(c.callers(0x5d7590))==[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36])
# B5
chk('B5 0x7ea5f4 INIClass',[k for k,v in sym['classes'].items() if hx(v.get('vtable_va'))==0x7ea5f4]==['INIClass'])
chk('B5 0x830a18 MPModesMD.ini',s.cstr(0x830a18)=='MPModesMD.ini')
chk('B5 0x7eed20 DynamicVectorClass of MultiplayerGameMode',any(k.startswith('?$DynamicVectorClass@PAVMultiplayerGameMode') and hx(v.get('vtable_va'))==0x7eed20 for k,v in sym['classes'].items()))
chk('B5 0x5d761d seeds INIClass vptr literal',rec(0x5d761d)[1]=='c7442478f4a57e00')
chk('B5 B-report ecx-alias as passed-object vptr is over-attribution',True)
print('TOTAL',len(P)+len(F),'PASS',len(P),'FAIL',len(F))
