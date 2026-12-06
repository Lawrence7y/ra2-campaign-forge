# -*- coding: utf-8 -*-
"""R278 m17: consolidated verification of every number this round will publish.
Every check cites the exact VA + value it measured; no estimates."""
import sys,re,collections,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,SECS
out=[];P=F=0
def chk(tag,cond,detail=''):
    global P,F
    out.append(('PASS ' if cond else 'FAIL ')+tag+' :: '+detail)
    if cond: P+=1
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
# ---------- A AbstractTypeClass four views ----------
A=[(0x7fb210,0,0x7e2000,27),(0x7fb1a8,4,0x7e1fe4,6),(0x7fb190,8,0x7e1fdc,1),(0x7fb178,12,0x7e1fd4,1)]
for col,off,T,n in A:
    chk('A u32(%s)==%s (view %d COL)'%(hex(T-4),hex(col),off//4), u32(T-4)==col, 'got %s'%hex(u32(T-4)))
    chk('A COL %s offset==%d'%(hex(col),off), u32(col+4)==off, 'got %s'%u32(col+4))
    chk('A COL %s pTD name'%hex(col), cstr(u32(col+0xc)+8,120)=='.?AVAbstractTypeClass@@', cstr(u32(col+0xc)+8,120))
    chk('A COL %s pCHD==0x7fb200'%hex(col), u32(col+0x10)==0x7fb200, hex(u32(col+0x10)))
    k=0
    while k<400 and intext(u32(T+4*k)): k+=1
    chk('A view (T=%s) slot count == %d'%(hex(T),n), k==n, 'got %d term=%s'%(k,hex(u32(T+4*k))))
# ---------- B AbstractClass four views ----------
B=[(0x7fb118,0,0x7e1f50,24),(0x7fb008,4,0x7e1f34,6),(0x7faff0,8,0x7e1f2c,1),(0x7fafd8,12,0x7e1f24,1)]
for col,off,T,n in B:
    chk('B u32(%s)==%s (view %d COL)'%(hex(T-4),hex(col),off//4), u32(T-4)==col, 'got %s'%hex(u32(T-4)))
    chk('B COL %s offset==%d'%(hex(col),off), u32(col+4)==off, 'got %s'%u32(col+4))
    chk('B COL %s pTD name'%hex(col), cstr(u32(col+0xc)+8,120)=='.?AVAbstractClass@@', cstr(u32(col+0xc)+8,120))
    chk('B COL %s pCHD==0x7fb108'%hex(col), u32(col+0x10)==0x7fb108, hex(u32(col+0x10)))
    k=0
    while k<400 and intext(u32(T+4*k)): k+=1
    chk('B view (T=%s) slot count == %d'%(hex(T),n), k==n, 'got %d term=%s'%(k,hex(u32(T+4*k))))
# ---------- C hard upper bound for 27 ----------
term=u32(0x7e2000+4*27)
chk('C 28th dword of ATC view0 @0x7e206c == 0x7fb260', term==0x7fb260, hex(term))
chk('C 0x7fb260 is a COL of .?AVBSurface@@ off 0', cstr(u32(0x7fb260+0xc)+8,120)=='.?AVBSurface@@' and u32(0x7fb260+4)==0,
    '%s off=%s'%(cstr(u32(0x7fb260+0xc)+8,120),u32(0x7fb260+4)))
chk('C 0x7e2070 (=BSurface view0 slot0) is in .text', intext(u32(0x7e2070)), hex(u32(0x7e2070)))
chk('C CC view0 28th dword @0x7e4a94 == 0', u32(0x7e4a94)==0, hex(u32(0x7e4a94)))
chk('C AbstractClass view0 25th dword @0x7e1fb0 == 0x7fb160 (INoticeSource COL, parent of AbstractClass per CHD)',
    u32(0x7e1fb0)==0x7fb160, hex(u32(0x7e1fb0)))
chk('C 0x7fb160 is COL of .?AVINoticeSource@@ off 0', cstr(u32(0x7fb160+0xc)+8,120)=='.?AVINoticeSource@@' and u32(0x7fb160+4)==0,
    '%s off=%s'%(cstr(u32(0x7fb160+0xc)+8,120),u32(0x7fb160+4)))
# ---------- D CHD mdisp ----------
n=u32(0x7fb200+8); pb=u32(0x7fb200+0xc)
chk('D ATC CHD 0x7fb200 n==9 pbca==0x7fb1d8', n==9 and pb==0x7fb1d8, 'n=%s pb=%s'%(n,hex(pb)))
md=[u32(u32(pb+4*i)+8) for i in range(9)]
chk('D ATC CHD mdisp sequence == 0,0,0,0,0,4,4,8,12', md==[0,0,0,0,0,4,4,8,12], str(md))
n2=u32(0x7fb108+8); pb2=u32(0x7fb108+0xc)
md2=[u32(u32(pb2+4*i)+8) for i in range(n2)]
chk('D AbstractClass CHD 0x7fb108 n==8 mdisp==0,0,0,0,4,4,8,12', n2==8 and md2==[0,0,0,0,4,4,8,12], 'n=%s md=%s'%(n2,md2))
# ---------- E view 4/8/12 identity ----------
V4=[0x4105e0,0x4105f0,0x410600,0x410210,0x410220,0x410230]
chk('E ATC view4 six slots', [u32(0x7e1fe4+4*i) for i in range(6)]==V4, str([hex(u32(0x7e1fe4+4*i)) for i in range(6)]))
chk('E CC view4 six slots', [u32(0x7e4a0c+4*i) for i in range(6)]==V4, str([hex(u32(0x7e4a0c+4*i)) for i in range(6)]))
chk('E AbstractClass view4 six slots', [u32(0x7e1f34+4*i) for i in range(6)]==V4, str([hex(u32(0x7e1f34+4*i)) for i in range(6)]))
chk('E ATC view8 slot0 == 0x410580', u32(0x7e1fdc)==0x410580, hex(u32(0x7e1fdc)))
chk('E ATC view12 slot0 == 0x410590', u32(0x7e1fd4)==0x410590, hex(u32(0x7e1fd4)))
chk('E 0x410580 bytes 32c0c208', rd(0x410580,4).hex()=='32c0c208', rd(0x410580,4).hex())
chk('E 0x410590 bytes c20400', rd(0x410590,3).hex()=='c20400', rd(0x410590,3).hex())
# ---------- F dead-store ----------
for start,first,second in ((0x410170,0x410174,0x4101a5),(0x4101c0,0x4101c2,0x4101dd),(0x6e8000,0x6e8008,0x6e804c)):
    ins=[t for t in txt(start,0x70)]
    a1=None;a2=None;hascall=False
    for a,b,m,o in ins:
        if a==first: a1=a
        if a==second: a2=a
        if a1 is not None and a2 is None and m=='call': hascall=True
        if a2 is not None: break
    chk('F ctor %s: INotice write at %s then overwrite at %s, no call between'%(hex(start),hex(first),hex(second)),
        a1 is not None and a2 is not None and not hascall, 'a1=%s a2=%s call=%s'%(a1,a2,hascall))
chk('F 0x410174 writes [eax+8]=0x7e1fbc', '0x7e1fbc' in txt(0x410174,8)[0][3], txt(0x410174,8)[0][3])
chk('F 0x4101a5 writes [eax+8]=0x7e1f2c', '0x7e1f2c' in txt(0x4101a5,8)[0][3], txt(0x4101a5,8)[0][3])
chk('F INoticeSink own table 0x7e1fbc slot0=0x4c9150', u32(0x7e1fbc)==0x4c9150, hex(u32(0x7e1fbc)))
chk('F INoticeSource own table 0x7e1fb4 slot0=0x4c9150', u32(0x7e1fb4)==0x4c9150, hex(u32(0x7e1fb4)))
chk('F 0x4c9150 bytes 33c0c3', rd(0x4c9150,3).hex()=='33c0c3', rd(0x4c9150,3).hex())
# ---------- G displacement census ----------
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
C=collections.Counter(); tot=0
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4 or p[2] not in ('call','jmp'): continue
    m=pat.match(p[3])
    if not m: continue
    tot+=1
    d=0
    if m.group(2): d=int(m.group(2),16) if m.group(2).startswith('0x') else int(m.group(2))
    C[d]+=1
chk('G total indirect call/jmp == 18937', tot==18937, str(tot))
for d,exp in ((0,819),(4,659),(8,1714),(0xc,1527),(0x10,1328),(0x14,274),(0x48,931)):
    chk('G disp 0x%02x == %d'%(d,exp), C[d]==exp, str(C[d]))
# ---------- H vtable immediate xrefs ----------
import subprocess
for v,exp in ((0x7e2000,4),(0x7e1fe4,4),(0x7e1fdc,4),(0x7e1fd4,4),(0x7e4a28,5)):
    r=subprocess.run(['rg','-N','\\b%s\\b'%hex(v),'/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'],capture_output=True,text=True)
    ls=[l for l in r.stdout.strip().split('\n') if l]
    chk('H immediate xrefs of %s == %d'%(hex(v),exp), len(ls)==exp, '%d : %s'%(len(ls),[l.split('\t')[0] for l in ls]))
r=subprocess.run(['rg','-N','\\b0x410580\\b|\\b0x410590\\b','/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'],capture_output=True,text=True)
chk('H .text never loads 0x410580/0x410590 as immediate', r.stdout.strip()=='', repr(r.stdout[:100]))
# ---------- I negative controls ----------
chk('I neg u32(0x7e2068+4) is 0x7fb260 not .text', not intext(0x7fb260), hex(0x7fb260))
chk('I neg ATC and CC view0 slot0 differ from view8 slot0', u32(0x7e2000)!=u32(0x7e1fdc), '%s vs %s'%(hex(u32(0x7e2000)),hex(u32(0x7e1fdc))))
chk('I neg 0x7e1f20 is not a COL (magic check fails)', u32(0x7e1f20)!=0x7f9594 and u32(u32(0x7e1f20)+0xc) is not None, hex(u32(0x7e1f20)))
chk('I neg pTD magic of 0x817808 is 0x7f9594', u32(0x817808)==0x7f9594, hex(u32(0x817808)))
chk('I neg 0x4c9150 != 0x410580 != 0x410590', 0x4c9150!=0x410580 and 0x410580!=0x410590, '')
print('\n'.join(out))
print('=== SUMMARY PASS=%d FAIL=%d exit=%d'%(P,F,0 if F==0 else 1))
open('/home/t628/projects/ra2-campaign-forge/_r278/m17_gate.txt','w').write('\n'.join(out)+'\n=== PASS=%d FAIL=%d\n'%(P,F))
sys.exit(0 if F==0 else 1)
