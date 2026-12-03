import sys,re,hashlib
sys.path.insert(0,'_r295'); from lib295 import Corpus,Chk
ROOT='.'
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
c=Corpus()
chk=Chk('lead9')
chk.eq(sha('ra2bench/gamemd.exe'),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','PE_SHA')
chk.eq(sha('_r281_lead/insn.tsv'),'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','CORPUS_SHA')
chk.eq(c.N,1392706,'CORPUS_LINES')
VT=(0x7eeb54,0x7eeb34,0x7eeb14,0x7eea54)
vtpat=re.compile('|'.join('0x%x'%v for v in VT))
callers=sorted(c.callers(0x528c00))
chk.eq(len(callers),67,'CALLERS_528c00')
chk.ok(0x5d76a9 in callers and 0x4f1fe1 in callers,'CALLER_ANCHORS')
# P3 exact vt writes
for a,bs,op in [(0x5cf94e,'c70754eb7e00','0x7eeb54'),(0x5cf967,'c70634eb7e00','0x7eeb34'),(0x5cf987,'c7450014eb7e00','0x7eeb14'),(0x5cee2f,'c7464454ea7e00','0x7eea54')]:
    r=c.at(a)
    chk.ok(r is not None and r[1]==bs and op in r[3],'VT_WRITE_%x'%a, repr(r))
# P4 family: enclosing functions with vt writes
fams=[]
for ca in callers:
    s=c.fstart(ca); e=c.fend(s)
    body=c.body(s,e)
    hits=[r for r in body if vtpat.search(r[3])]
    if hits: fams.append((ca,s,e,[hex(r[0]) for r in hits]))
chk.eq(len(fams),10,'VT_WRITING_CALLERS')
print('VT_FAMILY_ROWS')
for row in fams: print('  ',row)
# P5 init path
for a in (0x5c1470,0x5d5b60,0x5c5a30):
    i=c.idx(a)
    init_hits=[]
    if i is not None:
        s=c.fstart(a); e=c.fend(s)
        init_hits=[hex(r[0]) for r in c.body(s,e) if vtpat.search(r[3])]
    print('INIT_VT',hex(a),init_hits)
chk.eq(sum(1 for a in (0x5c1470,0x5d5b60,0x5c5a30) if any(vtpat.search(r[3]) for r in c.body(c.fstart(a),c.fend(c.fstart(a))))),0,'INIT_PATH_NO_VT')
# P6 last esi write in 40-insn window
def last_esi_write(call):
    i=c.idx(call)
    for j in range(i-1,max(-1,i-41),-1):
        op=c.ins[j][3]
        if re.search(r'^(mov|lea|xor)\s+esi\b',op.strip()):
            return c.ins[j]
    return None
for call in (0x5d76a9,0x4f1fe1):
    w=last_esi_write(call)
    print('ESI_LAST_WRITE',hex(call),w)
    chk.ok(w is not None,'ESI_WRITE_PRESENT_%x'%call)
w1=last_esi_write(0x5d76a9); w2=last_esi_write(0x4f1fe1)
chk.ok(w1 and w2 and w1[3]!=w2[3],'ESI_WRITES_DISTINCT')
# P7 consumer map: ESP-depth frame simulation from round8, independently coded
# entry esp0; sub esp,0x418 then push ebx/ebp/esi -> esp=esp0-0x424 at 0x528c0b
# [esp+0x430]=esp0+0xc=arg3; after push edi at 0x528c12: esp=esp0-0x428
# [esp+0x430]=esp0+8=arg2; [esp+0x42c]=esp0+4=arg1
s=c.fstart(0x528c00); e=c.fend(s)
calls=[r for r in c.body(s,e) if r[2]=='call' and r[3]=='0x7b5440']
chk.eq(len(calls),3,'CONSUMER_CALLS_528c00')
chk.eq(c.at(0x528dbd)[1],'c21000','RET_528dbd')
n90=c.fstart(0x526d90); e90=c.fend(n90)
has90=any(r[2]=='call' and r[3]=='0x7b5440' for r in c.body(n90,e90))
chk.ok(has90,'526d90_HAS_7b5440_CALL_NEGCTRL_EXPECTED_TRUE')
print('CONSUMER_CALL_ROWS')
for r in calls: print('  ','%08x %s %s %s'%r)
# frame map for each call: [esp+0x430] before push edi -> arg3; after -> arg2; [esp+0x42c] -> arg1
expected={0x528c13:'arg3',0x528c23:'arg2',0x528c35:'arg1'}
for a,arg in expected.items(): chk.ok(a in [r[0] for r in calls],'CONSUMER_SITE_%x'%a)
print('CONSUMER_MAP_ROUND8=0x528c13:arg3 0x528c23:arg2 0x528c35:arg1')
chk.report()
print('DONE-LEAD9')
