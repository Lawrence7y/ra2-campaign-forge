import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TEXT_VA=0x401000; TEXT_SZ=0x3df38d
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
nm,base,vsz,raw,rsz=SECS[0]
code=B[raw:raw+min(TEXT_SZ,rsz)]
GA=(0x815e98,0x87de2c,0x87f668,0x87f665)
refs=dict((a,[]) for a in GA)
immref=collections.defaultdict(list)   # imm constant refs
TGT=(0x402990,0x532150,0x52cd70)
bodyA=[];bodyB=[];watch={}
WATCH={0x406dcc,0x4029ab,0x4029ae,0x4029af,0x402900,0x402979,0x402ad3,0x402adf,
       0x52cae4,0x52cd70,0x52c95c,0x533d1d,0x402aea}
NONWRITE={'cmp','test','push','call','jmp','nop','lea','bt'}

def sp(s):
    out=[];cur='';d=0
    for ch in s:
        if ch=='[':d+=1
        elif ch==']':d-=1
        if ch==',' and d==0: out.append(cur.strip());cur=''
        else: cur+=ch
    if cur.strip(): out.append(cur.strip())
    return out

def absmem(o):
    o=o.strip(); i=o.find('[')
    if i<0 or not o.endswith(']'): return None
    inner=o[i+1:-1].strip()
    if not inner.startswith('0x') or any(c in inner for c in '+-*'): return None
    try: return int(inner,16)
    except: return None

n=0
for va,size,mn,ops in md.disasm_lite(code, TEXT_VA):
    n+=1
    if va in WATCH: watch[va]=(size,mn,ops)
    if 0x402990<=va<0x402af0: bodyA.append((va,size,mn,ops))
    if 0x532150<=va<0x533d1e: bodyB.append((va,size,mn,ops))
    if not ops: continue
    opsl=sp(ops)
    dst=absmem(opsl[0]) if opsl else None
    isw = dst is not None and mn not in NONWRITE
    for t in opsl:
        a=absmem(t)
        if a in refs and a is not None:
            refs[a].append((va,mn,ops,isw and a==dst))
    for t in opsl:
        if t.startswith('0x') and '[' not in t:
            try: v=int(t,16)
            except: continue
            if v in TGT: immref[v].append((va,mn,ops))

print('INSTR_TOTAL',n)
print()
print('[1] bodyA(0x402990..0x402aea)=',sum(1 for x in bodyA if x[0]<=0x402aea),
      'rets=',[(hex(a),m,o) for a,s,m,o in bodyA if m.startswith('ret')],
      'tail_bytes=',B[sec_of(0x402aeb)[1]:sec_of(0x402aeb)[1]+6].hex(' '))
print('[2] jmp/call/immrefs to 0x402990 =',[(hex(a),m,o) for a,m,o in immref[0x402990]])
e8=[];e9=[]
for i in range(len(code)-5):
    if code[i] in (0xE8,0xE9):
        rel=struct.unpack_from('<i',code,i+1)[0]
        t=TEXT_VA+i+5+rel
        if t==0x402990: (e8 if code[i]==0xE8 else e9).append(hex(TEXT_VA+i))
print('    e8->0x402990:',e8,' e9->0x402990:',e9)
print('[3] absW in bodyA=',[(hex(a),m,o) for a,s,m,o in bodyA if sp(o) and absmem(sp(o)[0]) is not None and m not in NONWRITE])
print('[4] dw(0x815e98)=',hex(dw(0x815e98)),' zerospan=',set(B[sec_of(0x87dd88)[1]:sec_of(0x87dd88)[1]+0x60])=={0})
for a in GA:
    r=refs[a]; w=[x for x in r if x[3]]
    print('[5/6/9] %s refs=%d writes=%d'%(hex(a),len(r),len(w)),
          'write_sites=',[(hex(x[0]),x[1],x[2]) for x in w],
          'read_count=',len(r)-len(w))
    if a==0x87de2c: print('    all sites:',[(hex(x[0]),x[1],x[2]) for x in r])
    if a==0x87f665: print('    87f665 sites(incl cmp):',[(hex(x[0]),x[1],x[2],'W' if x[3] else 'R') for x in r])
print('[7] 0x4029ab..0x4029b2:',[(hex(a),watch.get(a)) for a in (0x4029ab,0x4029ae,0x4029af)])
print('[8] bodyB(0x532150..0x533d1d)=',sum(1 for x in bodyB if x[0]<=0x533d1d),
      'rets=',[(hex(a),m,o) for a,s,m,o in bodyB if m.startswith('ret')])
calls=[x for x in bodyB if x[2]=='call']
imm=[];ind=collections.Counter()
for a,s,m,o in calls:
    opsl=sp(o)
    if opsl and opsl[0].startswith('0x') and '[' not in opsl[0]: imm.append(int(opsl[0],16))
    else: ind[opsl[0] if opsl else o]+=1
print('    calls=%d imm=%d immd=%d ind=%d forms=%s'%(len(calls),len(imm),len(set(imm)),sum(ind.values()),dict(ind)))
print('    imm targets:',sorted(hex(t) for t in set(imm)))
print('    calls_total_check:',len(imm)+sum(ind.values()))
w668=[x for x in refs[0x87f668] if x[3] and 0x532150<=x[0]<0x533d1e]
print('[9] writes in bodyB to 0x87f668 =',len(w668),'forms=',collections.Counter((x[1],x[2]) for x in w668))
print('    all absW in bodyB =',collections.Counter((hex(absmem(sp(o)[0])),m) for a,s,m,o in bodyB if sp(o) and absmem(sp(o)[0]) is not None and m not in NONWRITE))
print('    0x87f665 whole-text refs =',[(hex(x[0]),x[1],x[2]) for x in refs[0x87f665]])
for t in (0x532150,0x52cd70):
    c=[]
    for i in range(len(code)-5):
        if code[i]==0xE8:
            rel=struct.unpack_from('<i',code,i+1)[0]
            if TEXT_VA+i+5+rel==t: c.append(hex(TEXT_VA+i))
    print('[10] e8->%s ='%hex(t),c,' imm/jmp refs=',[(hex(a),m,o) for a,m,o in immref[t]])
print('[10] watch:',{hex(k):watch[k] for k in (0x52cae4,0x52cd70,0x52c95c,0x533d1d,0x406dcc)})
