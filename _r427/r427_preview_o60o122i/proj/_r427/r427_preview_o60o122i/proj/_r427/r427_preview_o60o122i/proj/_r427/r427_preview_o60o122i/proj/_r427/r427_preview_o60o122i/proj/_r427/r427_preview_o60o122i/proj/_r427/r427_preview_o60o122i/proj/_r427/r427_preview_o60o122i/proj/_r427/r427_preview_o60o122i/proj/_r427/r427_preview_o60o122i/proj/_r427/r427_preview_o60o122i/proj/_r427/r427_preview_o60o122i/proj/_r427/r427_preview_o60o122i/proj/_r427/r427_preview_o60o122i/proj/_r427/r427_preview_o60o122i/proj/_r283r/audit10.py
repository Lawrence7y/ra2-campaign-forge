import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TEXT_VA=0x401000; TEXT_SZ=0x3df38d; TEXT_END=TEXT_VA+TEXT_SZ
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
traw=dict((n,(base,raw,rsz)) for n,base,vsz,raw,rsz in SECS)['.text']
tb,tr,trs=traw
code=B[tr:tr+min(0x3df38d,trs)]

WATCH={0x406dcc,0x4029ab,0x4029ae,0x4029af,0x402900,0x402979,0x402ad3,0x402adf,
       0x52cae4,0x52cd70,0x52c95c,0x533d1d,0x402aea,0x402aeb,0x402990,0x532150}
watch={}
G=(0x815e98,0x87de2c,0x87f668,0x87f668-3)  # 0x87f665 last
GA=(0x815e98,0x87de2c,0x87f668,0x87f665)
refs=dict((a,[]) for a in GA)
TGT=(0x402990,0x532150,0x52cd70)
tre=dict((t,[]) for t in TGT)
bodyA=[]; bodyB=[]

def opsplit(s):
    out=[];cur='';d=0
    for ch in s:
        if ch=='[': d+=1
        elif ch==']': d-=1
        if ch==',' and d==0: out.append(cur.strip()); cur=''
        else: cur+=ch
    if cur.strip(): out.append(cur.strip())
    return out

def absmem(o):
    o=o.strip()
    i=o.find('[')
    if i<0: return None
    if not o.endswith(']'): return None
    inner=o[i+1:-1].strip()
    if not inner.startswith('0x'): return None
    if any(c in inner for c in '+-*'): return None
    try: return int(inner,16)
    except: return None

n=0
for va,size,mn,ops in md.disasm_lite(code, TEXT_VA):
    n+=1
    if va in WATCH: watch[va]=(size,mn,ops)
    if 0x402990<=va<0x402af0: bodyA.append((va,size,mn,ops))
    if 0x532150<=va<0x533d1e: bodyB.append((va,size,mn,ops))
    if ops:
        for t in opsplit(ops):
            a=absmem(t)
            if a is not None and a in refs:
                iswrite = False
                opsl=opsplit(ops)
                # write iff this absmem token is the FIRST operand and mnemonic writes
                if opsl and opsl[0] is t and mn not in ('cmp','test','push','call','jmp','nop'):
                    iswrite=True
                if mn in ('cmp','test'): iswrite=False
                refs[a].append((va,mn,ops,iswrite))
    if mn in ('call','jmp'):
        opsl=opsplit(ops)
        if opsl and opsl[0].startswith('0x') and '[' not in opsl[0]:
            try: t=int(opsl[0],16)
            except: t=None
            if t in tre: tre[t].append((va,mn,ops))

print('TOTAL .text instrs:',n)
print()
print('== item1 ==')
aA=[x for x in bodyA if x[0]<=0x402aea]
print('A instrs 0x402990..0x402aea:',len(aA))
print('A ret(s):',[(hex(a),m,o) for a,s,m,o in bodyA if m.startswith('ret')])
o=sec_of(0x402aeb)[1]
print('bytes 0x402aeb..0x402af3:',B[o:o+9].hex(' '))
o0=sec_of(0x402990)[1]
print('bytes 0x402990..0x4029a0:',B[o0:o0+16].hex(' '))
print()
print('== item2 ==')
print('instr-level jmp/call to 0x402990:',[(hex(a),m,o) for a,m,o in tre[0x402990]])
print('watch 0x406dcc:',watch.get(0x406dcc))
e8={t:[] for t in TGT}; e9={t:[] for t in TGT}
for i in range(len(code)-5):
    b=code[i]
    if b==0xe8 or b==0xe9:
        rel=struct.unpack_from('<i',code,i+1)[0]
        va=tb+i+5+rel
        if b==0xe8 and va in e8: e8[va].append(tb+i)
        if b==0xe9 and va in e9: e9[va].append(tb+i)
print('e8 -> 0x402990:',[hex(x) for x in e8[0x402990]],' e9 -> 0x402990:',[hex(x) for x in e9[0x402990]])
print('e8 -> 0x532150:',[hex(x) for x in e8[0x532150]],' count',len(e8[0x532150]))
print('e9 -> 0x532150:',[hex(x) for x in e9[0x532150]])
print('e8 -> 0x52cd70:',[hex(x) for x in e8[0x52cd70]],' count',len(e8[0x52cd70]))
print('e9 -> 0x52cd70:',[hex(x) for x in e9[0x52cd70]])
print()
print('== item3 ==')
absW=[(hex(a),m,o) for a,s,m,o in bodyA if opsplit(o) and absmem(opsplit(o)[0]) is not None and m not in ('cmp','test','push','call','jmp')]
for x in absW: print('  ',x)
print('count:',len(absW))
allabs=[(hex(a),m,o) for a,s,m,o in bodyA if any(absmem(t) is not None for t in opsplit(o))]
print('all absmem mentions:',allabs)
print()
print('== item4 ==')
print('dw(0x815e98)=',hex(dw(0x815e98)),'sec',sec_of(0x815e98))
od=sec_of(0x87dd88)[1]
print('sec(0x87dd88)=',sec_of(0x87dd88),'all0x60zero=',set(B[od:od+0x60])=={0})
print('bytes:',B[od:od+0x60].hex())
print()
print('== item5/6/9-globals ==')
for a in GA:
    rs=refs[a]; w=[x for x in rs if x[3]]
    print('global %s refs=%d writes=%d'%(hex(a),len(rs),len(w)))
    for x in rs: print('    ',hex(x[0]),x[1],x[2],'WRITE' if x[3] else 'read')
print()
print('== item7 ==')
for a in (0x4029ab,0x4029ae,0x4029af,0x402900,0x402979,0x402ad3,0x402adf,0x402aea):
    print(' ',hex(a),watch.get(a))
print()
print('== item8/9 body B ==')
bB=[x for x in bodyB if x[0]<=0x533d1d]
print('B instrs 0x532150..0x533d1d:',len(bB))
print('B tail:',[(hex(a),s,m,o) for a,s,m,o in bodyB[-3:]])
print('B ret(s):',[(hex(a),m,o) for a,s,m,o in bodyB if m.startswith('ret')])
calls=[x for x in bodyB if x[2]=='call']
imm=[];ind=collections.Counter();indat=collections.defaultdict(list)
for a,s,m,o in calls:
    opsl=opsplit(o)
    if opsl and opsl[0].startswith('0x') and '[' not in opsl[0]:
        imm.append(int(opsl[0],16))
    else:
        k=opsl[0] if opsl else o
        ind[k]+=1; indat[k].append(hex(a))
print('call sites:',len(calls),'imm:',len(imm),'indistinct:',len(set(imm)))
print('imm targets:',sorted(hex(t) for t in set(imm)))
print('indirect forms:',dict(ind))
for k,v in indat.items(): print('   ',k,v[:5],'...' if len(v)>5 else '')
absw=collections.Counter()
for a,s,m,o in bodyB:
    opsl=opsplit(o)
    if opsl and absmem(opsl[0]) is not None and m not in ('cmp','test','push','call','jmp'):
        absw[(hex(absmem(opsl[0])),m,o)]+=1
print('B abs writes:',dict(absw))
print('0x87f665 mentions (whole text):',[(hex(a),m,o,'W' if w else 'R') for a,m,o,w in refs[0x87f665]])
print()
print('== item10 ==')
print('0x52cae4:',watch.get(0x52cae4),' 0x52c95c:',watch.get(0x52c95c))
print('instr call/jmp to 0x532150:',[(hex(a),m,o) for a,m,o in tre[0x532150]][:10])
print('instr call/jmp to 0x52cd70:',[(hex(a),m,o) for a,m,o in tre[0x52cd70]][:10])
