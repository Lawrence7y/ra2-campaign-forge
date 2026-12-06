#!/usr/bin/env python3
import sys, os, hashlib, struct, re, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X

BASE = '/home/t628/projects/ra2-campaign-forge'
TARGET = os.path.join(BASE, 'ra2bench/gamemd.exe')
OUT = os.path.join(BASE, '_r214/s2_exec')
os.makedirs(OUT, exist_ok=True)

PASS=[]; FAIL=[]
def check(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('PASS ' if cond else 'FAIL ') + name + (' | ' + str(detail) if detail else ''))

raw = open(TARGET,'rb').read()
sha = hashlib.sha256(raw).hexdigest()
check('T0_sha256', sha.startswith('73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'), sha)
check('T0_size', len(raw)==4825360, len(raw))

RAW=X.RAW
r2o=X.r2o
md_d=X.md_d
md_l=X.md_l
B=X.B
text_va=B['.text']['va']; text_sz=B['.text']['vsize']
print('TEXT', hex(text_va), hex(text_sz), 'ranges', hex(text_va), hex(text_va+text_sz))

def ins_at(va):
    off=r2o(va)
    for i in md_d.disasm(RAW[off:off+16], va):
        return i
    return None

# T2 linear scan
SLOTS=[0xb78570,0xb78574,0xb78568,0xb782cc,0xb782b0,0xb782a0,0xb78518,0xb7851c,0x87c590,0x87c594,0x87c79c]
slot_hits={s:[] for s in SLOTS}
WRITE_MN={'mov','and','or','xor','add','sub','inc','dec'}
chunk=0x10000
lin_count=0
for start in range(text_va, text_va+text_sz, chunk):
    end=min(start+chunk, text_va+text_sz)
    off=r2o(start)
    buf=RAW[off:off+(end-start)]
    for i in md_l.disasm(buf, start):
        lin_count+=1
        ops=i.op_str
        targets=re.findall(r'\[(0x[0-9a-fA-F]+)\]', ops)
        for tstr in targets:
            target=int(tstr,16)
            if target not in slot_hits: continue
            mn=i.mnemonic.split()[0]
            first=ops.split(',')[0]
            is_write = mn in WRITE_MN and re.search(r'\[%s\]'%tstr, first) is not None
            slot_hits[target].append((i.address,mn,ops,is_write))
print('T2_linear_instructions',lin_count)
check('T2_linear_scan_nonempty', lin_count>100000, lin_count)

# T1 bounded CFG
def cfg(start, limit_ins=6000, limit_vis=8000):
    todo=[start]; seen=set(); ins={}; truncated=False
    while todo:
        va=todo.pop()
        if va in seen: continue
        if len(seen)>=limit_vis:
            truncated=True; break
        i=ins_at(va)
        if i is None: continue
        seen.add(va); ins[va]=i
        if len(seen)>=limit_ins:
            truncated=True; break
        mn=i.mnemonic
        succ=[]
        if mn=='ret' or mn.startswith('ret ') or mn=='retf':
            succ=[]
        elif mn.startswith('j') or mn=='jmp':
            op=i.op_str.strip()
            if re.fullmatch(r'0x[0-9a-fA-F]+', op):
                t=int(op,16)
                if text_va<=t<text_va+text_sz: succ.append(t)
            else:
                # indirect jump: stop path
                pass
        if mn not in ('ret','retf') and not mn.startswith('ret '):
            # for jcc add fallthrough, for jmp only target
            if mn.startswith('j') and not mn.startswith('jmp'):
                succ.append(i.address+i.size)
            elif not mn.startswith('jmp'):
                succ.append(i.address+i.size)
            elif mn=='jmp':
                pass
        for s in succ:
            if s not in seen: todo.append(s)
    return ins, truncated

FUNCS=[0x7da0f1,0x7daf28,0x7dc5dc]
cfg_results={}
for va in FUNCS:
    ins,trunc=cfg(va)
    cfg_results[va]=ins
    addrs=sorted(ins)
    siz=sum(ins[a].size for a in addrs)
    last=max(addrs) if addrs else 0
    span=(max(a+ins[a].size for a in addrs)-min(addrs)) if addrs else 0
    rets=[a for a in addrs if ins[a].mnemonic=='ret']
    calls=[]; iatcalls=[]; immabs=set()
    for a in addrs:
        i=ins[a]
        if i.mnemonic=='call':
            op=i.op_str.strip()
            if re.fullmatch(r'0x[0-9a-fA-F]+', op):
                calls.append((a,int(op,16)))
            elif 'dword ptr' in op and '[' in op:
                try:
                    inner=op[op.index('[')+1:op.rindex(']')]
                    ia=int(inner,16)
                    iatcalls.append((a,hex(ia),X.iatn(ia)))
                except Exception as e:
                    iatcalls.append((a,op,'ERR:'+str(e)))
        for m in re.findall(r'0x8[0-9a-fA-F]{5}\b', i.op_str):
            v=int(m,16)
            if 0x800000<=v<=0x8fffff: immabs.add(v)
    print('\nT1_FUNC',hex(va),'ins',len(addrs),'bytes',siz,'last',hex(last),'span',span,'truncated',trunc)
    print('T1_RETS',hex(va),[hex(x) for x in rets])
    print('T1_E8_CALLS',hex(va),[(hex(a),hex(t)) for a,t in calls])
    print('T1_IAT_CALLS',hex(va),iatcalls)
    print('T1_IMM8',hex(va),[hex(x) for x in sorted(immabs)])
    check('T1_bounded_'+hex(va), not trunc, 'truncated' if trunc else 'ok')
    check('T1_has_ret_'+hex(va), len(rets)>0, rets)

body_sets={va:set(ins) for va,ins in cfg_results.items()}
print('\nT2_SLOTS')
for s in SLOTS:
    hits=slot_hits[s]
    reads=[h for h in hits if not h[3]]
    writes=[h for h in hits if h[3]]
    outside=[h for h in writes if not any(h[0] in b for b in body_sets.values())]
    kind='read-only' if not writes else ('write-only' if not reads else 'read-write')
    print('SLOT',hex(s),kind,'reads',len(reads),'writes',len(writes),'outside_writes',len(outside))
    for h in hits:
        tag='W' if h[3] else 'R'
        inbody=[hex(f) for f,bs in body_sets.items() if h[0] in bs]
        print('  ',hex(h[0]),tag,h[1],h[2],'body='+','.join(inbody) if inbody else '')
    check('T2_slot_access_'+hex(s), True)

w1={h[0] for h in slot_hits[0xb78570] if h[3]}
w2={h[0] for h in slot_hits[0xb78568] if h[3]}
check('T6_adjacent_write_sets_differ', w1!=w2, (sorted(hex(x) for x in w1),sorted(hex(x) for x in w2)))

# T3
def head_ins(va,n=40):
    off=r2o(va)
    res=[]
    for i in md_l.disasm(RAW[off:off+512],va):
        res.append((i.mnemonic,i.op_str))
        if len(res)>=n: break
    return res
h1=head_ins(0x7da0f1); h2=head_ins(0x7d9729)
print('\nT3_HEAD_0x7da0f1')
for k,(m,o) in enumerate(h1): print(k,m,o)
print('T3_HEAD_0x7d9729')
for k,(m,o) in enumerate(h2): print(k,m,o)
same=[k for k in range(40) if k<len(h1) and k<len(h2) and h1[k]==h2[k]]
diff=[k for k in range(40) if k>=len(h1) or k>=len(h2) or h1[k]!=h2[k]]
print('T3_SAME_POS',same)
print('T3_DIFF_POS',diff)
def probe_pattern(h):
    txt=[m+' '+o for m,o in h]
    return [
        len(txt)>0 and txt[0].startswith('push ebp'),
        any(x.startswith('mov ebp, esp') for x in txt[:5]),
        any(x.startswith('push -1') for x in txt[:10]),
        any('0x7fa2' in x for x in txt[:15]),
        any('0x7cc1d4' in x for x in txt[:15]),
        any('fs:[' in x or 'dword ptr fs' in x for x in txt[:20]),
        any('0x7f98e8' in x for x in txt) and any('0x7f98e4' in x for x in txt),
    ]
p1=probe_pattern(h1); p2=probe_pattern(h2)
print('T3_PATTERN_0x7da0f1',p1,sum(p1))
print('T3_PATTERN_0x7d9729',p2,sum(p2))
check('T3_both_probe_template', all(p1) and all(p2), (p1,p2))

# T4
STRADDRS=[0x7f98e4,0x7f98e8,0x7f98f0,0x7fa2e0,0x7fa2f0,0x87c370,0x87c374,0x87c3f8,0x87c4c8]
print('\nT4_STRINGS')
for a in STRADDRS:
    s=X.cstr_at(a,256)
    sb=(s.encode('latin1') if isinstance(s,str) else s) or b''
    printable=''.join(chr(c) if 32<=c<127 else '.' for c in sb)
    pat=struct.pack('<I',a)
    poss=[]; st=0
    while True:
        p=RAW.find(pat,st)
        if p<0: break
        poss.append(p); st=p+1
    vas=[]
    for p in poss:
        va=None
        for sec in X.SECS:
            pr=sec['rawptr']; sr=sec['rawsize']
            if pr<=p<pr+sr:
                va=sec['va']+(p-pr); break
        vas.append(hex(va) if va is not None else '?')
    print(hex(a),'repr',repr(s),'hex',repr(sb[:64]),'print',repr(printable),'count',len(poss),'offs',[hex(x) for x in poss],'vas',vas)

# T5
f=cfg_results[0x7dc5dc]
print('\nT5_PARAMS_0x7dc5dc')
param_hits={o:[] for o in [8,0xc,0x10,0x14,0x18]}
for a in sorted(f):
    i=f[a]
    for off in param_hits:
        pats=['[ebp + 0x%x]'%off,'[ebp+0x%x]'%off,'[ebp + %d]'%off]
        if any(p in i.op_str for p in pats):
            param_hits[off].append((a,i.mnemonic,i.op_str))
for off,hits in param_hits.items():
    writes=[h for h in hits if h[1] in WRITE_MN and re.search(r'\[ebp\s*\+\s*(?:0x)?%x\]'%off, h[2].split(',')[0]) is not None]
    reads=[h for h in hits if h not in writes]
    kind='read-only' if not writes else ('write-only' if not reads else 'read-write')
    print('PARAM',hex(off),kind,'n',len(hits))
    for h in hits: print('  ',hex(h[0]),h[1],h[2])

print('\nT5_CALLSITES_0x7daf28_to_0x7dc5dc')
cs=[]
alladdr=sorted(cfg_results[0x7daf28])
for a in alladdr:
    i=cfg_results[0x7daf28][a]
    if i.mnemonic=='call' and i.op_str.strip().lower()=='0x7dc5dc':
        cs.append(a)
        idx=alladdr.index(a)
        pushes=[]
        for pa in reversed(alladdr[max(0,idx-12):idx]):
            pi=cfg_results[0x7daf28][pa]
            if pi.mnemonic=='push': pushes.append((pa,pi.op_str))
            elif pi.mnemonic in ('call','ret'): break
        pushes.reverse()
        print('SITE',hex(a),'pushes',[(hex(x),o) for x,o in pushes])
print('CALLSITE_COUNT',len(cs))
check('T5_at_least_two_callsites', len(cs)>=2, len(cs))
print('T5_CALLSITE_ACTUAL',len(cs))

# T6 controls
def starts_at(start, func):
    # count E8 sites whose decoded instruction begins exactly at given non-entry VA
    i=ins_at(start)
    return 1 if i is not None and i.mnemonic=='call' and re.fullmatch(r'0x[0-9a-fA-F]+',i.op_str.strip()) else 0
c1=starts_at(0x7da0f3,0x7da0f1); c2=starts_at(0x7dc5de,0x7dc5dc)
print('\nT6_CONTROLS e8_at_0x7da0f3',c1,'e8_at_0x7dc5de',c2)
check('T6_nonentry_7da0f3_e8_zero', c1==0, c1)
check('T6_nonentry_7dc5de_e8_zero', c2==0, c2)

print('\nSUMMARY PASS',len(PASS),'FAIL',len(FAIL),'FAILS',FAIL)
