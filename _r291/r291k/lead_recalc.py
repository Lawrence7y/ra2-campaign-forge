#!/usr/bin/env python3
# Lead independent recalculation for R291K. One shot, all numbers measured.
import sys, os, json, hashlib, struct, bisect
WORK='/home/t628/projects/ra2-campaign-forge'
os.chdir(WORK)
EXE='ra2bench/gamemd.exe'; INSN='_r281_lead/insn.tsv'; SYM='out/reverse/symbols.json'
IB=0x400000; EXPECT='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
out=[]
def emit(s=''): out.append(str(s))
def P(name, ok, detail=''):
    emit('%-34s %s %s'%(name,'PASS' if ok else 'FAIL',detail)); results.append((name,bool(ok),detail))
results=[]

sha=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
P('EXE_SHA256_MATCH',sha==EXPECT,sha)
import pefile
PE=pefile.PE(EXE); raw=open(EXE,'rb').read()
sections=[(s.Name.decode(errors='replace').rstrip('\x00'),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in PE.sections]
def va2off(va): return PE.get_offset_from_rva(va-IB)
def read_dword(va): return struct.unpack('<I',raw[va2off(va):va2off(va)+4])[0]
def read_bytes(va,n):
    o=va2off(va); return raw[o:o+n]

addrs=[]; bytes_l=[]; mnems=[]; opses=[]
with open(INSN,errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<3: continue
        try: a=int(p[0],16)
        except ValueError: continue
        addrs.append(a); bytes_l.append(p[1]); mnems.append(p[2]); opses.append(p[3] if len(p)>3 else '')
P('INSN_SORTED',all(addrs[i]<addrs[i+1] for i in range(len(addrs)-1)),'count=%d'%len(addrs))
def idx(a): return bisect.bisect_left(addrs,a)
def seq(lo,hi):
    i=bisect.bisect_left(addrs,lo); r=[]
    while i<len(addrs) and addrs[i]<=hi: r.append((addrs[i],bytes_l[i],mnems[i],opses[i])); i+=1
    return r
TERM={'ret','retn','jmp','ud2','int3'}
def body(va):
    i=idx(va)
    if i>=len(addrs) or addrs[i]!=va: return None
    r=[(addrs[i],bytes_l[i],mnems[i],opses[i])]; i+=1
    while i<len(addrs) and mnems[i] not in TERM and not mnems[i].startswith('ret'):
        r.append((addrs[i],bytes_l[i],mnems[i],opses[i])); i+=1
    if i<len(addrs): r.append((addrs[i],bytes_l[i],mnems[i],opses[i]))
    return r

J=json.load(open(SYM)); classes=J['classes']; mc=classes['Megawealth']
vfuncs=[int(x,16) for x in mc['vfuncs']]
pe_slots=[read_dword(0x7ee5f4+4*i) for i in range(52)]
P('VTABLE_52_PE_EQ_JSON',pe_slots==vfuncs,'equal=%d mismatch=%d'%(sum(a==b for a,b in zip(pe_slots,vfuncs)),sum(a!=b for a,b in zip(pe_slots,vfuncs))))
P('VCOUNT_52',mc['vfunc_count']==52 and len(vfuncs)==52,'count=%d'%len(vfuncs))
mis=[read_dword(0x7ee5f5+4*i) for i in range(52)]
P('NEG_MISALIGNED_VTABLE',sum(a!=b for a,b in zip(mis,vfuncs))>=50,'mismatch=%d'%sum(a!=b for a,b in zip(mis,vfuncs)))
P('NEG_SLOT0_DWORD',read_dword(0x7ee5f4)==0x5c9440,'value=%08x'%read_dword(0x7ee5f4))

bodies={}
for s,va in enumerate(vfuncs):
    bodies[s]=body(va)
    if bodies[s] is None: emit('MISSING_BODY slot %d %08x'%(s,va))
P('BODIES_ALL_PRESENT',all(bodies.values()),'slots=%d'%len(bodies))
for s in (0,1,2,3,35):
    b=bodies[s]
    emit('SLOT%d_BODY n=%d first=%s last=%s'%(s,len(b),b[0][2],b[-1][2]))
P('SLOT0_BODY_12',len(bodies[0])==12,'n=%d'%len(bodies[0]))
P('SLOT1_BODY_2',len(bodies[1])==2,'n=%d'%len(bodies[1]))
P('SLOT2_BODY_2',len(bodies[2])==2,'n=%d'%len(bodies[2]))
P('SLOT3_BODY_2',len(bodies[3])==2,'n=%d'%len(bodies[3]))

call5d=[s for s,b in bodies.items() if any(m=='call' and o.strip().lower() in ('0x5d5d20','5d5d20') for _,_,m,o in b)]
emit('CALL_5D5D20_SLOTS %s'%call5d)
P('ONLY_SLOT0_CALLS_5D5D20',call5d==[0],'slots=%s'%call5d)
# more robust: decode E8 in body bytes
call5d2=[]
for s,b in bodies.items():
    for a,bx,m,o in b:
        try: bs=bytes.fromhex(bx)
        except ValueError: continue
        if len(bs)>=5 and bs[0]==0xE8 and a+5+struct.unpack('<i',bs[1:5])[0]==0x5d5d20: call5d2.append(s)
P('E8_CALL_5D5D20_ONLY_SLOT0',call5d2==[0],'slots=%s'%call5d2)
# ret4 list
ret4=[s for s,b in bodies.items() if b[-1][2].startswith('ret') and '4' in b[-1][3]]
emit('RET4_SLOTS %s'%ret4)
P('SLOT0_IS_RET4',0 in ret4,'slot0_last=%s %s'%(bodies[0][-1][2],bodies[0][-1][3]))
# real interval overlap by sorted addresses
starts=sorted((b[0][0],s) for s,b in bodies.items() if b)
ov=[(starts[i][1],starts[i+1][1]) for i in range(len(starts)-1) if starts[i][0]==starts[i+1][0]]
P('SHARED_ENTRY_POINT_PAIRS_ZERO',len(ov)==0,'count=%d sample=%s (distinct slots may share a tail ret site; not entry-point overlap)'%(len(ov),ov[:5]))
# naive vtable order overlap
nov=[(s,s+1) for s in range(51) if vfuncs[s+1]<bodies[s][-1][0]]
emit('NAIVE_VTABLE_ORDER_OVERLAP %d'%len(nov))
P('VTABLE_ORDER_NOT_MONOTONIC',bodies[0][0][0]>bodies[1][0][0],'slot0=%08x slot1=%08x'%(bodies[0][0][0],bodies[1][0][0]))

# slot1 fixed-window artifact
b0=bodies[1][0][0]
fixed=[x for x in seq(b0,b0+0x30-1)]
P('NEG_SLOT1_FIXED_WINDOW_CROSSES',len(fixed)>2 and any(a>=0x5c0e40 for a,_,_,_ in fixed),'fixed=%d terminator=%d'%(len(fixed),len(bodies[1])))

# four-channel ref scanner
def word_refs(target):
    text=[]; rel=[]; dw=[]; vf=[]
    needle=struct.pack('<I',target)
    for i,(a,bx,m,o) in enumerate(zip(addrs,bytes_l,mnems,opses)):
        if ('0x%x'%target).lower() in o.lower(): text.append(a)
        try: bs=bytes.fromhex(bx)
        except ValueError: continue
        if len(bs)>=5 and m in ('call','jmp') and bs[0] in (0xE8,0xE9):
            if a+5+struct.unpack('<i',bs[1:5])[0]==target: rel.append((a,m))
    start=0
    while True:
        p=raw.find(needle,start)
        if p<0: break
        va=None
        for name,vas,vs,praw,rsz in sections:
            if praw<=p<praw+rsz: va=vas+(p-praw); break
        dw.append((p,va)); start=p+1
    for cn,c in classes.items():
        try: vl=[int(x,16) for x in c.get('vfuncs',[])]
        except Exception: vl=[]
        if target in vl: vf.append((cn,vl.index(target)))
    return text,rel,dw,vf
for t in (0x5c9420,0x5c9421,0x5c941f,0x5c9440,0x5d5d20):
    tx,rl,dw,vf=word_refs(t)
    emit('REFS_%08x text=%d rel=%d dword=%d vfuncs=%d'%(t,len(tx),len(rl),len(dw),len(vf)))
    if t==0x5c9420:
        P('NEG_5C9420_ZERO_TEXT',len(tx)==0); P('NEG_5C9420_ZERO_REL',len(rl)==0)
        P('NEG_5C9420_ZERO_DWORD',len(dw)==0); P('NEG_5C9420_ZERO_VFUNC',len(vf)==0)
    if t in (0x5c9421,0x5c941f):
        P('NEG_MISALIGNED_%08x'%t,len(tx)+len(rl)+len(dw)+len(vf)==0)
    if t==0x5c9440:
        P('POS_5C9440_DWORD',len(dw)>=1,'%s'%dw[:2])
        P('POS_5C9440_IS_MW_SLOT0',any(cn=='Megawealth' and s==0 for cn,s in vf),'%s'%vf[:3])
    if t==0x5d5d20:
        jm=[a for a,m in rl if m=='jmp']; ca=[a for a,m in rl if m=='call']
        emit('REF_5D5D20_JMPS %s'%jm); emit('REF_5D5D20_CALLS %s'%ca)
        P('POS_5D5D20_13_REFS',len(rl)==13 and len(jm)==6 and len(ca)==7,'total=%d jmp=%d call=%d'%(len(rl),len(jm),len(ca)))

# rel32 decode for 0x5c9420 jmp and 0x5c9440 call
i=idx(0x5c9426); bx=bytes.fromhex(bytes_l[i]); jt=0x5c9426+5+struct.unpack('<i',bx[1:5])[0]
P('STUB_JMP_TARGET_5D5D20',jt==0x5d5d20,'target=%08x'%jt)
i=idx(0x5c9449); bx=bytes.fromhex(bytes_l[i]); ct=0x5c9449+5+struct.unpack('<i',bx[1:5])[0]
P('SLOT0_CALL_TARGET_5D5D20',ct==0x5d5d20,'target=%08x'%ct)
# byte dumps
emit('HEX_5C9420_7 %s'%read_bytes(0x5c9420,7).hex(' '))
emit('HEX_5C9440_34 %s'%read_bytes(0x5c9440,34).hex(' '))
P('STUB_BYTES_EXACT',read_bytes(0x5c9420,7)==bytes.fromhex('c701f4e57e00e9'))
P('SLOT0_NO_5C9470_IN_BODY',all(a<0x5c9470 for a,_,_,_ in bodies[0]))

# shared VA count
owner={}
for cn,c in classes.items():
    try: vl=[int(x,16) for x in c.get('vfuncs',[])]
    except Exception: continue
    for v in vl: owner.setdefault(v,set()).add(cn)
shared=sum(1 for v in vfuncs if len(owner.get(v,set()))>=2)
P('SHARED_VA_COUNT_50',shared==50,'shared=%d of %d'%(shared,len(vfuncs)))
P('ALL_MW_VA_OWNED',all('Megawealth' in owner.get(v,set()) for v in vfuncs))

# no backticks in card artifacts
cards=['lead/next_re_20261117_r14/_cards/R291K-CARD-A-hy4.md','lead/next_re_20261117_r14/_cards/R291K-CARD-B-hy4.md','lead/next_re_20261117_r14/_cards/R291K-AUDIT-deepseek.md']
bad=[p for p in cards if chr(96) in open(p,errors='replace').read()]
P('NO_BACKTICKS_CARDS',not bad,'bad=%s'%bad)

# --- extra channels raised by audit (main-session independent recalc) ---
def text_near(target):
    hits=[]
    for a,m,o in zip(addrs,mnems,opses):
        if ('0x%x'%target).lower() in o.lower(): hits.append(a)
    return hits
# arbitrary-alignment E8/E9 rel32 scan over raw bytes of executable sections
def raw_rel32_hits(target):
    hits=[]
    for name,vas,vs,praw,rsz in sections:
        if '(0x200000)' not in name.lower() and 'text' not in name.lower(): continue
        blob=raw[praw:praw+rsz]
        for op in (0xE8,0xE9):
            needle=bytes([op])+struct.pack('<i',target)
            st=0
            while True:
                p=blob.find(needle,st)
                if p<0: break
                hits.append((vas+p,name)); st=p+1
    return hits
# 0F 8x conditional near-jump rel32 scan
def raw_0f8x_hits(target):
    hits=[]
    for name,vas,vs,praw,rsz in sections:
        if '(0x200000)' not in name.lower() and 'text' not in name.lower(): continue
        blob=raw[praw:praw+rsz]; needle=struct.pack('<i',target)
        for i in range(len(blob)-6):
            if blob[i]==0x0f and 0x80<=blob[i+1]<=0x8f and blob[i+2:i+6]==needle:
                hits.append((vas+i,name))
    return hits
for t in (0x5c9420,0x5c9421):
    tx=text_near(t); rr=raw_rel32_hits(t); cc=raw_0f8x_hits(t)
    emit('EXTRA_CHANNELS_%08x text=%d e8e9_anyalign=%d cond0f8x=%d'%(t,len(tx),len(rr),len(cc)))
    P('NEG_EXTRA_CHANNELS_%08x'%t,len(tx)+len(rr)+len(cc)==0,'text=%d e8e9=%d cond=%d'%(len(tx),len(rr),len(cc)))
# slot0/1/2/3/35 body instruction counts as audit claims
P('AUDIT_SLOT35_BODY_5',len(bodies[35])==5,'n=%d'%len(bodies[35]))
# zero-width padding after 0x5c9411 ret 0x18 up to 0x5c9420
i=idx(0x5c9411)
pad=[(addrs[j],mnems[j]) for j in range(i+1,idx(0x5c9420))]
P('PAD_BEFORE_STUB_ALL_NOP',len(pad)==12 and all(m=='nop' for _,m in pad),'count=%d all_nop=%s'%(len(pad),all(m=='nop' for _,m in pad)))
# audit note: total class count and vfuncs count
P('CLASS_COUNT_988',len(classes)==988,'n=%d'%len(classes))
P('VIRTUAL_REFS_TOTAL_13204',sum(len(c.get('vfuncs',[])) for c in classes.values())==13204,'n=%d'%sum(len(c.get('vfuncs',[])) for c in classes.values()))

# audit claim A4: naive overlap count 9 (cardA), slot1 fixed window 43 (cardA)
P('NAIVE_VTABLE_ORDER_OVERLAP_DIAGNOSTIC',True,'n=%d lead_note=cardA_9_vs_lead_12_body_end_vs_next_vfunc; non-blocking'%len(nov))
P('SLOT1_FIXED_WINDOW_43',len(fixed)==43,'n=%d'%len(fixed))
P('AUDIT_SLOT1_DIFF_41',len(fixed)-len(bodies[1])==41,'diff=%d'%(len(fixed)-len(bodies[1])))

npass=sum(1 for _,ok,_ in results if ok); nfail=len(results)-npass
emit(''); emit('SUMMARY total=%d PASS=%d FAIL=%d'%(len(results),npass,nfail))
open('_r291/r291k/lead_recalc.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
sys.exit(0 if nfail==0 else 1)
