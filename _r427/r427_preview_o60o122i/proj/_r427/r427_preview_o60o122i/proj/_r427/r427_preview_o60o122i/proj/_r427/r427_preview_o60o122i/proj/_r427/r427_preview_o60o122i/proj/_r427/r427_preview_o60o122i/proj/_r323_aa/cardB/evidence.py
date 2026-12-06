import re, struct, hashlib, os, collections
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OD='/home/t628/projects/ra2-campaign-forge/_r323_aa/cardB'
LO,HI=0x665647,0x667a26
TARGETS=[0x665663,0x6664e3,0x66714a,0x667157]
FAKES=[0x665664,0x6664e4]
HEAD_EXPECT='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
PE_EXPECT='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_ROWS=1392705
JCC={'ja','jae','jb','jbe','jc','je','jg','jge','jl','jle','jna','jnae','jnb','jnbe','jnc','jne','jng','jnge','jnl','jnle','jno','jnp','jns','jnz','jo','jp','jpe','jpo','js','jz','jecxz','jrcxz','loop','loope','loopne'}
WR_MN={re.compile(x) for x in [r'mov',r'movzx',r'movsx',r'lea',r'xor',r'add',r'sub',r'and',r'or',r'adc',r'sbb',r'inc',r'dec',r'neg',r'not',r'imul',r'shl',r'shr',r'sar',r'rol',r'ror',r'bswap',r'pop',r'xchg',r'set[a-z]+',r'cmov[a-z]+']}
all_target_addrs=set()
out=[]
def w(s=''): out.append(str(s))
def parse_target(ops):
    m=re.search(r'0x[0-9a-fA-F]+',ops)
    return int(m.group(0),16) if m else None
hs=hashlib.sha256(); hp=hashlib.sha256()
with open(TSV,'rb') as f:
    for chunk in iter(lambda:f.read(1<<20),b''): hs.update(chunk)
with open(PE,'rb') as f:
    for chunk in iter(lambda:f.read(1<<20),b''): hp.update(chunk)
sha_tsv=hs.hexdigest(); sha_pe=hp.hexdigest()
rows=[]; total=0; target_count=collections.Counter(); fake_count=collections.Counter()
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    header=f.readline().rstrip('\n')
    for line in f:
        total+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        a=int(p[0],16)
        if a in TARGETS: target_count[a]+=1
        if a in FAKES: fake_count[a]+=1
        if LO<=a<=HI: rows.append((a,p[1],p[2],p[3]))
addrs=[r[0] for r in rows]
by_addr={r[0]:r for r in rows}
body_set=set(addrs)
all_addr_set=set(addrs)
w('EVIDENCE CARD B CONTROL-FLOW DOMINANCE')
w('source_tsv='+TSV)
w('source_pe='+PE)
w('sha256_tsv='+sha_tsv)
w('sha256_pe='+sha_pe)
w('row_count='+str(total))
w('body_range=0x%x..0x%x'%(LO,HI))
w('body_row_count='+str(len(rows)))
w('body_first=0x%x body_last=0x%x'%(rows[0][0],rows[-1][0]))
w('header_line='+repr(header))
w('TARGETS')
for a in TARGETS:
    r=by_addr.get(a)
    w('target_%06x_count=%d'%(a,target_count[a]))
    if r: w('target_%06x_row=%s'%(a,'\t'.join(str(x) for x in r)))
w('FAKES')
for a in FAKES: w('fake_%06x_count=%d'%(a,fake_count[a]))
w('EBX_EBP_WRITES')
wr=[]
for r in rows:
    a,b,mn,ops=r
    base=re.split(r'[\s,\[+\-]',ops.strip(),maxsplit=1)[0]
    if any(rx.fullmatch(mn) for rx in WR_MN) and base in ('ebx','ebp','bx','bp','bl','bh','bpl'):
        wr.append(r)
        w('wr\t%06x\t%s\t%s\t%s'%(a,b,mn,ops))
w('ebx_ebp_write_count='+str(len(wr)))
w('JUMPS')
jumps=[]
for r in rows:
    a,b,mn,ops=r
    if mn in JCC or mn=='jmp':
        t=parse_target(ops)
        ok=(t in body_set)
        jumps.append((a,mn,t,ok))
        w('jump\t%06x\t%s\t%s\t%s\ttarget=%s\ttarget_in_body=%d'%(a,b,mn,ops,'0x%06x'%t if t is not None else 'NONE',int(ok)))
        if t is not None: all_target_addrs.add(t)
w('jump_count='+str(len(jumps)))
w('JUMP_TARGET_EXISTENCE')
for t in sorted(all_target_addrs):
    exists=(t in body_set)
    if not exists:
        w('jump_target_%06x_exists_in_tsv=unknown_not_in_body outside_body=1 status=explicitly_outside_body'%t)
    else:
        w('jump_target_%06x_exists_in_tsv=1 body=1'%t)
w('INDIRECT_OR_RET')
ctrl=[]
for r in rows:
    a,b,mn,ops=r
    if mn.startswith('call') or mn=='call' or mn.startswith('ret') or mn.startswith('iret'):
        ctrl.append(r)
        w('ctrl\t%06x\t%s\t%s\t%s'%(a,b,mn,ops))
w('call_ret_count='+str(len(ctrl)))
idx={a:i for i,a in enumerate(addrs)}
# Strict parent body: skip the 0x665647 ret; the analyzed entry is the first instruction after it.
body_rows=rows[1:]
addrs=[r[0] for r in body_rows]
by_addr={r[0]:r for r in body_rows}
idx={a:i for i,a in enumerate(addrs)}
BODY_ENTRY=addrs[0]
entries={BODY_ENTRY}
for a,mn,t,ok in [x for x in jumps if x[0] in idx]:
    if t is not None and t in body_set: entries.add(t)
    if mn in JCC:
        if idx[a]+1 < len(addrs): entries.add(addrs[idx[a]+1])
for r in body_rows:
    a,mn=r[0],r[2]
    if mn=='call' or mn.startswith('call') or mn=='ret' or mn.startswith('ret'):
        if idx[a]+1 < len(addrs): entries.add(addrs[idx[a]+1])
entries=sorted(e for e in entries if e in body_set)
entry_set=set(entries)
blocks=[]
for s in entries:
    i=idx[s]
    if i+1 >= len(addrs): e=s
    else:
        e=addrs[i+1]
        for k in range(i+1,len(addrs)):
            if addrs[k] in entry_set:
                e=addrs[k-1]; break
    blocks.append((s,e))
blocks=sorted(set(blocks))
block_of={}
for i,(s,e) in enumerate(blocks):
    for k in range(idx[s],idx[e]+1): block_of[addrs[k]]=i
entry_block=block_of[BODY_ENTRY]
for i,(s,e) in enumerate(blocks):
    if i==entry_block: continue
    if idx[s]>0 and block_of.get(addrs[idx[s]-1])==entry_block and e==blocks[i-1][1]:
        blocks[i]=(addrs[idx[s]-1],e)
block_of={}
for i,(s,e) in enumerate(blocks):
    for k in range(idx[s],idx[e]+1): block_of[addrs[k]]=i
entry_block=block_of[BODY_ENTRY]
w('BLOCKS')
for i,(s,e) in enumerate(blocks):
    w('block_%d\t0x%06x\t0x%06x\trows=%d'%(i,s,e,idx[e]-idx[s]+1))
w('block_count='+str(len(blocks)))
edges=[]
for i,(s,e) in enumerate(blocks):
    la=e
    mn,ops=by_addr[la][2],by_addr[la][3]
    if mn in JCC:
        t=parse_target(ops)
        if t in block_of: edges.append((i,block_of[t],'cond_taken',la))
        nxt=addrs[idx[la]+1] if idx[la]+1<len(addrs) else None
        if nxt in block_of: edges.append((i,block_of[nxt],'fallthrough',la))
    elif mn=='jmp':
        t=parse_target(ops)
        if t in block_of: edges.append((i,block_of[t],'uncond',la))
    elif mn.startswith('ret') or mn=='ret':
        pass
    else:
        nxt=addrs[idx[la]+1] if idx[la]+1<len(addrs) else None
        if nxt in block_of: edges.append((i,block_of[nxt],'fallthrough',la))
edges=sorted(set(edges))
w('EDGES')
for p,q,k,a in edges:
    w('edge\tB%d\t0x%06x\t->\tB%d\t0x%06x\t%s\tat=0x%06x'%(p,blocks[p][0],q,blocks[q][0],k,a))
w('edge_count='+str(len(edges)))
succ=collections.defaultdict(list)
for p,q,_,__ in edges: succ[p].append(q)
entry_block=block_of[BODY_ENTRY]
reach={entry_block}; st=[entry_block]
while st:
    b=st.pop()
    for q in succ[b]:
        if q not in reach: reach.add(q); st.append(q)
w('reachable_count=%d'%len(reach))
w('reachable_blocks='+' '.join('B%d'%b for b in sorted(reach)))
pred=collections.defaultdict(list)
for p,q,_,__ in edges: pred[q].append(p)
dom={b:set(reach) for b in reach}
changed=True; rounds=0
while changed:
    changed=False; rounds+=1
    for b in sorted(reach):
        if b==entry_block: continue
        ps=[p for p in pred[b] if p in reach]
        if not ps: new=set(reach)
        else:
            new=set(reach)
            for p in ps: new &= dom[p]
        new.add(b)
        if new!=dom[b]: dom[b]=new; changed=True
w('dom_iterations='+str(rounds))
def fmt_set(s): return ' '.join('B%d'%b for b in sorted(s)) or 'EMPTY'
for writer,store in [(0x665663,0x66714a),(0x6664e3,0x667157)]:
    wb,sb=block_of[writer],block_of[store]
    yes=(wb in dom.get(sb,set()))
    w('DOMINANCE writer=0x%06x store=0x%06x writer_block=B%d store_block=B%d writer_reachable=%d store_reachable=%d result=%s writer_dom_set=%s'%(writer,store,wb,sb,int(wb in reach),int(sb in reach),'YES' if yes else 'NO',fmt_set(dom.get(sb,set()))))
    if not yes:
        from collections import deque
        q=deque([entry_block]); prev={entry_block:None}
        while q:
            b=q.popleft()
            if b==sb: break
            for c in succ[b]:
                if c==wb: continue
                if c not in prev: prev[c]=b; q.append(c)
        if sb in prev:
            path=[]; b=sb
            while b is not None: path.append(b); b=prev[b]
            path=path[::-1]
            w('BYPASS writer=0x%06x store=0x%06x path_blocks=%s'%(writer,store,'->'.join('B%d'%x for x in path)))
            w('BYPASS writer=0x%06x store=0x%06x path_addrs=%s'%(writer,store,'->'.join('0x%06x'%blocks[x][0] for x in path)))
        else:
            w('BYPASS writer=0x%06x store=0x%06x none_unreachable_or_all_paths_include_writer'%(writer,store))
for a in TARGETS:
    b=block_of[a]
    w('INCOMING target=0x%06x block=B%d block_start=0x%06x'%(a,b,blocks[b][0]))
    inc=[e for e in edges if e[1]==b]
    if not inc: w('INCOMING target=0x%06x NONE entry_or_unreachable'%a)
    for p,q,k,e in inc:
        w('INCOMING_EDGE target=0x%06x pred=B%d pred_start=0x%06x succ=B%d succ_start=0x%06x kind=%s at=0x%06x'%(a,p,blocks[p][0],q,blocks[q][0],k,e))
with open(PE,'rb') as f:
    mz=f.read(0x40)
    e_lfanew=struct.unpack_from('<I',mz,0x3c)[0]
    f.seek(e_lfanew); pehdr=f.read(0x100)
    pe_sig=pehdr[:4]
    nsec=struct.unpack_from('<H',pehdr,6)[0]
    optsz=struct.unpack_from('<H',pehdr,20)[0]
    opt=pehdr[24:24+optsz]
    imgbase=struct.unpack_from('<I',opt,28)[0]
    sec_off=e_lfanew+24+optsz
    f.seek(sec_off)
    sections=[]
    for _ in range(nsec):
        sh=f.read(40)
        name=sh[:8].rstrip(b'\0').decode('ascii','replace')
        vsize,vaddr,rsize,raddr=struct.unpack_from('<IIII',sh,8)
        sections.append((name,vaddr,vsize,raddr,rsize))
    w('PE_HEADER e_lfanew=0x%x signature=%s image_base=0x%x sections=%d'%(e_lfanew,pe_sig.decode('ascii','replace'),imgbase,nsec))
    for name,vaddr,vsize,raddr,rsize in sections:
        w('PE_SECTION name=%s vaddr=0x%x vsize=0x%x raddr=0x%x rsize=0x%x'%(name,vaddr,vsize,raddr,rsize))
    def rva2off(rva):
        for name,vaddr,vsize,raddr,rsize in sections:
            if vaddr<=rva<vaddr+max(vsize,rsize): return raddr+(rva-vaddr)
        raise ValueError(hex(rva))
    for a in TARGETS+FAKES:
        rva=a-imgbase
        try: off=rva2off(rva)
        except ValueError:
            w('PE_ANCHOR addr=0x%06x ERROR no_section'%a); continue
        f.seek(off); data=f.read(32)
        d0=struct.unpack('<I',data[:4])[0]
        w('PE_ANCHOR addr=0x%06x rva=0x%x file_offset=0x%x dword0=0x%08x bytes=%s'%(a,rva,off,d0,data.hex()))
w('CONTROLS')
w('control_sha_tsv_match=%d'%(sha_tsv==HEAD_EXPECT))
w('control_sha_pe_match=%d'%(sha_pe==PE_EXPECT))
w('control_row_count_match=%d'%(total==EXP_ROWS))
w('control_all_targets_exist_once=%d'%all(target_count[a]==1 for a in TARGETS))
w('control_fakes_absent=%d'%all(fake_count[a]==0 for a in FAKES))
w('control_target_jump_rows_decoded=%d'%all(x[2] is not None for x in jumps))
os.makedirs(OD,exist_ok=True)
rp=os.path.join(OD,'result.txt')
text='\n'.join(out)+'\n'
b=text.encode('utf-8')
assert b'\r' not in b and bytes([96]) not in b, 'CR/backtick in result'
with open(rp,'wb') as f: f.write(b)
print('WROTE',rp,'lines',len(out),'bytes',len(b))
print('sha_tsv',sha_tsv,'match',sha_tsv==HEAD_EXPECT)
print('sha_pe',sha_pe,'match',sha_pe==PE_EXPECT)
print('rows',total,'body',len(rows),'blocks',len(blocks),'edges',len(edges),'reachable',len(reach))
for line in out:
    if line.startswith('DOMINANCE') or line.startswith('BYPASS') or line.startswith('INCOMING') or line.startswith('CONTROLS') or line.startswith('control_') or line.startswith('PE_ANCHOR') or line.startswith('jump_target') or line.startswith('block_count') or line.startswith('edge_count') or line.startswith('reachable_count') or line.startswith('dom_iterations'):
        print(line)
