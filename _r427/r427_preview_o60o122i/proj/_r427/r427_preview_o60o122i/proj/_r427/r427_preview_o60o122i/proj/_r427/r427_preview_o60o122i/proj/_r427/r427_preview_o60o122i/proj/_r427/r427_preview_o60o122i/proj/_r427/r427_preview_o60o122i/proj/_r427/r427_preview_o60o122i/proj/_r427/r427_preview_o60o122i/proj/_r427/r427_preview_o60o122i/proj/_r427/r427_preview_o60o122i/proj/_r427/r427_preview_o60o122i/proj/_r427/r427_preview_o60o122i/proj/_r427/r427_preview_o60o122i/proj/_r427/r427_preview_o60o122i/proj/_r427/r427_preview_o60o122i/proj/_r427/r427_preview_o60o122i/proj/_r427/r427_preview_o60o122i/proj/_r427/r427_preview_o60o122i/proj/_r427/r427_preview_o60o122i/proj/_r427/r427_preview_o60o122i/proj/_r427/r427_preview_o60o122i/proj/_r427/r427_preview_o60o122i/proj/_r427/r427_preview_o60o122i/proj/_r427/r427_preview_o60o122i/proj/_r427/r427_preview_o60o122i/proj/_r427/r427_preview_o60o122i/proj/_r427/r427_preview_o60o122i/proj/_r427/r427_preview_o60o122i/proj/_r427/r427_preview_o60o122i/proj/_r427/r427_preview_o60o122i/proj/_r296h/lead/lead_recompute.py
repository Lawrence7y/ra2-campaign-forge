#!/usr/bin/env python3
# R296h lead independent recompute, memory-lean streaming. One pass builds needed indices; second pass extracts windows.
import hashlib, re

TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
out=[]
def emit(s=''):
    out.append(str(s)); print(s)

# hashes streamed
h=hashlib.sha256()
with open(TSV,'rb') as f:
    for chunk in iter(lambda:f.read(1<<20),b''): h.update(chunk)
tsv_sha=h.hexdigest()
pd=open(PE,'rb').read(); pe_sha=hashlib.sha256(pd).hexdigest()
emit('CTRL TSV sha256 %s'%tsv_sha); emit('CTRL PE  sha256 %s size %d'%(pe_sha,len(pd)))
assert tsv_sha==EXP_TSV and pe_sha==EXP_PE

# need exact line count
n=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for _ in f: n+=1
emit('CTRL TSV rows %d'%n); assert n==1392706

# first pass: build addr->line index for targeted addresses only, plus all reference/call lists
call_disp={}   # addr -> line no
slot_refs=[]   # (line,addr,mnemonic,operands)
accessor_direct={t:[] for t in ['0x7d06be','0x7d06e2']}
accessor_text={t:[] for t in ['0x7d06be','0x7d06e2']}
accessor_ft={t:[] for t in ['0x7d06be','0x7d06e2']}
call_targets={'0x7c9461':None,'0x7d1063':None,'0x7d33df':None}
target_lines=[]
TADDRS={'7d06be','7d06e2','7d06c6','7d06d2','7d06e8','7d06f5','7c9461','7d1063','7d33df'}
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for ln,line in enumerate(f,1):
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        addr,mnem,ops=p[0],p[2],p[3]
        # cheap prefilters
        if '7d06e8' in ops and mnem=='call': call_disp[addr]=ln
        if addr in call_targets and mnem=='call': call_targets[addr]=ln
        if 'b782c8' in ops: slot_refs.append((ln,addr,mnem,ops))
        for t in accessor_direct:
            bare=t[2:]
            if mnem in ('call','jmp') and ops.strip()==t: accessor_direct[t].append((addr,mnem,ops))
            if bare in ops: accessor_text[t].append((addr,mnem,ops))
            # fallthrough: compute length for rows that could precede target
            try: a=int(addr,16); bl=len(p[1])//2
            except: continue
            if a+bl==int(t,16): accessor_ft[t].append((addr,mnem,ops,bl))
        if addr in TADDRS: target_lines.append((addr,ln,p[1]))

print('PASS1 done',flush=True)

# map targeted addr -> (line, bytes) and store a window cache by reading file into a list only for needed ranges
info={a:(ln,bb) for a,ln,bb in target_lines}
emit('\n=== Q1 dispatcher call sites ===')
emit('call 0x7d06e8 direct count %d set %s'%(len(call_disp),sorted(call_disp.keys())))
assert set(call_disp.keys())=={'7c9461','7d1063','7d33df'}

# helper to read specific line ranges with a streaming scan (collect multiple ranges in one pass)
def read_ranges(pairs):
    # pairs: list of (start,end) 1-indexed inclusive; returns dict of line->text
    ranges={}
    for s,e in pairs:
        for x in range(s,e+1): ranges[x]=None
    res={}
    with open(TSV,'r',encoding='utf-8',errors='replace') as f:
        for ln,line in enumerate(f,1):
            if ln in ranges: res[ln]=line.rstrip('\n')
            if ln>max(ranges): break
    return res

caches={}
for ca in ['7c9461','7d1063','7d33df']:
    ci=call_disp[ca]
    caches[ca]=read_ranges([(max(1,ci-40),ci+8)])
print('Q1 windows read',flush=True)

for ca in ['7c9461','7d1063','7d33df']:
    ci=call_disp[ca]; d=caches[ca]
    emit('\n-- %s line %d --'%(ca,ci))
    # print esi-relevant backward rows
    esirows=[]
    for j in range(max(1,ci-40),ci+1):
        l=d.get(j,'')
        pp=l.split('\t')
        if len(pp)>=4 and ('esi' in pp[3] or pp[2] in ('push','pop')):
            esirows.append('%d %s'%(j,l))
    for r in esirows[-20:]: emit('  '+r)
    # push esi immediately before call
    push=None
    for j in range(ci-1,max(0,ci-8),-1):
        pp=d.get(j,'').split('\t')
        if len(pp)>=4 and pp[2]=='push' and pp[3].strip()=='esi': push=j; break
    emit('  push_esi_line %s %s'%(push if push else 'NONE', d.get(push,'') if push else ''))
    # nearest esi write before push
    w=None
    if push:
        for j in range(push-1,max(0,push-40),-1):
            pp=d.get(j,'').split('\t')
            if len(pp)>=4 and re.search(r'\besi\b',pp[3]) and pp[2] in ('mov','lea','add','and','imul','xor','pop','sub','or','inc','dec'):
                dst=pp[3].split(',')[0].strip()
                if 'esi' in dst or pp[2]=='pop': w=j; break
    emit('  nearest_esi_write %s'%(('%d %s'%(w,d[w])) if w else 'NONE'))
    if push and w:
        pat=[]
        for j in range(w,push+1):
            pp=d.get(j,'').split('\t')
            if len(pp)>=4 and 'esi' in pp[3]: pat.append('%d %s'%(j,d[j]))
        emit('  esi_path %d rows'%len(pat))
        for q in pat: emit('    '+q)
    emit('  post_call:')
    for j in range(ci+1,ci+9): emit('    %d %s'%(j,d.get(j,'')))

emit('\n=== Q2 accessor census ===')
for t in ['0x7d06be','0x7d06e2']:
    emit('%s direct_call_jmp %d %s'%(t,len(accessor_direct[t]),accessor_direct[t]))
    emit('%s operand_text_hits %d %s'%(t,len(accessor_text[t]),accessor_text[t][:20]))
    emit('%s fallthrough_preds %d %s'%(t,len(accessor_ft[t]),accessor_ft[t]))

emit('\n=== slot 0xb782c8 census ===')
for ln,addr,mnem,ops in slot_refs:
    rw='WRITE' if (mnem in ('mov','movd','movq') and ops.split(',')[0].strip().endswith('[0xb782c8]')) else 'READ'
    emit('  line %d %s %s %s %s'%(ln,addr,mnem,ops,rw))
emit('slot refs %d writes %d'%(len(slot_refs),sum(1 for _,a,m,o in slot_refs if m in ('mov','movd','movq') and o.split(',')[0].strip().endswith('[0xb782c8]'))))

emit('\n=== PE anchors ===')
for va in ['0x7c9461','0x7d1063','0x7d33df','0x7d06be','0x7d06c6','0x7d06d2','0x7d06e2','0x7d06e8','0x7d06f5']:
    off=int(va,16)-0x400000
    b=pd[off:off+16]; bp=pd[off+1:off+17]
    emit('%s off %#x bytes %s plus1 %s'%(va,off,b.hex(),bp.hex()))

res='\n'.join(out)+'\n'
emit('\nRESULT sha256 %s'%hashlib.sha256(res.encode()).hexdigest())
with open('/home/t628/projects/ra2-campaign-forge/_r296h/lead/lead_recompute_out.txt','w') as f:
    f.write('\n'.join(out)+'\n')
print('WROTE lead_recompute_out.txt lines',len(out),flush=True)
