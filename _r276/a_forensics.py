# -*- coding: utf-8 -*-
# R276-A single-col install displacement forensics. One run = full evidence.
import os,sys,struct,re,collections,hashlib,random,json
sys.path.insert(0,'_r275')
from common import B,SECS,TIVFT,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_ESP,X86_REG_EBP
OUT=[]
def P(*a):
    s=' '.join(str(x) for x in a); OUT.append(s); print(s)
P('IMAGE_SHA256',hashlib.sha256(B).hexdigest(),'BYTES',len(B))
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={};FAM=collections.defaultdict(list)
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td,tdname=core(n))
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
for v,q in VTS.items(): FAM[COLS[q]['name']].append(v)
for k in FAM: FAM[k].sort()
P('== SECTION A: census ==')
P('COLs',len(COLS),'vtables',len(VTS),'distinct class names',len(set(c['name'] for c in COLS.values())))
P('family size histogram',dict(sorted(collections.Counter(len(v) for v in FAM.values()).items())))
P('symbol classes',len(json.load(open('out/reverse/symbols.json'))['classes']))
P('COLs in .rdata/.data:',dict(collections.Counter(sec_of(c)[0] for c in COLS)))

# linear disasm lite, 64KB chunks (never detail=True on whole text)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
ins=[]; code=B[0x1000:0x1000+0x3df38d]
for off in range(0,len(code),64*1024):
    for t in md.disasm_lite(code[off:off+64*1024],0x401000+off): ins.append(t)
P('linear lite instructions',len(ins))
imms={'0x%x'%v:v for v in VTS}
PAT=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores=[]
for i,(a,sz,mnn,op) in enumerate(ins):
    if mnn!='mov' or ', ' not in op: continue
    pp=op.split(', ',1)
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=PAT.match(pp[0])
    if not m: continue
    stores.append((i,a,m.group(1),int(m.group(2),16) if m.group(2) else 0,v))
P('stores of census vtables',len(stores),'esp stores',sum(1 for s in stores if s[2]=='esp'))
def bias_of(i,reg):
    for k in range(1,11):
        j=i-k
        if j<0: return None
        a2,s2,m2,o2=ins[j]
        if m2=='lea' and o2.startswith(reg+', '):
            mm=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',o2.split(', ',1)[1])
            if mm and mm.group(1)!=reg: return (a2,mm.group(1),int(mm.group(2),16) if mm.group(2) else 0)
        if m2 in ('add','sub') and o2.startswith(reg+', '):
            try: imm=int(o2.split(', ',1)[1],16)
            except ValueError: return None
            return (a2,'<opaque>',imm if m2=='add' else -imm)
        if m2=='mov' and o2.startswith(reg+','): return (a2,'<opaque>',0)
    return None
GRP=collections.defaultdict(list)
for s in stores:
    if s[2]=='esp': continue
    c=COLS[VTS[s[4]]]
    gk=(s[1]>>12,s[2],c['name'])
    bi=bias_of(s[0],s[2])
    pre=bi[2] if bi and bi[1]!='<opaque>' else 0
    prekind='opaque' if bi and bi[1]=='<opaque>' else ('lea' if bi else 'none')
    GRP[gk].append(dict(addr=s[1],reg=s[2],disp=s[3],vt=s[4],col=VTS[s[4]],coloff=c['off'],
                        td=c['td'],tdname=c['tdname'],pre=pre,pre_src=bi[0] if bi else None,pre_base=bi[1] if bi else None,prekind=prekind))
allg=[(k,g) for k,g in GRP.items() if len(g)>=2]
goodg=[];badg=[]
for k,g in allg:
    ds=set(x['disp']+x['pre']-x['coloff'] for x in g)
    (goodg if len(ds)==1 else badg).append((k,g))
SC=[(k,g) for k,g in allg if len(FAM[k[2]])==1 and len(set(x['col'] for x in g))==1]
SCgood=[(k,g) for k,g in SC if len(set(x['disp']+x['pre']-x['coloff'] for x in g))==1]
SCbad=[(k,g) for k,g in SC if len(set(x['disp']+x['pre']-x['coloff'] for x in g))!=1]
MC=[(k,g) for k,g in allg if len(FAM[k[2]])>1]
MCgood=[(k,g) for k,g in MC if len(set(x['disp']+x['pre']-x['coloff'] for x in g))==1]
P('groups>=2 all',len(allg),'single-delta',len(goodg),'multi-delta',len(badg))
P('multi-COL families: groups',len(MC),'single-delta',len(MCgood),'violations',len(MC)-len(MCgood))
P('single-COL families: groups',len(SC),'single-delta',len(SCgood),'violations',len(SCbad))
P('single-COL violation sites',sum(len(g) for k,g in SCbad))

# ---- CHD / BCD member-type test ----
# A COL points at CHD at +0x10 (or +0x10 self ptr); CHD layout: +4 attr, +8 n, +0xc pBaseArray.
CHDS={}
for col,c in COLS.items():
    chd=dw(col+0x10)
    if chd is None or sec_of(chd)[1] is None: continue
    attr=dw(chd+4)
    if attr!=1: continue
    n=dw(chd+8); pba=dw(chd+0xc)
    if n is None or pba is None or n>200: continue
    bcds=[]
    for j in range(n):
        b=pba+20*j
        td=dw(b); mdisp=dw(b+8); pdisp=dw(b+0xc); vdisp=dw(b+0x10)
        nm=core(tdname(td)) if td is not None and tdname(td) else ('td:%x'%td if td else 'none')
        bcds.append((nm,mdisp,pdisp,vdisp,td))
    CHDS[col]=dict(chd=chd,attr=attr,n=n,pba=pba,bcds=bcds,
                   names=set(x[0] for x in bcds))
P('CHD parsed from COLs',len(CHDS),'name set size',len(set().union(*[c['names'] for c in CHDS.values()])))
def member_hosts(tdname_i):
    out=[]
    for col,ch in CHDS.items():
        for nm,mdisp,pdisp,vdisp,td in ch['bcds']:
            if nm==tdname_i:
                out.append((COLS[col]['name'],mdisp,pdisp,vdisp,col))
    return out
def is_member_type(tdname_i,host_tds=None):
    return bool(member_hosts(tdname_i))
site_hits={}
for k,g in SCbad:
    for x in g:
        site_hits[x['addr']]=is_member_type(x['tdname'],None)
P('CHD member-type hit among violation sites',sum(site_hits.values()),'/',len(site_hits))
# control: 135 multi-COL good sites (deterministic random seed), same test
random.seed(276)
mc_sites=[x for k,g in MCgood for x in g]
control_n=135
ctl=random.sample(mc_sites,min(control_n,len(mc_sites)))
ctl_hits={x['addr']:is_member_type(x['tdname'],None) for x in ctl}
P('CHD member-type hit among %d-site multi-COL control'%control_n,sum(ctl_hits.values()),'/',len(ctl))
# extra control: CHDs with >1 BCD (so a member test is meaningful at all)
P('CHD with n>=2',sum(1 for c in CHDS.values() if c['n']>=2),'n==1',sum(1 for c in CHDS.values() if c['n']==1),'n==0',sum(1 for c in CHDS.values() if c['n']==0))
P('sample CHD n histogram',dict(sorted(collections.Counter(c['n'] for c in CHDS.values()).items())[:20]))

# ---- register provenance ----
regc=collections.Counter()
for k,g in SCbad:
    for x in g:
        reg=x['reg']
        if reg=='esp': regc['esp direct']+=1
        elif reg=='ebp':
            # check preceding 16 lite instructions for mov ebp, esp / lea ebp,[esp...]
            i=next((j for j,(a,s,m,o) in enumerate(ins) if a==x['addr']),None)
            frame=False
            if i is not None:
                for j in range(max(0,i-16),i):
                    m,o=ins[j][2],ins[j][3]
                    if m=='mov' and o.replace(' ','')=='ebp,esp': frame=True
                    if m=='lea' and re.match(r'^ebp, \[esp',o.replace(' ','')): frame=True
            regc['ebp stack frame' if frame else 'ebp other']+=1
        elif reg in ('eax','ebx','ecx','edx','esi','edi'): regc['object '+reg]+=1
        else: regc['other '+reg]+=1

# ---- group-level classification H1..H5 ----
# site-level helper signals
site_src={}
for k,g in SCbad:
    for x in g:
        i=next((j for j,(a,s,m,o) in enumerate(ins) if a==x['addr']),None)
        win=[]
        if i is not None:
            for j in range(max(0,i-12),min(len(ins),i+13)):
                win.append(ins[j])
        calls=[t for t in win if t[2] in ('call','jmp')]
        reps=[t for t in win if t[2].startswith('rep')]
        stack= x['reg']=='esp'
        frame=False
        if x['reg']=='ebp' and i is not None:
            for j in range(max(0,i-16),i):
                m,o=ins[j][2],ins[j][3]
                if m=='mov' and o.replace(' ','')=='ebp,esp': frame=True
                if m=='lea' and re.match(r'^ebp, \[esp',o.replace(' ','')): frame=True
        mh=member_hosts(x['tdname'])
        # H1 strongest: effective displacement equals a BCD mdisp for this td in another host class
        mdisp_hit=[h for h in mh if h[1]==x['disp']+x['pre'] and h[0]!=k[2]]
        site_src[x['addr']]=dict(stack=stack,frame=frame,calls=calls,reps=reps,mh=mh,mdisp_hit=mdisp_hit)
CLS={}
for k,g in SCbad:
    xs=g; fam=k[2]
    h4_group=len(FAM[fam])>1 or len(set(x['col'] for x in xs))>1 or any(dw(x['vt']-4)!=x['col'] for x in xs)
    all_stack=all(site_src[x['addr']]['stack'] or site_src[x['addr']]['frame'] for x in xs)
    any_opaque=any(x['prekind']=='opaque' for x in xs)
    any_call_rep=any(site_src[x['addr']]['calls'] or site_src[x['addr']]['reps'] for x in xs)
    all_mdisp=all(site_src[x['addr']]['mdisp_hit'] for x in xs)
    any_member=any(site_src[x['addr']]['mh'] for x in xs)
    if h4_group: cls='H4'
    elif all_stack: cls='H2'
    elif any_opaque: cls='H5-opaque-base-rewrite'
    elif any_call_rep and all_mdisp: cls='H1'
    elif any_call_rep: cls='H3'
    elif any_member: cls='H5-member-name-only'
    else: cls='H5-unattributed'
    CLS[k]=cls
P('== CLASSIFICATION ==')
P('group classification counts',dict(sorted(collections.Counter(CLS.values()).items())))
P('sum',sum(collections.Counter(CLS.values()).values()),'expected',len(SCbad))
P('site-level opaque base rewrites',sum(1 for k,g in SCbad for x in g if x['prekind']=='opaque'))
P('site-level mdisp strong hits',sum(1 for k,g in SCbad for x in g if site_src[x['addr']]['mdisp_hit']),'/',sum(len(g) for k,g in SCbad))
P('site-level any call/rep signal',sum(1 for k,g in SCbad for x in g if site_src[x['addr']]['calls'] or site_src[x['addr']]['reps']))
P('detailed H1 class groups:')
for k,g in SCbad:
    if CLS[k]=='H1':
        P('  0x%x %s sites=%s mdisp_hosts=%s'%(k[0],k[2],[hex(x['addr']) for x in g],[site_src[x['addr']]['mdisp_hit'] for x in g]))

P('== SECTION C: register provenance ==')
P(dict(sorted(regc.items())))

# ---- H4: family COL multiplicity and vt-4 vs col_va ----
h4=0
for k,g in SCbad:
    fam=k[2]; colset=set(x['col'] for x in g)
    if len(FAM[fam])>1 or len(colset)>1 or any(dw(x['vt']-4)!=x['col'] for x in g): h4+=1
P('H4 candidate groups (family vtables>1 OR group col count>1 OR dword[vt-4]!=coloff-field-col)',h4)
# source class name at each store vs vtable class name
srcname_mismatch=0
for k,g in SCbad:
    for x in g:
        if x['tdname']!=k[2]: srcname_mismatch+=1
P('site vtable tdname != group family name',srcname_mismatch)

# ---- H2/H3 signals: stack base + call to memcpy/swap-ish helper near site ----
import capstone.x86 as cx
# crude: decode local window with detail to identify call targets and nearby stores
mdet=Cs(CS_ARCH_X86,CS_MODE_32); mdet.detail=True
h2sites=regc['esp direct']+regc['ebp stack frame']
P('H2 candidate sites (esp direct or ebp frame)',h2sites)
P('== SECTION B: 135 violating groups (first 60 shown, full count above) ==')
P('format: page reg family | site addr reg disp pre pre_src effective coloff vt-4 tdname memberhit')
for k,g in SCbad[:60]:
    parts=[]
    for x in g:
        parts.append('0x%x %s disp=%d pre=%d@0x%x eff=%d coloff=%d vt4=0x%x td=%s m=%d'%(x['addr'],x['reg'],x['disp'],x['pre'],x['pre_src'] or 0,x['disp']+x['pre'],x['coloff'],dw(x['vt']-4) or 0,x['tdname'],site_hits[x['addr']]))
    P('PAGE=0x%x FAM=%s CLS=%s :: %s'%(k[0],k[2],CLS[k],' ; '.join(parts)))

# ---- Section E: two byte-level samples with +/-8 instructions ----
P('== SECTION E: byte-level samples (+-8 instructions around site) ==')
def dump_window(addr,title):
    P('--',title,'site 0x%x'%addr)
    s_idx=next((j for j,(a,s,m,o) in enumerate(ins) if a==addr),0)
    lo=max(0,s_idx-8); hi=min(len(ins),s_idx+9)
    for (a,sz,mn,op) in ins[lo:hi]:
        mark='>>' if a==addr else '  '
        P('  %s 0x%06x %-7s %s'%(mark,a,mn,op))
for t,addr in [('sample1',SCbad[0][1][0]['addr']),('sample2',SCbad[1][1][0]['addr'])]: dump_window(addr,t)

P('== SECTION D: control summary ==')
P('classification',dict(sorted(collections.Counter(CLS.values()).items())))
P('violation member-type hit rate %d/%d = %.3f ; control %d/%d = %.3f'%(
    sum(site_hits.values()),len(site_hits),sum(site_hits.values())/len(site_hits),
    sum(ctl_hits.values()),len(ctl),sum(ctl_hits.values())/len(ctl)))
P('== 无法判定与仍缺证据 ==')
P('CHD BCD 记录的是继承/包含层次的类型描述，不保证逐字节等价于 C++ 源码成员声明；本轮只按 td 名字集合判定，不解析完整类布局。')
P('H3 swap/copy-assignment 辅助缺少符号与调用图证据，仅凭 +/-8 条反汇编无法严格区分。')
P('栈帧来源仅依 lite 反汇编中 mov ebp,esp 的模式匹配，跨基本块的 esp 调整可能漏判。')

open('_r276/a_forensics_stdout.txt','w').write('\n'.join(OUT)+'\n')
open('_r276/a_singlecol.txt','w').write('\n'.join(OUT)+'\n')
print('WROTE',len(OUT),'lines')
