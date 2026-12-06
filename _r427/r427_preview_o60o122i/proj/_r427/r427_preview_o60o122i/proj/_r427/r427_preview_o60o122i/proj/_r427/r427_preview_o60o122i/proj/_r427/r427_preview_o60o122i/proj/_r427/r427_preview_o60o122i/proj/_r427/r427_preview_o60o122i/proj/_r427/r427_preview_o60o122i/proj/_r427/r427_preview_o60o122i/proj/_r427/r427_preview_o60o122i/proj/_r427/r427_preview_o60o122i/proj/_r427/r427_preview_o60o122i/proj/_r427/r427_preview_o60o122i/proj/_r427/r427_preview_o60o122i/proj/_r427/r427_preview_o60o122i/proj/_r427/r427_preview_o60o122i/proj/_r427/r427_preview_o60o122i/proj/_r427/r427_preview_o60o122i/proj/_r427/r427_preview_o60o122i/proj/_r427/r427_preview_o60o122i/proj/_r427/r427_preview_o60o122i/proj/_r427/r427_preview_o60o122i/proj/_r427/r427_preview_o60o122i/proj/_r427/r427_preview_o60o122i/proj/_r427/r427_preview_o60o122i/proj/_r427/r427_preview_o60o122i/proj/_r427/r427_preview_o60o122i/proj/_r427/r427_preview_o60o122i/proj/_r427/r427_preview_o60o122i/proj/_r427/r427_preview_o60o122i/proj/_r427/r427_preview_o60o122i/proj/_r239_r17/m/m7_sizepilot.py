"""R239 m7 pilot: object size bounds from the constructor body itself.
Function start = first instruction after the last ret/padding boundary found by scanning
backward over authoritative instruction starts (<=0x600 bytes).
Within cfg(entry): report (a) max [reg+disp] disp where reg is the object register,
(b) push imm immediately before a call, (c) whether the object register is esi or ecx.
"""
import sys, bisect, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']
names={c['td']:c['name'] for c in COLS.values()}
md1 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md1.detail=True
EM = lib.EM_STARTS
segr=[(raw,raw+rs,base-raw) for n,sva,vs,raw,rs,base in lib.SECS if rs]
segr.sort(); _s=[x[0] for x in segr]
def off2va(off):
    i=bisect.bisect_right(_s,off)-1
    if i<0: return None
    a,b,d=segr[i]
    return off+d if a<=off<b else None
def det(a):
    b=lib.bytes_at(a,16)
    for ins in md1.disasm(b,a,1): return ins
    return None
def ctor_sites(vt):
    pat=vt.to_bytes(4,'little'); out=[]; i=0
    while True:
        i=lib.DATA.find(pat,i)
        if i<0: return out
        va=off2va(i); i+=1
        if va is None or lib.sec_of(va)!='.text': continue
        for back in range(1,9):
            ins=det(va-back)
            if ins is None or ins.size!=back+4: continue
            if not ins.mnemonic.startswith('mov') or len(ins.operands)<2: continue
            o0,o1=ins.operands[0],ins.operands[1]
            if o0.type!=capstone.x86.X86_OP_MEM or o1.type!=capstone.x86.X86_OP_IMM: continue
            if (o1.imm&0xffffffff)!=vt: continue
            out.append((ins.address,o0.mem.disp)); break
    return out
def funstart(site, back=0x600):
    lo=bisect.bisect_left(EM, site-back); hi=bisect.bisect_left(EM, site)
    st=EM[lo:hi]
    for k in range(len(st)-1, -1, -1):
        i=lib.insn_at(st[k])
        if i is None: continue
        if i[2].startswith('ret'):
            nxt = st[k+1] if k+1<len(st) else None
            return nxt
    return st[0] if st else None
def analyze(entry):
    ins=lib.cfg(entry, limit=3000)
    if not ins: return None
    # object register: reg of 'mov esi, ecx' or 'mov <r>, ecx' early, else ecx itself
    obj='ecx'
    for a,sz,mn,op in ins[:40]:
        if mn=='mov' and op.replace(' ','') in ('esi,ecx','edi,ecx','ebx,ecx'):
            obj=op.split(',')[0].strip(); break
    maxd=-1; writes=0; pushes=[]; calls=[]
    prev=None
    for idx,(a,sz,mn,op) in enumerate(ins):
        di=det(a)
        if di is None: prev=None; continue
        if di.mnemonic.startswith('mov') and len(di.operands)==2:
            o0=di.operands[0]
            if o0.type==capstone.x86.X86_OP_MEM and o0.mem.base and di.reg_name(o0.mem.base)==obj and not o0.mem.index:
                if o0.mem.disp>maxd: maxd=o0.mem.disp
                writes+=1
        if di.mnemonic=='push' and len(di.operands)==1 and di.operands[0].type==capstone.x86.X86_OP_IMM:
            pushes.append((a, di.operands[0].imm & 0xffffffff, idx))
        if di.mnemonic=='call':
            calls.append((a, di.op_str, idx))
        prev=di
    alloc=[]
    for a,tgt,idx in calls:
        for pa,pv,pidx in pushes:
            if idx-pidx in (1,2):
                alloc.append((a, tgt, pa, pv, idx-pidx))
    return dict(entry=ins[0][0], end=ins[-1][0]+ins[-1][1], n=len(ins), obj=obj,
                maxd=maxd, writes=writes, pushes=len(pushes), calls=len(calls), alloc=alloc)
# pilot on selected classes
want=['.?AVFileClass@@','.?AVBufferIOFileClass@@','.?AVRawFileClass@@','.?AVObjectClass@@',
      '.?AVTechnoClass@@','.?AVBuildingClass@@','.?AVAbstractClass@@','.?AVHouseClass@@']
for td,L in sorted(CL.items(), key=lambda kv: names[kv[0]]):
    if names[td] not in want: continue
    v=[x for x in L if x[0]==0]
    if not v: continue
    ss=ctor_sites(v[0][3])
    print('%-32s vt=%08x runlen=%d sites=%d' % (names[td][:32], v[0][3], v[0][2], len(ss)))
    for site,disp in ss[:2]:
        fs=funstart(site)
        r=analyze(fs) if fs else None
        if not r: print('   site %08x funstart=%s no body' % (site, fs)); continue
        print('   site %08x fun %08x..%08x n=%d obj=%s maxdisp=0x%x writes=%d alloc=%s' %
              (site, r['entry'], r['end'], r['n'], r['obj'], r['maxd'], r['writes'],
               [(hex(a),t,hex(pv)) for a,t,pa,pv,k in r['alloc']][:3]))
