"""R294A main-session recalc: independent static evidence for constructor phases and callers."""
import re,json,os,sys,struct,hashlib,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r293')
from lib293 import Corpus,Strings,fbody,window
R='/home/t628/projects/ra2-campaign-forge'
c=Corpus(); S=Strings()
P=[];F=[]
def ck(name,cond,detail=''):
    (P if cond else F).append(name)
    print(('PASS' if cond else 'FAIL'),name,detail)

# byte verify helper: ins.tsv bytes may be a hex string with spaces
def raw_at(a,n):
    o=S.off(a)
    return S.data[o:o+n] if o is not None else b''
def tsbytes(a):
    x=c.at(a)
    return bytes.fromhex(x[1].replace(' ','')) if x else b''

# 0x48e740 constructor body via CFG walk
b=fbody(c,0x48e740)
print('CTOR_BODY_INSNS',len(b),'range',hex(b[0][0]),hex(b[-1][0]))
# esi-relative stores
store_re=re.compile(r'^(\w+)\s+dword ptr \[esi(?: \+ (0x[0-9a-f]+))?\],(.*)$')
stores=[]
for a,bs,mn,op in b:
    if not mn.startswith('mov'): continue
    op0=op
    m=re.match(r'^(?:\w+\s+)?\w+ ptr \[esi(?: \+ (0x[0-9a-f]+))?\],\s*(.*)$',op0)
    if m:
        disp=int(m.group(1),16) if m.group(1) else 0
        stores.append((a,mn,disp,m.group(2).strip(),bs))
    else:
        m2=re.match(r'^(?:\w+\s+)?\[esi(?: \+ (0x[0-9a-f]+))?\],\s*(.*)$',op0)
        if m2:
            print('OTHER_STORE',hex(a),mn,op)
clean=set(range(0x0c,0xe9,4))
clean_stores=[x for x in stores if x[2] in clean]
print('CTOR_STORES_TOTAL',len(stores),'DISTINCT_DISP',len(set(x[2] for x in stores)))
print('CLEANUP_SET_STORES',len(clean_stores),'DISTINCT_CLEAN_DISP',len(set(x[2] for x in clean_stores)))
print('STORES_OUTSIDE_CLEAN',[(hex(a),hex(d),src) for a,mn,d,src,bs in stores if d not in clean])
print('ZERO_STORES_IN_CLEAN',[(hex(a),hex(d),src) for a,mn,d,src,bs in clean_stores if src.strip()=='0'])
# classify source register if zeroed immediately prior
zreg={}
for a,bs,mn,op in b:
    m=re.match(r'^xor\s+(\w+),\1$',op)
    if m: zreg[a]=m.group(1)
def src_zero(a,src):
    s=src.strip()
    if s=='0': return True
    if s not in ('eax','ebx','ecx','edx','esi','edi','ebp','esp'): return False
    idx=next((i for i,x in enumerate(b) if x[0]==a),None)
    if idx is None: return False
    for aa,bbs,mn,op in reversed(b[:idx]):
        if mn=='xor' and op.strip()==s+', '+s: return True
        if mn.startswith('mov') and re.match(r'^'+s+r'\b',op): return False
        if mn in ('pop','lea','add','sub','inc','dec','and','or') and re.match(r'^'+s+r'\b',op): return False
    return False
zero_clean=[x for x in clean_stores if src_zero(x[0],x[3])]
print('ZERO_OR_ZEROED_REG_CLEAN',len(zero_clean),[hex(x[0]) for x in zero_clean[:10]])
print('NONZERO_CLEAN',[(hex(a),hex(d),src) for a,mn,d,src,bs in clean_stores if not src_zero(a,src)][:20])
# vptr install
vptr=[(a,mn,op,bs) for a,bs,mn,op in b if '0x7e5358' in op]
print('VPTR_IMM',[(hex(a),mn,op,bs) for a,mn,op,bs in vptr])
print('VPTR_ESI_STORE',[(hex(a),mn,op) for a,mn,op,bs in vptr if '[esi]' in op])
# all push imm in body
pushimm=[(a,op) for a,bs,mn,op in b if mn=='push' and re.match(r'^0x[0-9a-f]+$',op)]
print('PUSH_IMM',[(hex(a),op) for a,op in pushimm])
# raw byte self-check for cited addresses
cited=[s[0] for s in stores[:20]]+[v[0] for v in vptr]+[x[0] for x in pushimm]
okbytes=sum(1 for a in cited if raw_at(a,len(tsbytes(a)))==tsbytes(a))
ck('raw_bytes_match_tsv',okbytes==len(cited),'%d/%d'%(okbytes,len(cited)))
ck('vptr_install_present',len(vptr)>=1,str([hex(v[0]) for v in vptr]))
ck('cleanup_disp_all_step4',all(d%4==0 for _,_,d,_,_ in clean_stores))
ck('cleanup_disp_covers_0x0c_to_0xe8',set(x[2] for x in clean_stores)==clean,
   'missing=%s'%([hex(x) for x in sorted(clean-set(x[2] for x in clean_stores))]))
ck('distinct_clean_disp_56',len(set(x[2] for x in clean_stores))==56,str(len(set(x[2] for x in clean_stores))))
ck('push_0x100_present',any(op=='0x100' for a,op in pushimm),str([hex(a) for a,op in pushimm if op=='0x100']))

# callers of 0x490490
cands=c.callers(0x490490)
print('DIRECT_CALLERS_TSV',[hex(a) for a in cands])
# verify E8 rel32 from raw bytes
for a in cands:
    raw=raw_at(a,5)
    tgt=struct.unpack('<i',raw[1:])[0]+a+5
    ck('caller_e8_%x'%a,raw[0]==0xe8 and tgt==0x490490,raw.hex()+' -> '+hex(tgt))
# enclosing function + ecx writes before call
for ca in cands:
    s,e=c.host(ca)
    ins=window(c,s,ca)
    ecxw=[(hex(a),mn,op) for a,mn,op in ins if re.match(r'^(mov|lea|xchg|pop|add|sub)\s+ecx\b',op) or re.match(r'^\w+\s+ecx,',op)]
    calls=[(hex(a),op) for a,mn,op in ins if mn=='call']
    print('CALLER %x HOST %x..%x ECX_WRITES %s CALLS %s'%(ca,s,e,ecxw[-8:],calls[-8:]))
    print('WINDOW',[(hex(a),mn,op) for a,mn,op in window(c,max(s,ca-0x60),ca+8)][-28:])
# negative control: unrelated function no vptr 0x7e5358
neg=[(a,op) for a,bs,mn,op in c.ins if mn=='push' and op=='0x7e5358']
print('ALL_PUSH_7E5358',[hex(a) for a in neg][:20])
ck('vptr_immediate_not_elsewhere_as_push',len([a for a in neg if not (0x48e740<=a<=0x48ea00)])==0,str([hex(a) for a in neg]))

out={'pass':len(P),'fail':len(F),'ctor_stores':len(stores),
     'cleanup_set_stores':len(clean_stores),'cleanup_distinct_disp':len(set(x[2] for x in clean_stores)),
     'vptr':[hex(v[0]) for v in vptr],'callers':[hex(a) for a in cands]}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r294/r294a/lead_recalc.json','w'),indent=1)
print('SUMMARY',json.dumps(out))
print('EXE_SHA256',hashlib.sha256(open(S.EXE if hasattr(S,'EXE') else R+'/ra2bench/gamemd.exe','rb').read()).hexdigest())
