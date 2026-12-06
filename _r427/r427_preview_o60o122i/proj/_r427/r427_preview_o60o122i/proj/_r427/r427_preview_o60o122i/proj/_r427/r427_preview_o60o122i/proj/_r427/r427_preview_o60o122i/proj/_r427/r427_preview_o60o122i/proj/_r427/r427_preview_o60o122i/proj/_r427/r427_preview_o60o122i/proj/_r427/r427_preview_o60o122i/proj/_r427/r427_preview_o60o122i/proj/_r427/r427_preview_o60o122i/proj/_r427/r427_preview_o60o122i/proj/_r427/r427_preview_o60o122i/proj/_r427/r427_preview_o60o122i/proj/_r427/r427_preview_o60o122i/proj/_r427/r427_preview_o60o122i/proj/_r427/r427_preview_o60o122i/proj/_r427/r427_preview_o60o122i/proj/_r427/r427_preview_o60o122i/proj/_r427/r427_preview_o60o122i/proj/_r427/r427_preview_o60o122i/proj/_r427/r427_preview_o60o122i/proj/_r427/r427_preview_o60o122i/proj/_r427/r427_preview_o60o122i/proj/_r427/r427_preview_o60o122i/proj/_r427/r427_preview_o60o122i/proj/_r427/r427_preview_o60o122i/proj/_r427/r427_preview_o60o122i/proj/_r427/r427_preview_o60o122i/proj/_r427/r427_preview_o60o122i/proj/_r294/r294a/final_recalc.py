"""R294A final main-session recalc: all claims incl. audit's 88-slot refinement."""
import sys,re,json,hashlib,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody,window
R='/home/t628/projects/ra2-campaign-forge'
c=Corpus();S=Strings();P=[];F=[]
def ck(n,v,d=''):
    (P if v else F).append(n);print(('PASS' if v else 'FAIL'),n,d)
def raw(a,n):
    o=S.off(a);return S.data[o:o+n] if o is not None else b''
b=fbody(c,0x48e740)
stores=[]
for a,bs,mn,op in b:
    if not mn.startswith('mov'):continue
    m=re.match(r'^(?:\w+\s+)?\w+ ptr \[esi(?: \+ (0x[0-9a-f]+))?\],\s*(.*)$',op)
    if m:
        d=int(m.group(1),16) if m.group(1) else 0
        stores.append((a,d,m.group(2).strip(),mn,bs))
zeros=[x for x in stores if x[2]=='ebx']
zs=sorted(set(x[1] for x in zeros))
zero_contig=all(d in zs for d in range(0x0c,0x169,4))
print('CTOR_STORES',len(stores),'DISTINCT',len(set(x[1] for x in stores)),'EBX_STORES',len(zeros),'EBX_DISTINCT',len(zs),
      'EBX_RANGE',hex(min(zs)),hex(max(zs)),'COVERS_0x0c_0x168_STEP4',zero_contig)
ck('ctor_ebx_zero_run_0x0c_to_0x168',zero_contig and len([d for d in zs if 0x0c<=d<=0x168])==88,
   str(len([d for d in zs if 0x0c<=d<=0x168])))
clean=set(range(0x0c,0xe9,4))
ck('cleanup_56_subset_of_zero_run',clean.issubset(set(zs)))
ck('ebx_zeroed_once_at_48e751',sum(1 for a,bs,mn,op in b if mn=='xor' and op=='ebx, ebx')==1)
ck('no_ebx_write_before_last_cleanup_store',not any(0x48e751<a<0x48e84c and mn in ('xor','add','sub','pop','lea','inc','dec','and','or','mov') and re.match(r'^ebx\b',op) for a,bs,mn,op in b))
vptr=[(a,bs,mn,op) for a,bs,mn,op in b if '0x7e5358' in op]
ck('vptr_only_48e93b',len(vptr)==1 and vptr[0][0]==0x48e93b and raw(0x48e93b,5)==bytes.fromhex('c70658537e'),str(vptr))
push=[(a,bs,mn,op) for a,bs,mn,op in b if mn=='push' and op.startswith('0x')]
ck('push_0x100_only_48e955',len(push)==1 and push[0][0]==0x48e955 and push[0][3]=='0x100')
callers=c.callers(0x490490)
ck('three_direct_callers',sorted(callers)==sorted([0x49040a,0x4911df,0x49121a]),str([hex(a) for a in callers]))
for a in callers:
    r=raw(a,5);t=struct.unpack('<i',r[1:])[0]+a+5
    ck('e8_caller_%x'%a,r[0]==0xe8 and t==0x490490,r.hex())
sym=json.load(open(R+'/out/reverse/symbols.json'))['classes']
cls={v['vtable_va'].upper():k for k,v in sym.items() if v.get('vtable_va')}
ck('7e5358_ConvertClass',cls.get('007E5358')=='ConvertClass',str(cls.get('007E5358')))
ck('7ed0a4_LightConvertClass',cls.get('007ED0A4')=='LightConvertClass',str(cls.get('007ED0A4')))
# raw-byte verify all cited instruction bytes
cited=[0x48e751,0x48e759,0x48e84c,0x48e917,0x48e93b,0x48e955,0x490404,0x49040a,0x491214,0x49121a,0x4911dd,0x4911df,0x556523,0x556529]
ok=sum(1 for a in cited if c.at(a) and raw(a,len(bytes.fromhex(c.at(a)[1].replace(' ',''))))==bytes.fromhex(c.at(a)[1].replace(' ','')))
ck('cited_raw_bytes_match_tsv',ok==len(cited),'%d/%d'%(ok,len(cited)))
ck('exe_sha256',hashlib.sha256(open(R+'/ra2bench/gamemd.exe','rb').read()).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
print('SUMMARY',json.dumps({'pass':len(P),'fail':len(F),'zero_run_slots':88,'cleanup_slots':56}))
