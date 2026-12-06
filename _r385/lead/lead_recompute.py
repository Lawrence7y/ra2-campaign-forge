#!/usr/bin/env python3
# R385 lead independent recompute. All checks recomputed from raw gamemd.exe.
# No card JSON is trusted as evidence; card outputs are only compared at the end if present.
import pefile, capstone, struct, hashlib, json, os, re, sys

ROOT='/home/t628/projects/ra2-campaign-forge'
P=ROOT+'/ra2bench/gamemd.exe'
D=open(P,'rb').read()
PE=pefile.PE(data=D)
IB=PE.OPTIONAL_HEADER.ImageBase
SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
SECS=[(s.Name.decode().rstrip('\0'),IB+s.VirtualAddress,IB+s.VirtualAddress+s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in PE.sections]

def off(va):
    for n,b,e,r,rs in SECS:
        if b<=va<e:
            o=r+va-b
            if o<r+rs:return o,n
    return None,None

def b16(va):
    o,s=off(va);return D[o:o+16].hex() if o is not None else None

md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
def insns(va,n):
    o,s=off(va)
    if o is None:return []
    return list(md.disasm(D[o:o+n],va))

checks=[]
def ck(name,got,exp):checks.append((name,bool(got==exp),got,exp))
def ckpred(name,pred):checks.append((name,bool(pred),bool(pred),True))

# --- Global identity / section mapping ---
ck('sha256',hashlib.sha256(D).hexdigest(),SHA)
ck('imagebase',hex(IB),'0x400000')
for n,b,e,r,rs in SECS:
    if n in ('.text','.rdata','.data'):
        exp={'.text':('0x401000','0x7e038d','0x1000','0x3e0000'),
             '.rdata':('0x7e1000','0x811074','0x3e1000','0x31000'),
             '.data':('0x812000','0xb79be4','0x412000','0x6c000')}[n]
        ck('sec_'+n,(hex(b),hex(e),hex(r),hex(rs)),exp)

# --- Positive control bytes ---
CTRL={
 0x7cef82:'833da081b700017404def1eb05e83d97',
 0x7ceb0e:'6870987f0050ff1550127e0085c07405',
 0x7c8f46:'e813000000e8af5b0000a3a081b700e8',
 0x7cda56:'558bec8b4508ff3485a8c28700ff15ec',
 0x7cd9f5:'558bec8b450856833c85a8c28700008d',
 0x87c2a8:'000000003882b7000000000000000000',
 0x7e1240:'3cfa400060fa400050fa400000fa4000',
 0x7e1250:'2afa400016fa40007cfe4000f0f94000',
}
for va,h in CTRL.items():ck('bytes16_'+hex(va),b16(va),h)
ck('bytes5_0x7cb2ed',D[off(0x7cb2ed)[0]:off(0x7cb2ed)[0]+5].hex(),'e864270000')

# --- PE imports ---
imp={}
for e in PE.DIRECTORY_ENTRY_IMPORT:
    for x in e.imports:
        if x.address:imp[x.address]=(e.dll.decode(),x.name.decode() if x.name else '')
ck('iat_7e1240',imp.get(0x7e1240),('KERNEL32.dll','GetModuleHandleA'))
ck('iat_7e1250',imp.get(0x7e1250),('KERNEL32.dll','GetProcAddress'))

# --- Card A: 0x7cef82 branch + 0x7ceb0e.. call eax ---
a1=insns(0x7cef82,224)
byaddr={i.address:i for i in a1}
cmp=byaddr.get(0x7cef82)
ck('7cef82_is_cmp',(cmp.bytes.hex(),cmp.mnemonic,cmp.op_str) if cmp else None,
   ('833da081b70001','cmp','dword ptr [0xb781a0], 1'))
# jz at 0x7cef88: 74 04 -> 0x7cef8e; fallthrough 0x7cef8a f1 int1? decode exactly
jz=byaddr.get(0x7cef89)
ck('7cef89_is_je',(jz.bytes.hex(),jz.mnemonic,jz.op_str) if jz else None,
   ('7404','je','0x7cef8f'))
# list all branch-taken and fallthrough instructions up to first ret
seg=[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in a1 if 0x7cef82<=i.address<=0x7cf050]
ckpred('7cef82_segment_has_call_in_guarded_path',any(m.startswith('call') for _,_,m,_ in seg))
a2=insns(0x7ceb0e,20)
sq2=[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in a2]
# expected: push 0x7f9870 / push eax / call [0x7e1250] / test / je / push 0 / call eax / ret
ck('7ceb20_call_eax',next((x for x in sq2 if x[0]=='0x7ceb20'),None),
   ('0x7ceb20','ffd0','call','eax'))
ck('7ceb0e_push_ascii',next((x for x in sq2 if x[0]=='0x7ceb0e'),None),
   ('0x7ceb0e','6870987f00','push','0x7f9870'))
for va,s in [(0x7f9870,b'IsProcessorFeaturePresent')]:
    o,sec=off(va);ck('rdata_sec_'+hex(va),sec,'.rdata');ck('ascii_'+hex(va),D[o:o+len(s)],s)

# --- Full-file raw dword xrefs for 0xb781a0 (Card A) ---
def text_dwref_insns(val):
    pat=struct.pack('<I',val);out=[];n,b,e,r,rs=SECS[0]
    for o in range(r,r+rs-3):
        if D[o:o+4]!=pat:continue
        va=b+o-r
        # seek an instruction start within 8 bytes that consumes the operand
        for st in range(max(o-8,r),o+1):
            try:lst=list(md.disasm(D[st:min(st+16,r+rs)],b+st-r))
            except Exception:continue
            for i in lst:
                if i.address<=va<i.address+i.size and ('0x%08x'%val) in i.op_str or (hex(val) in i.op_str):
                    out.append((hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str))
                    break
            if out and out[-1][0] and int(out[-1][0],16)<=va:break
    return out
xref=text_dwref_insns(0xb781a0)
ck('b781a0_raw_total',D.count(struct.pack('<I',0xb781a0)),2)
ck('b781a0_has_write',any(m=='mov' and '[' in o and '], eax' in o for _,_,m,o in xref),True)
ck('b781a0_has_read',any(m=='cmp' and '[' in o for _,_,m,o in xref),True)

# --- Card B: raw E8 census and 19 residual sites ---
T=SECS[0];r,b,e,rs=T[3],T[1],T[2],T[4]
def e8_sites(target):
    out=[]
    for o in range(r,r+rs-4):
        if D[o]!=0xe8:continue
        rel=struct.unpack('<i',D[o+1:o+5])[0]
        va=b+o-r
        if va+5+rel==target:out.append(va)
    return out
A=e8_sites(0x7cda56);B=e8_sites(0x7cd9f5)
ck('e8_count_0x7cda56',len(A),71)
ck('e8_count_0x7cd9f5',len(B),55)
p1=struct.pack('<I',0x87c2a8);p2=struct.pack('<I',0x87c368)
pb=set()
for va in B:pb.add(struct.pack('<i',0x7cd9f5-(va+5)))
resid=[]
for va in A:
    o=r+va-b;w=D[max(o-96,r):o+5]
    if p1 not in w and p2 not in w and not any(x in w for x in pb):resid.append(va)
ck('residual_count',len(resid),19)
ck('residual_includes_0x7cb2ed',0x7cb2ed in resid,True)
ck('residual_includes_0x7cd4d2',0x7cd4d2 in resid,True)
# Card B H2 byte-evidence correction, independently recomputed from raw.
for va,h in [(0x7d94b5,'e89c45ffff'),(0x7cdc93,'e8befdffff'),(0x7d4b50,'e8018fffff')]:
    o=off(va)[0];ck('call_site_bytes_'+hex(va),D[o:o+5].hex(),h)
pat_hits={}
for h in ['8d0c9d808ab700','80a43d78ffffff00','836402fc00']:
    pat=bytes.fromhex(h);o=r;hits=[]
    while True:
        o=D.find(pat,o,r+rs)
        if o<0:break
        hits.append(b+o-r);o+=1
    pat_hits[h]=hits
ck('lea_0xb78a80_addr',pat_hits['8d0c9d808ab700'],[0x7d947c])
ck('and_ebp_stack_addr',pat_hits['80a43d78ffffff00'],[0x7cdc4a])
ck('and_edx_stack_addr',pat_hits['836402fc00'],[0x7d4b2c])
ck('lea_0xb78a80_before_residual',0x7d94b5-0x7d947c,0x39)
ck('b78a80_is_bss_tail',off(0xb78a80),(None,None))
# initializer decode slot coverage
ini=insns(0x7cd9f5,320)
seq=[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in ini]
firstret=next((a for a,_,m,_ in seq if m=='ret'),None)
ck('initializer_has_ret',firstret is not None,True)
ck('initializer_uses_base',any('0x87c2a8' in o for _,_,_,o in seq),True)
ck('initializer_scale4',any('4' in o and '[' in o for _,_,_,o in seq),True)
# no 48-slot constant observed in bounded decode (consistency with R384 H3 wording)
ck('initializer_no_48_const',all('0x30' not in o and '48' not in o for _,_,_,o in seq),True)

# --- Negative controls ---
ck('neg_deadbeef_unmapped',off(0xdeadbeef)[0],None)
o,bad=off(0x7cda56+0x10000)
ck('neg_plus_10000_va',bad,'.text')  # still mapped .text, must not be counted as a site
ck('neg_plus_10000_not_site',(0x7cda56+0x10000 in A),False)
sympath=ROOT+'/out/reverse/symbols.json'
sym=open(sympath,'rb').read() if os.path.exists(sympath) else b''
ck('neg_fake_symbol_zero_hits',sym.count(b'ZZZ_FAKE_SYMBOL_R385'),0)
ck('neg_bss_no_raw_value',off(0xb781a0),(None,None))

# --- Cross-check card artifacts if present (evidence only, not trusted) ---
cross={}
for tag,path in [('A',ROOT+'/_r385/carda/result.json'),('B',ROOT+'/_r385/cardb/result.json')]:
    if os.path.exists(path):
        try:
            d=json.load(open(path))
            cross[tag]={'verdict':d.get('verdict'),'turns':d.get('actual_harness_turns'),
                        'sha_ok':d.get('file_sha256')==SHA}
        except Exception as ex:cross[tag]={'error':str(ex)}

out={'round':385,'checks':[{'name':n,'pass':p,'got':str(g),'expected':str(e)} for n,p,g,e in checks],
     'pass_count':sum(1 for _,p,_,_ in checks if p),'total':len(checks),
     'residual_sites':[hex(x) for x in resid],'e8_sites_A':len(A),'e8_sites_B':len(B),
     'branch_segment':seg,'card_crosscheck':cross}
jpath=ROOT+'/_r385/lead/lead_recompute.json'
with open(jpath,'w') as f:json.dump(out,f,ensure_ascii=False,indent=1)
print('PASS=%d/%d'%(out['pass_count'],out['total']))
for n,p,g,e in checks:
    if not p:print('FAIL',n,'got=',g,'exp=',e)
print('RESIDUAL',len(resid),'A',len(A),'B',len(B))
print('CROSSCHECK',json.dumps(cross,ensure_ascii=False))
sys.exit(0 if out['pass_count']==out['total'] else 1)
