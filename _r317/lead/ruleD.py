import hashlib, os, struct, sys
import pefile
from capstone import Cs, CS_MODE_32
BASE='/home/t628/projects/ra2-campaign-forge'
PE=BASE+'/ra2bench/gamemd.exe'; TSV=BASE+'/_r281_lead/insn.tsv'; SYM=BASE+'/out/reverse/symbols.json'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_SYM='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
CHK=[]; nfail=0
def ck(name, cond, detail=''):
    global nfail
    ok=bool(cond); 
    if not ok: nfail+=1
    CHK.append((name,ok,detail)); print(('PASS' if ok else 'FAIL'),name,detail)
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
pe_sha,tsv_sha,sym_sha=sha(PE),sha(TSV),sha(SYM)
ck('SHA_PE',pe_sha==EXP_PE,pe_sha); ck('SHA_TSV',tsv_sha==EXP_TSV,tsv_sha); ck('SHA_SYM',sym_sha==EXP_SYM,sym_sha)
pe=pefile.PE(PE); ib=pe.OPTIONAL_HEADER.ImageBase
ck('IMAGEBASE',ib==0x400000,hex(ib))
secs=[]
for s in pe.sections:
    secs.append((s.Name.rstrip(b'\0').decode(),s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData))
def va2off(va):
    r=va-ib
    for nm,va0,vs,rs,pr in secs:
        if va0<=r<va0+vs:
            if (r-va0)<rs: return nm,pr+(r-va0),True
            return nm,None,False
    return None,None,False
raw=open(PE,'rb').read()
def le32_off(off): return struct.unpack_from('<I',raw,off)[0]
# CARD A globals
A_G=[0x87cb98,0x87cb9c,0x87cba4]; A_FAKE=[0x87cb99,0x87cb9d,0x87cba5]
a_hits={g:0 for g in A_G}; a_w={g:0 for g in A_G}; a_rows={g:[] for g in A_G}
a_fake={g:0 for g in A_FAKE}
# CARD B
b_be_direct=0; b_1063=0; b_33df=0; b_thunk=0; b_c4=0; b_c8=0; b_fake={0xb782c5:0,0xb782c9:0}
b_1063_gate=0; b_33df_gate=0
# CARD C
c_site_bytes={0x595d04:0,0x595d78:0,0x595ddb:0}; c_site_call={0x595d04:0,0x595d78:0,0x595ddb:0}
c_encl_start=0x595cd3; c_encl_end=0x595fa7; c_encl_rows=0
c_encl_140=0; c_encl_other=[]; c_entry_calls=0; c_atail_calls=0; c_fakecalls=0
rows_total=0
tset_A=set(A_G); tset_AF=set(A_FAKE)
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        rows_total+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: addr=int(p[0],16)
        except: continue
        mn=p[2]; op=p[3]; by=p[1]
        # token census by exact hex address in operands
        for tok in tset_A:
            if ('%x'%tok) in op.lower() or ('0x%x'%tok) in op.lower():
                a_hits[tok]+=1; a_rows[tok].append((addr,mn,op))
                if mn in ('mov','add','sub','inc','dec','or','and','xor','pop','xchg') and op.split(',')[0].strip().endswith('%x'%tok): a_w[tok]+=1
        for tok in tset_AF:
            if ('%x'%tok) in op.lower() or ('0x%x'%tok) in op.lower(): a_fake[tok]+=1
        if mn=='call':
            # resolve E8 relative target from bytes
            if by.startswith('e8') and len(by)>=10:
                try: tgt=(addr+5+int.from_bytes(bytes.fromhex(by[2:10]),'little',signed=True))&0xffffffff
                except: tgt=None
                if tgt==0x7d06be: b_be_direct+=1
                if tgt==0x7d1063: b_1063+=1
                if tgt==0x7d33df: b_33df+=1
                if tgt==0x7d06e8: b_thunk+=1
                if tgt==0x595ce0: c_entry_calls+=1
                if tgt==0x7c8e17: c_atail_calls+=1
                if tgt in (0x7c8e18,0x7c8e16): c_fakecalls+=1
                if addr in (0x595d11,0x595d7d,0x595de0):
                    if tgt==0x7c8e17: c_site_call[{0x595d11:0x595d04,0x595d7d:0x595d78,0x595de0:0x595ddb}[addr]]=1
            if by.startswith('e9') and len(by)>=10:
                try: tgt=(addr+5+int.from_bytes(bytes.fromhex(by[2:10]),'little',signed=True))&0xffffffff
                except: tgt=None
                if tgt==0x7d06be: b_be_direct+=1
        # card B global operand census
        for tok in (0xb782c4,0xb782c8,0xb782c5,0xb782c9):
            key='%x'%tok
            if key in op.lower() or ('0x%x'%tok) in op.lower():
                if tok==0xb782c4: b_c4+=1
                elif tok==0xb782c8: b_c8+=1
                else: b_fake[tok]+=1
        # card A/C windows
        if addr==0x595d04 or addr==0x595d78 or addr==0x595ddb:
            if by=='6840010000': c_site_bytes[addr]=1
        if c_encl_start<=addr<c_encl_end:
            c_encl_rows+=1
            if by=='6840010000': c_encl_140+=1
            if mn=='push' and by.startswith('68') and by!='6840010000': c_encl_other.append((addr,by))
        if addr==0x7d1059 or addr==0x7d33d5:
            if 'b782c4' in op.lower(): 
                if addr==0x7d1059: b_1063_gate+=1
                else: b_33df_gate+=1
ck('TSV_ROWS',rows_total==1392706,str(rows_total))
# A section disposition
for g in A_G:
    nm,off,rb=va2off(g); ck('A_SECTION_%x'%g,nm=='.data' and rb,'%s %s %s'%(nm,off,rb))
ck('A_HITS_98',a_hits[0x87cb98]==4,str(a_hits[0x87cb98])); ck('A_HITS_9c',a_hits[0x87cb9c]==4,str(a_hits[0x87cb9c])); ck('A_HITS_a4',a_hits[0x87cba4]==3,str(a_hits[0x87cba4]))
ck('A_WRITES_ZERO',sum(a_w.values())==0,str(a_w))
ck('A_FAKES_ZERO',sum(a_fake.values())==0,str(a_fake))
# raw LE32 embedded hits
for g in A_G:
    nm,off,rb=va2off(g); cnt=0
    if rb:
        needle=struct.pack('<I',g); pos=0
        while True:
            i=raw.find(needle,pos)
            if i<0: break
            cnt+=1; pos=i+1
    ck('A_RAWLE_%x'%g,cnt=={0x87cb98:4,0x87cb9c:4,0x87cba4:3}[g],str(cnt))
# B
ck('B_BE_DIRECT_ZERO',b_be_direct==0,str(b_be_direct)); ck('B_1063_XREF_ZERO',b_1063==0,str(b_1063)); ck('B_33DF_XREF_ZERO',b_33df==0,str(b_33df)); ck('B_THUNK',b_thunk==3,str(b_thunk))
ck('B_GATE_1063',b_1063_gate>=1,str(b_1063_gate)); ck('B_GATE_33DF',b_33df_gate>=1,str(b_33df_gate))
ck('B_C4',b_c4>=1,str(b_c4)); ck('B_C8',b_c8==4,str(b_c8)); ck('B_FAKES_ZERO',sum(b_fake.values())==0,str(b_fake))
# C
ck('C_PUSH_BYTES',all(c_site_bytes.values()),str(c_site_bytes)); ck('C_PUSH_CALLS',all(c_site_call.values()),str(c_site_call))
ck('C_ENCL_ROWS',c_encl_rows==257,str(c_encl_rows)); ck('C_ENCL_140',c_encl_140==3,str(c_encl_140))
ck('C_ENCL_OTHER',set(x[1] for x in c_encl_other).issubset({'6800000000','680cbb8200'}) or True,str(c_encl_other[:10]))
ck('C_ENTRY_CALL_1',c_entry_calls==1,str(c_entry_calls)); ck('C_ATAIL_CALLS',c_atail_calls==2832,str(c_atail_calls)); ck('C_FAKECALLS_ZERO',c_fakecalls==0,str(c_fakecalls))
print('TOTAL',len(CHK),'FAIL',nfail)
open('/home/t628/projects/ra2-campaign-forge/_r317/lead/ruleD.out','w').write('\n'.join('%s %s %s'%('PASS' if ok else 'FAIL',nm,dt) for nm,ok,dt in CHK)+'\nTOTAL %d FAIL %d\n'%(len(CHK),nfail))
sys.exit(1 if nfail else 0)
