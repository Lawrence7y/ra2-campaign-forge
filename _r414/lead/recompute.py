#!/usr/bin/env python3
"""R414 主会话独立复算：任务2364/2365 全部关键数字 + CR + 正/反控，一次跑完。"""
import hashlib, os, struct, sys, json
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
EXE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TEXT_SHA='c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738'
PATHS=[(os.path.join(ROOT,'lead/next_re_20261117_r14/R14_COMMON.md'),1081,'R14_COMMON'),
       (os.path.join(ROOT,'lead/GOAL_THREE_TARGETS_20261018.md'),337,'LEDGER'),
       (os.path.join(ROOT,'lead/LEAD_LOCK'),137,'LEAD_LOCK'),
       (os.path.join(ROOT,'lead/next_re_20261117_r14/STATUS_BOARD.md'),0,'STATUS_BOARD'),
       (os.path.join(ROOT,'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'),2952,'BOARD_ARCHIVE')]
R=[]
def ck(n,ok,d=''): R.append((n,bool(ok),str(d)))
b=open(EXE,'rb').read(); ck('exe_sha',hashlib.sha256(b).hexdigest()==EXE_SHA,hashlib.sha256(b).hexdigest())
pe=struct.unpack_from('<I',b,0x3c)[0]; ck('pe_sig',b[pe:pe+4]==b'PE\0\0')
ib=struct.unpack_from('<I',b,pe+24+28)[0]; nsec=struct.unpack_from('<H',b,pe+6)[0]; osz=struct.unpack_from('<H',b,pe+20)[0]
secs={}
for i in range(nsec):
    o=pe+24+osz+40*i; name=b[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rs,ro=struct.unpack_from('<IIII',b,o+8); secs[name]=(va,vs,ro,rs)
ck('imagebase',ib==0x400000,hex(ib))
tva,tvs,tro,trs=secs['.text']; text=b[tro:tro+trs]
ck('text_sha',hashlib.sha256(text).hexdigest()==TEXT_SHA,hashlib.sha256(text).hexdigest())
def sec_of(va):
    for nm,(sva,vs,ro,rs) in secs.items():
        if ib+sva<=va<ib+sva+rs: return nm
    return '<unmapped>'
def rd(va,sz):
    nm=sec_of(va)
    if nm=='<unmapped>': return None
    sva,vs,ro,rs=secs[nm]; off=ro+va-(ib+sva)
    if off<0 or off+sz>len(b): return None
    return b[off:off+sz]
def raw_e8_targets(target):
    out=[]; st=0
    while True:
        k=text.find(b'\xe8',st)
        if k<0: break
        if k+5<=len(text):
            rel=struct.unpack_from('<i',text,k+1)[0]
            if (ib+tva+k+5+rel)&0xffffffff==target: out.append(ib+tva+k)
        st=k+1
    return out
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,count=None):
    raw=rd(va,n)
    if raw is None: return []
    out=[]
    for ins in md.disasm(raw,va):
        out.append((ins.address,ins.bytes.hex(),ins.mnemonic+' '+ins.op_str))
        if count and len(out)>=count: break
    return out

# ---- Card A numbers ----
w=rd(0x4e7e30,0x40)
ck('A_ctor_push',w[10:15]==bytes.fromhex('68507e4e00'),w[10:15].hex())
ck('A_ctor_call',w[15:20]==bytes.fromhex('e846192e00'),w[15:20].hex())
ck('A_dtor_vptr_write',rd(0x4e7e58,10)==bytes.fromhex('c705243da80084a57e00'),rd(0x4e7e58,10).hex() if rd(0x4e7e58,10) else None)
d=dis(0x4e7e30,0x40)
ck('A_anchor_decodes',len(d)>=7 and d[0][0]==0x4e7e30 and d[2][0]==0x4e7e3a and d[3][0]==0x4e7e3f,d[:7])
c=raw_e8_targets(0x7c978a)
ck('A_call_7c978a_count',len(c)==336,len(c))
ck('A_call_site_in_list',0x4e7e3f in c)
ck('A_call_7c978a_at_all_boundaries',all(any(x[0]==a for x in dis(a,5,1)) for a in c),'all raw E8 hits are at decodable call boundary')
ck('A_neg_wrong_target',len(raw_e8_targets(0x7c978b))==0,len(raw_e8_targets(0x7c978b)))
ck('A_push_4e7e50_count',text.count(bytes.fromhex('68507e4e00'))==1,text.count(bytes.fromhex('68507e4e00')))
ck('A_call_4e7e50_count',len(raw_e8_targets(0x4e7e50))==0,len(raw_e8_targets(0x4e7e50)))
ck('A_ref_4e7e50_text',rd(0x4e7e3a,5)==bytes.fromhex('68507e4e00'))
for sec in ['.rdata','.data']:
    sva,vs,ro,rs=secs[sec]; blob=b[ro:ro+rs]
    ck('A_ref_4e7e50_'+sec,blob.count(bytes.fromhex('507e4e00'))==0,blob.count(bytes.fromhex('507e4e00')))
d2=dis(0x7c978a,0xc0)
ck('A_wrapper_first_call',d2[0][0]==0x7c978a and d2[0][2]=='push dword ptr [esp + 4]',d2[0])
e8=[x for x in d2 if x[2].startswith('call ')][0]
rel=struct.unpack_from('<i',bytes.fromhex(e8[1]),1)[0]
ck('A_first_e8_target_7c970c',(e8[0]+5+rel)&0xffffffff==0x7c970c,(hex(e8[0]),e8[1],hex((e8[0]+5+rel)&0xffffffff)))
d3=dis(0x7c970c,0x80)
body=' | '.join(x[2] for x in d3)
ck('A_registry_globals',any('0xb78bc0' in x[2] for x in d3) and any('0xb78bbc' in x[2] for x in d3),'0xb78bc0/0xb78bbc in 0x7c970c body')
ck('A_registry_write_incr',any('mov dword ptr [ecx], eax' in x[2] for x in d3) and any('0xb78bbc], 4' in x[2] for x in d3),body[:400])
ck('A_wrapper_returns_0_or_neg1',any(x[2]=='sbb eax, eax' for x in d2) and any(x[2]=='dec eax' for x in d2),'normalized return 0/-1')

# ---- Card B numbers ----
ck('B_first_ptr_text',struct.unpack_from('<I',rd(0x7ea584,4))[0]==0x4ef940,hex(struct.unpack_from('<I',rd(0x7ea584,4))[0]))
dws=[struct.unpack_from('<I',b,0x3ea584+4*i)[0] for i in range(64)]
valid_text=sum(1 for v in dws if 0x401000<=v<0x7df38d)
thunk=sum(1 for v in dws if 0x802000<=v<0x804000)
ck('B_64dword_counts',(valid_text,thunk)==(51,9),(valid_text,thunk))
first23=dws[:23]
is_slot=[(0x401000<=v<0x7df38d) or (0x802000<=v<0x804000) for v in first23]
ck('B_first23_all_slots',all(is_slot),[hex(v) for v in first23])
ck('B_slot_terminator',dws[23]==0 and dws[24]==0x404e0000,[hex(x) for x in dws[23:27]])
ck('B_8slot_pattern',[is_slot[i] for i in range(23)]==[True]*23,'23 consecutive slots')
ck('B_no_rtti_markers',not any(k in rd(0x7ea564,0x40).lower() for k in [b'??_c',b'?_rtti',b'type_info',b'??_7',b'.?av']),rd(0x7ea564,0x18))
ck('B_vptr_ctor_write',rd(0x4e7e58,10)==bytes.fromhex('c705243da80084a57e00'))
ck('B_ptr0_writes_same_vtable',rd(0x4ef940,16)[8:12]==bytes.fromhex('84a57e00'),rd(0x4ef940,16).hex())
ck('B_ptr8_writes_sibling_vtable',rd(0x4ef530,16)[8:12]==bytes.fromhex('c4a57e00'),rd(0x4ef530,16).hex())
mis=[struct.unpack_from('<I',rd(0x7ea585+4*i,4))[0] for i in range(23)]
mis_slot=[(0x401000<=v<0x7df38d) or (0x802000<=v<0x804000) for v in mis]
ck('B_neg_misaligned_0x7ea585',sum(mis_slot)<=2,(sum(mis_slot),[hex(v) for v in mis[:6]]))
sva,vs,ro,rs=secs['.data']; data=b[ro:ro+rs]
sva,vs,ro,rs=secs['.rdata']; rdata=b[ro:ro+rs]
ck('B_neg_ref_misaligned_data_rdata',data.count(bytes.fromhex('858a5e00'))==0 and rdata.count(bytes.fromhex('858a5e00'))==0)
ck('B_imm_7ea584_count',text.count(struct.pack('<I',0x7ea584))==3,text.count(struct.pack('<I',0x7ea584)))

# ---- CR + evidence files ----
for path,want,label in PATHS:
    bb=open(path,'rb').read(); ck(label+'_cr',bb.count(b'\r')==want,bb.count(b'\r'))
board=open(PATHS[3][0],'rb').read(); ck('board_lines_le300',board.count(b'\n')+1<=300,board.count(b'\n')+1)
for p in ['_r414/S414-R414-A/EVIDENCE.md','_r414/S414-R414-B/EVIDENCE.md','_r414/_cards/r414_atexit_card.md','_r414/_cards/r414_vtable_card.md']:
    f=os.path.join(ROOT,p)
    ck('file_exists_'+os.path.basename(os.path.dirname(f))+'_'+os.path.basename(f),os.path.exists(f))
    if 'cards' in p:
        ck('no_backtick_'+os.path.basename(f),open(f,'rb').read().count(b'`')==0)

for name,ok,detail in R: print('PASS' if ok else 'FAIL',name,detail)
np=sum(1 for _,ok,_ in R if ok); nf=len(R)-np
print('TOTAL',len(R),'PASS',np,'FAIL',nf)
print('KEY',{'call_7c978a':len(c),'call_7c978b':len(raw_e8_targets(0x7c978b)),'first_e8_target':hex((e8[0]+5+rel)&0xffffffff),'vtable_64dword_text':valid_text,'vtable_64dword_thunk':thunk})
sys.exit(0 if nf==0 else 1)
