#!/usr/bin/env python3
"""R415 主会话独立复算：任务2367/2368 全部关键数字 + PE 基线 + 正/反控，一条命令跑完。
不采信子代理结论，直接从 gamemd.exe 字节重算。"""
import hashlib, struct, os, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
EXE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TEXT_SHA='c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738'
R=[]
def ck(n,ok,d=''): R.append((n,bool(ok),str(d)))
b=open(EXE,'rb').read()
ck('exe_sha',hashlib.sha256(b).hexdigest()==EXE_SHA,hashlib.sha256(b).hexdigest())
pe=struct.unpack_from('<I',b,0x3c)[0]
ck('pe_sig',b[pe:pe+4]==b'PE\0\0')
ib=struct.unpack_from('<I',b,pe+24+28)[0]; ck('imagebase',ib==0x400000,hex(ib))
nsec=struct.unpack_from('<H',b,pe+6)[0]; osz=struct.unpack_from('<H',b,pe+20)[0]
secs={}
for i in range(nsec):
    o=pe+24+osz+40*i; name=b[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rs,ro=struct.unpack_from('<IIII',b,o+8); secs[name]=(va,vs,ro,rs)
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
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,count=None):
    raw=rd(va,n)
    if raw is None: return []
    out=[]
    for ins in md.disasm(raw,va):
        out.append((ins.address,ins.bytes.hex(),ins.mnemonic+' '+ins.op_str))
        if count and len(out)>=count: break
    return out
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
def raw_le32_count(val,sections):
    pat=struct.pack('<I',val); out={}
    for sec in sections:
        sva,vs,ro,rs=secs[sec]; blob=b[ro:ro+rs]; hits=[]; st=0
        while True:
            k=blob.find(pat,st)
            if k<0: break
            hits.append(ib+sva+k); st=k+1
        out[sec]=hits
    return out

# ===== Card A: 0x7ea584 vs 0x7ea5c4 =====
w=rd(0x4e7e50,0x40)
ck('A_vptr_write_7ea584',w[8:18]==bytes.fromhex('c705243da80084a57e00'),w[8:18].hex() if w else None)
# window: 0x4e7e50 +8 = 0x4e7e58 ; bytes 10
win=dis(0x4e7e50,0x40)
wba={a:tx for a,hx,tx in win}
ck('A_window_single_vptr_write',sum(1 for a,hx,tx in win if '0x7ea584' in tx or '0x7ea5c4' in tx)==1,[x for x in win if '0x7ea584' in x[2] or '0x7ea5c4' in x[2]])
def is_fnslot(v):
    return (0x401000<=v<0x7df38d) or (0x802000<=v<0x803000)
def slots(va,n=64):
    raw=rd(va,n*4)
    if raw is None: return []
    return [struct.unpack_from('<I',raw,4*i)[0] for i in range(n)]
s84=slots(0x7ea584); s5c4=slots(0x7ea5c4)
def run_len(arr):
    n=0
    for v in arr:
        if is_fnslot(v): n+=1
        else: break
    return n
r84=run_len(s84); r5c4=run_len(s5c4)
ck('A_slots_7ea584_23',r84==23,r84)
ck('A_slots_7ea5c4_7',r5c4==7,r5c4)
ck('A_7ea5c4_eq_7ea584_plus40',0x7ea5c4==0x7ea584+0x40)
ck('A_overlap_7_slots',s5c4[:7]==s84[16:23],(s5c4[:7],s84[16:23]))
ck('A_terminator_7ea5e0_zero',s5c4[7]==0,hex(s5c4[7]))
ck('A_misalign_7ea5c5_slots_le2',run_len(slots(0x7ea5c5))<=2,run_len(slots(0x7ea5c5)))
ck('A_misalign_7ea585_slots_le2',run_len(slots(0x7ea585))<=2,run_len(slots(0x7ea585)))
for va in (0x7ea584,0x7ea5c4):
    raw=rd(va-0x20,0x40) or b''
    for pat in (b'??_7',b'type_info',b'??_C',b'.?AV'):
        ck('A_no_rtti_%x_%s'%(va,pat.decode()),pat not in raw)
refs5c4=raw_le32_count(0x7ea5c4,['.data','.rdata'])
refs584=raw_le32_count(0x7ea584,['.data','.rdata'])
ck('A_data_rdata_refs_7ea5c4_0',sum(len(v) for v in refs5c4.values())==0,refs5c4)
ck('A_data_rdata_refs_7ea584_0',sum(len(v) for v in refs584.values())==0,refs584)
ck('A_refs_7ea5c5_0',all(len(v)==0 for v in raw_le32_count(0x7ea5c5,['.data','.rdata']).values()))
imm5c4=text.count(struct.pack('<I',0x7ea5c4)); imm584=text.count(struct.pack('<I',0x7ea584))
ck('A_text_imm_7ea5c4_7',imm5c4==7,imm5c4)
ck('A_text_imm_7ea584_ge1',imm584>=1,imm584)
# first slots disassembly
d940=dis(0x4ef940,0x20,4); d4e0=dis(0x4ef4e0,0x20,4)
ck('A_slot0_4ef940_selfwrite',any('0x7ea584' in x[2] for x in d940),[x[2] for x in d940])
ck('A_slot0_4ef4e0_selfwrite',any('0x7ea5c4' in x[2] for x in d4e0),[x[2] for x in d4e0])

# ===== Card B: atexit array consumer =====
ck('B_base_LE32_10',text.count(struct.pack('<I',0xb78bc0))==10,text.count(struct.pack('<I',0xb78bc0)))
ck('B_end_LE32_6',text.count(struct.pack('<I',0xb78bbc))==6,text.count(struct.pack('<I',0xb78bbc)))
ck('B_base_wrong_anchor_0',text.count(struct.pack('<I',0xb78bc1))==0,text.count(struct.pack('<I',0xb78bc1)))
ck('B_end_wrong_anchor_0',text.count(struct.pack('<I',0xb78bbd))==0,text.count(struct.pack('<I',0xb78bbd)))
d97=dis(0x7c970c,0x100)
s97=' | '.join(x[2] for x in d97)
for tok in ('[0xb78bc0]','[0xb78bbc]','call 0x7d107d','call 0x7d0f45','call 0x7cbec1'):
    ck('B_regfunc_has_'+tok.replace(' ','_'),tok in s97)
thunk=dis(0x7c978a,0x10,4)
ck('B_thunk_first_two',len(thunk)>=2 and thunk[0][2]=='push dword ptr [esp + 4]' and thunk[1][2]=='call 0x7c970c',[x[2] for x in thunk[:2]])
# consumer loop bytes + decode
loop=dis(0x7cbe56,0x30)
loopmap={a:(hx,tx) for a,hx,tx in loop}
ck('B_loop_base_read',0x7cbe56 in loopmap and 'mov eax, dword ptr [0xb78bc0]'==loopmap[0x7cbe56][1],loopmap.get(0x7cbe56))
ck('B_loop_end_read',0x7cbe5f in loopmap and 'mov ecx, dword ptr [0xb78bbc]'==loopmap[0x7cbe5f][1],loopmap.get(0x7cbe5f))
ck('B_loop_lea_end_minus4',0x7cbe66 in loopmap and '[ecx - 4]' in loopmap[0x7cbe66][1],loopmap.get(0x7cbe66))
ck('B_loop_call_eax',0x7cbe73 in loopmap and loopmap[0x7cbe73][1]=='call eax',loopmap.get(0x7cbe73))
ck('B_loop_sub_esi4',0x7cbe75 in loopmap and loopmap[0x7cbe75][1]=='sub esi, 4',loopmap.get(0x7cbe75))
ck('B_loop_cmp_base',0x7cbe78 in loopmap and 'cmp esi, dword ptr [0xb78bc0]'==loopmap[0x7cbe78][1],loopmap.get(0x7cbe78))
ck('B_loop_back_jae',0x7cbe7e in loopmap and loopmap[0x7cbe7e][1].startswith('jae 0x7cbe6d'),loopmap.get(0x7cbe7e))
# dtor reachability
ck('B_dtor_direct_e8_0',len(raw_e8_targets(0x4e7e50))==0,len(raw_e8_targets(0x4e7e50)))
le50=raw_le32_count(0x4e7e50,['.text','.rdata','.data'])
ck('B_dtor_le32_text_1',le50['.text']==[0x4e7e3b],le50)
ck('B_dtor_le32_rdata_data_0',len(le50['.rdata'])==0 and len(le50['.data'])==0,le50)
a=rd(0x4e7e3a,10); ck('B_push_4e7e50_call_7c978a',a==bytes.fromhex('68507e4e00e846192e00'),a.hex() if a else None)
ck('B_wrong_7c970d_e8_0',len(raw_e8_targets(0x7c970d))==0,len(raw_e8_targets(0x7c970d)))

np=sum(1 for n,ok,d in R if ok); nf=len(R)-np
for name,ok,detail in R: print('PASS' if ok else 'FAIL',name,detail)
print('TOTAL',len(R),'PASS',np,'FAIL',nf)
sys.exit(1 if nf else 0)
