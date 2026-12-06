#!/usr/bin/env python3
"""R416 主会话独立复算：任务2370/2371 关键数字 + PE 基线 + 正反控，一条命令跑完。
不采信子代理结论，直接从 gamemd.exe 字节重算。全节只做字节 find，仅命中点开 detail。"""
import hashlib, struct, os, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
EXE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TEXT_SHA='c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738'
R=[]
def ck(n,ok,d=''): R.append((n,bool(ok),str(d)))
b=open(EXE,'rb').read()
ck('exe_sha',hashlib.sha256(b).hexdigest()==EXE_SHA,hashlib.sha256(b).hexdigest()[:16])
pe=struct.unpack_from('<I',b,0x3c)[0]
ck('pe_sig',b[pe:pe+4]==b'PE\0\0')
ib=struct.unpack_from('<I',b,pe+24+28)[0]; ck('imagebase',ib==0x400000,hex(ib))
nsec=struct.unpack_from('<H',b,pe+6)[0]; osz=struct.unpack_from('<H',b,pe+20)[0]
secs={}
for i in range(nsec):
    o=pe+24+osz+40*i; name=b[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rs,ro=struct.unpack_from('<IIII',b,o+8); secs[name]=(va,vs,ro,rs)
tva,tvs,tro,trs=secs['.text']; text=b[tro:tro+trs]
ck('text_sha',hashlib.sha256(text).hexdigest()==TEXT_SHA,hashlib.sha256(text).hexdigest()[:16])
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
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
def dis(va,n,count=None):
    raw=rd(va,n)
    if raw is None: return []
    out=[]
    for ins in md.disasm(raw,va):
        out.append((ins.address,ins.bytes.hex(),ins.mnemonic+' '+ins.op_str))
        if count and len(out)>=count: break
    return out
def e8_callers(target):
    out=[]; st=0
    while True:
        k=text.find(b'\xe8',st)
        if k<0: break
        if k+5<=len(text):
            rel=struct.unpack_from('<i',text,k+1)[0]
            if (ib+tva+k+5+rel)&0xffffffff==target: out.append(ib+tva+k)
        st=k+1
    return out
def is_fn(v):
    return (0x401000<=v<0x7df38d) or (0x802000<=v<0x803000)
def slots(va,n=64):
    raw=rd(va,n*4)
    if raw is None: return []
    return [struct.unpack_from('<I',raw,4*i)[0] for i in range(n)]
def run_len(arr):
    n=0
    for v in arr:
        if is_fn(v): n+=1
        else: break
    return n

# ===== Card A: atexit 消费者入口/调用者 =====
ck('A_reg_callers_1',len(e8_callers(0x7c970c))==1,e8_callers(0x7c970c))
ck('A_reg_caller_addr',e8_callers(0x7c970c)==[0x7c978e],e8_callers(0x7c970c))
ck('A_wrap_callers_336',len(e8_callers(0x7c978a))==336,len(e8_callers(0x7c978a)))
ck('A_loopbody_callers_0',len(e8_callers(0x7cbe56))==0,len(e8_callers(0x7cbe56)))
exp=[0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13]
ck('A_entry_callers_4',e8_callers(0x7cbe1c)==exp,e8_callers(0x7cbe1c))
ck('A_intersection_empty',not(set(e8_callers(0x7c970c))&set(exp)),set(e8_callers(0x7c970c))&set(exp))
ck('A_cand_7cbe43_callers_0',len(e8_callers(0x7cbe43))==0,len(e8_callers(0x7cbe43)))
ck('A_wrong_7cbe57_0',len(e8_callers(0x7cbe57))==0,len(e8_callers(0x7cbe57)))
ck('A_wrong_7c970d_0',len(e8_callers(0x7c970d))==0,len(e8_callers(0x7c970d)))
ck('A_wrong_7c978b_0',len(e8_callers(0x7c978b))==0,len(e8_callers(0x7c978b)))
ck('A_ret_at_7cbe1b',rd(0x7cbe1b,1)==b'\xc3',rd(0x7cbe1b,1).hex() if rd(0x7cbe1b,1) else None)
ck('A_push_edi_at_7cbe1c',rd(0x7cbe1c,1)==b'\x57',rd(0x7cbe1c,1).hex() if rd(0x7cbe1c,1) else None)
d=dis(0x7cbe56,0x30); dm={a:tx for a,hx,tx in d}
ck('A_loop_base_read',dm.get(0x7cbe56)=='mov eax, dword ptr [0xb78bc0]',dm.get(0x7cbe56))
ck('A_loop_end_read',dm.get(0x7cbe5f)=='mov ecx, dword ptr [0xb78bbc]',dm.get(0x7cbe5f))
ck('A_loop_lea', '[ecx - 4]' in dm.get(0x7cbe66,''),dm.get(0x7cbe66))
ck('A_loop_call_eax',dm.get(0x7cbe73)=='call eax',dm.get(0x7cbe73))
ck('A_loop_sub',dm.get(0x7cbe75)=='sub esi, 4',dm.get(0x7cbe75))
ck('A_loop_cmp_base',dm.get(0x7cbe78)=='cmp esi, dword ptr [0xb78bc0]',dm.get(0x7cbe78))
ck('A_loop_jae_back',dm.get(0x7cbe7e,'').startswith('jae 0x7cbe6d'),dm.get(0x7cbe7e))
# 0x7c970c 体内无 call/jmp 到 0x7cbe1c / 0x7cbe56，ret@0x7c9789
dreg=dis(0x7c970c,0x7e)
tgt=[tx for a,hx,tx in dreg if ('0x7cbe1c' in tx or '0x7cbe56' in tx) and (tx.startswith('call') or tx.startswith('jmp'))]
ck('A_reg_no_branch_to_loop',len(tgt)==0,tgt)
ck('A_reg_ret_7c9789',rd(0x7c9789,1)==b'\xc3',rd(0x7c9789,1).hex() if rd(0x7c9789,1) else None)
ck('A_reg_has_call_d107d',any('call 0x7d107d' in tx for a,hx,tx in dreg))
ck('A_reg_has_call_d0f45',any('call 0x7d0f45' in tx for a,hx,tx in dreg))
# 调用者字节形态
for ca in exp:
    seg=rd(ca-5,6)
    ck('A_caller_%x_bytes'%ca,seg is not None and seg[5]==0xe8,[seg.hex() if seg else None])

# ===== Card B: 第二张独立虚表 =====
s84=slots(0x7ea584); s5c4=slots(0x7ea5c4)
ck('B_base_23',run_len(s84)==23,run_len(s84))
ck('B_sib_7',run_len(s5c4)==7,run_len(s5c4))
ck('B_overlap',s5c4[:7]==s84[16:23])
ck('B_sib_eq_base_plus40',0x7ea5c4==0x7ea584+0x40)
ck('B_term_zero',s5c4[7]==0,hex(s5c4[7]))
ck('B_misalign_585',run_len(slots(0x7ea585))<=2,run_len(slots(0x7ea585)))
ck('B_misalign_5c5',run_len(slots(0x7ea5c5))<=2,run_len(slots(0x7ea5c5)))
# 0x7e16b0 实例
sv=slots(0x7e16b0,32)
ck('B_7e16b0_17slots',run_len(sv)==17,run_len(sv))
ck('B_7e16b0_term0',sv[17]==0,hex(sv[17]))
ck('B_7e16b0_misalign_m1',run_len(slots(0x7e16ac))<=2,run_len(slots(0x7e16ac)))
ck('B_7e16b0_misalign_p1_byte',run_len(slots(0x7e16b0+1))<=2,run_len(slots(0x7e16b0+1)))
exp16=[0x4019a0,0x401940,0x473fc0,0x65d150,0x65d190,0x473c50,0x473cd0,0x473d10,0x401980,0x473b10,0x473ba0,0x473c00,0x473ae0,0x473ce0,0x473e50,0x473f00]
ck('B_7e16b0_first16',sv[:16]==exp16,sv[:16])
base_slots=set(s84[:23])
ck('B_7e16b0_zero_overlap',not(set(sv[:17])&base_slots),set(sv[:17])&base_slots)
# 写回点：c706b0167e00 在 .text 出现次数（字节级）
pat=bytes.fromhex('c706b0167e00')
pos=[]; st=0
while True:
    k=text.find(pat,st)
    if k<0: break
    pos.append(ib+tva+k); st=k+1
ck('B_7e16b0_wb_count_6',len(pos)==6,pos)
# 0x7e1668 也是 17 槽完整表
sv2=slots(0x7e1668,32)
ck('B_7e1668_17slots',run_len(sv2)==17,run_len(sv2))
ck('B_7e1668_17slots',run_len(sv2)==17,run_len(sv2))
ck('B_7e1668_diff_from_7e16b0',sv2[:17]!=sv[:17])
# 首槽 0x4019a0 构造子：mov esi,ecx + 两次 c706 写回
d0=dis(0x4019a0,0x30)
s0=' | '.join(tx for a,hx,tx in d0)
ck('B_4019a0_wb_7e16b0',any(hx=='c706b0167e00' for a,hx,tx in d0),s0[:200])
ck('B_4019a0_wb_7e1668',any(hx=='c70668167e00' for a,hx,tx in d0),[ (hex(a),hx) for a,hx,tx in d0 if hx.startswith('c706')])
ck('B_4019a0_mov_esi_ecx',any('mov esi, ecx' in tx for a,hx,tx in d0))
# 候选写回总扫描：c705/c706 imm 落在 .rdata 且 >=8 连续槽
rlo,rvs,rro,rrs=secs['.rdata']; rva_lo=ib+rlo; rva_hi=rva_lo+rvs
def boundary_ok(k,mlen):
    # 从 k 回溯 1..15 字节，若有指令起点恰好解码到 k
    for back in range(0,16):
        st=k-back
        raw=text[st:k+mlen]
        for ins in mdl.disasm(raw,ib+tva+st):
            if ins.address==ib+tva+k and ins.size==mlen: return True
    return False
cand={}; wbtot=0; kindc={'c705':0,'c706':0}; rawhit=0; confirmed=0
for op,il,ml in ((b'\xc7\x05',6,10),(b'\xc7\x06',2,6)):
    kind='c705' if il==6 else 'c706'; st=0
    while True:
        k=text.find(op,st)
        if k<0: break
        rawhit+=1
        if k+il+4<=len(text):
            imm=struct.unpack_from('<I',text,k+il)[0]
            if rva_lo<=imm<rva_hi and boundary_ok(k,ml):
                confirmed+=1
                arr=slots(imm,64); n=run_len(arr)
                if n>=8:
                    cand.setdefault(imm,[]).append(ib+tva+k)
                    kindc[kind]+=1; wbtot+=1
        st=k+1
ck('B_rawhit_4001',rawhit==4001,rawhit)
ck('B_boundary_confirmed_2192',confirmed==2192,(confirmed,rawhit))
ck('B_cand_addr_216',len(cand)==216,len(cand))
ck('B_wb_total_768',wbtot==768,wbtot)
ck('B_kind_c705_37',kindc['c705']==37,kindc)
ck('B_kind_c706_731',kindc['c706']==731,kindc)
# 独立候选：排除 0x7ea584 表内漂移(0x7ea584..0x7ea5df)
# 先复算子代理 strict 口径（term==0 且错锚 ±1 字节清零），供 clean_strict 复用
strict2=[]; info2={}
for a in cand:
    arr=slots(a,96); n=run_len(arr); term=arr[n] if n<len(arr) else None
    info2[a]=(n,term)
    if n>=8 and run_len(slots(a-1,96))==0 and run_len(slots(a+1,96))==0 and term==0: strict2.append(a)
clean=[a for a in cand if not (0x7ea584<=a<0x7ea5e0)]
ck('B_clean_excl_drift_214',len(clean)==214,len(clean))
# 子代理 92/86 的口径：再叠加 term==0 与错锚 ±1 字节清零
strict_set=set(strict2)
clean_strict=[a for a in clean if a in strict_set]
ck('B_clean_strict_ge92',len(clean_strict)>=92,len(clean_strict))
zero_ov=[a for a in clean_strict if not (set(slots(a,32)[:23]) & base_slots)]
ck('B_zero_overlap_ge86',len(zero_ov)>=86,len(zero_ov))
ck('B_7e16b0_in_clean',0x7e16b0 in clean)
ck('B_7e16b0_in_zero_ov',0x7e16b0 in zero_ov)
# 全候选错锚/终止严格复算（子代理 94 口径）
strict=[]; info={}
for a in cand:
    arr=slots(a,96); n=run_len(arr); term=arr[n] if n<len(arr) else None
    info[a]=(n,term)
    if n>=8 and run_len(slots(a-1,96))==0 and run_len(slots(a+1,96))==0 and term==0: strict.append(a)
ck('B_strict_recomputed_98',len(strict)==98,len(strict))
ck('B_strict_contains_7e16b0',0x7e16b0 in strict)
# 子代理自设 STRICT(rdataref>=1) 口径矛盾如实记录：本脚本不采信其裁定，仅核对候选事实
ck('B_7e1668_in_cand',0x7e1668 in cand)

np=sum(1 for n,ok,d in R if ok); nf=len(R)-np
for name,ok,detail in R: print('PASS' if ok else 'FAIL',name,detail)
print('TOTAL',len(R),'PASS',np,'FAIL',nf)
sys.exit(1 if nf else 0)
