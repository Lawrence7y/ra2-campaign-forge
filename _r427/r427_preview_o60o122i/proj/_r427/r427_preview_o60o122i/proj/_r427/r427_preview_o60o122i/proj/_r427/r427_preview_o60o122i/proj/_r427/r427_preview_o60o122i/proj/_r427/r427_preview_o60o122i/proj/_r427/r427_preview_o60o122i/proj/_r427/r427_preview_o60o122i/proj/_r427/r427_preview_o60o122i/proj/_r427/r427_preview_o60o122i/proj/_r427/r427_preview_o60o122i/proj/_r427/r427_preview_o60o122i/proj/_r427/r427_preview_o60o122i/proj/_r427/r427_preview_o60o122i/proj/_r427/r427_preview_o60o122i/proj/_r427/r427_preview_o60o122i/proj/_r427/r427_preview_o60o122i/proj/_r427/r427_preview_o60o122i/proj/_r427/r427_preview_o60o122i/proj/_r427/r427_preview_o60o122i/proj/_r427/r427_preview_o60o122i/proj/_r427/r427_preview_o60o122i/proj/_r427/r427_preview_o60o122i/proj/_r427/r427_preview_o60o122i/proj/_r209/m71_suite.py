# -*- coding: utf-8 -*-
"""R209-s11 判据套件之三：0x67b8xx 三宿主所在的 .data 等步长指针串 + 调用点计数
   + 三宿主不属任何 vtable + 三装载器各自的赋值算子/槽1 分工。含正反控。"""
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def ext(va,limit=0x800):
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        cur=a
        while cur<va+limit:
            if cur in seen: break
            seen.add(cur)
            o=P.r2o(cur)
            if o is None: break
            g=list(md.disasm(RAW[o:o+15],cur,count=1))
            if not g: break
            i=g[0];ins.append(i);cur=i.address+i.size
            if i.mnemonic in('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins
# ===== V1 .data 指针串 =====
LO,HI=0x86e0d8,0x874cdc
ent=[P.dw(a) for a in range(LO,HI+1,4)]
ck('V1.n_6914',len(ent)==6914,'got=%d'%len(ent))
d=[b-a for a,b in zip(ent,ent[1:])]
ck('V1.strictly_monotonic',all(x>0 for x in d),'')
ck('V1.delta_range',min(d)==515 and max(d)==683,'min=%d max=%d'%(min(d),max(d)))
ck('V1.all_text',all(P.where(v)=='.text' for v in ent),'')
ck('V1.first_last',ent[0]==0x4012a9 and ent[-1]==0x7e0e1b,'0x%06x 0x%06x'%(ent[0],ent[-1]))
ck('V1.neg_before_not_text',P.where(P.dw(LO-4))!='.text','0x%08x'%P.dw(LO-4))
ck('V1.neg_after_not_text',P.where(P.dw(HI+4))!='.text','0x%08x'%P.dw(HI+4))
# ===== V2 三宿主在串内的位次 =====
POS={h:(ent.index(h) if h in ent else None) for h in (0x67bb10,0x67b8f0,0x67b720)}
ck('V2.only_67b720_in_array',POS[0x67b720]==4200 and POS[0x67b8f0] is None and POS[0x67bb10] is None,str(POS))
ck('V2.neg_not_three_in_array',sum(1 for v in POS.values() if v is not None)!=3,'')
ck('V2.host_slot_addr',LO+4*4200==0x872278,'0x%06x'%(LO+4*4200))
# ===== V3 调用点计数（e8 rel32 精确匹配）=====
buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
def calls(h):
    out=[];i=0
    while True:
        i=buf.find(b'\xe8',i)
        if i<0: break
        rel=struct.unpack_from('<i',buf,i+1)[0]
        if (TLO+i+5+rel)&0xffffffff==h: out.append(TLO+i)
        i+=1
    return out
C={h:calls(h) for h in (0x67bb10,0x67b8f0,0x67b720)}
ck('V3.call_counts',[len(C[h]) for h in (0x67bb10,0x67b8f0,0x67b720)]==[6,1,1],
   str({hex(k):len(v) for k,v in C.items()}))
ck('V3.neg_not_uniform',len(set(len(v) for v in C.values()))!=1,'')
ck('V3.callers_in_66f_670',all(0x66f000<=a<0x671000 for v in C.values() for a in v),'')
# ===== V4 三宿主非 vtable =====
ck('V4.imm32_zero',all(len([1 for o in range(P.r2o(TLO),P.r2o(THI-1)) if RAW[o:o+4]==struct.pack('<I',h)])==0
                      for h in (0x67bb10,0x67b8f0,0x67b720)),'')
# ===== V5 三装载器各自的分工 =====
hb={h:ext(h) for h in (0x67bb10,0x67b8f0,0x67b720)}
ASG={0x67bb10:'0x512bd0',0x67b8f0:'0x513370',0x67b720:'0x512fa0'}
SL1={0x67bb10:'0x7eac34',0x67b8f0:'0x7eac74',0x67b720:'0x7eac54'}
CTOR={0x67bb10:'0x5138f0',0x67b8f0:'0x513990',0x67b720:'0x513940'}
for h in hb:
    ck('V5.assign_%x'%h,any(i.op_str==ASG[h] for i in hb[h]),ASG[h])
    ck('V5.slot1_%x'%h,any('[%s]'%SL1[h] in i.op_str for i in hb[h]),SL1[h])
    ck('V5.ctor_%x'%h,any(i.op_str==CTOR[h] for i in hb[h]),CTOR[h])
ck('V5.neg_three_distinct',len(set(ASG.values()))==3 and len(set(SL1.values()))==3 and len(set(CTOR.values()))==3,'')
# 槽1 三个地址同属 0x7eac28 表（0x7eac28+8/4c/2c）
ck('V5.slot1_are_vc_entries',all((int(a,16)-0x7eac28)%4==0 for a in SL1.values()),
   str({hex(k):hex(int(v,16)-0x7eac28) for k,v in SL1.items()}))
# ===== V6 三个 slot1 表项指向的函数 =====
F1={0x7eac34:P.dw(0x7eac34),0x7eac54:P.dw(0x7eac54),0x7eac74:P.dw(0x7eac74)}
ck('V6.slot1_targets',all(P.where(v)=='.text' for v in F1.values()),str({hex(k):hex(v) for k,v in F1.items()}))
ck('V6.neg_not_same_fn',len(set(F1.values()))==3,str({hex(k):hex(v) for k,v in F1.items()}))
print('\n'.join(LOG))
print('=== PASS %d  FAIL %d ==='%(PASS,FAIL))
sys.exit(0 if FAIL==0 else 1)
