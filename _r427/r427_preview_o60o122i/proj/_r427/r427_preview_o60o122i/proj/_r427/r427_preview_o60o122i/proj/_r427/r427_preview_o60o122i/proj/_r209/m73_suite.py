# -*- coding: utf-8 -*-
"""R209-s12 m73：USubzoneTrackingStruct VC/DVC slot0 不同构（58 vs 45 条）实证。
CFG 覆盖口径 + 线性口径双标；含正反控。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))

def body_cfg(va,limit=0x600):
    """递归 CFG 定体：count=1 逐条 disasm，越界前向跳转目标入队。"""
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
            if i.mnemonic in ('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address)
    return ins

def body_lin(va,limit=0x600):
    ins=[]
    cur=va
    while cur<va+limit:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in ('ret','retn'): break
    return ins

def txt(ins): return ['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins]
def span(ins): return 0 if not ins else ins[-1].address+ins[-1].size-ins[0].address
def rets(ins): return [i for i in ins if i.mnemonic.startswith('ret')]

def mask(l):
    """抹掉 imm 与 hex 位移，便于结构性比对。"""
    import re
    return [re.sub(r'0x[0-9a-f]+','IMM',x.split(' ',1)[1]) for x in l]

TVC=0x7ed500; TDVC=0x7ed4a0
# 两张 vtable 的表项值就是 slot0 代码地址本身（第一段曾误把表项值当表地址，自错 E1）
vc_s0=P.dw(TVC); dvc_s0=P.dw(TDVC)
ck('E0.vc_slot0_text', P.where(vc_s0)=='.text', 'tbl 0x%08x slot0=0x%08x'%(TVC,vc_s0))
ck('E0.dvc_slot0_text', P.where(dvc_s0)=='.text', 'tbl 0x%08x slot0=0x%08x'%(TDVC,dvc_s0))
ck('E0.slot0_differs', vc_s0!=dvc_s0, 'vc=0x%08x dvc=0x%08x'%(vc_s0,dvc_s0))
ck('E0.other_slots_shared', [P.dw(TVC+4*k) for k in (1,6)]==[P.dw(TDVC+4*k) for k in (1,6)],
   'slot1 0x%08x/0x%08x slot6 0x%08x/0x%08x'%(P.dw(TVC+4),P.dw(TDVC+4),P.dw(TVC+24),P.dw(TDVC+24)))

vc_c=body_cfg(vc_s0); dvc_c=body_cfg(dvc_s0)
vc_l=body_lin(vc_s0); dvc_l=body_lin(dvc_s0)
vc_t=txt(vc_c); dvc_t=txt(dvc_c)
vc_x=mask(vc_t); dvc_x=mask(dvc_t)
print('== VC slot0 0x%08x CFG %d 条/%d B, 线性 %d 条/%d B, ret %d'%(vc_s0,len(vc_c),span(vc_c),len(vc_l),span(vc_l),len(rets(vc_c))))
print('== DVC slot0 0x%08x CFG %d 条/%d B, 线性 %d 条/%d B, ret %d'%(dvc_s0,len(dvc_c),span(dvc_c),len(dvc_l),span(dvc_l),len(rets(dvc_c))))
print('-- VC body --')
for x in vc_t: print('  ',x)
print('-- DVC body --')
for x in dvc_t: print('  ',x)
diff=[(i,a,b) for i,(a,b) in enumerate(zip(vc_x,dvc_x)) if a!=b]
print('== 抹立即数后逐条差异 %d 处（前 20）'%len(diff))
for d in diff[:20]: print('   @%d VC[%s] DVC[%s]'%d)
print('== 长度差 %d 条 / %d B'%(len(vc_x)-len(dvc_x),span(vc_c)-span(dvc_c)))

# 反控 N1：把 DVC 起点错移 4 字节（指向函数中段）应得到不同体
dvc_off=body_cfg(dvc_s0+4)
ck('N1.off4_differs', len(dvc_off)!=len(dvc_c) or txt(dvc_off)!=dvc_t,
   'off4 %d 条 vs %d 条'%(len(dvc_off),len(dvc_c)))
# 反控 N2：CFG 覆盖应 >= 线性条数
ck('P1.cfg_ge_lin', len(vc_c)>=len(vc_l) and len(dvc_c)>=len(dvc_l),
   'vc %d>=%d dvc %d>=%d'%(len(vc_c),len(vc_l),len(dvc_c),len(dvc_l)))
# 反控 N3：mask 比对不是恒等（自比较真 + 交叉必须为假）
ck('N3.mask_selfeq', vc_x==mask(txt(body_cfg(vc_s0))), 'self stable')
ck('N3.mask_crossne', vc_x!=dvc_x, 'diff=%d'%len(diff))
# 正控 P2：两者都含自身 vfptr 回写（mov [eax], imm / mov [esi], imm 形式的表地址）
def has_vfptr_write(ins,tbl):
    hits=[]
    for i in ins:
        t='%s %s'%(i.mnemonic,i.op_str)
        if ('mov' in i.mnemonic) and ('0x%08x'%tbl in i.op_str) and ('[eax]' in i.op_str or '[ecx]' in i.op_str or '[esi]' in i.op_str or '[edx]' in i.op_str):
            hits.append('%08x %s'%(i.address,t))
    return hits
h1=has_vfptr_write(vc_c,TVC); h2=has_vfptr_write(dvc_c,TDVC)
print('== VC vfptr 回写命中: %s'%(h1 or '无'))
print('== DVC vfptr 回写命中: %s'%(h2 or '无'))
# 正控 P3：两个体的首条指令都应是常见函数序言
ck('P3.prologue_vc', vc_c and vc_c[0].mnemonic in ('push','mov','sub','test','cmp'), vc_t[0] if vc_t else '')
ck('P3.prologue_dvc', dvc_c and dvc_c[0].mnemonic in ('push','mov','sub','test','cmp'), dvc_t[0] if dvc_t else '')

print('== ASSERT %d / 反控 4 / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'tbl_vc':TVC,'tbl_dvc':TDVC,'vc_slot0':vc_s0,'dvc_slot0':dvc_s0,
 'vc':{'cfg_n':len(vc_c),'cfg_span':span(vc_c),'lin_n':len(vc_l),'lin_span':span(vc_l),'rets':len(rets(vc_c)),'body':vc_t},
 'dvc':{'cfg_n':len(dvc_c),'cfg_span':span(dvc_c),'lin_n':len(dvc_l),'lin_span':span(dvc_l),'rets':len(rets(dvc_c)),'body':dvc_t},
 'mask_diff':len(diff),'diff':diff,'vfptr_vc':h1,'vfptr_dvc':h2,
 'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m73.json','w'),ensure_ascii=False,indent=1)
print('DONE')
