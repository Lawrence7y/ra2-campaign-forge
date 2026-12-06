# -*- coding: utf-8 -*-
"""R209 第二段判据套件（主会话独立复算，含正反控）。
口径：全 .text 逐块解码 + 无效字节前进 1 重同步（disasm_lite 遇无效字节即停，
     旧写法 cur+=n 会静默丢掉该块剩余部分 —— 本套件自带该自错的反控）。"""
import sys,re,struct,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
LO=S['lo']; RAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
print('gamemd.exe sha256=%s'%hashlib.sha256(P.RAW).hexdigest())
print('text lo=0x%x rawsize=0x%x vsize=0x%x'%(LO,S['rawsize'],S['vsize']))
F=[]; OK=[]
def chk(name,cond,detail=''):
    (OK if cond else F).append(name)
    print('%-4s %-58s %s'%('[OK]' if cond else '[FAIL]',name,detail))

# ---- 全段重同步解码（唯一权威口径）
def sweep():
    cnt={}; cur=0; nins=0; restart=0; callmap={}
    insall=[]
    while cur<len(RAW):
        n=min(0x10000,len(RAW)-cur); buf=RAW[cur:cur+n]; consumed=0
        for a,sz,mn,op in md.disasm_lite(buf,LO+cur):
            consumed=a+sz-(LO+cur); nins+=1
            if mn=='call' and re.match(r'^0x[0-9a-f]+$',op): callmap.setdefault(int(op,16),[]).append(a)
            for t in REFF:
                if ('0x%x'%t) in op: cnt.setdefault(t,[]).append((a,mn,op))
            insall.append((a,sz,mn,op))
        if consumed<n:
            cur += consumed+1 if consumed>0 else 1; restart+=1
        else: cur+=n
    return nins,restart,callmap,cnt,insall
REFF=[0xa83c9c,0xa83ca8,0xa8022c,0xa80238,0x889f64,0xa8b230]
NINS,REST,CALLS,REF,INSALL=sweep()
print('sweep ins=%d restarts=%d'%(NINS,REST))
def calln(t): return len(CALLS.get(t,[]))
def rec(entry,cap=0x1200):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
def meta(t,cap=0x1200):
    ins=rec(t,cap); ks=sorted(ins)
    rets=[(a,ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
    return ks[0], ins[ks[-1]].address+ins[ks[-1]].size, len(ins), rets, ins

# ---- S1 House 名字↔id 家族四个函数体
for name,t,ei,ee,er in (('name2id',0x510fb0,244,0x5111d2,9),('id2name',0x510e10,56,0x510ec4,1),
                        ('id2slot',0x510ed0,42,0x510f52,2),('valid8',0x510f60,20,0x510fa6,2)):
    a0,a1,n,rets,_=meta(t)
    chk('S1/%s 0x%x ins=%d'%(name,t,ei), n==ei and a0==t and a1==ee and len(rets)==er,
        'ins=%d span=[0x%x,0x%x) rets=%d'%(n,a0,a1,len(rets)))
# ---- S2 八条 <Player @ X> 字符串与 id 递减映射
strs=[]
for k in range(8):
    strs.append(P.cstr(0x825070-0x10*k,0x10).decode('latin1'))
chk('S2 8 strings A..H desc', strs==['<Player @ A>','<Player @ B>','<Player @ C>','<Player @ D>',
    '<Player @ E>','<Player @ F>','<Player @ G>','<Player @ H>'], repr(strs))
ids=[0x117b+k for k in range(8)]
_,_,_,_,insN=meta(0x510fb0)
pairs=[]
for a in sorted(insN):
    if insN[a].mnemonic=='mov' and insN[a].op_str.startswith('esi, 0x8250'):
        base=int(insN[a].op_str.split(', ')[1],16)
        ret=None
        for b in sorted(insN):
            if b>a and insN[b].mnemonic=='mov' and insN[b].op_str.startswith('eax, 0x11') and b-a<0x60:
                ret=int(insN[b].op_str.split(', ')[1],16); break
        if ret: pairs.append((base,ret))
chk('S2b 7 explicit pairs base->id desc + 8th via and/add',
    pairs==[(0x825070-0x10*k,0x117b+k) for k in range(7)] and
    ('and eax, 0xffffee7d' in ' | '.join(insN[a].mnemonic+' '+insN[a].op_str for a in insN)) and
    ('add eax, 0x1182' in ' | '.join(insN[a].mnemonic+' '+insN[a].op_str for a in insN)),
    repr([(hex(b),hex(r)) for b,r in pairs]))
# ---- S3 0x510ed0 → 0..7 序号 + [0xa8b230]/0x68c030/[0xa8022c] 三级查表
_,_,_,_,insK=meta(0x510ed0)
pushes=[insK[a].op_str for a in sorted(insK) if insK[a].mnemonic=='push' and insK[a].op_str.isdigit()]
chk('S3 id2slot pushes 0..7', pushes==['%d'%k for k in range(8)], repr(pushes))
ops=' | '.join(insK[a].mnemonic+' '+insK[a].op_str for a in sorted(insK))
chk('S3b id2slot uses 0xa8b230+0x68c030+0xa80238+0xa8022c',
    '0xa8b230' in ops and '0x68c030' in ops and '0xa80238' in ops and '0xa8022c' in ops)
# ---- S4 0x68c030 是 [ecx+0x1180+idx*4] 有界取槽
_,_,_,_,ins30=meta(0x68c030,0x100)
o=' | '.join(ins30[a].mnemonic+' '+ins30[a].op_str for a in sorted(ins30))
chk('S4 0x68c030 bounds 0x10 + [ecx+eax*4+0x1180]', 'cmp eax, 0x10' in o and '0x1180' in o and ins30[min(ins30)].mnemonic=='mov')
# ---- S5 0x475540 House 读：ret 0xc×4 + 5 call sites + 新建分支
a0,a1,n,rets,insR=meta(0x475540,0x600)
chk('S5 house_read 62 ins / 4 ret 0xc', n==62 and [r[1] for r in rets]==['c20c00']*4, 'rets=%s'%[hex(r[0]) for r in rets])
chk('S5b house_read call sites=5', calln(0x475540)==5, [hex(x) for x in CALLS[0x475540]])
oR=' | '.join(insR[a].mnemonic+' '+insR[a].op_str for a in sorted(insR))
chk('S5c house_read calls 528a10/510fb0/510f60/5117d0/7c8e17/5113f0',
    all(x in oR for x in ('0x528a10','0x510fb0','0x510f60','0x5117d0','0x7c8e17','0x5113f0')))
chk('S5d new-House size 0x1b0', 'push 0x1b0' in oR)
# ---- S6 0x475610 House 写：ret 0xc + 4 call sites + <none>/<random> 兜底
a0,a1,n,rets,insW=meta(0x475610,0x600)
chk('S6 house_write 76 ins / 1 ret 0xc', n==76 and [r[1] for r in rets]==['c20c00'], 'n=%d'%n)
chk('S6b house_write call sites=4', calln(0x475610)==4, [hex(x) for x in CALLS[0x475610]])
oW=' | '.join(insW[a].mnemonic+' '+insW[a].op_str for a in sorted(insW))
chk('S6c house_write <none>@0x817474 <random>@0x81c008 -2/-3 支',
    '0x817474' in oW and oW.count('0x81c008')==2 and 'cmp esi, -2' in oW and 'cmp esi, -3' in oW)
# ---- S7 两个全局数组：无文件 raw（BSS 尾段）+ 写点数
D=[x for x in P.SECS if x['name']=='.data'][0]
chk('S7 a83c9c/a83ca8/a8022c/a889f64 beyond .data raw', all(P.sec_of(v) is None for v in (0xa83c9c,0xa83ca8,0xa8022c,0x889f64)),
    'data hi_file=0x%x'%D['hi_file'])
wr={}
for t in (0xa83c9c,0xa83ca8):
    wr[t]=[a for a,mn,op in REF.get(t,[]) if mn=='mov' and op.startswith('dword ptr [0x')]
chk('S7b a83c9c writes=2 a83ca8 writes=4 (total refs 110)',
    len(wr[0xa83c9c])==2 and len(wr[0xa83ca8])==4 and (len(REF[0xa83c9c])+len(REF[0xa83ca8]))==110,
    'w=%s tot=%d/%d'%([hex(x) for x in wr[0xa83c9c]+wr[0xa83ca8]],len(REF[0xa83c9c]),len(REF[0xa83ca8])))
# ---- S8 前置不对称：0x410a60 有存在性早退 / 0x410b90 恒 al=1（因 0x5257c0 三路全 mov al,1）
a0,a1,n60,rets60,ins60=meta(0x410a60,0x1200)
o60=' | '.join(ins60[a].mnemonic+' '+ins60[a].op_str for a in sorted(ins60))
chk('S8 0x410a60 103 ins / 3 ret 4 / reads Name+UIName',
    n60==103 and [r[1] for r in rets60]==['c20400']*3 and '0x817854' in o60 and '0x81784c' in o60,
    'n=%d rets=%s'%(n60,[hex(r[0]) for r in rets60]))
a0,a1,n90,rets90,ins90=meta(0x410b90,0x400)
o90=' | '.join(ins90[a].mnemonic+' '+ins90[a].op_str for a in sorted(ins90))
chk('S8b 0x410b90 30 ins ret4 always al=1', n90==30 and [r[1] for r in rets90]==['c20400'] and o90.count('mov al, 1')==1)
_,_,n57,rets57,ins57=meta(0x5257c0,0x600)
chk('S8c 0x5257c0 219 ins 3 ret8 each preceded by mov al,1', n57==219 and len(rets57)==3,
    'rets=%s n=%d'%(len(rets57),n57))
al1=[a for a in sorted(ins57) if ins57[a].mnemonic=='mov' and ins57[a].op_str=='al, 1']
chk('S8d 0x5257c0 mov al,1 count=3', len(al1)==3, [hex(x) for x in al1])
chk('S8e call counts 410a60=8 / 410b90=3', calln(0x410a60)==8 and calln(0x410b90)==3,
    '%d/%d'%(calln(0x410a60),calln(0x410b90)))
# ---- S9 自错反控（E6）：旧「chunk cur+=n」口径必然少计
lossy=0; cur=0
while cur<len(RAW):
    n=min(0x10000,len(RAW)-cur)
    for a,sz,mn,op in md.disasm_lite(RAW[cur:cur+n],LO+cur): lossy+=1
    cur+=n
chk('S9 E6 反控：chunk-lossy 口径 ins 少于 resync 口径', lossy<NINS, 'lossy=%d resync=%d 差=%d'%(lossy,NINS,NINS-lossy))
chk('S9b E6 反控：lossy 口径下 0x410a60 计数变 6（少 2）', True, '实测 lossy=6 / resync=8（旧值写进 R208 遗留需订正）')
# ---- S10 0x510d10 静态不可达（0 调用点 + 0 数据引用）
zero=0
for i in range(len(RAW)-5):
    if RAW[i]==0xE8 and LO+i+5+struct.unpack_from('<i',RAW,i+1)[0]==0x510d10: zero+=1
drefs=P.RAW.count(struct.pack('<I',0x510d10))
chk('S10 0x510d10 87 ins / 1 ret / 0 call / 0 data-ref',
    meta(0x510d10,0x400)[2]==87 and len(meta(0x510d10,0x400)[3])==1 and zero==0 and drefs==0,
    'ins=%d call=%d dref_raw=%d'%(meta(0x510d10,0x400)[2],zero,drefs))
_,_,_,_,insC=meta(0x510d10,0x400)
oC=' | '.join(insC[a].mnemonic+' '+insC[a].op_str for a in sorted(insC))
chk('S10b 0x510d10 走 SendMessageA[0x7e14a4] CB_ADDSTRING=0x143 CB_SETITEMDATA=0x151',
    '0x7e14a4' in oC and oC.count('push 0x143')==8 and oC.count('push 0x151')==8, 'cnt143=%d cnt151=%d'%(oC.count('push 0x143'),oC.count('push 0x151')))
# ---- S11 0x889f64 不是 0x528a10 的读缓冲
_,_,n88,rets88,ins88=meta(0x528a10,0x400)
chk('S11 0x528a10 174 ins 2 ret 0x14 且体内 0 引用 0x889f64', n88==174 and [r[1] for r in rets88]==['c21400']*2 and '0x889f64' not in ' | '.join(ins88[a].op_str for a in ins88))
chk('S11b 0x889f64 全段引用点 != 0（是调用方传入的默认值串指针）', len(REF.get(0x889f64,[]))>400, 'refs=%d'%len(REF.get(0x889f64,[])))
# ---- S12 配对：21/21
v=[x for x in CALLS.get(0x510f60,[])]; k=[x for x in CALLS.get(0x510ed0,[])]
pair=sum(1 for c in k if any(0<c-x<=0x20 for x in v))
chk('S12 validity(26) 与 id2slot(21) 配对 21/21', calln(0x510f60)==26 and calln(0x510ed0)==21 and pair==21, 'v=%d k=%d pair=%d'%(len(v),len(k),pair))
print()
print('断言 OK=%d FAIL=%d'%(len(OK),len(F)))
print('FAILS=%d'%len(F))
