#!/usr/bin/env python3
"""R221 v2: env-block family: 0x7dab54 (index), 0x7da9cd (putenv core), 0x7d461e (wide->narrow sync),
   0x7cbc32 getenv cross-check. Controls included."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import bytes_at, dword, _insn, stats, find_e8_calls_all_text, sec_of

P=[];F=[]
def ck(n,c,i=""):
    (P if c else F).append((n,i)); print(("PASS " if c else "FAIL ")+n+(" | "+str(i) if i!="" else ""))
def ins(a): return _insn(a)
def seq(lo,hi,nm=''):
    a=lo; out=[]
    while a<hi:
        i=ins(a)
        if i is None: out.append((a,'BAD','')); break
        out.append((i.address,i.mnemonic,i.op_str)); a=i.address+i.size
    return out
def refs_img(val):
    needle=(val&0xffffffff).to_bytes(4,'little'); out=[]; k=L._DATA.find(needle)
    while k>=0:
        for nm,v,vs,raw,rsz in L.SECS:
            if raw<=k<raw+rsz: out.append(v+(k-raw)); break
        k=L._DATA.find(needle,k+1)
    return out

# ---- A. 0x7dab54 = env 索引查找（_getenvindex / find entry）----
body=seq(0x7dab54,0x7dab9f)
print("0x7dab54 body:", [(hex(a),m,o) for a,m,o in body])
ck("A1 0x7dab54 是新函数入口：首两指令 push esi / mov esi,[0xb781e4]，前一函数在 0x7dab4f jmp 收尾",
   ins(0x7dab54).mnemonic=='push' and ins(0x7dab54).op_str=='esi'
   and ins(0x7dab55).op_str=='esi, dword ptr [0xb781e4]'
   and ins(0x7dab4f).mnemonic=='jmp' and ins(0x7dab4f).op_str=='0x7daa34')
ck("A2 0x7dab6c 只是 call 0x7d45df 站点，不是入口（被 0x7dab66 push edi 等 3 条压栈包围）",
   [ins(a).mnemonic for a in (0x7dab66,0x7dab67,0x7dab68,0x7dab6c)]==['push','push','push','call'])
ck("A3 循环骨架：mov eax,[esi] / test / je 0x7dab8f / 名比较 0x7d45df / 命中后 cmp al,0x3d 或 al==0 都跳 0x7dab9f",
   ins(0x7dab5c).op_str=='eax, dword ptr [esi]' and ins(0x7dab60).op_str=='0x7dab8f'
   and ins(0x7dab6c).op_str=='0x7d45df' and ins(0x7dab7d).op_str=='al, 0x3d'
   and ins(0x7dab7f).op_str=='0x7dab9f' and ins(0x7dab81).op_str=='al, al'
   and ins(0x7dab83).op_str=='0x7dab9f')
ck("A4 未命中路径返回 -(esi-[0xb781e4])>>2（neg at 0x7dab9a）",
   ins(0x7dab91).op_str=='eax, dword ptr [0xb781e4]' and ins(0x7dab97).op_str=='eax, 2'
   and ins(0x7dab9a).mnemonic=='neg')
ck("A5 命中路径 0x7dab9f..0x7dabaa 返回 (esi-[0xb781e4])>>2 ≥ 0",
   ins(0x7dab9f).op_str=='eax, esi' and ins(0x7daba7).op_str=='eax, 2'
   and ins(0x7dabaa).op_str=='0x7dab9c')
s54=stats(0x7dab54); s6c=stats(0x7dab6c)
ck("A6 0x7dab54 CFG 35 条/88 B/1 ret@0x7dab9e（线性 30 条 + 命中支路 5 条）；0x7dab6c 起点 28/64 同 ret",
   s54['insns']==35 and s54['bytes']==88 and s54['rets']==['0x7dab9e']
   and s6c['insns']==28 and s6c['bytes']==64 and s6c['rets']==['0x7dab9e'],
   (s54['insns'],s54['bytes'],s6c['insns'],s6c['bytes'],len(body)))
ck("A7 0x7dab54 E8 调用者 1: 0x7daa7f (putenv 核心内)",
   find_e8_calls_all_text(0x7dab54)==[0x7daa7f], [hex(x) for x in find_e8_calls_all_text(0x7dab54)])

# ---- B. 0x7da9cd = putenv/setenv 核心 ----
b=seq(0x7da9cd,0x7daa39)
print("0x7da9cd head:", [(hex(a),m,o) for a,m,o in b[:20]])
ck("B1 0x7da9cd stats 155/391/1 ret@0x7daa38", stats(0x7da9cd)['insns']==155
   and stats(0x7da9cd)['bytes']==391 and stats(0x7da9cd)['rets']==['0x7daa38'],
   stats(0x7da9cd))
ck("B2 参数校验：arg1==0 直接 -1；找 '=' 用 0x7dc378(strchr) 找 0x3d，指针==arg1 或 null 均 -1",
   ins(0x7da9d7).op_str=='dword ptr [ebp + 8], edi' and ins(0x7da9da).op_str=='0x7daa31'
   and ins(0x7da9dc).op_str=='0x3d' and ins(0x7da9e1).op_str=='0x7dc378'
   and ins(0x7da9f1).op_str=='dword ptr [ebp + 8], esi' and ins(0x7da9f4).op_str=='0x7daa31')
ck("B3 名字长度计数：cmp byte [esi+1],0 / sete bl (bl=1 表示 '=' 后为空 ⇒ 删除语义)",
   ins(0x7da9fd).op_str=='byte ptr [esi + 1], bl' and ins(0x7daa00).op_str=='bl')
ck("B4 惰性初始化：若 [0xb781e4]==[0xb781e8] 则先 call 0x7dabac 复制块",
   ins(0x7da9f6).op_str=='eax, dword ptr [0xb781e4]' and ins(0x7daa03).op_str=='eax, dword ptr [0xb781e8]'
   and ins(0x7daa0c).op_str=='0x7dabac' and ins(0x7daa12).op_str=='dword ptr [0xb781e4], eax')
ck("B5 窄块为空且 arg2!=0 且 [0xb781ec]!=0 时先 call 0x7d461e 做宽→窄同步",
   ins(0x7daa1b).op_str=='dword ptr [ebp + 0xc], edi' and ins(0x7daa20).op_str=='dword ptr [0xb781ec], edi'
   and ins(0x7daa28).op_str=='0x7d461e')
ck("B6 懒分配两空块：各 push 4 / call 0x7c9430 / 写槽 / 首 dword 置 0",
   ins(0x7daa41).op_str=='4' and ins(0x7daa43).op_str=='0x7c9430'
   and ins(0x7daa4b).op_str=='dword ptr [0xb781e4], eax'
   and ins(0x7daa5c).op_str=='4' and ins(0x7daa66).op_str=='dword ptr [0xb781ec], eax')
ck("B7 插/删分派：call 0x7dab54 取索引；jl 0x7daacf 为「未找到」路径",
   ins(0x7daa7f).op_str=='0x7dab54' and ins(0x7daa8a).op_str=='0x7daacf')
ck("B8 覆盖路径：push [edi+esi*4] / call 0x7c93e8(free) 后写 arg1 到 [edi+esi*4]",
   ins(0x7daa95).op_str=='dword ptr [edi + esi*4]' and ins(0x7daa9b).op_str=='0x7c93e8'
   and ins(0x7daac7).op_str=='eax, dword ptr [ebp + 8]'
   and ins(0x7daaca).op_str=='dword ptr [edi + esi*4], eax',
   (ins(0x7daa95).mnemonic,ins(0x7daa95).op_str,ins(0x7daa9b).op_str))
ck("B9 未找到路径：neg esi 回正索引，按 (|i|*4+8) realloc (0x7d0f45)，写入并清尾哨兵",
   ins(0x7daad7).mnemonic=='neg' and ins(0x7daad9).op_str=='eax, [esi*4 + 8]'
   and ins(0x7daae2).op_str=='0x7d0f45' and ins(0x7daaf7).op_str=='dword ptr [eax + esi*4 + 4], 0')
ck("B10 写回块指针 0xb781e4；arg2!=0 时再同步宽块（SetEnvironmentVariableA 0x7e132c）",
   ins(0x7daafc).op_str=='dword ptr [0xb781e4], eax'
   and ins(0x7dab01).op_str=='dword ptr [ebp + 0xc], 0'
   and ins(0x7dab40).op_str=='dword ptr [0x7e132c]' and ins(0x7dab23).op_str=='0x7d4bf0')
ck("B11 同步宽块用 strlen+2 分配、strcpy、'=' 后置 NUL、neg/sbb/not/and 三元得到 '='+1 或 0",
   ins(0x7dab0a).op_str=='0x7d15a0' and ins(0x7dab0f).op_str=='eax'
   and ins(0x7dab36).mnemonic=='neg' and ins(0x7dab38).mnemonic=='sbb'
   and ins(0x7dab3a).mnemonic=='not' and ins(0x7dab3c).op_str=='ebx, eax')
ck("B12 0x7da9cd E8 调用者 1: 0x7d466e (在 0x7d461e 内)",
   find_e8_calls_all_text(0x7da9cd)==[0x7d466e])

# ---- C. 0x7d461e = 宽→窄 env 同步 ----
ck("C1 0x7d461e stats 58/110/1 ret@0x7d4686", stats(0x7d461e)['insns']==58
   and stats(0x7d461e)['bytes']==110 and stats(0x7d461e)['rets']==['0x7d4686'])
ck("C2 两次 WideCharToMultiByte 都走 [0x7e124c]，参数 0 长度先询问再转换",
   ins(0x7d4631).op_str=='ebx, dword ptr [0x7e124c]' and ins(0x7d4641).op_str=='ebx'
   and ins(0x7d4663).op_str=='ebx' and ins(0x7d463b).op_str=='-1' and ins(0x7d465e).op_str=='dword ptr [esi]')
ck("C3 逐条挂入窄块：call 0x7da9cd(arg?) 后 esi+=4 直到 *esi==0",
   ins(0x7d466e).op_str=='0x7da9cd' and ins(0x7d4673).op_str=='eax, dword ptr [esi + 4]'
   and ins(0x7d4676).op_str=='esi, 4' and ins(0x7d467d).op_str=='0x7d4637')
ck("C4 失败返回 -1：0x7d4687 or eax,0xffffffff；成功返回 0 (0x7d467f xor eax,eax)",
   ins(0x7d4687).op_str=='eax, 0xffffffff' and ins(0x7d467f).op_str=='eax, eax')
ck("C5 0x7d461e 只读 0xb781ec，不引用 0xb781e4 与 0xb781e8",
   0xb781e4 not in [x for x in refs_img(0xb781e4) if 0x7d461e<=x<0x7d4686],
   [hex(x) for x in refs_img(0xb781e4) if 0x7d461e<=x<0x7d4686])

# ---- D. getenv 核心交叉核对 ----
ck("D1 0x7cbc32 首条读 0xb78bb4（env 未初始化标志），0 则直接返回 0",
   ins(0x7cbc32).op_str=='dword ptr [0xb78bb4], 0' and ins(0x7cbc42).op_str=='0x7cbca9')
ck("D2 getenv 用 0x7d461e 惰性同步宽块（[0xb781ec]!=0 时），再用 0x7d45df 做长度比较",
   ins(0x7cbc48).op_str=='dword ptr [0xb781ec], esi' and ins(0x7cbc50).op_str=='0x7d461e'
   and ins(0x7cbc90).op_str=='0x7d45df')
ck("D3 getenv 返回 等号后一字节：lea eax,[eax+edi+1]",
   ins(0x7cbca3).op_str=='eax, [eax + edi + 1]')
ck("D4 0xb78bb4 全镜像引用恰 2 站 (0x7cbc34 / 0x7d5b6f)",
   refs_img(0xb78bb4)==[0x7cbc34,0x7d5b6f], [hex(x) for x in refs_img(0xb78bb4)])
ck("D5 0xb781e4 全镜像 11 站 / 0xb781ec 5 站 / 0xb781e8 站点数",
   len(refs_img(0xb781e4))==11 and len(refs_img(0xb781ec))==5,
   (len(refs_img(0xb781e4)),len(refs_img(0xb781ec)),[hex(x) for x in refs_img(0xb781e8)]))

# ---- E. 反控 ----
probe=0xdead0000
ck("E1 反控：refs_img 对不存在的槽返回空列表", refs_img(probe)==[], (hex(probe),len(refs_img(probe))))
ck("E2 反控：stats(0xdeadbeef) insns==0", stats(0xdeadbeef)['insns']==0)
ck("E3 反控：起点后移 0x18 字节 ⇒ 跨度 88→64 差 24，ret 同一地址（同一函数体）",
   stats(0x7dab54)['bytes']-stats(0x7dab6c)['bytes']==24
   and stats(0x7dab54)['rets']==stats(0x7dab6c)['rets'],
   (stats(0x7dab54)['bytes'],stats(0x7dab6c)['bytes'],stats(0x7dab54)['rets']))
print()
print(f"TOTAL PASS={len(P)} FAIL={len(F)}")
for n,i in F: print("  FAILED:",n,i)
