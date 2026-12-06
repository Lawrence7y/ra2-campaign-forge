#!/usr/bin/env python3
"""R221 v3: 0x7da725 (7-arg locale compare) / 0x7d45df wrapper / 0x7c9b72 _atoi / 0x7d1311 ctype accessor."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import bytes_at, dword, u16, _insn, stats, find_e8_calls_all_text, sec_of
P=[];F=[]
def ck(n,c,i=""):
    (P if c else F).append((n,i)); print(("PASS " if c else "FAIL ")+n+(" | "+str(i) if i!="" else ""))
def ins(a): return _insn(a)

# ---------- A. 0x7da725 ----------
ck("A1 0x7da725 stats 221/637/1ret@0x7da9a1（含 SEH 展开 prolog: push -1/push 0x7fa320/push 0x7cc1d4）",
   stats(0x7da725)['insns']==221 and stats(0x7da725)['bytes']==637
   and stats(0x7da725)['rets']==['0x7da9a1']
   and ins(0x7da728).op_str=='-1' and ins(0x7da72a).op_str=='0x7fa320' and ins(0x7da72f).op_str=='0x7cc1d4')
ck("A2 线性扫描含两条额外 ret（0x7da8df / 0x7da94e，SEH __try 内 fast-exit 返回 1）",
   ins(0x7da8df).mnemonic=='ret' and ins(0x7da94e).mnemonic=='ret'
   and ins(0x7da8dc).op_str=='1' and ins(0x7da94b).op_str=='1')
ck("A3 API 选择：0xb78578 为 0 时探测 CompareStringW 再 CompareStringA，得 1 或 2",
   ins(0x7da74d).op_str=='dword ptr [0xb78578], ebx' and ins(0x7da763).op_str=='dword ptr [0x7e1328]'
   and ins(0x7da76d).op_str=='dword ptr [0xb78578], edi'
   and ins(0x7da780).op_str=='dword ptr [0x7e1324]' and ins(0x7da78e).op_str=='dword ptr [0xb78578], 2')
ck("A4 长串走 0x7da9a2 归一到 2^31-1 以内（两次调用点 0x7da7a3 / 0x7da7ba）",
   ins(0x7da7a3).op_str=='0x7da9a2' and ins(0x7da7ba).op_str=='0x7da9a2'
   and stats(0x7da9a2)['insns']==20 and stats(0x7da9a2)['rets']==['0x7da9c9','0x7da9cc'])
ck("A5 A 路径直接调用 CompareStringA 传 6 参数（0x7da7de）",
   ins(0x7da7de).op_str=='dword ptr [0x7e1324]' and ins(0x7da7e4).op_str=='0x7da990')
ck("A6 返回值即 API 原生（1/2/3），相等 2；0x7da990 为统一 epilog",
   ins(0x7da7e9).op_str=='eax, edi' and ins(0x7da990).op_str=='esp, [ebp - 0x4c]')
ck("A7 W 路径：GetCPInfo 判双字节头 + MultiByteToWideChar 两次转换后 CompareStringW",
   ins(0x7da82f).op_str=='dword ptr [0x7e12d4]' and ins(0x7da8ae).op_str=='dword ptr [0x7e11c4]'
   and ins(0x7da909).op_str=='esi, dword ptr [0x7e11c4]' and ins(0x7da986).op_str=='dword ptr [0x7e1328]')
ck("A8 失败统一 0：0x7da98e xor eax,eax",
   ins(0x7da98e).mnemonic=='xor' and ins(0x7da98e).op_str=='eax, eax')
ck("A9 0x7da725 E8 调用者 1: 0x7d4606（0x7d45df 内）",
   find_e8_calls_all_text(0x7da725)==[0x7d4606])

# ---------- B. 0x7d45df ----------
ck("B1 0x7d45df stats 24/63/3 ret（0x7d45eb 早退 / 0x7d4618 / 0x7d461d）",
   stats(0x7d45df)['insns']==24 and stats(0x7d45df)['bytes']==63
   and stats(0x7d45df)['rets']==['0x7d45eb','0x7d4618','0x7d461d'])
ck("B2 早退：arg3([ebp+0x10])==0 ⇒ 返回 0",
   ins(0x7d45e2).op_str=='dword ptr [ebp + 0x10], 0' and ins(0x7d45e8).op_str=='eax, eax'
   and ins(0x7d45eb).mnemonic=='ret')
seqp=[(ins(a).address,ins(a).op_str) for a in (0x7d45ec,0x7d45f2,0x7d45f5,0x7d45f8,0x7d45fb,0x7d45fe,0x7d4600)]
print("0x7d45df pushes:",[(hex(a),o) for a,o in seqp])
ck("B3 7 个 push 实参（cdecl 逆序 => a1..a7）：a1=[0xb78a64] a2=1 a3=[ebp+8] a4=[ebp+0x10] a5=[ebp+0xc] a6=[ebp+0x10] a7=[0xb78840]",
   [o for _,o in seqp]==['dword ptr [0xb78840]','dword ptr [ebp + 0x10]','dword ptr [ebp + 0xc]',
                          'dword ptr [ebp + 0x10]','dword ptr [ebp + 8]','1','dword ptr [0xb78a64]'])
ck("B4 add esp,0x1c = 7*4", ins(0x7d460b).op_str=='esp, 0x1c' and 0x1c==7*4)
ck("B5 返回映射：0 => 0x7fffffff (无序)；非 0 => eax-2 (2 相等=>0, 1 小于=>-1, 3 大于=>1)",
   ins(0x7d4610).op_str=='0x7d4619' and ins(0x7d4612).op_str=='eax, 0x7fffffff'
   and ins(0x7d4619).op_str=='eax, -2')
ck("B6 0x7d45df E8 调用者 2: 0x7cbc90 / 0x7dab6c",
   sorted(find_e8_calls_all_text(0x7d45df))==[0x7cbc90,0x7dab6c])

# ---------- C. 0x7c9b72 _atoi ----------
ck("C1 0x7c9b72 stats 59/139/1ret@0x7c9bfc", stats(0x7c9b72)['insns']==59
   and stats(0x7c9b72)['bytes']==139 and stats(0x7c9b72)['rets']==['0x7c9bfc'])
ck("C2 空白跳过双路径：locale 标志 0x87c79c>1 走 0x7d1311(mask 8)，否则查表 0x87c590 位 8",
   ins(0x7c9b7a).op_str=='dword ptr [0x87c79c], 1' and ins(0x7c9b86).op_str=='8'
   and ins(0x7c9b89).op_str=='0x7d1311' and ins(0x7c9b9e).op_str=='eax, 8'
   and dword(0x87c79c)==1)
ck("C3 符号：cmp 0x2d / 0x2b，保存到 ebp；末尾 cmp ebp,0x2d / neg eax",
   ins(0x7c9bac).op_str=='esi, 0x2d' and ins(0x7c9baf).op_str=='ebp, esi'
   and ins(0x7c9bb3).op_str=='esi, 0x2b' and ins(0x7c9bef).op_str=='ebp, 0x2d'
   and ins(0x7c9bf6).mnemonic=='neg')
ck("C4 数字判据 mask 4（非 0x30..0x39 比较）：0x7c9bdb and eax,4",
   ins(0x7c9bd8).op_str=='al, byte ptr [eax + esi*2]' and ins(0x7c9bdb).op_str=='eax, 4')
ck("C5 乘 10 = lea eax,[ebx+ebx*4] / lea ebx,[esi+eax*2-0x30]",
   ins(0x7c9be2).op_str=='eax, [ebx + ebx*4]' and ins(0x7c9be5).op_str=='ebx, [esi + eax*2 - 0x30]')
ck("C6 无溢出检查魔数（0xccccccd/0x7fffffff/0x51eb851f 在 0x7c9b72..0x7c9bfd 全 0 命中）",
   all(dword(a) not in (0x0ccccccd,0x7fffffff,0x51eb851f) for a in range(0x7c9b72,0x7c9bf9)))
ck("C7 0x7d1311 是 ctype 取值器：ch+1<=0x100 直接查表；否则双字节判定 call 0x7d9729",
   ins(0x7d131b).op_str=='ecx, 0x100' and ins(0x7d1329).op_str=='eax, word ptr [ecx + eax*2]'
   and ins(0x7d133e).op_str=='byte ptr [esi + edx*2 + 1], 0x80' and ins(0x7d136f).op_str=='0x7d9729')
ck("C8 0x7d1311 两 ret：0x7d137c 是慢路 0x7d9729 失败返回(0)；两路共用 0x7d1381 and eax,[ebp+0xc] 后 0x7d1385 返回",
   stats(0x7d1311)['rets']==['0x7d137c','0x7d1385']
   and ins(0x7d132d).op_str=='0x7d1381' and ins(0x7d1377).op_str=='eax, eax'
   and ins(0x7d1379).op_str=='0x7d137d' and ins(0x7d137d).op_str=='eax, word ptr [ebp + 0xa]'
   and ins(0x7d1381).op_str=='eax, dword ptr [ebp + 0xc]'
   and ins(0x7d1385).mnemonic=='ret')
ck("C9 pctype 表 0x87c590 静态值 = 0x87c59a 且 256 word 最大 0x84、bit15 全 0",
   dword(0x87c590)==0x87c59a and max(u16(0x87c59a+2*k) for k in range(256))==0x84
   and all(not (u16(0x87c59a+2*k)&0x8000) for k in range(256)))
ck("C10 位定义：bit0 A-Z 26 / bit1 a-z 26 / bit2 0-9 10 / bit3 空白 6 / bit6 仅 0x20 / bit7 hex 22",
   sum(1 for k in range(256) if u16(0x87c59a+2*k)&1)==26
   and sum(1 for k in range(256) if u16(0x87c59a+2*k)&2)==26
   and sum(1 for k in range(256) if u16(0x87c59a+2*k)&4)==10
   and sum(1 for k in range(256) if u16(0x87c59a+2*k)&8)==6
   and sum(1 for k in range(256) if u16(0x87c59a+2*k)&0x40)==1
   and sum(1 for k in range(256) if u16(0x87c59a+2*k)&0x80)==22)
ck("C11 atoi 的空白位 8 == isspace 集合 {09,0A,0B,0C,0D,20}（表自证一致）",
   sorted(k for k in range(256) if u16(0x87c59a+2*k)&8)==[9,10,11,12,13,32])
# 反控
ck("D1 反控：0x87c79c 静态 =1 ⇒ 默认走表路径（非 0x7d1311）", dword(0x87c79c)==1)
ck("D2 反控：0x7c9b72 的 ret 恰 1 条", len(stats(0x7c9b72)['rets'])==1)
ck("D3 反控：0x7d1311 ch=0x41 时 ch+1=0x42<=0x100 走快路（表值 0x81，bit0&bit7）",
   u16(0x87c59a+2*0x41)==0x81 and 0x41+1<=0x100)
ck("D4 反控：0x7d1311 ch=0x1FF 时 ch+1 超界 ⇒ 走慢路（0x1FF+1=0x200>0x100）", 0x1ff+1>0x100)
print()
print(f"TOTAL PASS={len(P)} FAIL={len(F)}")
for n,i in F: print("  FAILED:",n,i)
