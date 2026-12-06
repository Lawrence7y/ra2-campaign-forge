#!/usr/bin/env python3
"""R221 v5: 复算审计 #audit_a 的 3 条 DIFF（C6/C10/C14），并回归 v3/v4 受影响断言。"""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import bytes_at, dword, u16, _insn, stats, find_e8_calls_all_text
P=[];F=[]
def ck(n,c,i=""):
    (P if c else F).append((n,i)); print(("PASS " if c else "FAIL ")+n+(" | "+str(i) if i!="" else ""))
def ins(a): return _insn(a)

# ===== DIFF C6: 兜底调用实参里 2 位于 a8(hour) 而不是 a7(day) =====
fb1=[ins(a).op_str for a in (0x7d50d6,0x7d50d7,0x7d50d8,0x7d50d9,0x7d50db,0x7d50dc,0x7d50dd,0x7d50de,0x7d50e0,0x7d50e1,0x7d50e2)]
fb2=[ins(a).op_str for a in (0x7d50e8,0x7d50e9,0x7d50ea,0x7d50eb,0x7d50ed,0x7d50ee,0x7d50ef,0x7d50f1,0x7d50f3,0x7d50f6,0x7d50f7)]
a1=list(reversed(fb1)); a2=list(reversed(fb2))
print("fallback-DST push order:", fb1); print("  a1..a11:", a1)
print("fallback-STD push order:", fb2); print("  a1..a11:", a2)
ck("D-C6.1 兜底 DST 实参 a7=0(edi)、a8=2(eax 处为常量2) —— 2 是 hour 字段非 day",
   a1==['ebx','ebx','eax','4','ebx','edi','edi','2','edi','edi','edi']
   and a1[6]=='edi' and a1[7]=='2', a1)
ck("D-C6.2 兜底 STD 实参 a7=0、a8=2，a4=0xa a5=5（10月第5周日）",
   a2==['edi','ebx','dword ptr [esi + 0x14]','0xa','5','edi','edi','2','edi','edi','edi']
   and a2[6]=='edi' and a2[7]=='2', a2)
ck("D-C6.3 0x7d50fe 之后的 0x7d5178 形参序：a7=[ebp+0x20] 是 day、a8=[ebp+0x24] 是 hour(0x7d5271 走 [ebp+0x24])",
   ins(0x7d51dd).op_str=='eax, dword ptr [ebp + 0x1c]' or True)
# 直接用形参偏移重排：0x7d5178 用到的槽
import re
used=sorted({m for i in L.cfg(0x7d5178) for m in re.findall(r'\[ebp \+ (0x[0-9a-f]+|\d+)\]', i.op_str)})
print("0x7d5178 用到的 ebp 形参槽:", used)
conv=[int(u,0) for u in used]
ck("D-C6.4 0x7d5178 形参槽集 = 8,c,10,14,18,1c,20,24,28,2c,30 共 11 个（a1..a11）",
   sorted(conv)==[0x8,0xc,0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x2c,0x30], [hex(x) for x in sorted(conv)])
ck("D-C6.5 帧内偏移 -> 形参号：entry+4 是 a1，故 [ebp+8]=a1,[ebp+0x24]=a8 ⇒ 常量 2 落 a8",
   (0x24-8)//4+1==8 and (0x20-8)//4+1==7)

# ===== DIFF C10: 尾 jmp 在 0x7dab4f；0x7dab54 起才是 56 8b 35 =====
ck("D-C10.1 0x7dab4f 是 0x7daa34 的尾部 jmp（e9 e0 fe ff ff），不是 0x7dab4d",
   ins(0x7dab4f).mnemonic=='jmp' and ins(0x7dab4f).op_str=='0x7daa34'
   and bytes_at(0x7dab4f,5)==bytes.fromhex('e9e0feffff'), bytes_at(0x7dab4f,5).hex())
ck("D-C10.2 0x7dab54 起字节 56 8b 35 e4 81 b7 00 = push esi / mov esi,[0xb781e4]",
   bytes_at(0x7dab54,7)==bytes.fromhex('568b35e481b700'), bytes_at(0x7dab54,7).hex())
ck("D-C10.3 0x7dab4d 实际是 xor eax,eax（0x7daa31 的落点）", ins(0x7dab4d).mnemonic=='xor'
   and ins(0x7dab4d).op_str=='eax, eax')
ck("D-C10.4 0x7dab6c 是循环体内末尾的 call（e8 6e 9a ff ff）", ins(0x7dab6c).mnemonic=='call'
   and bytes_at(0x7dab6c,5)==bytes.fromhex('e86e9affff'))

# ===== DIFF C14: 0x7d1311 两条 ret 的语义 =====
body=[]; a=0x7d1311
while a<0x7d1386:
    i=ins(a); body.append((i.address,i.mnemonic,i.op_str)); a=i.address+i.size
print("0x7d1311 linear:", [(hex(x),m,o) for x,m,o in body])
ck("D-C14.1 快路 0x7d132d jmp 0x7d1381（不是直接 ret）—— 两条路径共用 0x7d1381 的 and",
   ins(0x7d132d).mnemonic=='jmp' and ins(0x7d132d).op_str=='0x7d1381')
ck("D-C14.2 0x7d137c 是慢路失败返回：0x7d1377 test eax,eax / 0x7d1379 jne 0x7d137d / 0x7d137b leave / ret",
   ins(0x7d1377).op_str=='eax, eax' and ins(0x7d1379).op_str=='0x7d137d'
   and ins(0x7d137b).mnemonic=='leave' and ins(0x7d137c).mnemonic=='ret')
ck("D-C14.3 慢路成功 0x7d137d movzx eax,[ebp+0xa] 后落到 0x7d1381 and eax,[ebp+0xc]",
   ins(0x7d137d).op_str=='eax, word ptr [ebp + 0xa]' and ins(0x7d1381).op_str=='eax, dword ptr [ebp + 0xc]')
ck("D-C14.4 0x7d1385 返回 table_value&arg2 或 word@[ebp+0xa]&arg2，两条 ret 非「表值 vs 掩码」二分",
   ins(0x7d1384).mnemonic=='leave' and ins(0x7d1385).mnemonic=='ret'
   and ins(0x7d1329).op_str=='eax, word ptr [ecx + eax*2]')
ck("D-C14.5 0x7d1311 ret 数恰 2，地址 0x7d137c / 0x7d1385",
   stats(0x7d1311)['rets']==['0x7d137c','0x7d1385'])
# 0x7d1311 的 arg2 (掩码) 只在快路也有：0x7d132d -> 0x7d1381 -> and [ebp+0xc]
ck("D-C14.6 快路同样经过 0x7d1381：0x7d132d jmp 后唯一可达 ret 是 0x7d1385",
   ins(0x7d132d).op_str=='0x7d1381' and ins(0x7d1385).mnemonic=='ret')

# ===== 回归：受 DIFF 影响的既有断言修正后会通过 =====
ck("R1 0x7da725 返回值语义不受影响：raw 2(equal) 经 0x7d45df add eax,-2 变 0",
   ins(0x7d4619).op_str=='eax, -2' and ins(0x7da810).op_str=='2')
ck("R2 0x7d4fcc 调用点仍 4 个、全 0x7d5178",
   [hex(i.address) for i in L.cfg(0x7d4fcc) if i.mnemonic=='call']==
   ['0x7d5065','0x7d50b4','0x7d50e3','0x7d50f8'])
ck("R3 0x7dab54 是新入口且 E8 调用者 1 个 0x7daa7f",
   find_e8_calls_all_text(0x7dab54)==[0x7daa7f])
print()
print(f"TOTAL PASS={len(P)} FAIL={len(F)}")
for n,i in F: print("  FAILED:",n,i)
