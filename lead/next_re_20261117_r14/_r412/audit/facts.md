# R412 复核事实（recheck / deepseek 家族，只读实测）

审计对象：ra2bench/gamemd.exe（4,825,360 字节）
工具：python3 capstone 5.0.7 + pefile 2024.8.26
产物：本目录 evidence.json（所有数字均来自该 JSON 的实测字段）

## 1. 哈希与节表

- exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- .text sha256（按 SizeOfRawData=0x3e0000 原始字节）= c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
- ImageBase = 0x400000；.text VA = 0x401000，VirtualSize = 0x3df38d，PointerToRawData = 0x1000

| 节 | VA | VirtualSize | RawPtr | RawSize |
|---|---|---|---|---|
| .text | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 |
| .rdata | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 |
| .data | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 |
| .rsrc | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 |
| .detour | 0x793000 | 0x2718 | 0x497000 | 0x3000 |

## 2. 窗口一 0x4e7e40..0x4e7ea0（capstone detail=True 逐条）

关键结论：窗口起点 0x4e7e40 落在指令中间，真实指令边界自 0x4e7e50 起对齐。

- 0x4e7e50 a1283da800 mov eax, dword ptr [0xa83d28]
- 0x4e7e58 c705243da80084a57e00 mov dword ptr [0xa83d24], 0x7ea584
- 0x4e7e66 381d313da800 cmp byte ptr [0xa83d31], bl
- 0x4e7e6f e8c90c2e00 call 0x7c8b3d
- 0x4e7e77 891d283da800 mov dword ptr [0xa83d28], ebx  ← 与调度卡字节串 891d283da800 完全一致（VERIFIED）
- 0x4e7e7d 881d313da800 mov byte ptr [0xa83d31], bl
- 0x4e7e83 891d2c3da800 mov dword ptr [0xa83d2c], ebx
- 0x4e7e8a c3 ret
- 0x4e7e90 b9183ea800 mov ecx, 0xa83e18；0x4e7e95 e9b6a4fbff jmp 0x4a2350

注：0x4e7e90 是 mov ecx,0xa83e18（不是 0xa83d10），不可与第 6 条的锚点混为一谈。

## 3. 窗口二 0x720880..0x7209a0（capstone detail=True 逐条）

窗口起点 0x720880 亦落在指令中间；可对齐解码的首个边界为 0x72089b。

- 0x72089b e8007dceff call 0x4085a0
- 0x7208b8 e8537dceff call 0x408610
- 0x7208c1 8b6f18 mov ebp, dword ptr [edi + 0x18]
- 0x7208ce e88d7cceff call 0x408560  ← rel32=0xce7c8d，目标 0x7208ce+5+(-0x318373)=0x408560（VERIFIED）
- 0x7208d3 6a00 push 0
- 0x7208d5 68e8030000 push 0x3e8（十进制 1000，即 push 1000 的准确地址 = 0x7208d5；卡面"0x7208dc 附近"落在 0x7208d5..0x7208db 的 push 序列内）
- 0x7208da 52 push edx；0x7208db 50 push eax
- 0x7208dc e89f8a0a00 call 0x7c9380（注意：0x7208dc 本身是 call，不是 push）
- 0x7208e1 8b5500 mov edx, dword ptr [ebp]
- 0x7208e8 db442414 fild dword ptr [esp + 0x14]
- 0x7208ec d99a84020000 fstp dword ptr [edx + 0x284]  ← 准确地址 = 0x7208ec（VERIFIED，编码 d9 9a 84 02 00 00）
- 0x720928 0f8c02ffffff jl 0x720830（循环回边，窗口上界外）；0x720932 81c494020000 add esp,0x294；0x720938 c3 ret

窗口二内 push 指令全表：0x7208a0(6a01) / 0x7208b3(51) / 0x7208d3(6a00) / 0x7208d5(68e8030000) / 0x7208da(52) / 0x7208db(50)。
窗口二内 fstp 指令仅 1 条：0x7208ec。

## 4. 全 .text 字节锚点统计（方法：原始字节扫描 + 逐命中对齐解码校验）

| 锚点 | 原始字节命中数 | 对齐解码确认为目标指令 | 假阳性 |
|---|---|---|---|
| b9 10 3d a8 00（mov ecx,0xa83d10） | 114 | 114 | 0 |
| 11 3d a8 00（卡面所述"反控"） | 0 | 0 | 0 |

前 8 个命中地址：0x406fc6, 0x475920, 0x475958, 0x47912f, 0x4791d4, 0x47922c, 0x4795c8, 0x4c4239。
114 个命中全部位于 0x406fc6..0x7xxxxx 区间内，无一落在 .text 之外。

## 5. 直接 E8/E9 到 0x408560 的站点数

- 全 .text 逐字节扫描 E8/E9 并解 rel32：命中 1 个，地址 0x7208ce（唯一站点，对齐解码确认 mnemonic=call，目标 0x408560）。
- 0x408560 附近另有邻近被调入口 0x4085a0、0x408610（窗口二实测），但它们的 rel32 不等于 0x408560，不计入。

## 6. 方法学告警（重要，影响可复算性）

1. 线性顺序反汇编从 .text 起点（0x401000）扫全节，capstone 在早期遇到数据/填充即失步，之后级联错位：整节只解出 155,215 条指令（明显偏少），且 0x7208ce 落在任何已解指令的外面。因此"disasm 全节再 grep"得到的 0 个 call 站点是失步假阴性，不可作为证据。
2. 按 64KB 分块 disasm_lite 同样在每个块首失步，解出 1,150,117 条指令且 0 个 call 站点——同样不可信（分块边界与指令边界不对齐）。
3. 可靠方法只有：字节锚点原始扫描 + 逐命中定点对齐解码校验（本卡 §4/§5 采用此法），或从已知对齐边界（如 0x72089b、0x4e7e50）向两侧扩展。
4. 两个取证窗口的给定起点（0x4e7e40、0x720880）都不是指令边界，窗口内前几行"指令"（inc esi / add byte ptr [eax+0x28a81], cl 等）是错位伪解码，不得作为语义依据使用。

## 7. 最小复算命令（一条命令产出 §1–§5 全部数字）

    cd /home/t628/projects/ra2-campaign-forge && python3 -c "
import pefile,capstone,hashlib
P='ra2bench/gamemd.exe';raw=open(P,'rb').read();pe=pefile.PE(P,fast_load=True);img=pe.OPTIONAL_HEADER.ImageBase
t=[s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'][0];tb=raw[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]
print('exe',hashlib.sha256(raw).hexdigest());print('text',hashlib.sha256(tb).hexdigest())
def off(va):
 for s in pe.sections:
  if s.VirtualAddress+img<=va<s.VirtualAddress+img+max(s.Misc_VirtualSize,s.SizeOfRawData):return s.PointerToRawData+va-(s.VirtualAddress+img)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for a,b in((0x4e7e50,0x4e7e9a),(0x72089b,0x72099d)):
 print('--W',hex(a),hex(b))
 for i in md.disasm(raw[off(a):off(b)],a):print(' ',hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
print('4e7e77 bytes',raw[off(0x4e7e77):off(0x4e7e77)+6].hex())
print('7208ce->',hex(0x7208ce+5+int.from_bytes(raw[off(0x7208cf):off(0x7208cf)+4],'little',signed=True)))
A=bytes.fromhex('b9103da800');B=bytes.fromhex('113da800');print('anchorA',tb.count(A),'anchorB',tb.count(B))
h=[img+t.VirtualAddress+i for i in range(len(tb)-5) if tb[i] in(0xe8,0xe9) and img+t.VirtualAddress+i+5+int.from_bytes(tb[i+1:i+5],'little',signed=True)==0x408560]
print('e8->408560',len(h),[hex(x) for x in h])"

（md 未开 detail，避免全量 detail 对象常驻内存；窗口解码仍为逐条流式输出。）

## 8. 复核判定

调度卡四项断言全部成立：0x4e7e77 字节 = 891d283da800；0x7208ce E8 目标 = 0x408560；push 1000 位于 0x7208d5（0x7208dc 为 call 0x7c9380）；fstp [edx+0x284] 位于 0x7208ec。锚点计数 114/0，E8 站点 1，但附带 §6 的方法学告警：任何基于全节线性反汇编的同类计数都不可采信。
