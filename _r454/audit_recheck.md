# R454 跨家族审计复核（hy4 / auditor）

- 审计对象：`_r454/cardA_evidence.txt`、`cardB_evidence.txt`、`cardA_summary.md`、`cardB_summary.md`、`verify_final.txt`（**不存在**，见下）。
- 样本：`ra2bench/gamemd.exe`，sha256=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；.text VA=0x401000 RawPtr=0x1000 RawSize=0x3e0000。
- 输入文件校验（本轮实测）：`cardA_evidence.txt` lines=197 sha256=`065544eda98c9b4f5a2de347e1bc1106f45314d8636af970d0f464d4162fca0d`；`cardB_evidence.txt` lines=426 sha256=`769337d1ff7e967d10a641dded81638198f06d073e3b09b86ac4e85bd9dae389`；`cardA_summary.md` lines=26 sha256=`dc52f6473fcfd95bb8ed58bfb51747d9c54c71ecec08d73eb02db2829b57e6a4`；`cardB_summary.md` lines=33 sha256=`a12576edb013dc21bdf43a398d2a9b99ae8e605fb71358b1d0ee050d6e958b8a`。
- 注意：调度卡引用的 `cardB_evidence.txt` 摘要 sha256=`06c48a3f...` 与当前文件实测 `769337d1...` 不符；`cardB_summary.md` 第 23 行自报的 `769337d1...` 与当前实测一致，但第 19 行 "static determinable initializer writer ... **YES**" 与实际文件第 17 行 "**NO**" 不同（早期预览与当前落盘不一致）。审计以当前落盘字节为准；主会话复算时请一并确认版本漂移。

## 审计点 1 — 三个 call 字节/相对偏移是否落到 0x7CF7E8

| 调用点 | 字节 | opcode | rel32 | 计算目标 | 判定 |
|---|---|---|---|---|---|
| 0x7C9406 | `e8dd630000` | E8 | +25565 | 0x7CF7E8 | PASS |
| 0x7D0FD8 | `e80be8ffff` | E8 | −6133 | 0x7CF7E8 | PASS |
| 0x7D101C | `e8c7e7ffff` | E8 | −6201 | 0x7CF7E8 | PASS |

- 全 .text E8 rel32 目标统计：0x7CF7E8→3（恰上述三处）；错锚 0x7CF7FB/0x7CF7E9/0x7CF800 均→0。**PASS**（与 cardA evidence line 9/162/163、cardB evidence line 5-10 一致）。
- `verify_final.txt` 不存在（文件清单已确认），故此项无主会话终稿可交叉；不影响字节级复算结论。

## 审计点 2 — 0x7CF7E8 内 `[ecx+0xC]` 是否只读、有无写者

- 从 0x7CF7E8 线性解码到首个 `ret`=0x7CFB12，264 条指令；`[reg+0xC]` 访问 total=13, read=9, write=4, rw=0。**PASS**（与 cardB evidence line 36-50/summary line 14 一致）。
- `[ecx+0xC]` 仅一处：`0x7CF7FB: 2b710c sub esi,dword ptr [ecx+0xc]`，**read**。0x7CF7F1 `mov ecx,[ebp+8]` 之后至 0x7CF7FB 之间，ecx 无其他写者；读入 ecx 的值即 callee 第 1 栈参。`ecx+0xC 只读` **PASS**。
- 4 个写者均在 `[ebp+0xC]`（0x7CF836 / 0x7CF83D / 0x7CF8DD / 0x7CF8E2），是 callee 自身栈局部变量，不是对象字段。对象级 `[ecx+0xC]` 无写者；且所有 `[reg+0xC]` 访问中没有 call/jmp 间接目标，无函数指针语义。**PASS**。
- cardB summary line 17 当前落盘为 `static determinable initializer writer ... **NO**`，与 evidence line 425 `False` 一致；与上述复算一致。**PASS**。

## 审计点 3 — H1/H2/H3 判定是否由证据支持、有无把数据等价升格为函数指针语义

### 未提供假设定义
- 四份证据/摘要中均未给出 H1/H2/H3 的形式化定义（仅 cardA 单方使用 "H2=外部对象传入"、排除 H1/H3 的叙述）。是否成立取决于调度方对 H1/H2/H3 的原始语义，此层面 **UNKNOWN**；以下仅审计证据是否支撑卡 A 的叙述以及是否越界断言。

### A1（0x7C9406）— ecx 对象 = `call 0x7CF7BD` 返回 eax
- 0x7C93F9 `call 0x7CF7BD` → 0x7C9404 `push esi` → 0x7C9405 `push eax` → call；callee ebp+8=eax。函数调用约定 cdecl 由后续 `add esp,0xc`/`pop ecx` 佐证。cardA evidence line 61-66 与反汇编一致。**PASS**。
- 本函数 0x7C93E8..0x7C942F 内无任何 `[reg+0xC]` 写；宣称"本函数无 +0xC 支配写者"在对象字段层面 **PASS**。

### A2/A3（0x7D0FD8 / 0x7D101C）— 存在被 Card A 遗漏的调用前写者
- ecx 对象链：`0x7D0F49 mov ebx,[ebp+8]` 后，ebx 在本函数内**无后续写者**（仅 0x7D0FB1 `mov edi,ebx` 等读）；`0x7D0FD4/0x7D1018 push ebx` → callee ebp+8=ebx=入参对象。此半句 **PASS**。
- 但：真实指令边界（从 0x7D0F60 对齐反汇编）显示 `0x7D0F88 call 0x7CF7BD` 后紧跟 `0x7D0F8E: 89450c mov dword ptr [ebp+0xC], eax`。即本函数把派生对象 eax **写回**栈上的第 2 参数槽；随后 `0x7D0FD5/0x7D1019 push dword [ebp+0xC]` 压入的是**这个被覆盖后的新值**，不是原始入参。cardA evidence line 155-159 与 summary line 13/14/20 称 "A2/A3 的 ecx 对象是本函数入参 [ebp+8]、push [ebp+0xC] 为直接入参对象" —— 前者对 ecx 成立，后者对第 2 栈参（终点对象）**不成立**；"本函数内对 [ebp+8]/ebx 所指对象 +0xC 写者 0 条"仅在"以 ebx 为基址的 `[ebx+0xC]` 写"这一狭义口径成立，整体参数写者图景被遗漏。**FAIL**（Card A 声称的"寄存器/栈参建立链完整"实际不完整，遗漏支配写者 0x7D0F8E）。
- 注：Card B 的 `[E] pre-call arg establishment` 窗口（evidence line 360-390/392-419）从 VA−0x20 起解码，跨过分支目标导致边界漂移，未显示 0x7D0F8E 这条指令；cardB 也未对第 2 栈参做来源追踪，因此未独立发现该写者。cardB 未就此作断言，故不记 FAIL，但其"arg establishment"窗口 incomplete，可记为 **UNKNOWN/证据不足**。

### 数据等价 vs 函数指针语义
- 三处调用点均为 `E8 rel32` 直接调用；`[ecx+0xC]` 仅作为 `sub` 的源操作数参与 count 计算，未作为 call/jmp 目标，也未出现 `ff 51 0c`/`ff 11` 等间接调用字节。卡 A/B 没有把数据等价升格为函数指针语义。**PASS**。

## 审计点 4 — 是否遗漏调用前对 ecx 的写者或 push 实参

- callee 入口 0x7CF7F1 `8b4d08 mov ecx,[ebp+8]`；0x7CF7F1→0x7CF7FB 间 ecx 无写者。调用者侧 A1 `push eax`、A2/A3 `push ebx` 建立第 1 栈参，即 ecx 对象；push 序列与 evidence 一致。**PASS**。
- push 实参方面：三处均为 `push obj; push end; call`，callee 从 ebp+8/ebp+0xC 取参。`0x7CF7FB sub esi,[ecx+0xC]` 中 ecx 来自第 1 栈参（对象），edx 来自第 2 栈参（终点），未发现调用前对 ecx 的额外写者。**PASS**。
- 但 A2/A3 第 2 栈参（`push [ebp+0xC]`）的上游写者 0x7D0F8E 被遗漏（见审计点 3）。若审计点 4 的"写者"含义包含"任何实参槽的支配写者"，则此项 **FAIL**；若仅指"ecx 寄存器写者"，则 **PASS**。建议主会话按前者计。

## 总表

| 审计点 | 结论 |
|---|---|
| 1. 三 call 字节落点 | **PASS** |
| 2. `[ecx+0xC]` 只读/无写者 | **PASS** |
| 3a. H1/H2/H3 定义充分性 | **UNKNOWN** |
| 3b. A1 判定由证据支持 | **PASS** |
| 3c. A2/A3 判定由证据支持 | **FAIL**（0x7D0F8E 写者遗漏；第 2 栈参被覆盖） |
| 3d. 数据等价升格为函数指针语义 | **PASS**（未发生） |
| 4a. 调用前 ecx 写者 | **PASS** |
| 4b. push 实参完整性 | **FAIL**（同 3c） |

## 可复算命令（一条命令，实测已跑）

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 - <<'PY'
import pefile, capstone, hashlib
from pathlib import Path
from collections import Counter
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_ECX
pe=pefile.PE("ra2bench/gamemd.exe"); s=pe.sections[0]
BASE=0x400000+s.VirtualAddress
D=pe.__data__[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
def rd(va,n): return D[va-BASE:va-BASE+n]
for n in ["cardA_evidence.txt","cardB_evidence.txt","cardA_summary.md","cardB_summary.md"]:
    b=(Path("_r454")/n).read_bytes(); print(n,len(b.decode(errors="replace").splitlines()),hashlib.sha256(b).hexdigest())
for va in (0x7C9406,0x7D0FD8,0x7D101C):
    b=rd(va,5); rel=int.from_bytes(b[1:5],"little",signed=True)
    print(hex(va),b.hex(),hex(va+5+rel),va+5+rel==0x7CF7E8)
c=Counter()
for i in range(len(D)-4):
    if D[i]==0xE8: c[BASE+i+5+int.from_bytes(D[i+1:i+5],"little",signed=True)]+=1
for t in (0x7CF7E8,0x7CF7FB,0x7CF7E9,0x7CF800): print(hex(t),c[t])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
WRITE={"mov","add","sub","and","or","xor","inc","dec","neg","not","shl","shr","sar","sal","rol","ror","imul","bts","btr","btc","adc","sbb","xchg"}
acc=[]
for ins in md.disasm(rd(0x7CF7E8,0x400),0x7CF7E8):
    for j,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM and op.mem.disp==0xC:
            acc.append((hex(ins.address),ins.mnemonic,ins.op_str,ins.reg_name(op.mem.base) if op.mem.base else "none","W" if j==0 and ins.mnemonic in WRITE else "R"))
    if ins.mnemonic=="ret": break
print(" accesses total/R/W",len(acc),sum(1 for x in acc if x[4]=="R"),sum(1 for x in acc if x[4]=="W")); [print(x) for x in acc]
# A2/A3 from prolog, true boundaries
for ins in md.disasm(rd(0x7D0F45,0x134),0x7D0F45):
    if ins.address in (0x7D0F49,0x7D0F8E,0x7D0FD4,0x7D0FD5,0x7D1018,0x7D1019):
        print(" A2A3",hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str)
PY
```
