# R209S18 跨家族只读审计（deepseek / audit）

- 对象：`ra2bench/gamemd.exe`，4825360 B，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（本轮复算一致）
- 段表（`_r185/pe185.py` 动态推导）：`.text` 0x401000..0x7e1000(raw 0x3e0000) / `.rdata` 0x7e1000..0x812000 / `.data` 0x812000..0x87e000 文件尾，虚拟尾 0xb79be4 / `.rsrc` 0xb7a000..0xb93000 / `.detour` 0xb93000..0xb96000
- 附加事实：FileHeader.Characteristics=0x032f（0x2000 CLEAR，非 DLL）、OptionalHeader.Subsystem=2、AddressOfEntryPoint=0x7cd80f、`RELOCS_STRIPPED` 置位、DataDirectory 中 export/exception/security/basereloc/tls/loadcfg/delayimp/clr 全 0
- 只读：本轮未写入除本文件之外的任何仓库文件。全部结论均为复算所得，非引用。

---

## 判定总表

| 主张 | 判定 | 一句话 |
|---|---|---|
| C1 唯一调用者=WinMain | **TRUE** | 唯一 E8 站点 0x7cd8ea 复现；全镜像 E9/指针表均 0；四实参推导成立 |
| C2 「E8 站点=0」是假阴性 | **TRUE（数字）/ PARTIAL（根因措辞）** | 块敏感性数字全对；但决定性因素是 `skipdata=False`，与 `disasm_lite` 无关 |
| C3 0x7f7c70 = IPersist（三线） | **TRUE（字节面）/ 名称需降级 / 一处「统一」不成立** | 详见 C3 |
| C4 0xa8e8c8 是 BSS 工厂槽位 | **TRUE** | r2o=None、恰 2 个 dword 站点，且额外找到写入值 0x7ea564 |
| C5 执行员 #670 复核 | **PARTIAL** | type16=1032 我方对（它错）；78/84/6 全对；但「全镜像 GUID 文本 0 个」**FALSE（有 4 个 ANSI）** |
| C6 执行员 #671 纠错 | **TRUE** | 纠错成立；4 与 64 两个数复现（64 = 4×mov + 60×push） |

---

## C1 — 0x6bb9a0 的唯一调用者 = WinMain：**TRUE**

复算数字：

1. `.text` 0x401000..0x7e1000 逐字节线性扫描 `E8/E9 + rel32` 目标 == 0x6bb9a0：**命中 1 个**
   - VA=0x7cd8ea，字节 `e8b1e0eeff`，rel32=-1122127 (0xffeee0b1)，校验 0x7cd8ea+5-1122127 = 0x6bb9a0 ✓
2. 同口径扫描 `.rdata` / `.data` / `.detour`：**各 0 命中**（排除 E9/跨段漏计）
3. 全镜像 dword == 0x6bb9a0 的指针站点：**0 个**（无 dword 指针表，排除「间接调用漏计」）
4. `skipdata=True` + 64 KB 分块（skipdata 版不丢块）重扫全 `.text`：**仍命中 1 个，同在 0x7cd8ea** —— 唯一性不依赖扫描器
5. 入口：AddressOfEntryPoint=0x3cd80f → VA 0x7cd80f；Characteristics 0x032f 的 0x2000 位 CLEAR（非 DLL）；Subsystem=2 ✓
6. 四实参：0x7cd8dd..0x7cd8ea 指令序列

```
0x7cd8bc lea  eax,[ebp-0x5c]         ; STARTUPINFO 栈上
0x7cd8c0 call dword [0x7e1264]       ; KERNEL32!GetStartupInfoA  (IAT 解析确认)
0x7cd8c6 call 0x7d5a68
0x7cd8cb mov  [ebp-0x64],eax
0x7cd8ce test byte [ebp-0x30],1      ; si.dwFlags & STARTF_USESHOWWINDOW (si+0x2c)
0x7cd8d4 movzx eax,word [ebp-0x2c]   ; si.wShowWindow (si+0x30)
0x7cd8da push 0xa / pop eax          ; 否则常量 0xa (SW_SHOWDEFAULT)
0x7cd8dd push eax                    ; arg4 nCmdShow
0x7cd8de push dword [ebp-0x64]       ; arg3
0x7cd8e1 push esi                    ; arg2 hPrevInstance=0 (esi: 0x7cd88b xor esi,esi 后未改)
0x7cd8e2 push esi                    ; --- 这一个是给 GetModuleHandleA(NULL) 的实参 ---
0x7cd8e3 call dword [0x7e1240]       ; KERNEL32!GetModuleHandleA
0x7cd8e9 push eax                    ; arg1 hInstance
0x7cd8ea call 0x6bb9a0
```

- IAT 反查：0x7e1240→`KERNEL32.dll!GetModuleHandleA`、0x7e1264→`GetStartupInfoA`、0x7e1280→`GetCommandLineA`、0x7e1288→`GetVersion`（共 16 个 DLL / 372 个 IAT 槽位）
- 结论：arg1=hInstance=GetModuleHandleA(NULL) ✓、arg2=0 ✓、arg3=[ebp-0x64] ✓、arg4=wShowWindow 或 0xa ✓。
- 需注意的**语义边界**：`[ebp-0x64]` 的来源是 `call 0x7d5a68` 的返回值（本轮未展开其体）。把它命名为 `lpCmdLine` 属 CRT/Wine 约定推断（strong），字节面只能证明它是第 3 个实参；这不是 E8 唯一性结论的一部分，不影响 C1 判定。
- 残余不可排除项：BSS/运行期计算出的函数指针可静态不可见（本镜像 `RELOCS_STRIPPED`，无重定位表可查）；静态侧只能断言「无任何文件背书的字面量指针」。

最小复算命令：

```bash
python3 -c "
import struct
R=open('ra2bench/gamemd.exe','rb').read(); T=R[0x1000:0x1000+0x3e0000]
h=[hex(0x401000+i) for i in range(len(T)-4)
   if T[i] in (0xE8,0xE9) and 0x401000+i+5+struct.unpack_from('<i',T,i+1)[0]==0x6bb9a0]
print('E8/E9 hits',h)
print('dword ptr-table hits',sum(R.count(struct.pack('<I',0x6bb9a0),o,o+0x3e0000) for o in (0x1000,)))
print('raw@0x7cd8ea',R[0x7cd8ea-0x400000:0x7cd8ea-0x400000+5].hex())"
```

---

## C2 — 上一段「E8 站点=0」是假阴性：**TRUE（数字） / PARTIAL（根因）**

复算数字（`disasm_lite`，无 skipdata，按块推进）：

| 块大小 | 命中 0x6bb9a0 | 出现提前停住的块数 |
|---|---|---|
| 0x1000 | **1**（0x7cd8ea） | 637 |
| 0x4000 | **1** | 171 |
| 0x10000 | **0** | 51 |
| 0x40000 | **0** | 14 |
| 整段 0x3e0000 | **0** | 1 |

块 0x7c1000..0x7d1000：

- lite：**7002 条**，末字节结束于 **0x7c5d92**（最后一条为 `0x7c5d91: c3 ret`，1 字节）
- strict + `skipdata=True`：**23361 条**，其中 5 条为 `.byte` 伪指令，**首条 skipdata 恰在 0x7c5d92，字节 `fe`**；该块内正确解出 `0x7cd8ea e8b1e0eeff call 0x6bb9a0`
- 不可解码性确认：0x7c5d92 起 `fe ff` → `FE` 属 group-4（仅 /0 inc、/1 dec），ModRM.reg=111 非法 → 单条即不可解码；capstone 对 2 字节 `feff` 单解返回 0 条

**对根因措辞的修正（重要）**：
在同一块上用 **非 lite 的 `md.disasm`（不带 skipdata）** 复测，得到完全相同的 7002 条 / 止于 0x7c5d92。即：
- 决定性开关是 **`skipdata`**，不是 `disasm_lite`；`disasm_lite` 与 `disasm` 在「不可解码即停」这一行为上**无差异**，不存在 lite 特有 API 语义差异；
- 「整块静默停止」的准确表述是「在块内首个不可解码字节处停止」，且这是**普遍**现象（64 KB 口径下 61 个块有 51 个提前停住），不是个别块的特例。
所以：数字全对，把根因归到 `disasm_lite` 属于错因；正确写法是 `skipdata=False`（缺省值）导致解码器遇非法 ModRM 立即终止。

函数体：0x6bb9a0..0x6bec49，`addr < 0x6bec44` 共 **3745** 条（与主张一致），末条为 `0x6bec44 e9 679a0f00 jmp 0x7b86b0`（→0x7b86b0），其后再 3746 条口径含此 jmp；0x6bec49..0x6bec4d 为 4 个 `90` 对齐。即「3745 条 + 尾部 jmp」是「不计尾部 jmp」的计数约定，数值自洽。

最小复算命令：

```bash
python3 -c "
import capstone,struct
R=open('ra2bench/gamemd.exe','rb').read(); T=R[0x1000:0x1000+0x3e0000]
for sk in (False,True):
    m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); m.skipdata=sk
    for bs in (0x1000,0x10000,0x40000,0x3e0000):
        hit=0;b=0
        while b<len(T):
            for ins in m.disasm(T[b:b+bs],0x401000+b):
                if ins.size==5 and ins.bytes[0] in (0xE8,0xE9) and ins.address+5+struct.unpack_from('<i',ins.bytes,1)[0]==0x6bb9a0: hit+=1
            b+=bs
        print('skipdata=%s bs=%#x hits=%d'%(sk,bs,hit))
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
B=T[0x7c1000-0x401000:0x7d1000-0x401000]
print('lite',sum(1 for _ in m.disasm_lite(B,0x7c1000)),'stopbyte',hex(B[0x7c5d92-0x7c1000]))"
```

---

## C3 — 0x7f7c70 的接口名：**字节面 TRUE；命名应降级为 strong；「统一 mov [eax],ebx」不成立**

### (a) 字节面 — TRUE

```
0x7f7c70: 0c010000 0000 0000 c000000000000046  → {0000010C-0000-0000-C000-000000000046}  (.rdata)
```
data1=0x010C、data2=0x0000、data3=0x0000、data4=C000-000000000046 逐字节一致。

### (b) 表结构面 — TRUE（字节层面）

连续 4 个 16 字节槽（0x7f7c70 起 64 字节原文 `0c01000000000000c0000000000000460901000000000000c0000000000000460000000000000000c0000000000000460100000000000000c000000000000046`）：

| 槽 | VA | data1 | 16 字节 |
|---|---|---|---|
| +00 | 0x7f7c70 | 0x010C | `0c01000000000000c000000000000046` |
| +16 | 0x7f7c80 | 0x0109 | `0901000000000000c000000000000046` |
| +32 | 0x7f7c90 | 0x0000 | `0000000000000000c000000000000046` |
| +48 | 0x7f7ca0 | 0x0001 | `0100000000000000c000000000000046` |

顺序 010C/0109/0000/0001 与主张一致；四者 data2=data3=0、data4 相同。

**降级要求（明确回答卡片提问）**：
字节只能自证「4 个 16 字节常量，data1 依次 0x010C/0x0109/0x0000/0x0001，data4 全为 C000-000000000046」。
「0x010C ⇒ IPersist、0x0109 ⇒ IPersistStream、0x0000 ⇒ IUnknown、0x0001 ⇒ IClassFactory」**属 OLE/COM 外部规范知识，不自证**。
建议分级：**字节同一性 = proven；接口名映射 = strong（外部规范）**，不要写成 proven/self-evident。理由：本镜像内没有任何字符串或 PDB 能把 0x010C 与字面 "IPersist" 绑在一起（见 C5：全镜像无 `IPersist` 相关字符串资源；RT_STRING=0）。

### (c) 消费面 — 基本 TRUE，一处需修正

IID 分发器 0x410260..0x4102fa 逐条复算：

```
0x410278 mov ecx,4 ; 0x41027d mov edi,0x7f7c90 ; 0x410290 repe cmpsd ; 0x410294 mov [eax],ebx
0x410297 mov ecx,4 ; 0x41029c mov edi,0x7f7c80 ; 0x4102a5 repe cmpsd ; 0x4102a9 mov [eax],ebx
0x4102ab mov ecx,4 ; 0x4102b0 mov edi,0x7f7c70 ; 0x4102b9 repe cmpsd ; 0x4102be mov [eax],ebx
0x4102c0 mov esi,edx ; 0x4102c2 mov ecx,4 ; 0x4102c7 mov edi,0x7e9ae0 ; 0x4102ce repe cmpsd
   → 0x4102d4..0x4102df：命中时 lea ecx,[ebx+4] / 否则 xor ecx,ecx ; 0x4102df mov [eax],ecx
0x4102e1 cmp dword [eax],0 ; 0x4102e6 mov eax,0x80004002 (E_NOINTERFACE) ; 0x4102f2 call [eax+4]
0x4102f8 ret 0xc             ; 体末 0x4102fa ✓（其后 0x4102fb 起为 90 填充）
```

- 比较顺序 0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0 ✓；前三者命中后 `mov [eax],ebx` ✓
- **修正**：第 4 个分支（0x7e9ae0）命中后是 `mov [eax],ecx`，其中 `ecx=[ebx+4]`（0x4102d8 `lea ecx,[ebx+4]`），即返回对象 +4 处的第二接口而非对象基址。主张的「命中后**统一** mov [eax],ebx」不成立（3/4 成立）。这不影响「0x7f7c70 是 COM 接口 IID 比较表的一员」这一定性。
- 0x7e9ae0 = {170DAC82-12E4-11D2-8175-006008055BB5}（.rdata）
- 同模板兄弟站点：`mov edi,imm32` 操作码分别在 0x4f68c8 / 0x5125dc / 0x55aa2c（主张写的 0x4f68c9/0x5125dd/0x55aa2d 是 **imm32 字段偏移**，比指令起点 +1；两者说的是同一处，但记法要统一）。三者确实都把 0x7f7c70 与 0x7f7c80 并列比较：0x4f68c8(70)→0x4f68df(80)、0x5125dc(70)→0x5125f0(80)、0x55a9f6(80)→0x55aa2c(70)；三者首项均含 0x7f7c90。

最小复算命令：

```bash
python3 -c "
import capstone,struct
R=open('ra2bench/gamemd.exe','rb').read()
for va in (0x7f7c70,0x7f7c80,0x7f7c90,0x7f7ca0,0x7e9ae0):
    b=R[va-0x400000:va-0x400000+16]; d1,d2,d3=struct.unpack('<IHH',b[:8])
    print(hex(va),b.hex(),'{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[8:10].hex(),b[10:].hex()))
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
for i in m.disasm(R[0x410260-0x400000:0x410305-0x400000],0x410260): print(hex(i.address),i.mnemonic,i.op_str)" | head -45
```

---

## C4 — 0xa8e8c8 是 BSS 预留工厂槽位：**TRUE**

复算数字：

- `sec_of(0xa8e8c8)=None`、`r2o(0xa8e8c8)=None`、`where=virt-only`；落在 `.data` 虚拟区间 0x812000..0xb79be4 内、文件尾 0x87e000 之外 ✓ → 静态无文件背书，vptr 不可见 ✓
- 全镜像 dword == 0xa8e8c8 的站点 **恰 2 个，均在 .text**：
  - 0x4e7ce2：`0x4e7ce0 c705c8e8a800 64a57e00` = `mov dword [0xa8e8c8], 0x7ea564`
  - 0x6bc436：`0x6bc435 68c8e8a800` = `push 0xa8e8c8`，位于 0x6bb9a0 体内、`CoRegisterClassObject` 实参序列（0x6bc43a push 0x7e9520 = {B45A4A81-86DA-11D1-B706-00A024DDAFD1}；IAT 0x7e15d8 = ole32!CoRegisterClassObject）✓

额外（超出主张、对定性有利）证据：
- 唯一写入值 0x7ea564 在 `.rdata`，其首 dword = **0x429210（.text）**，即该静态对象首字段是代码指针；`dw(0x7ea560)=0x8023b8`、`[0x8023b8+12]=0x823ef8` 形态与 RTTI CompleteObjectLocator 一致（signature 字段为 0，属无 RTTI 变体）。因此「静态类对象、运行期赋值」这一定性得到加强，但**「它是什么类/工厂」仍不能静态证明**——主张原文的保守结论正确。

最小复算命令：

```bash
python3 -c "
import struct
R=open('ra2bench/gamemd.exe','rb').read(); p=struct.pack('<I',0xa8e8c8)
print('file-backed?', 0x812000<=0xa8e8c8<0x87e000)
print('sites',[hex(0x401000+i) for i in range(len(R)-4) if R[i]==p[0] and R[i:i+4]==p])
print('writer', R[0x4e7ce0-0x400000:0x4e7ce0-0x400000+10].hex())
print('value 0x7ea564 first dword', hex(struct.unpack_from('<I',R,0x7ea564-0x400000)[0]))"
```

---

## C5 — 执行员 #670 结论复核：**PARTIAL**

按 4 层（type→name→lang→data entry）完整遍历 `.rsrc`（root 于 raw 0x47e000，DataDirectory[2] rva=0x77a000 size=98600）：

| 项 | #670 报 | 我方复算 | 判定 |
|---|---|---|---|
| 叶子数 | 113 | **113** | ✓ |
| 类型集合/计数 | {1:1,3:7,4:1,5:98,12:1,14:4,16:1} | **完全一致** | ✓ |
| RT_STRING(6) | 0 | **无 type 6** | ✓ |
| type1 字节数 | 308 | **308**（type1/name8/lang0x409 size=308） | ✓ |
| type16 字节数 | 308 | **1032**（type16/name1/lang0x409 size=1032） | **它错，我方对** |
| 全镜像 GUID 文本 | 0 个 | **4 个 ANSI 全 GUID 文本** | **它错** |
| CLSID 字面量 8 | 8 | 未复现该口径（见下） | 未复算一致口径 |
| call esi 段数 | 78 段 / 78 唯一 rclsid | **78 / 78（唯一 rclsid 地址 78，唯一 data1 78）** | ✓ |
| 我方多出的 84 | — | **84 = 78 + 6** | ✓ |

type16=1032 的依据（原始 DataEntry）：`type=16 name=1 lang=0x409 DataRVA=0x77b5f0 Size=1032`；type1 为 `DataRVA=0x791fd8 Size=308`。#670 把 308 串到 type16 行上，属实错配。

**「全镜像 GUID 文本 0 个」为 FALSE**。ANSI 36 字符 GUID 文本共 4 处，全部在 `.data`：

| 文件偏移 | VA（.data，VA=off+0x400000） | 文本 |
|---|---|---|
| 0x41f3e0 | 0x81f3e0 | `48BC11BD-C4D7-466b-8A31-C6ABBAD47B3E` |
| 0x41f498 | 0x81f498 | `D6E7FC97-64F9-4d28-B52C-754EDF721C6F` |
| 0x440eb0 | 0x840eb0 | `01AF9993-3492-11d3-8F6F-0060089C05B1` |
| 0x440f14 | 0x840f14 | `29e3bb2a-2f36-11d3-a72c-0090272fa661` |
- 加花括号 `{...}` 形式：0 处；UTF-16LE 形式：0 处（与 RT_STRING=0 自洽）。
- 因此它「0 个」的成因大概率是只用 UTF-16/带花括号口径搜过，或只搜 `.rsrc`。修正后：**ANSI 全 GUID 文本 4 个**。
- 「CLSID 字面量 8 个」我没有找到能得出 8 的口径：全 GUID 文本 4、`XXXXXXXX-XXXX` 短形 4，二者都为 4。**未复算一致口径，不做判断**（不猜）。

84 与 78 的差额与位置：

- 差额 **确为 6**；位置**逐一对上** 0x6bbf3d / 0x6bbf7a / 0x6bd8ac / 0x6bd8b8 / 0x6bec0a / 0x6bec1c ✓
- 但「前置形态为 ecx/edx/eax 等**非 imm**」**不准确**，实测：

```
0x6bbf3d  push ecx                 (ecx=[0xb0bce8])      非 IID
0x6bbf7a  push edx                 (edx=[0xb0bce8])      非 IID
0x6bd8ac  mov esi,[0x7e13ec] → USER32!GetSystemMetrics, 前置 push 0x13(19=SM_CXSCREEN)   ← 是 imm！
0x6bd8b8  push 0x2b(43=SM_CMONITORS) → call esi(GetSystemMetrics)                        ← 是 imm！
0x6bec0a  push eax  → esi=[0x7e11e0] KERNEL32!CloseHandle
0x6bec1c  push eax  → 同上（CloseHandle，重复释放两处资源 0xb0bce4/0xb0bce8）
```

即 6 段里有 2 段（0x6bd8ac 前的 `push 0x13`、0x6bd8b8 直接的 `push 0x2b`）确实以立即数传参；准确判据应是「前置 push 的立即数**不是 .rdata 指针**」，而不是「非 imm」。另外 0x6bd8ac/0x6bd8b8/0x6bec0a/0x6bec1c 这 4 段根本不是 COM 调用（`esi` = USER32!GetSystemMetrics / KERNEL32!CloseHandle），是同一寄存器被复用所致——这恰好说明 84 混入了非 COM 调用，COM 口径应为 78。

最小复算命令：

```bash
python3 -c "
import struct,re,capstone
R=open('ra2bench/gamemd.exe','rb').read(); rp=0x47e000
def ents(o):
    ch,tds,mv,nv,nn,ni=struct.unpack_from('<IIHHHH',R,rp+o)
    return [(struct.unpack_from('<I',R,rp+o+16+8*i)[0],struct.unpack_from('<I',R,rp+o+16+8*i+4)[0]) for i in range(nn+ni)]
n=0;big={}
for t,o1 in ents(0):
    for nm,o2 in ents(o1&0x7fffffff):
        for lg,o3 in ents(o2&0x7fffffff):
            n+=1; dv,sz,cp,rs=struct.unpack_from('<IIII',R,rp+(o3&0x7fffffff))
            big[t]=big.get(t,0)+1
            if t in (1,16): print('type',t,'name',nm,'size',sz)
print('leaves',n,'types',big)
print('ANSI GUID text',[m.group() for m in re.finditer(rb'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}',R)])
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); m.skipdata=True
T=R[0x1000:0x1000+0x3e0000]
L=list(m.disasm(T[0x6bb9a0-0x401000:0x6bec49-0x401000],0x6bb9a0))
print('call esi',sum(1 for i in L if i.mnemonic=='call' and i.op_str=='esi'))"
```

---

## C6 — 执行员 #671 的纠错复核：**TRUE**

我方对其纠错成立：

- 0x7f7c90 的 16 字节 = `0000000000000000c000000000000046`：data1=0，但 data4=**C000-000000000046**，全 16 字节非全零 → 是 {00000000-0000-0000-C000-000000000046}，**不是「零 GUID」**；0x7f7ca0 = {00000001-0000-0000-C000-000000000046} ✓
- 名称层面（同上 C3 的降级要求）：把 0x7f7c90 叫 IID_IUnknown、0x7f7ca0 叫 IClassFactory 依赖外部 OLE 规范（strong），字节面只能证明二者的 data1 是 0 与 1、data4 相同。
- 站点数复现：
  - 0x7f7c70 imm32 站点 **4 个**：`mov edi,imm32` 操作码 0x4102b0 / 0x4f68c8 / 0x5125dc / 0x55aa2c（imm32 字段 = 0x4102b1/0x4f68c9/0x5125dd/0x55aa2d，与主张记法一致），前置字节全为 `0xbf` ✓
  - 0x7f7c80 站点 **64 个** ✓，但构成需注明：**4 个 `0xbf`（mov edi,imm32）+ 60 个 `0x68`（push imm32）**。所以真正构成「IID 比较」的对照点只有 4 个，与 0x7f7c70 的 4 个对称；其余 60 个是 push 实参，不宜当作比较站点计数。
  - 顺带记录未被主张的两个数：0x7f7c90 站点 147、0x7f7ca0 站点 78。

最小复算命令：

```bash
python3 -c "
import struct
R=open('ra2bench/gamemd.exe','rb').read()
for va in (0x7f7c70,0x7f7c80,0x7f7c90,0x7f7ca0):
    p=struct.pack('<I',va); s=[]; i=R.find(p)
    while i>=0: s.append((hex(0x400000+i),hex(R[i-1]))); i=R.find(p,i+1)
    print(hex(va),'n=',len(s),s[:6])"
```

---

## 给 LEAD 的净结论

1. C1、C4、C6 可直接采信（TRUE）。
2. C2 判定 TRUE 但**根因必须改写**：不是 `disasm_lite` 的特异性，而是 `skipdata=False`；同时应补上「64 KB 口径下 51/61 个块都提前停住」这一普遍性，说明「E8 站点=0」不是一处意外，而是整个扫描方法失效。
3. C3 的「IPersist」标签请按 **strong（外部 OLE 规范）** 落账，不要标 proven；另 0x410260 第 4 分支（0x7e9ae0）存的是 `[ebx+4]`，不是 `ebx`，「统一 mov [eax],ebx」需删「统一」。
4. C5 需要**回退 #670 两处**：type16=1032（不是 308）、全镜像 ANSI GUID 文本 = 4（不是 0）；其余 113 / 类型集合 / 78 / 84-78=6 及 6 个位置全部成立，但 6 段的形态描述要由「非 imm」改为「push 的立即数不是 .rdata IID 指针」，并注明其中 4 段其实是 USER32/KERNEL32 调用（GetSystemMetrics / CloseHandle）而非 COM。

## 未复算项（如实声明）

- `0x7d5a68` 函数体未展开，故「[ebp-0x64] = lpCmdLine」只到「第 3 实参 + 由 0x7d5a68 返回值填充」的强度，未验到 GetCommandLineA 串联。
- #670「CLSID 字面量 8 个」的口径未复现（我得到 4/4），未做判断。
- 未做任何动态验证；本卡全部结论为静态复算。
