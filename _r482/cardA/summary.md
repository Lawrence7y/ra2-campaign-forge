# S482-R482-A · R91 三站点逐站点虚调用上下文静态取证 — 结论

## 判定：H3（偏 H4）—— 三站点均为 `mov reg,[reg]` 后 `call [reg+off]` 的手写函数指针/手写虚表模式，静态证据不足以证明是真正的对象虚方法调用

三站点字节、操作数与 R481 cardB 记录完全一致（见反控 `r481_op_match_all=True`），模式确实存在；但严格 H2 判据（调用前同一寄存器可静态推导为对象指针/构造返回值 + 虚表指针初始化 + 目标 dword 落在 `.text` + E8 入站指向函数入口）**没有一项完全闭合**：

- **S1 (0x4d1010 / 0x4d101a)**：`mov eax,[eax]` + `call [eax+8]`。前序 128B 内有 4 条 `mov [edi+off],imm32`，立即数全部落 `.rdata`（0x7e8b38/1c/14/0c），属于**对象内字段初始化/函数指针写入模式**；但 `call` 的基址 `eax` 来自 `mov eax,[eax]`（运行期内存取值），`[eax+8]` 的 dword 是运行期值，静态无法解出目标地址，E8 入站计数为 0（不指向函数入口）。后序 `test al,al` + `je` 消费结果，说明 `call` 返回布尔/状态。**有手写虚表特征，但不能证明是合法对象虚方法调用。**
- **S2 (0x6ba83b / 0x6ba83e)** 与 **S3 (0x6ba870 / 0x6ba87a)**：`mov edx,[edx]` + `call [edx+0x5c]`。前序 128B 内**无任何** `mov [reg+disp],imm32` / `lea reg,[addr]` / `mov reg,imm32` 初始化模式；`edx` 来自 `mov edx,[esp+0x294]` 后 `mov edx,[edx]`（运行期对象指针解引用）。调用以 `push ecx; push eax` + `mov ecx,[esp+...]`  prepara 参数，后序 `test eax,eax` / `mov [esp+off],eax` 消费结果，并在 0x6ba852 紧接另一条 `call [eax+0x60]`（同类手写虚调用链）。**无虚表初始化证据，目标 dword 运行期决定。**

三站点目标 `[reg+off]` 的 dword 均无法静态解析（基址寄存器来自内存取值，非 `lea/mov imm`），因此"目标是否落在 `.text`"不可静态断言。正控（`.rdata` 中 dword 指向 `.text`）实测 14,966 处，证明脚本的 dword→`.text` 判定逻辑有效；三站点因拿不到静态目标地址而无法套用该判定。

**H2 被排除**：缺静态对象身份、缺统一虚表初始化、目标地址不可静态落在 `.text`、E8 入站全 0。
**H4 部分成立**：是否真正对象虚方法调用、虚表内容与目标函数，需要运行期对象身份，留 win-main。
**H3 为当前最贴切判定**：三站点呈现手写函数指针/手写虚表回调模式（S1 有对象内函数指针写入，S2/S3 仅有对象指针解引用），但无严格自洽的 RTTI 虚表证据。

## 关键实测数字（复算命令见下）

- 文件：`ra2bench/gamemd.exe`，sha256=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，size=`4825360`，ImageBase=`0x400000`。
- 节表：`.text` VA=`0x401000` raw=`0x1000` vsize=`0x3df38d` rsize=`0x3e0000`；`.rdata` VA=`0x7e1000` vsize=`0x30074`；`.data` VA=`0x812000` vsize=`0x367be4`。
- 独立 R91 流式复扫：`.text` `disasm_lite` 扫描 `1,150,117` 条指令，命中 3 处，与 R481 完全一致：
  - S1 `mov 0x4d1010` (`8b00`) → `call 0x4d101a` (`ff5008`, `[eax+8]`)
  - S2 `mov 0x6ba83b` (`8b12`) → `call 0x6ba83e` (`ff525c`, `[edx+0x5c]`)
  - S3 `mov 0x6ba870` (`8b12`) → `call 0x6ba87a` (`ff525c`, `[edx+0x5c]`)
- 每站点前后各 24 条单地址 detail 反汇编已写入 evidence.json（`insns_before_24` / `call_detail` / `insns_after_24`）。
- 前序 128B 模式统计：S1 `mov_mem_imm32=4`（全部落 `.rdata`）、`lea=2`、`mov_reg_imm=1`；S2/S3 三项全 0。S1 的 4 条写入：0x4d0fa5/0x4d0fab/0x4d0fb2/0x4d0fb9 (`c707388b7e00` 等)。
- 后序 64B EAX 使用：S1 `eax_use=9`、`push=0`；S2 `eax_use=7`、`push=2`；S3 `eax_use=7`、`push=0`（文本 token 匹配 `eax`）。S2 在调用后 `test eax,eax` → `mov [esp+0x34],eax`；S3 `mov [esp+0x38],eax` → `mov eax,[esp+0x29c]` → `test eax,eax`。
- E8 入站计数：**6 个站点 VA 全部为 0**（原始字节 `E8+rel32` 精确目标匹配，扫描 `.text` 全段；可能含立即数误报，但实测为 0）。
- 虚表指针初始化候选（前序 128B `mov [reg+disp],imm32` 且 imm 落 `.rdata/.data`）：S1 4 条（0x7e8b38/1c/14/0c，落 `.rdata`），S2/S3 无。
- 槽位 dword：`resolved=False`（三站点均因基址运行期加载，无法静态解析）。
- 正控：`.rdata` 中 dword 落 `.text` 计数 = `14,966`（样例 0x7e1000→0x4107f6 等）。
- 反控：错锚 +1/+2 匹配数 = 0；末字节改为 01 后 `.text` 匹配数 = 0（S1/S2/S3 全 0）；`deadbeef` 计数 = 0。全部断言 PASS（`all_site_vas_in_text`、`call_bytes_start_ff`、`r481_ops_match_all`、`r91_rescan_finds_all_three`）。

## 复算命令

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r482/cardA/forensic.py > _r482/cardA/_digest.txt 2>&1
cat _r482/cardA/_digest.txt
cat _r482/cardA/evidence.json
```

## 仍缺证据（需 win-main 动态取证）

- 三站点 `[reg+off]` 在运行期的实际 dword 值（是否指向 `.text` 函数入口、目标函数是谁）。
- S2/S3 中 `edx` 解引用前的对象真实类型与构造路径（是否来自某个 C++ 对象、vptr 是否在运行期装入）。
- S1 中写入 `edi` 的 `.rdata` 立即数（0x7e8b38 等）在运行期是否作为虚表使用，以及 `[eax+8]` 是否指向该虚表第 4 槽。
- 三站点是否被 CRT/loader 在内存中重写或安装虚表（静态文件内不可观察）。
