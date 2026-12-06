# R294-A · GameType (0xa8b238) 值 0..5 → 游戏流程入口静态取证

## 范围与前提

- 镜像：`ra2bench/gamemd.exe`，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，ImageBase `0x400000`。
- 语料：`_r281_lead/insn.tsv`（1,392,706 行；未重新汇编 .text）。
- 已确立前提直接采用：`[0xa8b238]` = 存档属性 GameType；值集实测 `{0,1,2,3,4,5}`；消费方类 RTTI = `.?AVLoadOptionsClass@@`；虚表 `0x7ED2E4`（8 槽）；mode 立即数比较站点共 130 条（`cmp [mem],imm` 形态，分布 `1:5 2:1 3:3 4:117 5:4`）。
- 全部数字由 `_r294/a_probe.py`, `_r294/a_verify.py` 实测；`a_verify.txt` = 10 PASS / 0 FAIL（6 正向 + 4 反向）。反向断言 N1（0x55DACB 不在虚表且无 4 字节常量命中）、N3（slot0 不读 GameType）、N4（无 `cmp [0xa8b238],0`）、N2（mode5 字面量不等于 SAVEGAME.NET）在判据写错时会 FAIL。

## 结论摘要（先给答案）

**关键判定：`[0xa8b238]` 不是“当前正在进行的游戏流程类型”，而是“存档/会话所用的游戏模式枚举”**。它由初始化状态机与对话框分支写入，由 LoadOptionsClass（存档/载入对话框）及网络多人代码分支读取。值 3/4 在宿主 `0x55DACB..0x55DEC7` 中以 `cmp eax,3 / cmp eax,4` 分派不同分支，是唯一把具体值直接绑定到对话框消费逻辑的位置。值 5 与 Skirmish Session.Options 的写/读严格对称（强锚点）。值 1、2、0 只能由写入上下文与调用字面量旁证，置信度较低。

### 逐值汇总表

| 值 | 流程语义（判定） | 证据类型 | 关键地址 / 字面量 VA | 文本或目标 | 置信度 |
|---|---|---|---|---|---|
| 0 | 无模式 / 未初始化（对话框取消或默认分支）；非独立“载入流程” | 立即数写入 + 分支来源 | 写 `0x5efdc3`（`mov [0xa8b238],0`）；来源 `0x5efdb8 jne 0x5efdc3`；槽 +0x10 `0x559ed0` push `0x820dac` | `SAVEGAME.NET`（存档对话框文件后缀） | 中（写入点确定；“取消/默认”语义由分支推断，无独立字面量直证） |
| 1 | 调制解调器 / 拨号网络会话（Modem/null-modem 流程） | 字面量（宿主 push） | `cmp [0xa8b238],1` @ `0x5f0865`；宿主 `0x5f0848` push `0x8320d8` / `0x831e84` | `Upshifting to 38400\n` / `D:\ra2mdpost\NullDlg.CPP`；另有 `Detect_Modem failed`、`Ready to dial`、`Dial_Modem returned 'DIAL_CONNECTED'` 等拨号序列字面量 | 中（字面量宿主唯一且语义强，但值 1 亦出现在帧同步等待，故非唯一功能标识） |
| 2 | 录制/回放会话（Recording / Replay） | 字面量（宿主 push） | `cmp eax,2` @ `0x52e1c4`；宿主 `0x52e185` push `0x82637c` / `0x8262cc`；`cmp eax,2` @ `0x48cf26` push `0x81d514` | `Loaded recording values for scenario : %s\n` / `About to load a %d player game.\n`；`Game loop finished. Average FPS = %d\n` | 中（Init.CPP 状态机把录制模式与值 2 绑定；缺独立“Replay”对话框名） |
| 3 | 局域网/网络对战会话（Scenario 文件传输 + 联网等待） | 字面量 + 写入点 + 宿主分支 | 写 `0x52dd7f`、`0x52e3c6`（`mov [0xa8b238],3`）；`cmp [0xa8b238],3` @ `0x68614c` push `0x83d838` = `D:\ra2mdpost\Scenario.CPP`；@ `0x693c1e` push `0x83e8f8` = `Getting file from host\n`；宿主 `0x55ddaf cmp eax,3` | `Scenario.CPP` / `Getting file from host\n` / `Requesting file download\n` | 高（写入点 + 多个网络文件传输字面量 + 对话框宿主独占比较，三重锚定） |
| 4 | 战役（Campaign）游戏流程 | 字面量 + 写入点 + 宿主分支 + 分支内字符串 | 写 `0x52dd61`（`mov [0xa8b238],4`）；`cmp [0xa8b238],4` @ `0x46fcfd` push `0x81b304` = `D:\ra2mdpost\CampScor.cpp`；宿主 `0x55ddb4 cmp eax,4`；宿主体内 `0x55dbcd cmp [0xa8b238],edi`；`0x5e3e73` 宿主 push `@@@@ Decoding cooperative campaign game options %s\n` / `Setting Campaign info for Mode %d: %s\n`；`0x59612f` push `RandomMap` | `CampScor.cpp`（战役计分） / `@@@@ Decoding cooperative campaign game options %s\n` | 高（117/130 比较站点占绝对多数，且写入点与战役计分/合作战役解码字面量一致） |
| 5 | Skirmish（遭遇战）会话选项流程 | 字面量（写/读对称） | `cmp [0xa8b238],5` @ `0x67e3bd` push `0x83d5dc`；@ `0x67f72e` push `0x83d634`；写 `0x52e10f`；`0x67e6db` push `0x83d600` | `Writing Skirmish Session.Options\n` / `Reading Skirmish Session.Options\n` / `LOADING GAME [%s] - Complete\n\n` | 高（同名选项节的写/读对称对，仅 mode5 分支执行；`m13_mode5.py` S1/S2/S8 独立复算） |

### 缺证说明

- 值 0、1、2 均**无独立对话框名称字面量**（如 `LOADING GAME`/`SAVING GAME` 字符串是 LoadOptionsClass 类资源，不专属于某个值）。其判定依赖：① 写入点立即数/寄存器初值（0@`5efdc3`、2@`5efd95 esi=2`、1@`5efdf6 esi`源自 `xor esi,esi`+后续分支）；② 宿主函数内紧邻的 push 字面量语义。值为低置信度的原因是：这些字面量宿主同时也被其他值共享（例如帧同步等待同时比较 1 与 2），无法从静态语料唯一反推“具体对话框过程”。若需提升置信度，需要 win-main 节点动态采样对话框标题/HWND，本卡不可执行。
- 值 1 的特殊性：`0x6484e4` 宿主同时出现 `Waiting for player %d on frame %d` / `All players have finished - ready to proceed to score screen`（帧同步流程），与调制解调器拨号字面量共存于不同宿主。因此“值 1 = 拨号流程”不是唯一解释；更稳妥的弱判定是“值 1 属于联网会话的子模式（拨号/帧同步）”。

## 步骤 1 · slot0 与宿主 0x55DACB 函数体

产物：`_r294/A_body.txt`（405 行，完整 44 + 309 条指令）。

- `0x55A0D0`（slot0，44 条）：`mov [edi],0x7ed2e4` 设置虚表；遍历 `[edi+0x24]` 指针数组逐个 `call 0x7c8b3d`（operator delete）；释放 `[edi+4]`、`[edi+0xd]`；`ret 4`。**无 `[0xa8b238]` 引用，无 push 字面量，5 个 jcc 均为析构清理分支**。结论：slot0 = LoadOptionsClass 析构函数，不消费 GameType。
- `0x55DACB`（宿主 309 条，入口无调用者，真实入口为 `0x55d9xx` 一段）：
  - `[0xa8b238]` 引用 2 处：`0x55dbcd cmp [0xa8b238],edi`（与 `edi=0` 比较，即“模式为 0”才进入特定分支）、`0x55ddaa mov eax,[0xa8b238]` 后 `0x55ddaf cmp eax,3` / `0x55ddb4 cmp eax,4` 分派。
  - 36 个 jcc；**push 字面量 0 条** —— 宿主本身不 push 字符串，故“对话框身份”不能由宿主字面量直接给出，须靠分支调用的callee与虚表归属。
  - `cmp [0xa8b238],edi`（edi=0）分支继续检查 `[0xa8b230]` 会话对象的 `+0x125c` 文件名并调用 `0x7c8df0`（字符串拷贝）；说明 mode0 走“无会话文件名”路径。
  - `cmp eax,3` 与 `cmp eax,4` 共用目标 `0x55ddb9`，该处取 `[0xa8b23c]`（当前会话指针），调用其虚方法 `[vtable+4]` 查询，并根据 `[eax+0x130]==1` 与 `test byte [eax+0x12c],0x18` 决定是否 `push 2; push 0; call 0x65c7e0`（设置会话状态）。**这是唯一把 GameType 值 3/4 与对话框消费逻辑绑定的静态位点**。
  - 入口无调用者：4 字节小端 `struct.pack('<I',0x55dacb)` 在镜像中 **hits=0**（`a_ptr_tables.txt`），说明 `0x55DACB` 不是函数指针表项，而是某个大函数内部的分支目标（`0x55dac4 jne 0x55dacb`）。对照 8 槽虚表，0x55DACB 不在其中。

## 步骤 2 · LoadOptionsClass 8 个槽的字面量与流程判定

产物：`_r294/a_slots.txt`。`S.off(0x7ed2e4)` 修正后（原 `a_ptr_tables.txt` 用错段映射得到 None；`a_verify.py` A2 复算正确）读得 8 槽 = 前提所列。RTTI `0x829e80+8` = `.?AVLoadOptionsClass@@`（A1 PASS）。

| 槽 | 入口 | 指令数 | push 字面量 | 流程判定 |
|---|---|---|---|---|
| +0x00 | `0x55A0D0` | 44 | 无 | 析构函数（释放字符串/数组） |
| +0x04 | `0x559D60` | 66 | `0x829f5c` = `D:\ra2mdpost\LoadDlg.CPP` | LoadOptionsClass 构造/初始化（调试断言来自 LoadDlg.CPP）；体内 1 处 `[0xa8b238]` 引用 |
| +0x08 | `0x559E40` | 35 | `0x829f5c` = `D:\ra2mdpost\LoadDlg.CPP` | Load 对话框相关处理（断言来源 LoadDlg.CPP） |
| +0x0C | `0x559EB0` | 6 | 无 | 6 条的小方法（虚析构或 getter） |
| +0x10 | `0x559ED0` | 115 | `0x820dac` = `SAVEGAME.NET` | **存/读档文件名后缀构造**（SaveGame 网络存档）；这是与 GameType 值最直接相关的槽 |
| +0x14 | `0x55A050` | 6 | `0x829f5c` = `D:\ra2mdpost\LoadDlg.CPP` | LoadDlg.CPP 小方法（断言来源） |
| +0x18 | `0x55A070` | 6 | `0x829f5c` = `D:\ra2mdpost\LoadDlg.CPP` | 同上 |
| +0x1C | `0x55A090` | 6 | `0x829f5c` = `D:\ra2mdpost\LoadDlg.CPP` | 同上 |

说明：`D:\ra2mdpost\LoadDlg.CPP` 是编译器 `__FILE__` 字符串，只在调试/断言路径 push，不能单独用来区分 5 个小槽的具体功能；唯一有语义区分度的是 +0x10 的 `SAVEGAME.NET`。

## 步骤 3 · 全语料两类比较站点按值分组

产物：`_r294/a_cmp_sites.txt`（116 行）、`_r294/a_anchor_sites.txt`、`_r294/a_verify.txt`。

- 模式 A `cmp dword ptr [0xa8b238], IMM`：**130 条**（`1:5, 2:1, 3:3, 4:117, 5:4`）。
- 模式 B `mov eax,[0xa8b238]; cmp eax,IMM`：**56 条**（`1:4, 2:3, 3:39, 4:9, 5:1`）。
- 全部立即数取值集合 = `{1,2,3,4,5}`（模式 A 中无 `0`，与反向断言 N4 一致；值 0 通过寄存器比较 `cmp [0xa8b238],edi(edi=0)` 检测）。

每组前 3 站点宿主及唯一字面量（完整列表见 `a_cmp_sites.txt`）：

- **值 1**（5 站）：`0x5f0865` 宿主 `0x5f0848`（`Upshifting to 38400\n`, `D:\ra2mdpost\NullDlg.CPP`, `Ready to dial\n`）；`0x5f0951` 宿主 `0x5f0934`（`Upshifting to 19200\n`, `Detect_Modem failed at 19200\n`）；`0x6484e4` 宿主 `0x648388`（`Entering wait loop\n`, `Waiting for player %d on frame %d\n`）。
- **值 2**（1 站）：`0x48cfdc` 宿主 `0x48cfd0`，无 push 字面量（相邻 B 型 `0x48cf26` 宿主 push `Game loop finished. Average FPS = %d\n`）；B 型 `0x52e1c4` 宿主 push `Loaded recording values for scenario : %s\n`, `INTRO`, `About to load a %d player game.\n`。
- **值 3**（3 站）：`0x540075` 宿主无字面量；`0x68614c` 宿主 `0x68604c` push `D:\ra2mdpost\Scenario.CPP`；`0x693c1e` 宿主 `0x693b70` push `Getting file from host\n`, `Requesting file download\n`, `Timeout waiting for REQ_SCENARIO packet send\n` 等网络传输字面量。
- **值 4**（117 站，前 3）：`0x448524` 宿主无字面量；`0x46fcfd` 宿主 `0x46fc00` push `D:\ra2mdpost\CampScor.cpp`；`0x470bbb` 宿主无字面量。另有 `0x5e3e73` 宿主 push `@@@@ Decoding cooperative campaign game options %s\n` / `Setting Campaign info for Mode %d: %s\n`（强语义锚点，见 `m12.txt`）。
- **值 5**（4 站）：`0x5d614f` 宿主无 push 字面量；`0x67e3bd` 宿主 push `Writing Skirmish Session.Options\n`；`0x67f72e` 宿主 push `Reading Skirmish Session.Options\n`；`0x687b18` 宿主 push `TMCJ4F.INI` / `Official` / `Basic`（规则/平衡性选项，见 `m13_mode5.py` S3）。

## 步骤 4 · 0x55DACB 宿主与指针表检查

产物：`_r294/a_ptr_tables.txt`、`_r294/a_ptr_recheck.txt`。

- `0x55DACB` 4 字节小端常量在镜像中出现 **0 次**：既不在虚表，也不在任何函数指针表/跳转表。它由 `0x55dac4 jne 0x55dacb` 直接分支进入，是大函数内部 label；其“宿主”为 `0x55d9xx..0x55dec7` 的一段游戏启动/进度处理流程。
- 虚表 `0x7ED2E4` 常量出现 3 次（VA `0x558772`、`0x55879b`、`0x55a0d8`）：前两处是 `mov ecx,0x7ed2e4` 立即数（构造 LoadOptionsClass 时设置 vptr 的指令编码），第三处是 slot0 内 `mov dword ptr [edi],0x7ed2e4`。**没有发现额外的对象实例虚表**。
- 宿主 `0x55DACB` 确实不是独立对话框过程：虚表 8 槽均不含它，且 `c.callers(0x55dacb) == []`。

## 复算与证据清单

| 文件 | 内容 |
|---|---|
| `_r294/A_body.txt` | slot0 + 宿主完整函数体（405 行）及 read/cmp/jcc/literal 分类统计 |
| `_r294/a_slots.txt` | 8 槽字面量与 GameType 引用计数 |
| `_r294/a_cmp_sites.txt` | 两组模式全量统计、按值分组前 3 站点宿主字面量 |
| `_r294/a_ptr_tables.txt` / `a_ptr_recheck.txt` | 虚表 12 槽 dump、两个常量的全镜像 4 字节搜索 |
| `_r294/a_mode0.txt` | 全部 `[0xa8b238]` 写入指令清单 + mode0 字面量候选 |
| `_r294/a_mode12.txt` | mode2/mode1 寄存器初值与写入上下文 |
| `_r294/a_anchor_sites.txt` | 值 1..5 各选取的锚点宿主字面量 |
| `_r294/a_verify.py` / `a_verify.txt` | 6 正向 + 4 反向断言（10 PASS / 0 FAIL） |
| `_r294/a_probe.py` | 步骤 1..4 的一次性取证脚本（修复元组解包后） |

轮次使用：本轮共 9 次工具调用（含 2 次脚本修复、1 次最终写入），全部数字实测；未开子代理（本机主会话单步完成）。
