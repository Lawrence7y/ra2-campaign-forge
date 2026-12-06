# R209S18-B 结论：0x7f7c70 接口名证据强度

目标：`ra2bench/gamemd.exe`（sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`）
产物：`iid_census.py`（脚本）、`iid_census.out`（470 行完整实测输出）、本文件。
全部数字来自脚本实测，未使用 detail=True；全段用 disasm_lite + skipdata + 64KB 分块与字节暴力扫。

## 1. GUID 面（卡中 0x7f7c90 断言被实测推翻）

| VA | GUID | 备注 |
|---|---|---|
| 0x7f7c70 | `{0000010C-0000-0000-C000-000000000046}` | 待判目标 |
| 0x7f7c80 | `{00000109-0000-0000-C000-000000000046}` | IID_IPersistStream（卡述） |
| 0x7f7c90 | `{00000000-0000-0000-C000-000000000046}` | **零 GUID，不是 IID_IUnknown** |
| 0x7f7ca0 | `{00000001-0000-0000-C000-000000000046}` | 真正的 IID_IUnknown |

- 反控：错误基址 0x7f7c74 解出 `{00000000-00C0-0000-0000-004609010000}`，与正控不同，边界敏感通过。
- 含 0x7f7cb0 = `{B196B287-BAB4-101A-B69C-00AA00341D07}`（典型 OLE IRPCStubBuffer）、0x7f7cc0 = `{B196B286-BAB4-101A-B69C-00AA00341D07}`（IPSFactoryBuffer）。说明该区域是 OLE/COM 接口 IID 表。
- 调度卡把 IID_IUnknown 写成 0x7f7c90 属事实错误；本结论按实测字节处理，不沿用该断言。

## 2. 两法站点普查（数量一致，坐标差 1 字节）

| IID | 字节暴力扫命中数 | capstone imm_exact 命中数 | no-skipdata 命中数 |
|---|---|---|---|
| 0x7f7c70 | 4 | 4 | 4 |
| 0x7f7c80 | 64 | 64 | 64 |

- 差异成因：所有“差异”都是同一站点的两种坐标——暴力扫给出 imm32 首字节偏移（如 0x4102b1），capstone 给出指令起始 VA（如 0x4102b0 的 `mov edi,imm32`，imm 在指令内 +1）。4 处 0x7f7c70 全部是 5 字节 `mov edi,imm32`；0x7f7c80 的 4 处同类 + 60 处 5 字节 `push imm32`（imm 同样在 +1）。**没有落在指令立即数之外的字节命中**，不存在伪命中。
- no-skipdata 对照：解码 1,150,117 条 vs skipdata 的 1,394,300 条（少 244,183 条），但这两个 IID 的站点恰好未丢失。卡中所述“会漏站点”现象在本次两个目标上未复现；skipdata 必要性由解码总量差异证明，不能据此声称本目标有漏检。

## 3. 站点用途（±20 指令窗口）

- 0x7f7c70：`CLASS_DIST {'mov_imm32': 4}`。4 处均为 `mov edi, 0x7f7c70` 紧接 `repe cmpsd`/`jne` 的 16 字节 GUID 比较链（窗口内 `repe cmpsd` 各 3–4 次）。这是 QueryInterface 式 IID 分发表。
- 0x7f7c80：`{'mov_imm32': 4, 'push_imm32': 60}`。4 处 `mov edi,imm32` + cmpsd 分发；60 处 `push 0x7f7c80`（0x67d36e..0x680f31，步长 0x80/0x71）窗口稳定呈现 `push`×10 / `cmp`×6 / `call`×4，是传给比较/注册函数的参数。

## 4. 0x7f7c70 所在函数与共现布尔表

| VA | 函数范围（最近前向边界） | 体内含 0x7f7c80 | 体内含 0x7f7c90(零 GUID) | 体内含 0x7f7ca0(真 IID_IUnknown) |
|---|---|---|---|---|
| 0x4102b1 | [0x41026f, 0x4102ec) | true | true | false |
| 0x4f68c9 | [0x4f683d, 0x4f68f9) | true | true | false |
| 0x5125dd | [0x5125af, 0x51262c) | true | true | false |
| 0x55aa2d | [0x55a9bd, 0x55aa46) | true | true | false |

四个站点都落在各自独立的短函数（0x70..0x8d 字节）中，且与 0x7f7c80、零 GUID 同处一个比较链，属于同一 IID 分发器族；都不含真正的 IID_IUnknown（0x7f7ca0），进一步印证卡中 IID_IUnknown 地址标错。

## 5. 结论与证据强度

**0x7f7c70 = `{0000010C-0000-0000-C000-000000000046}` 的接口名：`not_determined`。**

理由：
- 严格静态证据只证明它是一个被 4 个 IID 分发器用 `mov edi,imm32` + `repe cmpsd` 比较的 COM IID，且与 IPersistStream（0x7f7c80）、零 GUID（0x7f7c90，卡误标为 IUnknown）同族。
- `{0000010C-...}` 按微软 COM 约定通常是 IPersistStreamInit（数据 0x010C），但这属于外部知识，不是本镜像字节证据；卡要求“不许猜接口名”，故不据此定名。
- 若需升级到 strong，需要以下之一：镜像内该 IID 与具名字符串/类型库/调试符号的交叉引用；或 win-main 节点上动态 QueryInterface 采样确认返回该接口指针并观察到对应 vtable 调用。

### 支撑判断的具体字节证据行
```
0x7f7c70 sec .rdata off 0x3f7c70 {0000010C-0000-0000-C000-000000000046} 0c01000000000000c000000000000046
idx=24436 va=0x4102b0 mov edi, 0x7f7c70 size=5
  va=0x4102b1 site=[mov edi, 0x7f7c70] kind=mov_imm32 win_mnemonics={... 'repe cmpsd': 4 ...}
va=0x4102b1 func_range=[0x41026f,0x4102ec) has_0x7f7c80=True has_0x7f7c90=True
PAT 0x7f7c70 707c7f00 n 4
IMM_EXACT 0x7f7c70 n 4
```
