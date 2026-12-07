# S497-R497-A · forensic summary

## 1. 元信息与锚点
- EXE: `ra2bench/gamemd.exe`  sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`  size 4825360  ImageBase `0x400000`
- 节表: .text VA=0x1000 VS=0x3df38d raw=0x1000 RS=0x3e0000; .rdata VA=0x3e1000 VS=0x30074 raw=0x3e1000 RS=0x31000; .data VA=0x412000 VS=0x367be4 raw=0x412000 RS=0x6c000; .rsrc VA=0x77a000 VS=0x18128 raw=0x47e000 RS=0x19000; .detour VA=0x793000 VS=0x2718 raw=0x497000 RS=0x3000
- `0x4d1c00` = `e86bd1fdffa0f12c` (期望 `e86bd1fdff`, match=True)
- `0x4d1c04` = `ffa0f12c820084c0` (期望 `ffa0f12c8200`, match=True)
- `0x4aed70` 首16字节 = `81ec940000005356578bbc24a4000000`

## 2. 0x4aed70 函数体（detail 线性到首 ret）
- 解码 368 条，体长 1314 字节，首 ret 到达=True
- E8 目标（落在 .text 的合法目标）: 0x69e090, 0x421b60, 0x69e7e0, 0x69e740, 0x4aec60, 0x43ad00, 0x69e7e0, 0x7c8e17, 0x69e740, 0x4aec60, 0x43ad00, 0x421b60, 0x69e900, 0x490e50, 0x437a10, 0x490b90, 0x4373b0, 0x43ae50
- 线性反汇编失步产生的伪目标（已剔除，2 个）: 0x1300000000, 0x1300000000
- push=53, call 后 add esp=0, [eax+disp] 计数=11, rep stos=0, rep movsd=0
- 前 12 条:
  - `0x4aed70  81ec94000000  sub esp, 0x94`
  - `0x4aed76  53  push ebx`
  - `0x4aed77  56  push esi`
  - `0x4aed78  57  push edi`
  - `0x4aed79  8bbc24a4000000  mov edi, dword ptr [esp + 0xa4]`
  - `0x4aed80  8bf2  mov esi, edx`
  - `0x4aed82  8bd9  mov ebx, ecx`
  - `0x4aed84  85ff  test edi, edi`
  - `0x4aed86  8974245c  mov dword ptr [esp + 0x5c], esi`
  - `0x4aed8a  895c2450  mov dword ptr [esp + 0x50], ebx`
  - `0x4aed8e  0f84f5040000  je 0x4af289`
  - `0x4aed94  66833fff  cmp word ptr [edi], -1`

## 3. 全 .text 扫描（64KB 分块 disasm_lite；命中单独 detail）
- 字节精确 E8→0x4aed70 站点数 = 166: 0x4233e9, 0x4236f7, 0x423827, 0x42389e, 0x4302f6, 0x4306fa, 0x43e8e6, 0x468374, 0x46841d, 0x47efb4, 0x47f632, 0x47f80b, 0x47fb81, 0x4b7741, 0x4b865f, 0x4b8b5c, 0x4b8d66, 0x4b8f55, 0x4d1c00, 0x4d1f3e, 0x4d1fbe, 0x4d200c, 0x4d21ea, 0x4d230c, 0x51920c, 0x519585, 0x53140e, 0x547362, 0x552fac, 0x552ffa, 0x55303a, 0x5535fe, 0x5cb9ec, 0x5cbc9b, 0x5cbf7e, 0x5cc23d, 0x5cc470, 0x5cc50f, 0x5cc67b, 0x5cc72e
- lite 法站点数 = 104, 与字节法一致=False（分块边界会漏跨块站点，字节精确 rel32 扫描为权威）
- disp32=0x822cf1 字面出现数 = 4: 0x4d1c06, 0x705e16, 0x71c30a, 0x71c47d
- 其中 [eax+disp32] modrm 命中 = 4；回溯到完整指令的 = 4
  - disp@0x4d1c06 modrm=0xa0 eaxbase=True 指令=jmp dword ptr [eax + 0x822cf1] @0x4d1c04 bytes=ffa0f12c8200 base=eax
  - disp@0x705e16 modrm=0xa0 eaxbase=True 指令=add byte ptr [eax + 0x822cf1], ah @0x705e14 bytes=00a0f12c8200 base=eax
  - disp@0x71c30a modrm=0xa0 eaxbase=True 指令=jmp dword ptr [eax + 0x822cf1] @0x71c308 bytes=ffa0f12c8200 base=eax
  - disp@0x71c47d modrm=0xa0 eaxbase=True 指令=jmp dword ptr [eax + 0x822cf1] @0x71c47b bytes=ffa0f12c8200 base=eax
- 关键地址上下文已写入 evidence.json.contexts（21 处）

## 4. 0x822cf1 的 .data 窗口
- 节 `.data` raw `0x422cf1`，64 dword 分类: {"outside": 64}
- .text 指针数 = 0；前16 dword: 0xa000101, 0xff000000, 0x1ffffff, 0x49000000, 0x7265736e, 0x75423174, 0x32646c69, 0x626d754e, 0x48337265, 0x34657265, 0x19202020, 0x67000000, 0x6c616d73, 0x6f6f776c, 0x20202000, 0x20202020

## 5. 正反控自测
- 正控: {"ff_a0_at_0x4d1c04": true, "ff_50_08_at_0x4d0956": true, "e8_inbound_0x410170": 48, "e8_inbound_0x565730": 435} => PASS=True
- 负控: {"wrong_anchor_any_match": false, "e8_inbound_deadbeef": 0, "disp32_literal_deadbeef": 0} => PASS=True

## 6. 判定
- H1（函数指针表）: 排除 — 64 dwords at 0x822cf1 have 0 .text pointers (need >0/many)
- H2（对象字段）: eax 基址字段命中 4 处，调用站点后 8 条内出现字段写 = True，call 后立即经该字段间接跳转 = True，字段写指令 = [{"addr": "0x705e14", "bytes": "00a0f12c8200", "mnem": "add", "ops": "byte ptr [eax + 0x822cf1], ah"}]，函数呈分配/构造迹象 = True
- H3（静态不足）: 若 H2 两项均为否，则只能给出指令字节与缺证，字段值由运行期计算/库填充。

## 7. 仍缺证据
- 0x4aed70 的真实返回语义需结合其完整函数体控制流与调用方对 eax 的后续传播；本卡只做静态字节/指令级取证。
- 0x822cf1 处若为对象字段，其对象分配点/this 来源无法仅凭单个 disp32 字面确认。
- 动态写入（DirectDraw/库填充/运行期计算）无法在静态取证中排除。
