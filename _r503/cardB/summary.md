# S503-R503-B · 0x4af277 虚表首槽静态候选与 ret imm16 0x38 栈平衡核验

## 范围与产物

- 本机静态取证，未启动 gamemd.exe，未做动态注入。
- 二进制：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x400000。
- 产物：forensic.py、evidence.json、summary.md、raw_results.json、run.log（全部在 _r503/cardB/）。
- 未修改 EXE、FACT_INDEX、check_disc.py 或任何判据；未修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。

## 字节锚点与自测

- 0x4af277 = 8b01、0x4af27b = ff10、0x4af292 = c23800，三处全部匹配，文件偏移由 PE 节表换算。
- 负控：错锚 +1/+2 命中 0，deadbeef 入站 0，整段 .text deadbeef dword 计数 0。
- 正控：区间内 mov 内存立即数写入 30 处（其中 13 处指向 .rdata），E8 入站 104，调用后 eax 被严格判定为源操作数的调用点 72 个，全部非零。
- 未对整段 .text 开 md.detail=True；全段用 64KB 分块 disasm_lite，仅 0x4aed70..0x4af2a0 小区间与调用点用 detail。

## 0x4af277 现场指令（detail 解码）

窗口 0x4af202..0x4af29b（前 32 条 + 后 16 条）。关键序列：

    0x4af269 call 0x4373b0
    0x4af26e mov ecx, dword ptr [esp + 0x14]
    0x4af272 pop ebp
    0x4af273 test ecx, ecx
    0x4af275 je 0x4af27d
    0x4af277 mov eax, dword ptr [ecx]
    0x4af279 push 1
    0x4af27b call dword ptr [eax]
    0x4af27d lea ecx, [esp + 0x84]
    0x4af284 call 0x43ae50
    0x4af289 pop edi
    0x4af28a pop esi
    0x4af28b pop ebx
    0x4af28c add esp, 0x94
    0x4af292 ret 0x38

ecx 来自栈槽 [esp+0x14]，而非本函数内固定的 lea 或 new 返回值。区间内对 [esp+0x14] 的写入共 8 处：eax、esi、0、0、edx、0、0、ebx（0x4aef7c、0x4aefbc、0x4aefca、0x4aefee、0x4af2eb、0x4af843、0x4af86d、0x4af889），说明该槽被多种路径复用。

## 虚表首槽候选表

在 0x4aed70..0x4af2a0 区间共 13 处 mov [reg],imm32 写入指向 .rdata，去重后 5 个虚表，全部 8 个前导槽均落在 .text：

| 虚表 VA | RVA | 文件偏移 | 首槽值 | 区间内写入站点 |
| --- | --- | --- | --- | --- |
| 0x7e2104 | 0x3e2104 | 0x3e2104 | 0x4115a0 | 0x4aeee3, 0x4aef92 |
| 0x7e2070 | 0x3e2070 | 0x3e2070 | 0x411650 | 0x4aeefb, 0x4aefb6 |
| 0x7e7f7c | 0x3e7f7c | 0x3e7f7c | 0x4af720 | 0x4af5c2, 0x4af5e3, 0x4af7a3 |
| 0x7e7eb0 | 0x3e7eb0 | 0x3e7eb0 | 0x4b4d90 | 0x4af5c8, 0x4af5e9, 0x4af7a9 |
| 0x7e7e8c | 0x3e7e8c | 0x3e7e8c | 0x4b4dc0 | 0x4af5cf, 0x4af5f0, 0x4af7b0 |

其中 0x7e7f7c 首槽 0x4af720 与 0x4af277 同属 0x4af2xx 相邻函数簇，是静态上最接近的候选；但 0x7e2104/0x7e2070 的写入发生在 0x4aefxx（同一大函数早段），且通过 [esp+0x7c]/[esp+0x74] 再流向对象，无法静态确定哪一个是 0x4af277 处 ecx 所指对象的虚表。

## stdcall 栈平衡核验

- 全 .text 64KB 分块 disasm_lite 找到 E8 相对 call 到 0x4aed70 的站点 104 个，复算 R501 的 104 一致（全段 E8 总数 55424）。
- 每个调用点向前回溯 256 字节，统计 push 类与 sub esp,imm 的净推栈量：
  - 净等于 0x38 的调用点：4 个（代表 0x4b8b5c、0x547362、0x6f66ba、0x73c7a7）。
  - 净不等于 0x38：100 个，分布 0x0(3)、0x3c(7)、0x40(4)、0x44(7)、0x48(5)、0x4c(2)、0x50(8)、0x54(5)、0x58(5)、0x5c(2)、0x60(2)、0x64(2)、0x68(1)、0x6c(2)、0x70(4)、0x74(4)、0x78(3)、0x80(1)、0x84(3)、0x88(3)、0x8c(1)、0x90(2)、0x94(3)、0x98(1)、0x9c(1)、0xa0(2)、0xa8(7)、0xac(3)、0xb4(2)、0xd8(2)、0xf0(1)、0x108(1)、0x1ac(1)。
- 口径说明：0x38 仅代表 14 个 dword 参数由被调用者 ret imm16 清除。104 个调用者中绝大多数局部窗口显示更大的净推栈（含调用前的其他 push 与函数 prologue 的 sub esp），这些字节在被调用者返回后仍由调用者自己通过 add esp 回收（例如 0x4af28c add esp,0x94 就属于本函数自身的栈清理，不属于 ret imm16 0x38 的 14 个参数）。因此 H3（ret imm16 0x38 为对齐或特殊用途）未获支持：0x38 是合理的 stdcall 参数清栈量，但不能用局部 push 计数逐点验证。

## 返回值类型线索

- 严格判定（eax 作为源操作数或读-改-写才算）：104 个调用点中 72 个在调用后 8 条内读取 eax，32 个未读取。
- 未观察到通过 edx/eax 之外寄存器传递返回值的证据；样本中 eax 读取多为 mov [esp+..],eax 或 lea eax,[..] 后续使用，符合 32 位整数或指针返回值。
- 结论：返回值大概率为 eax（指针/布尔/整数），但无法从静态用法唯一确定具体类型。

## 假设判定

- H1 单一固定虚表：拒绝。同一区间内有 5 个不同虚表首槽写入，且 ecx 来源槽被 8 种路径写入，不存在唯一静态固定值。
- H2 多对象虚表：静态支持。13 处写入对应 5 个虚表，符合多对象/多分支构造模式。
- H3 非 stdcall 校正：未确认。0x38 与 14 个 dword 参数一致，局部推栈分布不能否定 stdcall 解释。
- H4 静态不可判定：部分成立。运行期 0x4af277 处 ecx 真正指向的虚表仍需 win-main 动态采样；本轮只给出可静态枚举的候选集。

## 仍缺证据

- 运行期虚表真值（ecx 实际对象类型、0x4af27b call [eax] 真正落点）必须留待 win-main 节点动态注入采样。
- 调用者 prologue 中超过 256 字节窗口的 sub esp 未纳入栈平衡统计，无法逐点验证 14 参数推栈。
- eax 被写入栈槽后再读取的间接用法未计入 72 的统计，返回值类型只能判定为 eax 通道，不能细化。
