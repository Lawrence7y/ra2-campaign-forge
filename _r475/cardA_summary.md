# S475-R475-A card A — 可复算摘要（含轮次2纠错）

## 关键纠错

- 卡片声称 VirtualQuery IAT 槽为 `0xBE1134`。**独立复算否定该前提**：PE ImageBase=0x400000，KERNEL32.dll FirstThunk RVA=0x3e10d0，VirtualQuery idx=25（hint=710），故 IAT VA = ImageBase + FT + 4*idx = **0x7e1134**。
- `0xBE1134` 需 ImageBase=0x800000；实测 0x400000（卡片自己也写 .rdata VA=0x7E1000）。卡片所谓“历史误写 `ff1534117e00`”恰是**正确编码**。

## 实测数值

- EXE 长度 4825360（基准 match=True）；SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（match=True）；ImageBase 0x400000。
- 段表：.text VA 0x401000 raw 0x1000 size 0x3e0000；.rdata VA 0x7e1000 raw 0x3e1000 size 0x31000。
- 裸锚 `ff153411be00`（卡片槽）：**0 命中**。真实锚 `ff1534117e00`：**1 命中**，VA=['0x4cb4e5']。
- 反控：shift+1=1 shift+2=2 lastbyte01=0 deadbeef=0；正控 HeapFree=4。
- disasm_lite 62 块，E8 call 总数 68245（raw E8 字节 81715）；备选 mov-A1/8B05/3EFF15 编码见证据全文。
- 真实命中最近 prologue=['0x4cb4c0']；EAX 写回=[('0x4cb50a', 'mov', 'esi, eax')]。
- **结论**：卡片字面槽 0xBE1134 → H3（零命中，锚点不可能）；实测真实槽 0x7E1134 → **H1 (single real VirtualQuery call path at 0x4cb4e5)**。
- 静态不可判定：运行期参数值、MEMORY_BASIC_INFORMATION 内容、分支结果。
- 证据全文 `cardA_evidence.txt`，脚本 `cardA_forensic.py`。

## 轮次与进程记录

- 卡面申请：80 轮。本代理实际执行轮次（自报）：6 轮（读取调度卡+内存预算=1，写脚本 v1=1，跑 v1 取证+校验=1，写脚本 v2 纠错=1，跑 v2 取证+校验=1，写轮次记录=1）。re-tool 权威轮次以调度侧计数为准，可能与自报不同。
- 是否 OVERTIME：否（远低于 80 轮预算）。
- 是否启动后台进程：否（两次取证均为前台 `timeout 300 python3 ...`，无 `&`、无后台脚本）。
- 收口孤儿进程检查：`ps -eo pid,etime,cmd | grep -E 'cardA_forensic|python3 _r475'` 两次均为空（`no orphan processes`）。
