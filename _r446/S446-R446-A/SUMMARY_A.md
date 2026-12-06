# S446-R446-A SUMMARY_A (executor hy4)

结论（字节级）：三处直接调用点 push 给 0x7CF7E8 的 cdecl 第一个实参，**同源于叶子 0x7CF7BD 的 E8 返回值**。

- `0x7C9406`：`push eax` @0x7C9405；eax 直接来自 `0x7C93F9 call 0x7CF7BD` 返回（其后 test/pop 未覆盖 eax）。
- `0x7D0FD8`：`push [ebp+0xc]` @0x7D0FD5；槽由 `0x7D0F8E mov [ebp+0xc],eax` 写入，eax 来自 `0x7D0F88 call 0x7CF7BD` 返回。
- `0x7D101C`：`push [ebp+0xc]` @0x7D1019；同一槽、同一写入链。

字段读取佐证：`0x7CF7E8` 入口 `0x7CF7F1 mov ecx,[ebp+8]`，随后 `0x7CF7F6 mov eax,[ecx+0x10]`、`0x7CF7FB sub esi,[ecx+0xc]` 以 `[ebp+8]` 为对象基址读字段；`0x7CFB03/08` 写回全局槽 `0xB78B90/0xB78B88`。

候选判定：静态字节证据支持 **H1 单一静态来源**（同一叶子返回值，有直接 eax 与栈槽两条传递路径）。按调度卡与 R445 边界，**不升格运行期对象身份/函数指针语义**，动态身份仍留 win-main。H2 被本证据否定（三处叶子入口相同）；H3 已由函数体起点对齐解码消除失步，且跨段指针常量的本质已在 EVIDENCE.md 说明。

正控：sha256 匹配；3 处 E8 rel32 命中；0x7CFB00/03/08 字节与 R445 一致；字面计数 0xB78B90=21/0xB78B88=8/0xB78B8C=4。反控：虚构 0xB78B8E 零命中；虚构 0x7D0FD7 局部解码不同于真实调用点。

产物：`EVIDENCE.md`（完整解码表）、`evidence.py`（一次性取证脚本）、`result.txt`、`SUMMARY_A.md`。未修改 COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。

ACTUAL_ROUNDS: 31 / OVERTIME: none
