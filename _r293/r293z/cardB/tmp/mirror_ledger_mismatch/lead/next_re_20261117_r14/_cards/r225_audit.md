# R225 AUDIT · 只读复核（deepseek，禁执行类动作）

## 环境与红线
- 工作目录 /home/t628/projects/ra2-campaign-forge；二进制 ra2bench/gamemd.exe，sha256 必须等于 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 只读：你的产物只能写 /home/t628/projects/ra2-campaign-forge/_r225_r17/audit_ds/ 。禁止写 R14_COMMON.md / GOAL_THREE_TARGETS_20261018.md / lead/LEAD_LOCK / STATUS_BOARD.md / BOARD_ARCHIVE.md / FACT_INDEX*；禁止 git。
- 严禁对整段 .text 开 detail=True 一次性 disasm()；只用逐地址解码与流式字节扫描。可直接用：
  sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L
  （L.TLO/L.THI，L._insn(va) 单条，L.cfg(entry,cap=N) 有界 CFG，L.stats(entry)，L.find_e8_calls_all_text(tgt)，L.refs_dword(v)，L.dword/u16/u8/bytes_at，L.SHA，L.off_of）
- 所有命令带 timeout 300，一次脚本输出全部证据。
- 主会话产物（可按需阅读，但必须以你自己的实测数字为准）：_r225_r17/m5_out.txt、m6_out.txt、m7_out.txt、m8_out.txt；执行员产物 _r225_r17/e1/out.txt、_r225_r17/e2/out.txt。

## 待复核断言（逐条判 TRUE / FALSE / PARTIAL，并给实测数字 + 复现命令摘要）
C1. 宿主 0x7d6146：有界 CFG 334 条 / 846 B / 唯一 ret 0x7d6493；体内 E8 调 0x7daf28 恰 43 个站点，站点 opcode 全 0xE8。
C2. 0x7d6146 的 43 个目标槽（第 4 实参）经入口锚定 + 栈模拟解算后，偏移恰为 0x0 与 0x4..0xa8 步长 4，合计 43 个互异槽；其中槽 0x0 与 0xa8 各只用 1 次。
C3. 0x7d6146 的 43 个 LCType 立即数恰为 {0x1f,0x20}∪{0x28..0x4f}∪{0x1003}（即 0x28..0x4f 全 40 个 + 0x1f + 0x20 + 0x1003），互异 43 个。
C4. 0x7d6146 的槽->id 映射中，槽 0x0 对应 id 0x37；槽 0x04..0x18 对应 id 0x31..0x36；槽 0x1c 对应 0x30；槽 0x20..0x34 对应 0x2a..0x2f；槽 0x38..0x64 对应 0x44..0x4f；槽 0x68..0x94 对应 0x38..0x43；槽 0x98/0x9c/0xa0/0xa4/0xa8 对应 0x28/0x29/0x1f/0x20/0x1003。
C5. 宿主 0x7d68fb：CFG 124 条 / 290 B / 唯一 ret 0x7d6a1c；体内 E8 调 0x7daf28 恰 15 个站点；第 4 实参偏移恰为 0x0c,0x10,0x14,0x18,0x1c,0x20,0x24（第 1 实参=1）与 0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f（第 1 实参=0），即 7 个 dword 槽 + 8 个连续 byte 槽。
C6. 0x7d68fb 的第 1 实参=0 的 8 个站点 id 恰为 {0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57}；第 1 实参=1 的 7 个站点 id 恰为 {0x14,0x15,0x16,0x17,0x18,0x50,0x51}。15 个站点 id 互异。
C7. 0x7d68fb 第 15 个站点 0x7d6a0f 的第 4 实参是 push esi，而 esi 在此之前被 0x7d6a04 add esi,0x2f 原地改写，故其槽偏移是 0x2f（不是字面 [esi+0x2f]）。
C8. 0x7d6a1d = 27 条 / 55 B / 唯一 ret 0x7d6a3c；体内无 call；cmp 立即数恰为 0x30 / 0x39 / 0x3b 三个；全 .text 中 E8 指向 0x7d6a1d 的站点恰 1 个（0x7d696b），且在 0x7d68fb 体内。
C9. 全 .text 中 E8 指向 0x7daf28 恰 62 个站点，第 1 实参=1 的 53 个、=0 的 9 个；=0 的 9 个 id 集合恰为 {0x19,0x1a,0x52..0x57,0x1004}。
C10. 0x7cf7e8 / 0x7cfb13 / 0x7cffc8 的 CFG 分别 264 / 275 / 259 条，唯一 ret 分别 0x7cfb12 / 0x7cfe1b / 0x7d02bd；三者体内 call dword ptr [slot] 型调用合计恰好 1 处。
C11. 0x7cfe1c = 53 条 / 177 B / 唯一 ret 0x7cfecc；0x7cfecd = 85 条 / 251 B / 唯一 ret 0x7cffc7；两者体内都没有直接 E8 call（只有 IAT 间接调用），且各自唯一 E8 调用者分别是 0x7cfbdf 与 0x7cfbee。
C12. 0x7ca090 的有界 CFG 是 53 条且末条为 jmp dword ptr [ecx*4 + 0x7ca370]（CFG 内无 ret）；从 0x7ca090 起线性解码 113 条可到 ret 0x7ca1ee。0x7ca090 体内帧引用恰为 {+8,+0xc,+0x10} 三个（即 3 个栈实参）。
C13. 堆簿记窗 0xb78b88/0x8c/0x90/0x94/0x98/0x9c 六槽静态值全 0；在 0x7cf7e8 体内按 dword 字面引用计恰 20 个站点、0x7cfb13 体内恰 7 个、0x7cffc8 体内恰 0 个。
C14. 全 .text 中 E8 指向 0x7cf7e8 的站点 3 个（0x7c9406/0x7d0fd8/0x7d101c）、指向 0x7cfb13 的 3 个（0x7c9484/0x7d0fb6/0x7d33ab）、指向 0x7cffc8 的 1 个（0x7d0fa5）；三者都没有 dword 立即数/表引用。
C15. 宿主 0x7d6624 的 3 个站点 id 是 0xe/0xf/0x10，第 4 实参是固定全局 0xb78508/0xb7850c/0xb78510（不是结构槽）；该宿主唯一 ret 是 0x7d67f8。

## 输出要求
- 每条一行：C<n> = TRUE/FALSE/PARTIAL | 你自己的实测数字 | 复现命令摘要。
- 再给 3 条「主会话可能漏掉的增量」+ 3 条「最可能被误读的口径」。
- 不得直接改写任何主文档，只输出判定表与建议。
