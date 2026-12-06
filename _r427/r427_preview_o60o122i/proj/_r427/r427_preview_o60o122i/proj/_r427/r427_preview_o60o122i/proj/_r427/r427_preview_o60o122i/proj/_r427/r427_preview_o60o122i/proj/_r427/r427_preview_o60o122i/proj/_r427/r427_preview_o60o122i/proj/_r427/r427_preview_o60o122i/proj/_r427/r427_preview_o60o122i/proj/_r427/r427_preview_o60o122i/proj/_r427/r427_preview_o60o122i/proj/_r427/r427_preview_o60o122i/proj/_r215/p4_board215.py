# -*- coding: utf-8 -*-
"""R215 p4：STATUS_BOARD 追加第 215 轮"""
import os,hashlib,datetime
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md'
BK='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
CR_EXP=0
OLD_SHA='2f7d4788de9acf3293019d54b05a57cdddea6ae07ebe50ecff3b05f735bbee27'

body = """
## 🟢 R17 第 215 轮（2026-11-29）· setlocale 三分类回调定体（LC_MONETARY 0x7d6830 / LC_NUMERIC 0x7d6624 / LC_TIME 0x7d60b5）+ 🔴 类别状态槽数组 0xb78298 间接写实证（订正 R214 的 W0 判据）+ LCTYPE 三元组 61 项全表 + 静态模板三件套与 BSS 归属

- **三回调定体（CFG 口径）**：`0x7d6830` = **LC_MONETARY 63 条/203 B/2 ret@0x7d684f,0x7d68fa**；`0x7d6624` = **LC_NUMERIC 125 条/469 B/1 ret@0x7d67f8**；`0x7d60b5` = **LC_TIME 47 条/145 B/2 ret@0x7d60d7,0x7d6145**。三者 **IAT 站点均为 0**。`0x7d6830` 与 `0x7d60b5` **同模板不同实例**（cmp 类别槽 → push 尺寸 + push 1 → call 0x7d3374 → call 装载器 → 失败释放 / 成功换块 / 空槽回指静态模板 + `and dword [槽],0`）；`0x7d6624` **异模板**（不调 0x7d3374，改用三全局槽 0xb78508/0xb7850c/0xb78510）。
- **两装载器 + LCTYPE 61 项**：`0x7d68fb` **124 条/290 B/1 ret@0x7d6a1c**，调 0x7daf28 **15 次**，结构体分配 **0x30**、偏移 0xc..0x28（dword 8 个）+ 0x29..0x2e（byte 6 个）+ 0x2f，**arg1=1 的 7 个 / arg1=0 的 8 个**。`0x7d6146` **334 条/846 B/1 ret@0x7d6493**，调 0x7daf28 **43 次**，结构体分配 **0xac**、偏移 0x8 与 0xc..0xa4 的 4 字节栅格全覆盖、末字段 `add esi,0xa8` + 裸 push ⇒ **0xa8+4 = 0xac 与分配尺寸精确吻合**。三路径 LCTYPE 合计 **61 项、unique=61、两两互异**（可作反控）；逐项三元组 `_r215/v7_lctype.json`。
- **🔴 类别状态槽数组 0xb78298（最重，订正 R214 QZAC5）**：步长 **4**、下标 = **LC_* 类别号**（+0x08=LC_CTYPE、+0x0c=LC_MONETARY、+0x10=LC_NUMERIC、+0x14=LC_TIME），四回调各读自己的槽（0x7d6aab / 0x7d6830 / 0x7d6627 / 0x7d60b5）。全 .text 引用基址 **恰 3 条**：0x7c8d2c、0x7cd697、0x7cddaf（唯一索引形态 `lea ebx,[edi*4+0xb78298]`）。**R214 的 `[0xb782a0] R29/W0`、`[0xb782a4] R1/W0` 在精确 token 口径下成立，但不得据此判为只读**——`0x7cdd5a` 经 ebx 用 **`0x7cde03 mov dword ptr [ebx],eax`（装入）** 与 **`0x7cde4a mov dword ptr [ebx],eax`（回滚）** 间接写穿全数组 ⇒ **四槽真实写点各 2 处、均为间接写**。**方法学**：普查此数组必须同时覆盖字面形态与 `[base+idx*4]` 形态，纯 token 必漏。反控：0x7cde03 值来自 `0x7cddff movzx eax,word[ebp-0x10]`，0x7cde4a 回滚值来自 `0x7cddc6 mov [ebp-0x14],eax`。
- **三 helper 定名**：`0x7d67f9` **27 条/55 B/1 ret@0x7d6818** = 十进制串原地归零器（`cmp 0x30`/`cmp 0x39` 双界 + `sub al,0x30` + 遇 `0x3b` 后缀左移；反控不是 0x41/0x5a）；`0x7d4bf0` **52 条/134 B/4 ret**@0x7d4cc1/0x7d4cce/0x7d4cd7/0x7d4cdf = strcpy 变体（魔数 0x7efefeff / 0x81010100 + 四路尾写）；`0x7c93e8` = **free(void*)**（0x7cd9f5 加锁 → 0x7cf7bd 查块 → 0x7cf7e8 归还 → 0x7cda56 解锁）。
- **两套分配入口**：`0x7d3374` **56 条/141 B/1 ret@0x7d33fc** = calloc 包装，**乘数按 cdecl 折算后实为入口 [esp+0x14](arg4) 与 [esp+0x20](arg8)**（不是第 1、2 实参），向上 16 B 对齐后用 **未对齐乘积** 与 `[0x87c584]=0x3f8` 比较，`<=` 走 0x7cfb13、`>` 走 **KERNEL32.dll.HeapAlloc [0x7e1278]**，成功后 `0x7d75e0` 清零。`0x7c9430` **6 条/18 B/1 ret@0x7c9441** = 另一入口（`push [0xb782c4]` + `call 0x7c9442`），**与 0x7d3374 调用站点不相交**。
- **静态模板三件套 + BSS**：`[0x87d620]=0x87d5f0`；`0x87d5f0/0x87d5f4/0x87d5f8` = `0x87d5e8`（串 `"."`）/`0xb78594`/`0xb78594`。`[0x87c1e0]=0x87c1e8`；`0x87c1e8` 起 7 dword = `Sun/Mon/Tue/Wed/Thu/Fri/Sat`。`.data` **vsize 0x367be4 > rawsize 0x6c000** ⇒ `>=0x87e000` 全在 **BSS**；**0xb78594 只作立即数上界（0x7db051 cmp esi,0xb78594），内存写点 0 处**。
- **0x7daf28 的 62 站点全分组**：MONETARY 装载器 15 + TIME 装载器 43 + LC_NUMERIC 3 + LC_CTYPE 1 = **62，无遗漏**，调用面完全被 locale 族包住。
- **判据**：主会话 `_r215/v6.py` **14 断言 0 FAIL**、`v7.py` **5/0**、`v8.py` **6/0**、`v9.py` **5/0**、`x1.py` **8/0**。有界 CFG（访问集 8000 / 指令 6000）、`disasm_lite` 64 KB 分块、仅命中开 detail、命令全带 timeout，收口无孤儿进程。
- **跨家族**：执行员 **#690**（hy4，`_r215/s1_exec/`，**PASS=12 FAIL=2**，两 FAIL 均为**卡面反控前提被实测推翻**：要求以 0x7d6aa2 197/581/1 为对照基线，实测 77/254/0）；执行员 **#691**（hy4，`_r215/s2_exec/`，**48 回合/6.13′，无 OVERTIME**，**PASS=15 FAIL=2**，两 FAIL 同属卡面前提错：反控要求回边目标 < 0x7db016，实测唯一回边 **0x7db057 jl 0x7db016 目标等于下界**；反控要求 `[0xb78594]` 写点 >=1，实测 **0**；两条均为执行员**正确推翻卡面**，主会话采纳）。审计 **#693**（deepseek 只读，`_r215/audit/a1.{py,txt}`，**16 TRUE / 4 FALSE**）报 C6/C7/C14/C18 FALSE，主会话 `x1.py` 逐条复算判定 **四条 FALSE 全部系审计自身判据瑕疵、不成立**：**C7** 报的 0x7c8d2e/0x7cd699/0x7cddb2 是**位移字段地址而非指令起始**（三处字节解码均为 `cwde`），指令起始确为 0x7c8d2c/0x7cd697/0x7cddaf；**C18** 未折算 `push ebx/esi/edi` 的 esp 位移，按 cdecl 折算后两乘数实为入口 [esp+0x14]/[esp+0x20]；**C6** 的数据依据由 X2/X2b/X2c 补齐（分类表第 k 槽回调指针恰为 {2:0x7d6aa2,3:0x7d6830,4:0x7d6624,5:0x7d60b5}、六槽名串前缀全 `LC_`、同一 edi 兼作 12 字节表索引与 4 字节槽索引）；**C14** 由 X4/X5 补齐（两回调**各有 3 处** 0x7c93e8 站点、四点同构成立）。审计 TRUE 的 16 条主会话复算一致。自错 **3 条 0 进结论**（v6 B1 `startswith('[ebx]')` 匹配失败 / v6 B2 lea 操作数漏目的寄存器 / x1 X1 首版回溯命中 +1 偏移）。
- **落盘**：R14_COMMON **§2.261 CR 保持 1081**（2277388→2289090）；GOAL **§1311 CR 保持 337**（5657324→5663133）；LEAD_LOCK **QZAD CR 保持 137**（1748584→1761241）；STATUS_BOARD 第 215 轮 **CR 保持 0**（开局 **247 行 < 260 ⇒ 未归档**，归档 **CR 保持 2952**）。
- **下轮优先（业务）**：① `0x7d6146` 的 43 个 LCTYPE 字段语义命名（现只到「值 → 偏移」映射，需外部名义映射，本轮不做推断）；② `[0xb78514]`（MONETARY）/`[0xb78504]`（TIME）两槽的读者普查；③ `0x7c9442`（0x7c9430 实体）定体；④ `0x7d4bf0` 四 ret 分支覆盖率与 `0x7d67f9` 的 0x3b 左移环串长上限；⑤ `0x7d3401` 段与 `_exit_core` 持锁关系；⑥ `0x6be0cb` 后清理序列边界。禁止元审计跑偏；已判死线继续禁投。
"""

b=open(P,'rb').read()
sha=hashlib.sha256(b).hexdigest(); cr=b.count(b'\r'); lf=b.count(b'\n')
print('old CR=%d(exp %d) LF=%d sha=%s(exp %s)'%(cr,CR_EXP,lf,sha[:12],OLD_SHA[:12]))
assert cr==CR_EXP and sha==OLD_SHA
bak=os.path.join(BK,'STATUS_BOARD.md.before_r215_r215_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(bak,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644); os.write(fd,b); os.close(fd)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==sha
print('backup OK',bak)
add=body.encode('utf-8'); assert b'\r' not in add
open(P,'wb').write(b+add)
rb=open(P,'rb').read()
print('new CR=%d LF=%d bytes=%d sha=%s PREFIX_OK=%s'%(rb.count(b'\r'),rb.count(b'\n'),len(rb),hashlib.sha256(rb).hexdigest()[:12],rb.startswith(b)))
assert rb.count(b'\r')==CR_EXP and rb.startswith(b) and rb.count(b'\n')<=300
print('READBACK_OK=True lines=%d'%rb.count(b'\n'))
