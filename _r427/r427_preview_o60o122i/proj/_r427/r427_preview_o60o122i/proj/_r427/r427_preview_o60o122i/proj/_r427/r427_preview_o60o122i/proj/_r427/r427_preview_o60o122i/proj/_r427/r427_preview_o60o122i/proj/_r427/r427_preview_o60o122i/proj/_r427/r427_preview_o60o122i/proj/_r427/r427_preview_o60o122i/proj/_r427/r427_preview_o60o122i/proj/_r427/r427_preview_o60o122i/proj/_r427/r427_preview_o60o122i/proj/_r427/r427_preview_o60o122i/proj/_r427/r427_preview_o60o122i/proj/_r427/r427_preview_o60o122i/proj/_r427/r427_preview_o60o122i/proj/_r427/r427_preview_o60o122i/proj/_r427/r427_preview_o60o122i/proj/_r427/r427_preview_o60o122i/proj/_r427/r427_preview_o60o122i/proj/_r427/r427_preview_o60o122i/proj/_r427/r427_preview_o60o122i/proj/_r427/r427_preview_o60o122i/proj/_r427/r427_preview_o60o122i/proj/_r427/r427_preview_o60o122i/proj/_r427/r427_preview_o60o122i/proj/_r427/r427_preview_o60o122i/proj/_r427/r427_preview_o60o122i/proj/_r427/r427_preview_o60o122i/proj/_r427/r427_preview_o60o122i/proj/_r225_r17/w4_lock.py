# -*- coding: utf-8 -*-
"""R225 W4: append LEAD_LOCK section QZAN (CR stays 137)."""
import hashlib
P = '/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK'
OLD_SHA = '27685dd9b7d19008cf121a3dd43f588b1905ad6bce76704ad891e3d25c796e08'
TEXT = """
## QZAN · R225（2026-11-29）· locale 类别表 0x87c480 闭环（六行 stride 12，四宿主归四类别）+ LC_TIME 43 槽全表（周块 14 槽旋转、月块双向 0x38..0x4f）+ LC_MONETARY 7 dword + 8 byte 槽 + 三类别初始化守卫写死（fall-through 臂静态死）+ 0x7d6a1d/0x7d67f9 孪生 + BSS 零值陷阱

**新事实 6 组。** ① 类别表 `0x87c480`（stride 12、有效 6 行）：LC_ALL(default 0, fn `0x7ce046` 纯桩) / LC_COLLATE(`0x87c370`, `0x7d6ce7` 纯桩) / LC_CTYPE(`0x7d6aa2`, 197) / LC_MONETARY(`0x7d6830`, 63) / LC_NUMERIC(`0x7d6624`, 125) / LC_TIME(`0x7d60b5`, 47)；六名串在 `.rdata` `0x7f97a4..0x7f97e0`，默认记录 `0x87c370` 前两 dword `0x43,0x43`；stride 在 index 6 断裂（`0x87c4c8` 已换表，name→" (null)"、fn `0x7d7ed2`）。② 四宿主归四类别：`0x7d6146`→LC_TIME（fn `0x7d60b5`..`0x7d6145`，调用者 `0x7d60d9` 在体内）、`0x7d68fb`→LC_MONETARY（fn `0x7d6830`..`0x7d68fa`，调用者 `0x7d6851` 在体内）、`0x7d6624`=LC_NUMERIC 表项 fn、`0x7d6aa2`=LC_CTYPE 表项 fn；后两者 `.text` 内 E8=0 且 E9=0，地址只在 `.data` 表项 `0x87c4b8`/`0x87c4a0`（各 1 次）⇒ 只能经函数指针调用。③ LC_TIME 43 槽：`{0x0}∪{0x4..0xa4 step4}∪{0xa8}`，slot→id 双射；槽 0 = id `0x37`（非最小值）⇒ 周块 14 槽（7+1+6）覆盖 `0x2a..0x37` 且带旋转；月块双向 `0x38..0x64`→`0x44..0x4f`、`0x68..0x94`→`0x38..0x43`；清理 10×`add esp,0x40`+1×`0x30`，分区 `4×10+3`；最大槽 `0xa8` 后 `add esi,0xa8` ⇒ 体 ≥ 0xa8+4。④ LC_MONETARY 15 站点 = 7 dword 槽（`0xc..0x24`，flag=1）+ 8 byte 槽（`0x28..0x2f`，flag=0）；第 15 站 dest=`push esi` 而 `0x7d6a04 add esi,0x2f` 已改写 esi ⇒ 槽 `0x2f` 而非 `[esi+0x2f]`（字面数 0）⇒ flag↔宽度 1:1，8 字节即内联 char[8]；全 `.text` 唯此宿主有 byte 粒度槽。⑤ 三类别守卫 `0xb782a4/a8/ac` raw dword 命中各 1（即本函数开头 `cmp`：`0x7d6830`/`0x7d6627`/`0x7d60b5`），写形式 `a3`/`c705`/`68`/`8d05`/`b8-bf` 全 0 ⇒ 无存储/取址/指针成形；三槽均 BSS 恒 0；三守卫分支全 `je`（`0x7d68b0`/`0x7d6734`/`0x7d6119`）⇒ 恒跳，fall-through「已初始化」臂（`0x7d683a`/`0x7d663c`/`0x7d60bf`）静态死；正控 `0xb782b0` 有 2 个 `a3`（`0x7cde1c`/`0x7cde4f`）。⑥ `0x7d6a1d`≡`0x7d67f9`（27/55，立即数归一后逐条相同）；语义=原地数字串规整（`cmp 0x30/0x39`+`sub al,0x30`+回写；`cmp 0x3b` 命中左移 1 字节删分号）；`cmp` 实为 4 个（3 imm8 + 1 `cmp byte [eax],0`）；调用者 `0x7d67f9`←`0x7d6676`、`0x7d6a1d`←`0x7d696b`。

**结构/方法论 2 组。** ① LC_NUMERIC `0x7d6624` = 三独立全局（`0xb78508/0c/10`）一次性缓存填充，非结构槽 ⇒ 0xa8 模型只适用 LC_TIME/LC_MONETARY；`6a01`+`5d` 把 ebp 复用成 1；`0x7c9430` 分配 3 次、`0x7c93e8` 释放 9 次；缓存经 `[0x87d620]`(=0x87d5f0) 二次间接，只写 `+0/+4/+8`；小数点 `0x87c7a0`=**0x2e**（引用 13，读 11/写 2）、`0x87c7a4`=**1**（引用 2，均在体内）。② **BSS 陷阱**：`.data` 镜像止于 VA `0x87e000`（vsize 3570660/rawsize 442368），文件长 `0x49a110` ⇒ `0xb782xx`/`0xb785xx`/`0xb78bxx` 全越界为 BSS、loader 清零；`off_of()` 返回越界偏移、`bytes_at()` 空切片、`dword()/u16()/u8()` **静默返回 0** ⇒ 未断言 `off_of(g)+4<=filesize` 的"静态值为 0"全是空断言。据此撤回上一轮六堆槽（`0xb78b88..9c`）"静态全 0"，改述「BSS 驻留、加载清零」。真静态值仅：`0x87c7a0`=0x2e、`0x87c7a4`=1、`0x87c79c`=1、`0x87c480`=0x7f97dc、`0x87d620`=0x87d5f0、`0x87d5f0`=0x87d5e8。

**体界订正.** `0x7daf28` 有界 CFG 123 条、唯一 ret `0x7dafd4`，但末条是 `0x7db05b jmp 0x7dafd0`；入口 `0x7daf38 jne 0x7dafee` 跳到 ret **之后**的共享尾块：`arg1==1` 臂（`0x7daf28..0x7dafed`，81 条）含 `call [0x7e1200]`=GetLastError 与 `0x7dc5dc`；`arg1!=1` 臂（`0x7dafee..0x7db05b`，42 条）无间接调用、只有 `0x7dc4c9`+`0x7d1311` 且 `mov byte ptr [edi],al` 逐字节写出；两臂经 `0x7dafcd`/`0x7db059`/`0x7dafd0` 汇合 ⇒ "跨度 312"是「最高地址−入口」口径非线性长度；反控 `E8→0x7dafee`/`0x7dafed`=0。

**自错 8 条（0 进结论）.** arg4 当 `stack[-1]`（正解 `-4`）；esi 源替换进符号表致 dest 全错（基址不做别名替换）；位移正则漏 `(?:0x)?`；`m5` 索引取错列抛 int()；`m20` 把块内地址与块外锚点混判（拆两条）；`m21` 假设 `fn+首条` 即分支（正解顺序取首个 JCC）；上一轮 `m7` H5 从 `0x7d6a15` 起解码得幻影 `ret 0x7d6a18`（非指令边界），正确尾 `0x7d6a14 add esp,0x30 / 0x7d6a17 or eax,ebx / 0x7d6a19 pop ebx / 0x7d6a1a pop edi / 0x7d6a1b pop esi / 0x7d6a1c ret`；`0x7d6a1d` 的 `cmp` 记 3 实为 4。

**判据/跨家族/落盘.** `m28_final.py` **34 断言 0 FAIL**；分项 `m13_lctable.py`(8)/`m17_sweep.py`(1392706 条 disasm_lite 分块，16.1 s)/`m25_writedead.py`(7，五族写形式穷举+`0xb782b0` 正控)/`m26_deadarm2.py`/`m27_auditcheck.py`/`m16_twin.py` 全 0 FAIL。执行员 **#729**（hy4 免费，`_r225_r17/e1/`，7 回合/3.37 min，PASS）、**#730**（hy4 免费，`_r225_r17/e2/`，10 回合/3.32 min，PASS），审计 **#731**（deepseek 只读，`_r225_r17/audit_ds/VERDICT.md`，6 pass，C1..C15 = 13 TRUE/2 PARTIAL/0 FALSE，无 BLOCKING、无 OVERTIME）。审计 2 PARTIAL + 3 增量经 `m27`+`m28` 复算采纳：cmp 实为 4；六堆槽静态 0 是空断言（推广 26 个越界全局）；`stats()['bytes']`/`cfg()['last']` 是最高地址口径；"体内 E8 站点数"≠call 数（`0x7d68fb` 共 16 call）；间接调用须分 `call [slot]` 与 `call reg`（`0x7cf7e8` 1+2）。落盘 R14_COMMON §2.271 CR1081(2389257→2404335)、GOAL §1321 CR337(5711930→5721354)、LEAD_LOCK QZAN CR137(1835015→…)；STATUS_BOARD 第 225 轮 CR0（开局 250 行 < 260 ⇒ 不归档）。
"""
b = open(P, 'rb').read()
assert b.count(b'\r') == 137, b.count(b'\r')
assert hashlib.sha256(b).hexdigest() == OLD_SHA
t = TEXT.encode('utf-8'); assert b'\r' not in t
open(P, 'ab').write(t)
nb = open(P, 'rb').read()
print('bytes %d -> %d (+%d)' % (len(b), len(nb), len(nb) - len(b)))
print('CR:', nb.count(b'\r'), 'LF:', nb.count(b'\n'))
print('sha:', hashlib.sha256(nb).hexdigest())
print('has QZAN:', '## QZAN' in nb.decode('utf-8'))
