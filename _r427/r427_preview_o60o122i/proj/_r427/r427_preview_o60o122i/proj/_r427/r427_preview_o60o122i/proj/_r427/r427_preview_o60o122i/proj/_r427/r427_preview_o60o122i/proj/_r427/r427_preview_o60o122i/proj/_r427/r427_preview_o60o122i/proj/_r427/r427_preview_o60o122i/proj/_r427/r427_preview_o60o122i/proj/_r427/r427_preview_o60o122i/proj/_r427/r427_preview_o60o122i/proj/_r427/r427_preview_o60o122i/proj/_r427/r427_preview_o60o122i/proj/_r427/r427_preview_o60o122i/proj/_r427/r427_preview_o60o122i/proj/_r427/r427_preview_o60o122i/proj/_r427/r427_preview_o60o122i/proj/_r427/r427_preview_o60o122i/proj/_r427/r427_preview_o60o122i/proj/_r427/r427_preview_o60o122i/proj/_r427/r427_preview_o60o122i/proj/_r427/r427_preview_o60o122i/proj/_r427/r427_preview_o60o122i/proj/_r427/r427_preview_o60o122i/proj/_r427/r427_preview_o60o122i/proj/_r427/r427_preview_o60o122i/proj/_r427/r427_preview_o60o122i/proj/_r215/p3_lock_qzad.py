# -*- coding: utf-8 -*-
"""R215 p3：写入 LEAD_LOCK QZAD 段"""
import os,hashlib,datetime
P='/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK'
BK='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
CR_EXP=137
OLD_SHA='657f0c0fbd106520d39f9d2d5a6bd5f3ca1e7e839bf7d53849a86ecb0043ac39'

body = """
**QZAD. R215 · setlocale 三分类回调定体 + 类别状态槽数组 0xb78298 间接写实证（本轮主攻）.**

**QZAD1. 三回调定体（R214 待办①/② 收口）.** 口径 = 从入口沿 CFG 可达（工作队列，访问集 8000 / 指令 6000，超限抛错）。
① `0x7d6830` = **LC_MONETARY**：**63 条 / 203 B / 2 ret @0x7d684f, 0x7d68fa**，零 IAT 站点。`0x7d6830 cmp dword ptr [0xb782a4], 0` → `0x7d6838 je 0x7d68b0`；`0x7d683a push 0x30` + `0x7d683c push 1` → `0x7d683e call 0x7d3374` 分配 → `0x7d6851 call 0x7d68fb` 装载。失败路 `0x7d685c call 0x7d6a54` + `0x7d6862 call 0x7c93e8`。成功路从 `[0x87d620]` 静态模板拷 3 dword（`0x7d6872`/`0x7d687c`/`0x7d6887`）、`0x7d6890 mov [0x87d620], esi` 换指针、`0x7d6896 call 0x7d6a54` + `0x7d68a1 call 0x7c93e8` 释放旧块、`0x7d68a7 mov [0xb78514], esi`。空槽路 `0x7d68b0` 把模板 3 dword 搬至静态区 `0x87d5f0/0x87d5f4/0x87d5f8`、`0x7d68d4 mov [0x87d620], 0x87d5f0` 回指、`0x7d68de call 0x7d6a54`、`0x7d68e9 call 0x7c93e8`、`0x7d68ee and dword [0xb78514], 0` 清槽。**0x7c93e8 站点恰 3 处**（`0x7d6862`/`0x7d68a1`/`0x7d68e9`）。
② `0x7d6624` = **LC_NUMERIC**：**125 条 / 469 B / 1 ret @0x7d67f8**（唯一），零 IAT 站点，**异模板**。`0x7d6625 xor ebx,ebx` + `0x7d6627 cmp dword ptr [0xb782a8], ebx` → `0x7d6636 je 0x7d6734`；**不调 `0x7d3374`**，用三个全局槽 `0xb78508`/`0xb7850c`/`0xb78510`，各以 `0x7daf28` 取（站点 `0x7d6649` type 0xe / `0x7d6659` type 0xf / `0x7d6669` type 0x10，arg1 全 1），三结果 `or` 进 `esi`；`0x7d6676 call 0x7d67f9` 归一化。三槽齐备后与 `[0x87d620]` 静态结构比对，首字段 != `0x87d5e8` 时先释放三块（`0x7d66d0`/`0x7d66dd`/`0x7d66ea`），再 `0x7d66fd`/`0x7d670a`/`0x7d6718` 写结构、`0x7d6724 mov [0x87c7a4], ebp`（ebp 恒 1）、`0x7d672a mov byte [0x87c7a0], al`。空槽路 `0x7d6734` 释放三旧块 + 置零三槽 + `0x7d6769 call 0x7c9430` + `0x7d678e call 0x7d4bf0` 拷串 `0x826598`=`"."` + 再两次 `0x7c9430` 分配并首字节置 0（`0x7d67b8`/`0x7d67d9`）+ `0x7d67e4 mov dword [0x87c7a4], 1` + `0x7d67ee mov byte [0x87c7a0], al`。**0x7c93e8 站点恰 9 处**。
③ `0x7d60b5` = **LC_TIME**：**47 条 / 145 B / 2 ret @0x7d60d7, 0x7d6145**，零 IAT 站点。与 LC_MONETARY **同模板不同实例**：`0x7d60b5 cmp dword ptr [0xb782ac], 0` → `0x7d60bd je 0x7d6119`；`0x7d60bf push 0xac` + `0x7d60c4 push 1` → `0x7d60c6 call 0x7d3374`；`0x7d60d9 call 0x7d6146` 装载；失败 `0x7d60e4 call 0x7d6494` + `0x7d60ea call 0x7c93e8`；成功 `0x7d60f9 mov [0x87c1e0], esi` + `0x7d60ff call 0x7d6494` + `0x7d610a call 0x7c93e8` + `0x7d6110 mov [0xb78504], esi`；空槽 `0x7d611f mov [0x87c1e0], 0x87c1e8` + `0x7d6129 call 0x7d6494` + `0x7d6134 call 0x7c93e8` + `0x7d6139 and dword [0xb78504], 0`。**0x7c93e8 站点恰 3 处**。

**QZAD2. 两装载器与 LCTYPE 三元组 61 项（新事实）.** ① `0x7d68fb`（MONETARY 装载器）**124 条 / 290 B / 1 ret @0x7d6a1c**，`0x7daf28` **15 次**；结构体分配 **0x30**，写入偏移升序 **0xc,0x10,0x14,0x18,0x1c,0x20,0x24,0x28**（dword 区 8 个）+ **0x29..0x2e**（byte 区 6 个）+ **0x2f**（`0x7d6a04 add esi, 0x2f` 后 `0x7d6a09 push esi`）；arg1=1 的 LCTYPE **7 个**（0x15,0x14,0x16,0x17,0x18,0x50,0x51）、arg1=0 的 **8 个**（0x1a,0x19,0x54,0x55,0x56,0x57,0x52,0x53）。② `0x7d6146`（TIME 装载器）**334 条 / 846 B / 1 ret @0x7d6493**，`0x7daf28` **43 次**；结构体分配 **0xac**，写入偏移 **0x8** 与 **0xc..0xa4 的 4 字节栅格全覆盖**（40 个 `lea eax,[esi+N]`），末字段 `0x7d6473 add esi, 0xa8` + `0x7d647b push esi`；**0xa8+4 = 0xac 与分配尺寸精确吻合**。LCTYPE 值域含 0x31..0x37、0x2a..0x30、0x44..0x4f、0x38..0x43、0x28,0x29、0x1f,0x20、0x1003。③ 🔴 **三装载路径 LCTYPE 合计 61 项、两两互异（unique=61，重复值集合为空）**（`_r215/v7.py` P1）；逐项三元组落 `_r215/v7_lctype.json`。

**QZAD3. 🔴 类别状态槽数组 `0xb78298`（最重）.**
① 数组步长 **4**、下标 = **LC_* 类别号**：`+0x08`→`0xb782a0`=类别 2(LC_CTYPE)/`+0x0c`→`0xb782a4`=类别 3(LC_MONETARY)/`+0x10`→`0xb782a8`=类别 4(LC_NUMERIC)/`+0x14`→`0xb782ac`=类别 5(LC_TIME)。四个回调的「空槽判据」分别读自己的槽：`0x7d6aab`/`0x7d6830`/`0x7d6627`/`0x7d60b5`。
② 全 .text 引用 `0xb78298` 的指令**恰 3 条**：`0x7c8d2c lea eax,[0xb78298]`、`0x7cd697 lea eax,[0xb78298]`、`0x7cddaf lea ebx,[edi*4+0xb78298]`（唯一索引形态）。
③ 🔴 **订正 R214 QZAC5**：精确 token 判据（操作数含方括号地址字面）给出的 `[0xb782a0] R29/W0`、`[0xb782a4] R1/W0` **在该口径下成立**（`_r215/v6.py` C2 复算直写字面写点确为 0），但**不得据此判定这些槽只读**：`0x7cdd5a` 经 `0x7cddaf lea ebx,[edi*4+0xb78298]` 后以 **`0x7cde03 mov dword ptr [ebx], eax`（装入）** 与 **`0x7cde4a mov dword ptr [ebx], eax`（回滚）** 两条 **间接写** 写穿整个数组 ⇒ **四个类别槽真实写点各 2 处、均为间接写**。
④ 反控：`0x7cde03` 写入值来自 `0x7cddff movzx eax, word ptr [ebp-0x10]`（`0x7cdf2e` 输出），`0x7cde4a` 回滚值来自 `0x7cddc6 mov dword ptr [ebp-0x14], eax`（进入时原值）。**方法学结论**：普查此数组必须同时覆盖字面形态与 `[base+idx*4]` 形态，纯 token 普查必漏。

**QZAD4. 三 helper 定名（新事实）.** `0x7d67f9`（**27 条 / 55 B / 1 ret @0x7d6818**）= **十进制串原地归零器**：`0x7d67fd mov al,[ecx]`、`0x7d6804 cmp al,0x30` + `0x7d6808 cmp al,0x39` 双界、界内 `0x7d680c sub al,0x30` + `0x7d680e mov [ecx],al`；遇 `0x3b`（分号）走 `0x7d681d..0x7d682c` 后缀左移覆盖环。反控：用的是 `0x30`/`0x39`，不是 `0x41`/`0x5a`。`0x7d4bf0`（**52 条 / 134 B / 4 ret @0x7d4cc1, 0x7d4cce, 0x7d4cd7, 0x7d4cdf**）= **strcpy 变体**：`0x7d4bf5 jmp 0x7d4c61`、`0x7d4c65 test ecx,3` 对齐探测、魔数 `0x7efefeff`/`0x81010100`（`0x7d4c86..0x7d4c9e`）逐 dword 扫描、命中零字节后按 `dl`/`dh`/`0xff0000`/`0xff000000` 四路尾写。`0x7c93e8` = **free(void*)**：`0x7c93e9 mov esi,[esp+8]`、空指针早退、`0x7cd9f5` 加锁(push 9) → `0x7cf7bd` 查块 → `0x7cf7e8` 归还 → `0x7cda56` 解锁(push 9)。

**QZAD5. 两套分配入口（新事实）.** `0x7d3374`（**56 条 / 141 B / 1 ret @0x7d33fc**）= **calloc 包装**：`0x7d3376 mov esi,[esp+0xc]` 与 `0x7d337b imul esi,[esp+0x14]` —— 按 cdecl 逐 push 折算（`push ebx`/`push esi`/`push edi`），两乘数实为**入口 `[esp+0x14]`（arg4）与 `[esp+0x20]`（arg8）**，**不是第 1、2 实参**；`0x7d338e add esi,0xf` + `0x7d3391 and esi,0xfffffff0` 向上 16 字节对齐；`0x7d33a1 cmp ebx,[0x87c584]` 用**未对齐乘积** `ebx` 与阈值 **0x3f8**（实测 dword）比较分派：`<=` 走 `0x7cd9f5` 加锁 + `0x7cfb13` + `0x7cda56` 解锁，`>` 走 `0x7d33c9 call [0x7e1278]` = **KERNEL32.dll.HeapAlloc**（堆句柄 `[0xb78b9c]`，`0x7d33c1 push 8`）；成功后 `0x7d33ef call 0x7d75e0`（memset3）清零。`0x7c9430`（**6 条 / 18 B / 1 ret @0x7c9441**）= **另一分配入口**：`0x7c9430 push [0xb782c4]` + `0x7c9436 push [esp+8]` + `0x7c943a call 0x7c9442`。两者**调用站点集合不相交**（`_r215/v9.py` K1）。

**QZAD6. 静态模板三件套 + BSS 归属（新事实）.** `[0x87d620]` 初值 = **`0x87d5f0`**；`0x87d5f0/0x87d5f4/0x87d5f8` = **`0x87d5e8`（指向串 `"."`，字节 `2e`）/ `0xb78594` / `0xb78594`**。`[0x87c1e0]` 初值 = **`0x87c1e8`**；`0x87c1e8` 起 7 dword 指向 **`Sun`/`Mon`/`Tue`/`Wed`/`Thu`/`Fri`/`Sat`**（LC_TIME 静态回退首表）。`.data` 段 **vsize 0x367be4 > rawsize 0x6c000** ⇒ `>= 0x87e000` 的地址全在 **BSS**（`r2o` 返回 None）——`0xb78594` 即属此类：`0xb7858c..0xb78594` 是 8 字节运行期缓冲，**`0xb78594` 只作立即数上界**（`0x7db051 cmp esi, 0xb78594`），**内存写点 0 处**。⇒ 执行员 `#691` 卡面反控「`[0xb78594]` 写点 >=1」被实测**推翻**，按实测记 0。

**QZAD7. `0x7daf28` 62 站点全分组（新事实）.** 全 .text 对 `0x7daf28` 的 E8 站点共 **62 个**，**无一遗漏**地落在四个 LC 宿主内：MONETARY 装载器 `0x7d68fb` 内 **15**、TIME 装载器 `0x7d6146` 内 **43**、LC_NUMERIC `0x7d6624` 内 **3**（`0x7d6649`/`0x7d6659`/`0x7d6669`）、LC_CTYPE `0x7d6aa2` 内 **1**（`0x7d6ada`）。⇒ 其调用面完全被 locale 族包住，无其他消费者。

**QZAD8. 判据与跨家族.** 主会话 `_r215/v6.py` **14 断言 0 FAIL**（A1–A2 槽归属 + B1–B3 间接写 + C1–C2 引用普查 + D1–D4 静态模板/BSS + E1–E3 三回调数字）；`_r215/v7.py` **5 断言 0 FAIL**（P1 LCTYPE 互异 + P2 7/8 分布 + P3 偏移相关 + P4 偏移单调无重复 + P5 `[ebp+8]` 写穿）；`_r215/v8.py` **6 断言 0 FAIL**（M1–M2 0x30 吻合 + T1–T2 0xac 覆盖 + F1–F2 释放器）；`_r215/v9.py` **5 断言 0 FAIL**（K1 两套分配不相交 + K2–K3 释放站点 3/9/3 + K4–K5 62 站点全分组）；`_r215/x1.py` **8 断言 0 FAIL**（X1/X1b 指令起始 vs 位移字段 + X2/X2b/X2c 类别号数据自证 + X3 cdecl 折算 + X4/X5 同模板）。
执行员 `#690`（hy4，`_r215/s1_exec/`，`run.py`+`stdout.txt`+`report.txt`，**PASS=12 FAIL=2**，两 FAIL 均为**卡面反控前提被实测推翻**：要求以 `0x7d6aa2` 197/581/1 为对照基线，实测 77/254/0）；执行员 `#691`（hy4，`_r215/s2_exec/`，**48 回合 / 6.13′，无 OVERTIME**，**PASS=15 FAIL=2**，两 FAIL 同属卡面前提错：反控要求回边目标 `< 0x7db016` 而实测唯一回边 `0x7db057 jl 0x7db016` 目标**等于**下界、反控要求 `[0xb78594]` 写点 `>=1` 而实测 **0**；两条均为执行员**正确推翻卡面**，主会话采纳）。审计 `#693`（deepseek 只读，`_r215/audit/a1.{py,txt}`，**16 TRUE / 4 FALSE**）报 C6/C7/C14/C18 四条 FALSE；主会话 `x1.py` 逐条独立复算后判定**四条 FALSE 全部系审计自身判据瑕疵，不成立**：① **C7** 报的 `0x7c8d2e`/`0x7cd699`/`0x7cddb2` 是**位移字段地址而非指令起始**（三处字节解码均为 `cwde`），X1 用 capstone 内存操作数判据复算，指令起始确为 `0x7c8d2c`/`0x7cd697`/`0x7cddaf`；② **C18** 未折算 `push ebx`/`push esi`/`push edi` 造成的 esp 位移，X3 按 cdecl 折算后两乘数实为入口 `[esp+0x14]`/`[esp+0x20]`（审计称「第 1、2 实参」错，`0x7d3376` 时 esp 已 -8、`0x7d337b` 时已 -12）；③ **C6** 的「数据段无独立佐证」被 X2/X2b/X2c 补齐：分类表 `0x87c480+12k` 的第 k 槽回调指针恰为 `{2:0x7d6aa2, 3:0x7d6830, 4:0x7d6624, 5:0x7d60b5}`、六槽名串前缀全为 `LC_`、同一 `edi` 既作 12 字节表索引（`0x7cddac`/`0x7cddb6`）又作 4 字节槽索引（`0x7cddaf`）；④ **C14** 由 X4/X5 补齐：两回调**各有 3 处** 0x7c93e8 站点（装载失败/成功换块/空槽路径各 1）、四点同构（首条 cmp 读类别槽 / push 尺寸 + push 1 / call `0x7d3374` / 空槽 `and dword [槽],0`）成立。审计 TRUE 的 16 条中 C1/C2/C3/C5/C8/C9/C10/C11/C12/C13/C15/C16/C17/C19/C20 主会话复算一致。
自错 **3 条 0 进结论**：① `_r215/v6.py` B1 断言用 `o.startswith('[ebx]')` 匹配失败（capstone 输出为 `dword ptr [ebx], eax`），改判首操作数后缀后通过；② `v6.py` B2 断言把 `lea` 的操作数写成纯 `[edi*4+0xb78298]`，实际含目的寄存器；③ `x1.py` X1 首版回溯用字符串匹配命中 +1 偏移（被判为 `cwde` 的地址），改用 capstone `op.mem.disp` 判据后通过。

**QZAD9. 落盘.** R14_COMMON **§2.261** CR 保持 **1081**（2277388→2267161+…，见回读）；GOAL **§1311** CR 保持 **337**（5657324→5663133）；本段 **QZAD** CR 保持 **137**；STATUS_BOARD 第 215 轮 CR 保持 **0**（开局 **247 行 < 260 ⇒ 未归档**，归档 CR 保持 **2952**）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建并回读校验。

**QZAD10. 未取得（如实）.** ① `0x7d6146` 的 43 个 LCTYPE 只到「值 → 结构体偏移」映射，各字段**语义命名**未独立证（需 GetLocaleInfo 名义映射，本轮不做外部名推断）；② `[0xb78514]`（MONETARY）与 `[0xb78504]`（TIME）两槽的读者未普查；③ `0x7d4bf0` 的 4 个 ret 分支（对齐差异）未逐分支给覆盖率；④ `0x7d67f9` 的 `0x3b` 分号左移环串长上限未证；⑤ `0x7c9442`（`0x7c9430` 实体）未定体；⑥ `0x7d3401` 段与 `_exit_core` 持锁关系（R213 待办⑤）、`0x6be0cb` 后清理序列（R212 待办⑥）均未推进。
"""

b=open(P,'rb').read()
sha=hashlib.sha256(b).hexdigest(); cr=b.count(b'\r')
print('old CR=%d(exp %d) sha=%s(exp %s)'%(cr,CR_EXP,sha[:12],OLD_SHA[:12]))
assert cr==CR_EXP and sha==OLD_SHA
bak=os.path.join(BK,'LEAD_LOCK.before_r215_QZAD_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(bak,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644); os.write(fd,b); os.close(fd)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==sha
print('backup OK',bak)
add=body.encode('utf-8'); assert b'\r' not in add
open(P,'wb').write(b+add)
rb=open(P,'rb').read()
print('new CR=%d LF=%d bytes=%d sha=%s PREFIX_OK=%s'%(rb.count(b'\r'),rb.count(b'\n'),len(rb),hashlib.sha256(rb).hexdigest()[:12],rb.startswith(b)))
assert rb.count(b'\r')==CR_EXP and rb.startswith(b)
print('READBACK_OK=True')
