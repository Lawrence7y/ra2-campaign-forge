# -*- coding: utf-8 -*-
"""R215 p1：写入 R14_COMMON §2.261（LC_MONETARY / LC_NUMERIC / LC_TIME 三回调定体）
纪律：wx 备份（已存在则跳过）-> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验 CR/LF。"""
import os,hashlib,datetime,sys
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md'
BK='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
CR_EXP=1081
OLD_SHA='02e0f00341d65b4b11ed9f1fd0f327582452a40db08fb8d9540d6b2c3bec47cb'

body = """
## 2.261 · R215：setlocale 三分类回调定体（LC_MONETARY 0x7d6830 / LC_NUMERIC 0x7d6624 / LC_TIME 0x7d60b5）+ 类别状态槽数组 0xb78298 间接写实证（订正 R214 的 W0 判据）+ LCTYPE 三元组 61 项全表

**A. 口径与前置.** 定体一律用「从入口沿 CFG 可达」口径（工作队列，访问集上限 8000 / 指令上限 6000，超限抛错）。凡与线性解码口径不同者，两数并列且声明不可互代。全段扫描只用 `md_l.disasm_lite` 按 64KB 分块；detail 仅在命中地址单独开启。

**B. 三回调定体（R214 待办① 收口）.**

① **`0x7d6830` = LC_MONETARY**：CFG **63 条 / 203 B / 2 ret @0x7d684f, 0x7d68fa**。入口 `0x7d6830 cmp dword ptr [0xb782a4], 0` 判空 → `0x7d6838 je 0x7d68b0`。装载路径：`0x7d683a push 0x30` + `0x7d683c push 1` → `0x7d683e call 0x7d3374`（分配器，见 E）；`0x7d6851 call 0x7d68fb`（装载器，见 C）；装载失败清路 `0x7d685c call 0x7d6a54` + `0x7d6862 call 0x7c93e8`；成功路径从静态模板 `[0x87d620]` 拷 3 个 dword 到新块（`0x7d6872`/`0x7d687c`/`0x7d6887`）、`0x7d6890 mov [0x87d620], esi` 换指针、再 `0x7d6896 call 0x7d6a54` 释放旧块 + `0x7d68a1 call 0x7c93e8` + `0x7d68a7 mov [0xb78514], esi`。空槽路径 `0x7d68b0` 起把 `[0x87d620]` 的 3 个 dword 搬到静态区 `0x87d5f0/0x87d5f4/0x87d5f8`、`0x7d68d4 mov [0x87d620], 0x87d5f0` 回指静态模板、`0x7d68de call 0x7d6a54` 释放、`0x7d68e9 call 0x7c93e8`、`0x7d68ee and dword [0xb78514], 0` 清槽。

② **`0x7d6624` = LC_NUMERIC**：CFG **125 条 / 469 B / 1 ret @0x7d67f8**（唯一 ret）。**与另两个不同模板**：入口 `0x7d6627 cmp dword ptr [0xb782a8], ebx`（`ebx` 由 `0x7d6625 xor ebx,ebx` 清零）→ `0x7d6636 je 0x7d6734`；不调 `0x7d3374`，改用三个独立全局槽 `0xb78508`/`0xb7850c`/`0xb78510`，各以 `0x7daf28` 取一次（站点 `0x7d6649` type 0xe / `0x7d6659` type 0xf / `0x7d6669` type 0x10，arg1 全为 1），三结果 `or` 进 `esi`；`0x7d6676 call 0x7d67f9`（**十进制串归一化器**，见 D）。三槽齐备后 `0x7d66c1` 起与静态结构 `[0x87d620]`：若首字段不等于 `0x87d5e8` 则先 `0x7c93e8` 释放三块（`0x7d66d0`/`0x7d66dd`/`0x7d66ea`），再 `0x7d66fd`/`0x7d670a`/`0x7d6718` 把三槽写进结构、`0x7d6724 mov [0x87c7a4], ebp`（`ebp` 恒 1）+ `0x7d672a mov byte [0x87c7a0], al`（记录首字符）。空槽路径 `0x7d6734` 起释放三旧块、置零三槽、`0x7d6769 call 0x7c9430` 分配、`0x7d678e call 0x7d4bf0`（**strcpy 变体**，见 D）拷字符串 `0x826598` = `"."`、再 `0x7c9430` 分配两块并 `0x7d67b8`/`0x7d67d9` 首字节置 0、`0x7d67e4 mov dword [0x87c7a4], 1` + `0x7d67ee mov byte [0x87c7a0], al`。

③ **`0x7d60b5` = LC_TIME**：CFG **47 条 / 145 B / 2 ret @0x7d60d7, 0x7d6145**。与 LC_MONETARY **同模板不同实例**：`0x7d60b5 cmp dword ptr [0xb782ac], 0` → `0x7d60bd je 0x7d6119`；`0x7d60bf push 0xac` + `0x7d60c4 push 1` → `0x7d60c6 call 0x7d3374`；`0x7d60d9 call 0x7d6146`（装载器，见 C）；失败 `0x7d60e4 call 0x7d6494` + `0x7d60ea call 0x7c93e8`；成功 `0x7d60f9 mov [0x87c1e0], esi` + `0x7d60ff call 0x7d6494` + `0x7d610a call 0x7c93e8` + `0x7d6110 mov [0xb78504], esi`；空槽路径 `0x7d611f mov [0x87c1e0], 0x87c1e8` 回指静态表 + `0x7d6129 call 0x7d6494` + `0x7d6134 call 0x7c93e8` + `0x7d6139 and dword [0xb78504], 0`。

**C. 两个装载器与 LCTYPE 三元组（新事实，61 项全表）.**

① `0x7d68fb`（MONETARY 装载器）**124 条 / 290 B / 1 ret @0x7d6a1c**，`0x7daf28` 调用 **15 次**。结构体 24 字节（分配量 `0x30`），字段写入偏移升序为 **0xc,0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f**（末 8 个为单字节区，由 `0x7d6a04 add esi, 0x2f` 后裸 `push esi` 覆盖 0x2f）。`arg1=1` 的 LCTYPE 为 7 个（0x15,0x14,0x16,0x17,0x18,0x50,0x51），`arg1=0` 为 8 个（0x1a,0x19,0x54,0x55,0x56,0x57,0x52,0x53）。

② `0x7d6146`（TIME 装载器）**334 条 / 846 B / 1 ret @0x7d6493**，`0x7daf28` 调用 **43 次**。结构体 **0xac 字节**（分配量同值）；字段偏移 **0x8 与 0xc..0xa4 的 4 字节栅格全覆盖**（40 个 `lea eax,[esi+N]`），末字段由 `0x7d6473 add esi, 0xa8` + `0x7d647b push esi` 覆盖 0xa8；**分配尺寸与末字段末端精确吻合：0xa8+4 = 0xac**。LCTYPE 值域含 0x31..0x37、0x2a..0x30、0x44..0x4f、0x38..0x43、0x28,0x29、0x1f,0x20、0x1003。`arg1` 恒为 `ebx`（恒 1）。

③ 🔴 **LCTYPE 全表 61 项两两互异**（`_r215/v7.py` P1 断言，重复值集合为空）：MONETARY 15 + TIME 43 + NUMERIC 3 = 61，unique = 61。该三条装载路径不共用任何 LCTYPE，可用作「同一 LCTYPE 不会同时写两个结构体偏移」的反控。逐项三元组（站点 / type / arg1 / 目标）落 `_r215/v7_lctype.json`。

**D. 三 helper 定名（新事实）.** `0x7d67f9`（**27 条 / 55 B / 1 ret @0x7d6818**）= **十进制串原地归零器**：`0x7d67fd mov al,[ecx]`，`0x7d6804 cmp al,0x30` + `0x7d6808 cmp al,0x39` 双界，界内 `0x7d680c sub al,0x30` + `0x7d680e mov [ecx],al`，遇 `0x3b`（分号）走 `0x7d681d..0x7d682c` 的**左移覆盖循环**（把后缀前移一格）；反控：`0x7d6804`/`0x7d6808` 用的是 `0x30`/`0x39`，不是 `0x41`/`0x5a`。`0x7d4bf0`（**52 条 / 134 B / 4 ret @0x7d4cc1/0x7d4cce/0x7d4cd7/0x7d4cdf**）= **strcpy 变体**：`0x7d4bf5 jmp 0x7d4c61` 跳过前置，4 字节对齐探测 `0x7d4c65 test ecx,3`、魔数 `0x7efefeff`/`0x81010100` 逐 dword 扫描（`0x7d4c86..0x7d4c9e`），命中零字节后按 `dl`/`dh`/`0xff0000`/`0xff000000` 四路尾写。`0x7c93e8`（**free(void*)**）：`0x7c93e9 mov esi,[esp+8]`、空指针早退（`0x7c93ef je 0x7c942e`）、`0x7cd9f5` 加锁（push 9）→ `0x7cf7bd` 查块 → `0x7cf7e8` 归还 → `0x7cda56` 解锁（push 9）。

**E. 两套分配入口（新事实）.** `0x7d3374`（**56 条 / 141 B / 1 ret @0x7d33fc**）= **calloc 包装**：`0x7d337b imul esi,[esp+0x14]`（元素数 × 元素大小）、`0x7d338e add esi,0xf` + `0x7d3391 and esi,0xfffffff0`（向上 16 字节对齐）、`0x7d339b cmp ebx,[0x87c584]`（阈值 **0x3f8**，实测 dword 值）分派：`<=` 走 `0x7cd9f5` 加锁 + `0x7cfb13` 小堆 + `0x7cda56` 解锁；`>` 走 `0x7d33c9 call [0x7e1278]` = **KERNEL32.dll.HeapAlloc**（堆句柄 `[0xb78b9c]`）。分配成功后 `0x7d33ef call 0x7d75e0`（memset3）清零。`0x7c9430`（**6 条 / 18 B / 1 ret @0x7c9441**）= **另一套分配入口**：`0x7c9430 push [0xb782c4]` + `0x7c9436 push [esp+8]` + `0x7c943a call 0x7c9442`。两者调用站点集合**不相交**（`_r215/v9.py` K1）。

**F. 🔴 类别状态槽数组 `0xb78298` 与 R214 判据订正（最重）.** 三个回调的「空槽判据」读的不是散落全局变量，而是**同一个数组 `0xb78298`，步长 4，下标 = LC_* 类别号**：`+0x08`→`0xb782a0` = 类别 2（LC_CTYPE，`0x7d6aab` 读）、`+0x0c`→`0xb782a4` = 类别 3（LC_MONETARY，`0x7d6830` 读）、`+0x10`→`0xb782a8` = 类别 4（LC_NUMERIC，`0x7d6627` 读）、`+0x14`→`0xb782ac` = 类别 5（LC_TIME，`0x7d60b5` 读）。**全 .text 引用 `0xb78298` 的指令恰 3 条**：`0x7c8d2c lea eax,[0xb78298]`、`0x7cd697 lea eax,[0xb78298]`、`0x7cddaf lea ebx,[edi*4+0xb78298]`；只有第三条是索引形态。

🔴 **订正**：R214 `QZAC5` 用「操作数里出现方括号包住的地址字面」的精确 token 判据得出 `[0xb782a0] R29/W0` 与 `[0xb782a4] R1/W0`。该结论**在精确口径下成立**（`_r215/v6.py` C2 复算确认直写字面写点确为 0），但**不能据此判定这些槽只读**：`0x7cdd5a` 经 `0x7cddaf lea ebx,[edi*4+0xb78298]` 后，用 **`0x7cde03 mov dword ptr [ebx], eax`（装入）** 与 **`0x7cde4a mov dword ptr [ebx], eax`（回滚）** 两条间接写写穿整个数组。⇒ **四个类别槽真实写点各 2 处，均为间接写**；今后普查此数组必须同时覆盖字面形态与 `[base+idx*4]` 形态，否则必漏。反控：`0x7cde03` 写入值来自 `0x7cddff movzx eax, word ptr [ebp-0x10]`（`0x7cdf2e` 的输出），`0x7cde4a` 回滚值来自 `0x7cddc6 mov dword ptr [ebp-0x14], eax`（进入时的原值）。

**G. 静态模板三件套（新事实）.** `[0x87d620]` 初值 = **`0x87d5f0`**；`0x87d5f0/0x87d5f4/0x87d5f8` = **`0x87d5e8`（指向串 `"."`，字节 `2e`）/ `0xb78594` / `0xb78594`**。`[0x87c1e0]` 初值 = **`0x87c1e8`**；`0x87c1e8` 起 7 个 dword 指向 **`Sun` / `Mon` / `Tue` / `Wed` / `Thu` / `Fri` / `Sat`**（LC_TIME 静态回退首表）。`0xb78594` 落在 `.data` 的 **BSS 区（无文件字节，`r2o` 返回 None）**：`.data` 段 `vsize = 0x367be4` 而 `rawsize = 0x6c000`，故 `>= 0x87e000` 的地址全是零初始化——`0xb7858c..0xb78594` 是 8 字节运行期缓冲，`0xb78594` 只作**立即数上界**被 `0x7db051 cmp esi, 0xb78594` 使用，**内存写点 0 处**（执行员 `#691` 报「0xb78594 写点 0」与主会话 `_r215/v8.py` D4 一致；本卡原前提「有内存读写」被实测推翻，按实测记）。

**H. 0x7daf28 的 62 个调用站点全分组（新事实）.** 全 .text 对 `0x7daf28` 的 E8 站点共 **62 个**，且**无一遗漏地**落在四个 LC 宿主内：MONETARY 装载器 `0x7d68fb` 内 15、TIME 装载器 `0x7d6146` 内 43、LC_NUMERIC `0x7d6624` 内 3、LC_CTYPE `0x7d6aa2` 内 1（`0x7d6ada`）。⇒ `0x7daf28` 的调用面完全被 locale 族包住，无其他消费者。

**I. 判据与跨家族.** 主会话 `_r215/v6.py` **14 断言 0 FAIL**（A1–A2 槽归属 + B1–B3 间接写 + C1–C2 引用普查 + D1–D4 静态模板 + E1–E3 三回调数字）；`_r215/v7.py` **5 断言 0 FAIL**（P1 LCTYPE 两两互异 + P2 arg1 分布 7/8 + P3 偏移相关 + P4 偏移单调无重复 + P5 `[ebp+8]` 写穿）；`_r215/v8.py` **6 断言 0 FAIL**（M1–M2 分配尺寸吻合 + T1–T2 0xac 覆盖 + F1–F2 释放器）；`_r215/v9.py` **5 断言 0 FAIL**（K1 两套分配不相交 + K2–K3 三回调释放站点 3/9/3 + K4–K5 62 站点全分组）。执行员 `#690`（hy4，`_r215/s1_exec/`，`run.py` + `stdout.txt` + `report.txt`，**PASS=12 FAIL=2**，两 FAIL 均为**卡面反控前提被实测推翻**而非事实错：反控要求 `0x7d6aa2` 对照基线 197/581/1、实测 77/254/0；主动报 1 处不一致）；执行员 `#691`（hy4，`_r215/s2_exec/`，48 回合 / 6.13′，**PASS=15 FAIL=2**，无 OVERTIME；两 FAIL 同属卡面前提错：反控要求回边目标 `< 0x7db016` 而实测唯一回边 `0x7db057 jl 0x7db016` 目标**等于**下界、反控要求 `[0xb78594]` 写点 `>=1` 而实测 **0**；两条均为执行员正确推翻卡面，主会话采纳）。

**J. 落盘.** 本节 CR 保持 **1081**；GOAL **§1311** CR 保持 **337**；LEAD_LOCK **QZAD** CR 保持 **137**；STATUS_BOARD 第 215 轮 CR 保持 **0**（开局 **247 行 < 260 ⇒ 未归档**，归档 CR 保持 **2952**）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建并回读校验。

**K. 未取得（如实）.** ① `0x7d6146` 的 43 个 LCTYPE 只到「值 → 结构体偏移」映射，各字段的 **语义命名**（如 0x31 = 月名长/短）未独立证，需 GetLocaleInfo 名义映射才能定名，本轮不做外部名推断；② `0x7d6830` 的 `[0xb78514]` 与 `0x7d60b5` 的 `[0xb78504]` 两个全局槽的**读者**未普查；③ `0x7d4bf0` 的 4 个 ret 分支（对齐差异导致）未逐分支给覆盖率；④ `0x7d67f9` 的 `0x3b` 分号左移循环边界（串长上限）未证；⑤ `0x7c9442`（`0x7c9430` 的实体）未定体；⑥ `0x7d3401` 段与 `_exit_core` 持锁关系（R213 待办⑤）、`0x6be0cb` 后清理序列（R212 待办⑥）均未推进。
"""

b=open(P,'rb').read()
sha=hashlib.sha256(b).hexdigest()
cr=b.count(b'\r')
print('old CR=%d(exp %d) sha=%s(exp %s)'%(cr,CR_EXP,sha[:12],OLD_SHA[:12]))
assert cr==CR_EXP, 'CR mismatch'
assert sha==OLD_SHA, 'sha mismatch'
os.makedirs(BK,exist_ok=True)
bak=os.path.join(BK,'R14_COMMON.md.before_r215_s2261_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(bak,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644); os.write(fd,b); os.close(fd)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==sha
print('backup OK',bak)
add=body.encode('utf-8')
assert b'\r' not in add, 'body contains CR'
new=b+add
open(P,'wb').write(new)
rb=open(P,'rb').read()
print('new CR=%d(exp %d) LF=%d bytes=%d sha=%s'%(rb.count(b'\r'),CR_EXP,rb.count(b'\n'),len(rb),hashlib.sha256(rb).hexdigest()[:12]))
assert rb.count(b'\r')==CR_EXP
assert rb.startswith(b)
print('READBACK_OK=%s'%(rb.startswith(b) and rb.count(b'\r')==CR_EXP))
