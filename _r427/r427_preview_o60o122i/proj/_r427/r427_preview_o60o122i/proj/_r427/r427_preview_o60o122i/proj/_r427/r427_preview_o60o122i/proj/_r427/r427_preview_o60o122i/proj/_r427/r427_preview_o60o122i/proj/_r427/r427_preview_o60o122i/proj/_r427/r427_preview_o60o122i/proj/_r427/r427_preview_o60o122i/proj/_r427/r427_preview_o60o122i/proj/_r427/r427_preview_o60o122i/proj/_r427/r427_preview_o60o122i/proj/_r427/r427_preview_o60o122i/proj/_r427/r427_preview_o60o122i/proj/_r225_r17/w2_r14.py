# -*- coding: utf-8 -*-
"""R225 W2: append section 2.271 to R14_COMMON.md (all LF, CR stays 1081)."""
import hashlib, os
P = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md'
OLD_SHA = '65b676248788363d1406698a20edb05565266bcf79964464c907f89878ce3006'
OLD_BYTES = 2389257
TEXT = """
## 2.271 · R225（2026-11-29）· locale 六类别表 0x87c480 闭环（stride 12）+ 四宿主归入四类别 + LC_TIME 43 槽全表（周块 14 槽带旋转、月块 0x38..0x4f 双向排列）+ LC_MONETARY 7 dword + 8 byte 槽 + 三类别初始化守卫写死（fall-through 臂静态死）+ 0x7d6a1d 与 0x7d67f9 孪生 + BSS 零值陷阱

### 1. locale 六类别表 0x87c480（stride 12，本轮新闭合）
- 表项三元组（name ptr / default record ptr / init fn）：`[0]` name `0x7f97dc`="LC_ALL"、default **0**（唯一空）、fn `0x7ce046`（2 条，`xor eax,eax; ret` 纯桩）；`[1]` `0x7f97d0`="LC_COLLATE"、default `0x87c370`、fn `0x7d6ce7`（2 条纯桩）；`[2]` `0x7f97c4`="LC_CTYPE"、`0x87c370`、fn `0x7d6aa2`（197/581/2 ret）；`[3]` `0x7f97b8`="LC_MONETARY"、`0x87c370`、fn `0x7d6830`（63/203/2 ret）；`[4]` `0x7f97ac`="LC_NUMERIC"、`0x87c370`、fn `0x7d6624`（125/469/1 ret）；`[5]` `0x7f97a4`="LC_TIME"、`0x87c370`、fn `0x7d60b5`（47/145/2 ret）。
- 六名全落在 `.rdata` 连续串区 `0x7f97a4..0x7f97e0`（"LC_ALL"/"LC_COLLATE"/"LC_CTYPE"/"LC_MONETARY"/"LC_NUMERIC"/"LC_TIME"），名字指针恰为各自串首。
- 默认记录 `0x87c370` 静态前两 dword = `0x43,0x43`（'C','C'）；LC_ALL 的 default 为 NULL 且 fn 是纯桩，语义上是"不重定向任何记录"的分派器而非真默认记录。
- stride 12 的假设在 index 6 处断掉：`0x87c4c8` 已是另一张表（name → `0x7f9858`="(null)"、fn `0x7d7ed2`），因此本表有效行数恰 **6**。反控：`refs_dword(0x87c480)==0`、`refs_dword(0x87c498)==0`、`refs_dword(0x87c48c)==2`（`0x7cdbe8 mov ebx,0x87c48c` = 基址取址、`0x7cdea5` 同址），说明基址 `0x87c480` 在 `.text` 里无立即数引用 ⇒ 只能经 `0x87c48c-12` 一类算术回推（本轮未取该路径，见下轮待办）。

### 2. 四个 LCType 桥宿主归入四个不同类别（本轮关键定位）
- `0x7d6146`（43 站点）在 **LC_TIME** 体内：宿主 fn `0x7d60b5` 跨度 `0x7d60b5..0x7d6145`，其唯一 E8 调用者 `0x7d60d9` 也在 LC_TIME 体内（`0x7d60b5..0x7d6145` 区间内）。
- `0x7d68fb`（15 站点）在 **LC_MONETARY** 体内：fn `0x7d6830` 跨度 `0x7d6830..0x7d68fa`，唯一 E8 调用者 `0x7d6851` 同样在体内。
- `0x7d6624` = **LC_NUMERIC** 表项 fn 本身（3 站点，id 0xe/0xf/0x10，dest 是三个独立全局而非结构槽）。
- `0x7d6aa2` = **LC_CTYPE** 表项 fn 本身（1 站点，id 0x1004，dest `0xb782b0`）。
- 反控：`0x7d6624`/`0x7d6aa2` 在 `.text` 内 **E8=0 且 E9=0**，即静态无直接调用者，其地址只出现在 `.data` 表项 `0x87c4b8` / `0x87c4a0`（全镜像 dword 各命中 1 次）⇒ 只能经表项函数指针调用。

### 3. LC_TIME 43 站点 → 43 目标槽全表（0x7d6146，slot→id 双射）
- 槽集合（43）恰为 `{0x0} ∪ {0x4,0x8,…,0xa4}` ∪ `{0xa8}`，即 0x0 + 41 个 4 对齐槽 + 0xa8；`0x0` 与 `0xa8` 各只用 1 次。
- slot→id 全表：`0:0x37 4:0x31 8:0x32 c:0x33 10:0x34 14:0x35 18:0x36 1c:0x30 20:0x2a 24:0x2b 28:0x2c 2c:0x2d 30:0x2e 34:0x2f 38:0x44 3c:0x45 40:0x46 44:0x47 48:0x48 4c:0x49 50:0x4a 54:0x4b 58:0x4c 5c:0x4d 60:0x4e 64:0x4f 68:0x38 6c:0x39 70:0x3a 74:0x3b 78:0x3c 7c:0x3d 80:0x3e 84:0x3f 88:0x40 8c:0x41 90:0x42 94:0x43 98:0x28 9c:0x29 a0:0x1f a4:0x20 a8:0x1003`。
- **旋转证据**：槽 0 的 id 是 `0x37` 而非最小值 `0x2a`；14 槽周块（`0..0x18` 共 7 槽 + `0x1c` + `0x20..0x34` 共 6 槽）覆盖 id 恰为 `0x2a..0x37` 全 14 个连续值，即"7 个缩写从 0x37 起卷绕 + 1 个全称 + 6 个余项"。
- **月块双向**：`0x38..0x64` 12 槽 → id `0x44..0x4f` 升序；`0x68..0x94` 12 槽 → id `0x38..0x43` 升序。两块都是严格连续但第二块的 id 落在第一块之前 ⇒ 槽序不等于 id 序。
- 尾块：`0x98/0x9c → 0x28/0x29`、`0xa0/0xa4 → 0x1f/0x20`、`0xa8 → 0x1003`。
- lcid 来源分三档：1 站点直读 `movzx eax,[0xb7853e]`、39 站点读 `[ebp-4]`（= 同值缓存）、3 站点读 `[ebp-8]`（= `0xb78540` 缓存）；`[ebp-0xc]` 使用数 **0**。
- 清理点 11 个：10 个 `add esp,0x40`（每批 4 站点 × 4 实参 × 4 B = 0x40）+ 1 个末批 `add esp,0x30`（3 站点）；批量分区实测 `4,4,4,4,4,4,4,4,4,4,3`，与 43 自洽。
- 对象下界：最大槽 `0xa8` 后紧跟 `0x7d6473 add esi,0xa8` ⇒ 结构体大小 ≥ `0xa8+4`。

### 4. LC_MONETARY 15 站点：7 个 dword 槽 + 8 个连续 byte 槽（本轮新事实）
- flag（第 1 实参）=1 的 7 站点 dest 为 `[esi+0xc] / +0x10 / +0x14 / +0x18 / +0x1c / +0x20 / +0x24`，id 依次 `0x15,0x14,0x16,0x17,0x18,0x50,0x51`。
- flag=0 的 8 站点 dest 为 `[esi+0x28] … [esi+0x2f]` **逐字节**，id `0x1a,0x19,0x54,0x55,0x56,0x57,0x52,0x53`；第 15 站点（id `0x53`）的 dest 是 `push esi`，而 esi 已被 `0x7d6a04 add esi,0x2f` 原地改写 ⇒ 槽偏移 `0x2f`，**不是**字面 `[esi+0x2f]`（该函数体内字面 `[esi+0x2f]` 访问数 0）。
- 由此得 flag/宽度 1:1 对应：`flag==1 ⇔ dword 槽（0xc..0x24）`、`flag==0 ⇔ byte 槽（0x28..0x2f）`，8 个连续字节即内联 `char[8]`。全 .text 只有 `0x7d68fb` 出现 byte 粒度槽（`0x7d6146` 全部 4 对齐）。
- 反控：`0x7d68fb` 的 15 个 id 与 `0x7d6146` 的 43 个 id 无交集；两宿主合起来 58 个互异 id，加 `0x7d6624` 的 3 个、`0x7d6aa2` 的 1 个恰为 62，分区不相交。

### 5. 三类别初始化守卫写死 ⇒ fall-through（"已初始化"）臂静态死（本轮关键否定事实）
- `0xb782a4`（LC_MONETARY）/ `0xb782a8`（LC_NUMERIC）/ `0xb782ac`（LC_TIME）三槽：全镜像 raw dword 命中各 **1**，且该唯一命中就是本函数开头的 `cmp`（`0x7d6830` / `0x7d6627` / `0x7d60b5`）。
- 写形式穷举全为 0：`a3`（mov [disp32],eax）=0、`c705`（mov dword [disp32],imm32）=0、`68`（push imm32）=0、`8d05`（lea eax,[disp32]）=0、7 个 `mov reg,imm32` 形式（b8-bf）各 =0 ⇒ 无存储、无取址、无立即数指针成形路径。反控 `0xb782b0` 有 **2** 个 `a3` 存储（`0x7cde1c` / `0x7cde4f`），证明该穷举法能抓到真写入。
- 三槽同时是 **BSS**（见第 8 条），loader 清零 ⇒ 运行期恒 0。
- 三函数的守卫分支全为 `je`（`0x7d68b0` / `0x7d6734` / `0x7d6119`），守卫为 0 ⇒ **恒跳**；因此 fall-through 臂（`0x7d683a` / `0x7d663c` / `0x7d60bf` 起，语义为"已初始化，复用缓存"）静态不可达。
- 三函数各自体内均无对 `0xb782a4/a8/ac` 的写 ⇒ 无自清零重入路径。
- 结论口径：这三条 `cmp` 是**编译器保留但永不为真的重初始化分支**，不是"懒初始化状态机"；不能据"守卫有读有跳"推断存在二次初始化路径。

### 6. 0x7d6a1d 与 0x7d67f9 是同一辅助函数的孪生副本（本轮新事实）
- 两者均 **27 条 / 55 B**、唯一 ret（`0x7d6a3c` / `0x7d6818`）；把两者体内 6/8 位十六进制立即数归一为同一占位后，逐条指令序列**完全相同**。
- 语义：原地数字串规整 —— `cmp al,0x30 / 0x39` 判十进制位、`sub al,0x30` 转二进制半字节并 `mov [ecx],al` 回写；`cmp al,0x3b`（';'）命中则用 `mov dl,[eax+1]; lea esi,[eax+1]; mov [eax],dl` 循环把尾部左移 1 字节（删分号）。
- `cmp` 计数须订正为 **4**（3 个 `cmp al,imm8` + 1 个 `cmp byte [eax],0` 零终止判）；只言"3 个立即数比较"是窄口径。
- 调用关系：`0x7d67f9` 唯一 E8 调用者 `0x7d6676`（在 LC_NUMERIC 体内，用来吃 `[0xb78510]`）；`0x7d6a1d` 唯一 E8 调用者 `0x7d696b`（在 LC_MONETARY 体内，吃 `[esi+0x1c]`）。两处都是"把刚取到的字符串就地规整"。

### 7. LC_NUMERIC 0x7d6624 = 三个独立全局的一次性缓存填充（本轮新事实）
- 3 站点 id `0xe/0xf/0x10` 的 dest 是 `push 0xb78508` / `0xb7850c` / `0xb78510` 三个**独立全局**（不是结构槽）⇒ 0xa8 结构体模型只适用于 LC_TIME / LC_MONETARY。
- 第 1 实参用 `0x7d6645 6a01` + `0x7d6647 5d pop ebp` 把 **ebp 复用成常量 1**（此后 3 站点全传 ebp）；该体内 `[ebp-]` 访问实测 3 条（`0x7d66a7` 等为 `mov [0xb78508],ebx` 非 ebp 帧），故 ebp 复用安全。
- 分配/释放：`call 0x7c9430`（分配）恰 3 次、每次前置 `push 2`；`call 0x7c93e8`（释放）恰 9 次（复用臂 3 + 重置臂 3 + 尾部 3）。
- 缓存结构经 `[0x87d620]`（静态 `0x87d5f0`，`.data`）二次间接访问，体内只写 `+0x0 / +0x4 / +0x8` 三个字段，无第四字段。
- 十进制点全局：`0x87c7a0` 静态 **0x2e**（'.'）、file-backed、`.text` 引用 13 处（读 11 / 写 2，写者正是 `0x7d672a` 与 `0x7d67ee`）；`0x87c7a4` 静态 **1**、引用 2 处（`0x7d6724 mov [0x87c7a4],ebp` / `0x7d67e4 mov [0x87c7a4],1`）。即 LC_NUMERIC 初始化时把小数点字符与"+/- 符号宽度"写进两个全局。
- 反控：`0x87c7a4` 的两个引用**都在** LC_NUMERIC 体内；`0x87c7a0` 的 11 个读点分布在 `0x7ceb68/0x7ceb86/0x7cecd1/0x7cee02/0x7d1a01/0x7d1a1e/0x7d3d80/0x7d98ed/0x7d9938/0x7d9990/0x7d99f8`（格式化与解析两侧），与"小数点被 printf/strtod 共用"一致。

### 8. BSS 零值陷阱（本轮最重要的方法论订正，审计 A1 采纳）
- `.data` 的文件镜像在 VA `0x87e000` 处结束（vsize 3570660 但 rawsize 仅 442368）；文件总长 `0x49a110`。因此 `0xb782xx` / `0xb785xx` / `0xb78bxx` **全部越出文件镜像** ⇒ 它们是 `.data` 段内的 **BSS**，由 loader 清零，文件里根本不存在"初值字节"。
- `lib_r220.off_of()` 对这类地址返回「偏移 ≥ 文件长度」的值，`bytes_at()` 返回空切片，`dword()/u16()/u8()` 于是**静默返回 0 而不报错**。⇒ 任何"某全局静态值为 0"的断言若未先断言 `off_of(g)+4 <= filesize`，都是空断言（vacuous）。
- 本轮据此撤回/改写了上一轮对六个堆簿记槽（`0xb78b88/8c/90/94/98/9c`）的"静态全 0"表述：正确表述是「BSS 驻留、加载时清零」，该负结果对"是否存在文件内初始化器"**不携带任何信息**。
- 仍为 file-backed 的全局（其"静态值"是真事实）：`0x87c7a0`=0x2e、`0x87c7a4`=1、`0x87c79c`=1、`0x87c480`=0x7f97dc、`0x87d620`=0x87d5f0、`0x87d5f0`=0x87d5e8。

### 9. 0x7daf28 真实体界订正（跨臂共享尾）
- 有界 CFG 123 条、唯一 ret `0x7dafd4`，但**最后一条指令是 `0x7db05b jmp 0x7dafd0`** ⇒ 函数体比 ret 更长：入口 `0x7daf38 jne 0x7dafee` 直接跳到 ret **之后**的共享尾块。
- 两臂实测量：`arg1==1` 臂（`0x7daf28..0x7dafed`，81 条）含 `call [0x7e1200]`=GetLastError 与 `0x7dc5dc`；`arg1!=1` 臂（`0x7dafee..0x7db05b`，42 条）无间接调用、只有 `0x7dc4c9` + `0x7d1311`，并以 `mov byte ptr [edi],al` 逐字节写出。两臂经 `0x7dafcd`（失败尾）/`0x7db059`（成功尾）/`0x7dafd0`（单 ret）汇合。
- 因此"0x7daf28 的字节跨度 312"是 `stats()['bytes']` 的"最高地址 − 入口"口径，**不是**函数体线性长度；引用时须注明。反控：`E8 → 0x7dafee` 与 `E8 → 0x7dafed` 均为 0，证明共享尾块无独立入口。

### 10. 自错与订正（全部 0 进结论，均由脚本钉住）
1. 第 1 版 `m1_host43.py` 把第 4 实参（最深 push）当 `stack[-1]`，得到 `flag=[esi+4] dest=1` 的整表错位；正解是 `stack[-4]`=arg4 dest、`stack[-1]`=arg1 flag。
2. 同一版把 `esi` 的 `mov esi,[ebp+8]` 源替换进符号表，导致 dest 全变成 `dword ptr [ebp+8]`；正解是**基址寄存器不做别名替换**（`esi`/`edi`/`ebx`/`ebp` 恒原样保留）。
3. 同一版位移正则写成 `\[esi(?: \+ (0x[0-9a-f]+))?\]`，漏掉无 `0x` 前缀写法 ⇒ 39 个槽只认出 0 个；正解是 `(?:0x)?` 可选前缀。
4. `m5_final.py` 首版 `m[off]` 索引取错列（取成 lcid 而非 LCType id），抛 `int('word ptr [0xb78534]',16)`；已修。
5. `m20_guarddead.py` 首版把「守卫块内的地址」和「块外锚点」混在同一断言里，被 3 条 `push 0xb782b8`/`push 0xb782b0` 判 FAIL；正解是拆成「直接 imm32 指向 a4/a8/ac」=0 与「锚点 push」=3 两条。
6. `m21_deadarm.py` 首版假设 `fn+第一指令长度` 就是比较后的分支，实际 LC_MONETARY/LC_TIME 中间还夹 `push esi`、LC_NUMERIC 还夹 5 条 ⇒ 取到 `push` 而非 `je`；正解是顺序走 8 条取第一个 `JCC`。
7. 上一轮 `m7_out.txt` 的 H5 从 `0x7d6a15` 起解码 `0x7d68fb` 尾部，得到幻影 `ret 0x7d6a18`（`0x7d6a15` 落在 `add esp,0x30` 的第二个字节，非指令边界）；正确尾为 `0x7d6a14 add esp,0x30 / 0x7d6a17 or eax,ebx / 0x7d6a19 pop ebx / 0x7d6a1a pop edi / 0x7d6a1b pop esi / 0x7d6a1c ret`。
8. 交付口径把 `0x7d6a1d` 的 `cmp` 记成"3 个"，审计指出第 4 个 `cmp byte [eax],0`；已订正为 4（3 imm8 + 1 mem-vs-0）。

### 11. 判据与跨家族
- `m28_final.py`：9 组共 **34 断言 0 FAIL**（1a/1b；2a/2b/2c；3a..3e；4a..4c；5/5/5/5d；6a/6b；7a/7b；8a/8b/8c；P1/P2/P3/N1/N2）。
- 分项脚本：`m13_lctable.py`（8 断言）、`m17_sweep.py`（1392706 条线性反汇编得对齐一致的引用计数）、`m25_writedead.py`（7 断言：a3/c705/68/8d05/b8-bf 五族穷举 + `0xb782b0` 正控）、`m26_deadarm2.py`（三类别 live/dead 臂判定）、`m27_auditcheck.py`（审计三条订正复算）、`m16_twin.py`（孪生归一化比对）。
- 跨家族：执行员 **#729**（hy4 免费，`_r225_r17/e1/`，7 回合 / 3.37 min / 无 OVERTIME，PASS；其 5 函数 CFG 数字与本轮一致，`0x7ca090` CFG 53 条在间接跳转表处截断、线性探针 113 条到 ret `0x7ca1ee` 亦一致）/ **#730**（hy4 免费，`_r225_r17/e2/`，10 回合 / 3.32 min / 无 OVERTIME，PASS；其 15 站点表与本轮 `m28` 4a/4b/4c 完全一致，含"第 15 站 esi 被 `add esi,0x2f` 改写"这一关键点）/ 审计 **#731**（deepseek 只读，`_r225_r17/audit_ds/VERDICT.md`，6 个脚本 pass，C1..C15 = **13 TRUE / 2 PARTIAL / 0 FALSE**，无 BLOCKING）。
- 审计 2 条 PARTIAL 与 3 条增量全部由主会话 `m27_auditcheck.py` + `m28_final.py` 复算后采纳：**(a)** `0x7d6a1d` 的 `cmp` 实为 4 个（第 4 个是 `cmp byte [eax],0`）；**(b)** 六堆槽"静态全 0"是空断言（越文件镜像 ⇒ BSS），须改述为"BSS 驻留、加载清零"，并推广到全部 26 个越界全局；**(c)** `stats()['bytes']`/`cfg()['last']` 是"最高地址"口径而非线性长度，`0x7daf28` 与 `0x7d6a1d` 的 `last` 都是落在 ret 之后的 `jmp`；**(d)** "体内 E8 站点数"是过滤计数不等于 call 数（`0x7d68fb` 共 16 个 call）；**(e)** 间接调用须区分 `call [slot]` 与 `call reg`（`0x7cf7e8` 有 1 个前者 + 2 个后者）。

### 12. 纪律
- 未对整段 `.text` 开 `md.detail=True`；`m17_sweep.py` 用 `disasm_lite` + 64 KB 分块流式迭代（1392706 条 / 16.1 s），其余全为逐地址 `_insn` 解码。
- 写形式穷举（`m25`）在**原始字节**上做，不依赖反汇编边界，避免对齐漏检。
- 所有命令带 `timeout 300/400/500`；收口前 `pgrep` 确认无孤儿进程。
"""
b = open(P, 'rb').read()
assert hashlib.sha256(b).hexdigest() == OLD_SHA, 'old sha mismatch'
assert len(b) == OLD_BYTES, 'old bytes mismatch %d' % len(b)
assert b.count(b'\r') == 1081, 'old CR mismatch'
assert b.endswith(b'\n')
t = TEXT.encode('utf-8')
assert b'\r' not in t
open(P, 'ab').write(t)
nb = open(P, 'rb').read()
print('bytes %d -> %d (+%d)' % (len(b), len(nb), len(nb) - len(b)))
print('CR after:', nb.count(b'\r'), '== 1081:', nb.count(b'\r') == 1081)
print('LF after:', nb.count(b'\n'))
print('new sha:', hashlib.sha256(nb).hexdigest())
print('contains 2.271:', '## 2.271' in nb.decode('utf-8'))
