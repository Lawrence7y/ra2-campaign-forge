# -*- coding: utf-8 -*-
"""R225 p1：R14_COMMON 追加 §2.233。独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读。"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r225_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

APP = """
## 2.233 · R225（2026-11-29）· obj+0x77c/0x780 槽对全解：选择器 = byte[+0x80] bit0 二选一，四个目标是 0x7be940 六参分派器的两种包装，整条链只靠槽写入到达

**一 · 槽对的选择器（R224 待办④ 关闭）.** 注册器函数入口 `0x7be670`（首个 `ret` 在 `0x7be759`，体长 **234 B**，唯一调用点 `0x7c2bff`），选择键由对象自身两个字节拼成：`0x7be6a7 xor ecx,ecx` → `0x7be6b8 8aaef2000000 mov ch,byte[esi+0xf2]` → `0x7be6c3 8a8ef3000000 mov cl,byte[esi+0xf3]` ⇒ **`ecx = (byte[obj+0xf2]<<8) | byte[obj+0xf3]`**。随后 `0x7be713 81e902040000 sub ecx,0x402`：`==0x402` 走 `0x7be719 0f84` → `0x7be7d0`；`0x7be71f 83e902 / 0x7be722 0f8502010000 jne 0x7be82a` ⇒ `==0x404` 走 `0x7be728`，其余值直接落 `0x7be82a` 失败尾（`or eax,-1`/`pop esi`/`ret`）。
槽对本身的取值**只由 `dword[obj+0x80]` 的 bit0 决定**，与 `0x108`/`0xea` 无关：`0x7be6d5 8b8680000000 mov eax,dword[esi+0x80]` + `0x7be6db a801 test al,1`；`0x7be6dd` **无条件**先把 `0x7bf230` 预写进 `0x780`，然后 `bit0=0` ⇒ `0x7be6e9` 写 `0x77c=0x7bea40`、`0x7be6f3` 写 `0x780=0x7bf0b0`；`bit0=1` ⇒ `0x7be6ff` 写 `0x77c=0x7bf140`、`0x7be709` 写 `0x780=0x7bf190`。两个立即数对在**全部探针空间**（f2/f3 × 0x108 × 0x80 × 0xea 共 144 组）下只出现这两个取值组合（`m28` S7/S7b/S7c）。`0x7bf230` 体只 4 B `83c8ff c3`（`or eax,-1`/`ret`），是纯占位器（被两条分支各自覆盖）。

**二 · `0x108`/`0xea` 只决定 0x784/0x788 解码器对（R224 待办② 关闭）.** 注册点同段：`0x7be6be b820f27b00 mov eax,0x7bf220` 后 `0x7be6c9`/`0x7be6cf` 把**同一个** eax 写进 `0x784` 与 `0x788` ⇒ 两槽同源、共用一个占位器。选择律（`m28` S7d，逐项正控）：
`0x404` 分支按 `byte[obj+0x108]`：`4 → (0x7c3d60,0x7c3eb0)`（`0x7be741`/`0x7be74b`）、`1 → (0x7c6fc8,0x7c39c0)`（`0x7be75a`/`0x7be764`）、`0 → 0x7be773` 后再按 `byte[obj+0xea]` bit2 与 `0x80` bit7/bit6 三分叉：bit2=0 ⇒ `(0x7c6dd6, 占位)`（`0x7be773`，`0x7be7bd 754b` 直落失败尾）；bit2=1 且 bit7=1 ⇒ `(0x7c6dd6,0x7c4b80)`（`0x7be788`/`0x7be78c`）；bit2=1 且 bit6=1 ⇒ `(0x7c6dd6,0x7c4f90)`（`0x7be79b`/`0x7be79f`）；bit2=1 且两位皆 0 ⇒ `(0x7c6dd6,0x7c4730)`（`0x7be7ae`）。`0x402` 分支按 `0x108`：`4 → (0x7c4260,0x7c43a0)`（`0x7be7df`/`0x7be7e9`）、`0 → 0x7be7f8` 写 `0x784=0x7c6d40` 后再按同一 bit2/bit7 分叉：bit7=1 ⇒ `0x788=0x7c57d0`（`0x7be811`）、否则 `0x788=0x7c53a0`（`0x7be820`）；bit2=0 直落失败尾保持占位器。`0x108 ∉ {0,1,4}` 一律 `0x7be82a` 失败尾，两槽都留在 `0x7bf220`。仿真在 144 组探针上命中的目标集**恰为 14 个解码器 + 1 个占位器**，无一漏、无一多（`m28` S7e）。
⇒ R224 记的「`0x108` 8 个取值」实测只有 `0/1/4` 三值可达选择结果，其余值全部落失败尾；`0xea` bit2 只在 `0x108=0` 的两条路径上起作用。

**三 · 消费者链：0x77c/0x780 → 0x7be940 → 0x784/0x788（三层，R224 未查）.** `0x77c` 的间接调用只有 2 处 `0x7c2f17`/`0x7c301c`（`ff967c070000`，前一条都是 `8bce mov ecx,esi` ⇒ thiscall）；`0x780` 只有 1 处 `0x7c37c7`（`ff9680070000`，前一条同为 `8bce`）。`0x7c37c7` 落在 `0x7c3750` 函数体内（体长 **161 B**，首个 `ret` `0x7c37f0`），而 `0x7c3750` 的**唯一**两个调用点就是 `0x7c2f32`/`0x7c302b` —— 正是两个 `0x77c` 消费者在 `调用 [esi+0x77c]` 返回 `-1` 之后的回退分支（`0x7c2f1f 83ffff cmp edi,-1` / `0x7c2f24 test byte[esi+0x1a4],8`）。`0x7c37cd 8b571c mov edx,dword[edi+0x1c]` 后 `0x7c37d0 8996e0060000 mov dword[esi+0x6e0],edx` ⇒ `0x780` 的产出写回 `obj+0x6e0`。
四个槽目标并不解码，它们都是 **`0x7be940` 六参 cdecl 分派器的包装**：`0x7be940` 体长 **243 B**（首个 `ret` `0x7bea32`），`0x7be9f9..0x7bea04` 连 `push` **6** 次（`[esi+0x1ac]`/`edx`/`ecx`/`edi`/`ebp`/`ebx`），`0x7be9f5 f6401420 test byte[eax+0x14],0x20` 后 `0x7bea05 7508 jne 0x7bea0f` 二选一：`0x7bea07 ff9684070000 call dword[esi+0x784]` / `0x7bea0f ff9688070000 call dword[esi+0x788]`，返回后 `0x7bea18 83c418 add esp,0x18`。**`0x7be940` 全 .text 只有 2 个 rel32 调用点 `0x7bf112` 与 `0x7bf15f`，都在这对包装里，且成互补对**：`bit0=0` 时是 `0x780` 目标 `0x7bf0b0` 在 `0x7bf10e 8bd7 / 0x7bf110 8bce / 0x7bf112 e829f8ffff` 调它；`bit0=1` 时是 `0x77c` 目标 `0x7bf140` 在 `0x7bf15d 8bd7 / 0x7bf15f e8dcf7ffff` 调它。每对 (0x77c 目标, 0x780 目标) 中**恰有一个**调 `0x7be940`（`m16` 1/1 实测）。

**四 · 体形与唯一结构差异.** 体长/首个 `ret` 全实测：`0x7bea40` 57 B/`0x7bea78`、`0x7bf140` 67 B/`0x7bf182`、`0x7bf0b0` 132 B/`0x7bf133`、`0x7bf190` 123 B/`0x7bf20a`、`0x7bf230` 4 B/`0x7bf233`、`0x7bea80` 119 B/`0x7beaf6`、`0x7befe0` 203 B/`0x7bf0aa`、`0x7be830` 269 B/`0x7be93c`。`0x7bf0b0` 与 `0x7bf190` **前 95 B 逐字节相同**，首个差异**字节**在 `+0x5f`（`d7` vs `46`），首个差异**指令**在 `+0x5e`：A 侧 `8bd7 mov edx,edi` / `8bce mov ecx,esi` / `e829f8ffff call 0x7be940`，B 侧直接 `8b464c mov eax,[esi+0x4c]` —— 即 **12 B 的调分派器块，B 侧整块缺失**，这正是 132−123=9 B 体长差的来源（其余差异全是被搬移的跳转目标偏移）。⇒ 同一逻辑的「调/不调 0x784/0x788 解码器」两种变体。

**五 · 到达性：五目标零指令对齐到达（R224 零引用结论加固）.** 对 `0x7bea40/0x7bf140/0x7bf0b0/0x7bf190/0x7bf230` 做独立于反汇编器的**纯字节**扫描（`.text` 全 4060045 B 逐偏移，`e8/e9`、`0f80..0f8f`、`eb`、`70..7f`、`e0..e3` 五类分支编码全部解码）⇒ **五项全 0**；同样五地址作为 4 字节小端 dword 在**全部五个节**（`.text`/`.rdata`/`.data`/`.rsrc`/`.detour`）的原始字节里**各只出现 1 次**，且都落在 `0x7be6e3..0x7be70f` 的 imm32 里。再用**指令对齐**口径（skipdata 流式解码，只统计操作数是立即地址的 call/jmp/jcc）复算同样 0。正控同法：`0x7be940`/`0x7bea80`/`0x7befe0`/`0x7c3750` 各 **2/2/2/2** 命中。反控：审计在裸字节口径报 `0x7c3eb0` 有 1 条 `rel8` 到达，实测 `0x7c3e8a` 落在指令 `0x7c3e89..0x7c3e8d` 内部、**不是指令起点**，指令对齐口径下该到达为 0（`m30`）。

**六 · `0x6660xx` 的写入不是函数指针（R224 计数订正）.** `0x6660be b80000f03f mov eax,0x3ff00000`，随后 `0x6660c9/0x6660d5/0x6660e1/0x6660ed` 把 eax 写进 `0x76c/0x774/0x77c/0x784`，而 `0x6660a4`/`0x6660b4` 写 `0x3fe00000`/`0x40080000`、`0x6660f3`/`0x6660fd` 写 `0x7d0`/`0x3e8`，`0x6660db`/`0x6660e7`/... 一律写 `ebx` ⇒ 这是**同一类对象上 double 常量字 + 尺寸常量的成对初始化**（`[+0x75c,+0x760]`/`[+0x764,+0x768]`/`[+0x76c,+0x770]`/`[+0x774,+0x778]`/`[+0x77c,+0x780]` 五组），不是函数指针安装。⇒ 真实的函数指针安装点：`0x77c` **2** 处（`0x7be6e9`/`0x7be6ff`）、`0x780` **3** 处（`0x7be6dd`/`0x7be6f3`/`0x7be709`），R224 记的 3/4 处应订正为 2/3。

**七 · 位域引用计数（口径订正）.** `byte[reg+0xea]` 的 **byte 形态**引用 **10** 处（`0x7be77d`/`0x7be802`/`0x7bef02`/`0x7bf821`/`0x7bff25`/`0x7c08f2`/`0x7c0b83`/`0x7c29a9`/`0x7c2c6c`/`0x7c316b`），其中**直接对内存做位测试** 4 处（掩码 `8`/`0x10`/`1`/`3`）；另有 1 处 **word 形态** `0x7bdc0f 668b86ea000000 mov ax,word[esi+0xea]`（随后 `0x7bdc16 a801 test al,1` 仍测 bit0）⇒ 任意宽度合计 **11** 处。`byte[reg+0x108]` 的 esi 基址读取恰好 **5** 处（`0x7bd6da`/`0x7be512`/`0x7be72a`/`0x7be7d0`/`0x7c312a`），全部只与字面量 `0`/`1`/`4` 比较。

**八 · 判据与跨家族.** `_r225/m28_suite.py` 一次性 **69 断言 / 0 FAIL**（S0 源校验、S1 十字段 census、S2 选择器 11 条字节钉、S3 体长 10 条、S4 到达性 4 条、S5 常量块 4 条、S6 消费者 6 条、S7 仿真 13 条）；另有 `m21/m22/m24` 三轮仿真收敛（自错见下）、`m30` 指令对齐到达 5 条、`m32` 全文件 dword 谱、`m29/m31` 体形与调用者计数。第四工具 `i686-w64-mingw32-objdump` 本轮未新用（R224 已覆盖同区字节）。
跨家族：exec `#593`（hy4，11 回合 / 5.3′）P1–P7 **7 PASS / 0 FAIL / 2 UNDETERMINED**，其 P1/P2/P3/P4/P5 数字与主会话独立复算一致并采纳；审计 `#594`（deepseek，29 回合 / 9.65′，`[OVERTIME: 9.65' vs 8.0']`）**PASS 12 / PARTIAL 3 / FAIL 1**，三条订正全部由主会话复算成立并采纳：①`byte[+0xea]` 不是 6 处（任意宽度 11 处，本段已按此写）；②选择键 `ecx` 不是入参而是 `(byte[+0xf2]<<8)|byte[+0xf3]` 重建（本段第一节已改正）；③`0x6660xx` 那组 mov 必须同 fmul/fstp 一起豁免（本段第六节已改正）。审计另指出「顺序 disasm 会在首个坏字节停住」，主会话实测 skipdata 口径 1394300 条 vs 无 skipdata 1150117 条，相差 244183 条，本段所有 census 均用 **skipdata** 口径。
自错 4 条 **0 进结论**：E1 `m2_scan` 匹配 `+0xNNN]` 时未先去空格，得全 0 假命中（改为去空格后恢复）；E2 `m13` 的 C2 断言把 `pe.sections` 的 `SizeOfRawData` 循环写成对同一 raw 切片重复计数，误报「每节各 1 次」（改按节独立 read 后为 .text 1 次、其余 4 节 0 次）；E3 `m21/m22` 前两版仿真缺 ZF 维护（`sub/dec` 不置 ZF）致 72 组探针全走错分支（补 ZF 后收敛）；E4 `m24` 的 S7d 期望表把 `0x402/0x108=0/0xea.bit2=1/0x80=0x00` 写错（真值 `0x788=0x7c53a0`），由仿真结果反查改正。
**未取得**：①两个消费者函数 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）自身**零 rel32 调用点、零 dword 出现**，其静态入口未定位（`0x784/0x788` 的唯一到达性因此只在「槽 + 0x7be940」层成立）；②`0x108` 三值（0/1/4）与 `0xea` bit2/bit7/bit6 的上游语义；③`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件（取决于调用者是否已置 `byte[obj+0x80]` bit0 之外的状态）。
`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""
APP=APP.replace('\r\n','\n')
ck('A1 追加段无 CR','\r' not in APP)
ck('A2 追加段以空行开头（保护 §2.232 尾空行）',APP.startswith('\n## 2.233'))
b,dst=bak(RC,'R14')
ck('A3 备份已独占创建',os.path.exists(dst),dst)
ck('A4 旧 R14 CR==1081',b.count(b'\r')==1081,b.count(b'\r'))
ck('A5 旧 R14 字节==1983317',len(b)==1983317,len(b))
s=b.decode('utf-8')
ck('A6 旧 R14 末节为 2.232',[l for l in s.split('\n') if l.startswith('## 2.')][-1].startswith('## 2.232'))
ck('A7 旧 R14 无 2.233 重复',s.count('## 2.233')==0)
new=s+APP; nb=new.encode('utf-8')
ck('A8 新 CR 仍==1081',nb.count(b'\r')==1081,nb.count(b'\r'))
ck('A9 末节==2.233',[l for l in new.split('\n') if l.startswith('## 2.')][-1].startswith('## 2.233'))
ck('A10 字节净增==追加段长度',len(nb)-len(b)==len(APP.encode()),(len(nb)-len(b),len(APP.encode())))
ck('A11 追加段不引入新的 CRLF（旧 CRLF 数 == 新 CRLF 数）', nb.count(b'\r\n')==b.count(b'\r\n'), (b.count(b'\r\n'),nb.count(b'\r\n')))
if fails:
    print('[ABORT-before-write]',fails); raise SystemExit(1)
open(RC,'wb').write(nb)
ck('A12 回读一致',open(RC,'rb').read()==nb)
print('[R14] %d -> %d B CR=%d'%(len(b),len(nb),nb.count(b'\r')))
