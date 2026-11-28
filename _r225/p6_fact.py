# -*- coding: utf-8 -*-
"""R225 p6：FACT_INDEX V605 -> V606，只在 F29.limitations 追加 R225 实测段。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
OLD=TIER+'/R17_R131_FACTINDEX_V605/FACT_INDEX.tsv'
NEWD=TIER+'/R17_R131_FACTINDEX_V606'; NEW=NEWD+'/FACT_INDEX.tsv'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
raw=open(OLD,'rb').read(); h=hashlib.sha256(raw).hexdigest()
ck('W1 旧 V605 311937 B / sha 70b9ccec',len(raw)==311937 and h.startswith('70b9ccec'),(len(raw),h[:16]))
ck('W2 旧 CR == 0',raw.count(b'\r')==0)
txt=raw.decode('utf-8'); lines=txt.split('\n')
ck('W3 57 行 + 末段空',len(lines)==58 and lines[-1]=='',len(lines))
rows=[l.split('\t') for l in lines[:57]]
ck('W4 每行 5 列',all(len(r)==5 for r in rows))
f29=[r for r in rows if r[0]=='F29'][0]
ck('W5 F29 lim > 80000 B',len(f29[4].encode())>80000,len(f29[4].encode()))
APP=('**【R225 实测·obj+0x77c/0x780 槽对全解：选择器 = dword[obj+0x80] bit0 二选一，四目标是 0x7be940 六参分派器的两种包装；statement 与 grade 均不改】** '
'R225 用 `_r225/m28_suite.py` **69 断言 / 0 FAIL**（S0 源校验、S1 十字段 census、S2 选择器 11 条字节钉、S3 体长 10 条、'
'S4 到达性 4 条、S5 常量块 4 条、S6 消费者 6 条、S7 仿真 13 条），配套 `m30` 指令对齐到达 5 条、`m32` 五节 dword 谱、'
'`m29/m31` 体形与调用者计数、`m21/m22/m24` 三代仿真收敛，在现盘 `ra2bench/gamemd.exe`（sha256 `73201cc0…f3fcf67476`）上重算：'
'① **槽对 (0x77c,0x780) 只由 `dword[obj+0x80]` bit0 决定**：注册器 `0x7be670`（234 B，首个 ret `0x7be759`，唯一调用点 `0x7c2bff`）'
'先用对象自身两字节拼键 `ecx=(byte[obj+0xf2]<<8)|byte[obj+0xf3]`（`0x7be6b8 8aaef2000000 mov ch,byte[esi+0xf2]` + `0x7be6c3 8a8ef3000000 mov cl,byte[esi+0xf3]`，'
'`0x7be6a7 33c9 xor ecx,ecx` 先清零），再 `0x7be713 81e902040000 sub ecx,0x402` 分三路：`==0x402` → `0x7be719 0f84` → `0x7be7d0`；'
'`0x7be71f 83e902` + `0x7be722 0f8502010000 jne 0x7be82a` ⇒ `==0x404` → `0x7be728`；其余值直落 `0x7be82a` 失败尾（`or eax,-1`/`pop esi`/`ret`）。'
'`0x7be6d5 8b8680000000 mov eax,dword[esi+0x80]` + `0x7be6db a801 test al,1` 后：`0x7be6dd` 先**无条件**把占位器 `0x7bf230`（体仅 4 B `83c8ff c3`）预写进 0x780；'
'`bit0=0` ⇒ `0x7be6e9 0x77c=0x7bea40` + `0x7be6f3 0x780=0x7bf0b0`；`bit0=1` ⇒ `0x7be6ff 0x77c=0x7bf140` + `0x7be709 0x780=0x7bf190`。'
'144 组探针（f2/f3 × 0x108 × 0x80 × 0xea）仿真下槽对**只出现这两组取值**（S7/S7b/S7c）。'
'② **`0x108`/`0xea` 只决定 0x784/0x788 解码器对，不参与槽对**：`0x7be6be b820f27b00 mov eax,0x7bf220` 后 `0x7be6c9`/`0x7be6cf` 把同一 eax 同写两槽（同源占位器）。'
'`0x404` 分支：`byte[0x108]=4 → (0x7c3d60,0x7c3eb0)`（`0x7be741`/`0x7be74b`）、`=1 → (0x7c6fc8,0x7c39c0)`（`0x7be75a`/`0x7be764`）、'
'`=0 → 0x7be773` 写 0x784=`0x7c6dd6` 后按 `byte[obj+0xea]` bit2 × `dword[obj+0x80]` bit7/bit6 三分叉：bit2=0 ⇒ 0x788 留占位器（`0x7be7bd 754b` 直落失败尾）；'
'bit2=1 且 bit7=1 ⇒ `0x7c4b80`（`0x7be788`/`0x7be78c`）；bit6=1 ⇒ `0x7c4f90`（`0x7be79b`/`0x7be79f`）；两位皆 0 ⇒ `0x7c4730`（`0x7be7ae`）。'
'`0x402` 分支：`=4 → (0x7c4260,0x7c43a0)`（`0x7be7df`/`0x7be7e9`）、`=0 → 0x7be7f8` 写 0x784=`0x7c6d40` 后按 bit7 得 0x788=`0x7c57d0`（`0x7be811`）或 `0x7c53a0`（`0x7be820`）；'
'bit2=0 直落失败尾留占位器。`0x108 ∉ {0,1,4}` 一律 `0x7be82a`。仿真命中集**恰为 14 个解码器目标 + 1 个占位器**，无漏无多（S7e）⇒ R224 记「`0x108` 有 8 个取值」实测只有 `0/1/4` 三值可达选择结果。'
'③ **三层消费者链（R224 未查）**：`0x77c` 的间接调用仅 `0x7c2f17`/`0x7c301c`（`ff967c070000`），`0x780` 仅 `0x7c37c7`（`ff9680070000`），三处前一条都是 `8bce mov ecx,esi`（thiscall this）。'
'`0x7c37c7` 落在 `0x7c3750`（体 161 B，首个 ret `0x7c37f0`）体内，而 `0x7c3750` 的**唯一**两个调用点正是 `0x7c2f32`/`0x7c302b` —— 两个 0x77c 消费者在 `调用 [esi+0x77c]` 返回 `-1` 之后的回退分支'
'（`0x7c2f1f 83ffff cmp edi,-1` / `0x7c2f24 test byte[esi+0x1a4],8`）；其产出 `0x7c37cd 8b571c` + `0x7c37d0 8996e0060000 mov dword[esi+0x6e0],edx` 写回 `obj+0x6e0`。'
'四个槽目标都不解码，全是 **`0x7be940` 六参 cdecl 分派器的包装**：`0x7be940` 体长 243 B（首个 ret `0x7bea32`），`0x7be9f9..0x7bea04` 连 `push` 6 次、`0x7bea18 83c418 add esp,0x18`；'
'`0x7be9f5 f6401420 test byte[eax+0x14],0x20` + `0x7bea05 7508 jne 0x7bea0f` 二选一调 `0x7bea07 ff9684070000 call [esi+0x784]` 或 `0x7bea0f ff9688070000 call [esi+0x788]`。'
'`0x7be940` 全 .text **只有 2 个 rel32 调用点 `0x7bf112`/`0x7bf15f`**，成互补对：bit0=0 时 `0x780` 目标 `0x7bf0b0` 在 `0x7bf10e 8bd7`/`0x7bf110 8bce`/`0x7bf112 e829f8ffff` 调它；bit0=1 时 `0x77c` 目标 `0x7bf140` 在 `0x7bf15d 8bd7`/`0x7bf15f e8dcf7ffff` 调它 ⇒ 每对 (0x77c 目标, 0x780 目标) 中**恰一个**调分派器。'
'④ **体形与唯一结构差异**：体长/首个 ret 全实测 `0x7bea40` 57 B/`0x7bea78`、`0x7bf140` 67 B/`0x7bf182`、`0x7bf0b0` 132 B/`0x7bf133`、`0x7bf190` 123 B/`0x7bf20a`、`0x7bf230` 4 B/`0x7bf233`、'
'`0x7bea80` 119 B/`0x7beaf6`、`0x7befe0` 203 B/`0x7bf0aa`、`0x7be830` 269 B/`0x7be93c`。`0x7bf0b0` 与 `0x7bf190` **前 95 B 逐字节相同**，首差**字节**在 `+0x5f`（`d7`/`46`）、'
'首差**指令**在 `+0x5e`：A 侧 12 B `8bd7`/`8bce`/`e829f8ffff`（调 `0x7be940`）在 B 侧整块缺失 ⇒ 132−123=9 B 体长差的唯一来源（其余差异全是跳转目标偏移搬家）⇒ 同一逻辑的「调/不调 0x784/0x788 解码器」两变体。'
'⑤ **五目标零到达（加固 R224 结论）**：对 `0x7bea40/0x7bf140/0x7bf0b0/0x7bf190/0x7bf230` 做独立于反汇编器的纯字节扫描（`.text` 全 4060045 B 逐偏移，`e8/e9`、`0f80..0f8f`、`eb`、`70..7f`、`e0..e3` 五类分支编码全解）⇒ **五项全 0**；'
'同五地址作为 4 字节小端 dword 在**全部五个节**（`.text`/`.rdata`/`.data`/`.rsrc`/`.detour`）原始字节里**各只出现 1 次**且全落 `0x7be6e3..0x7be70f` 的 imm32 里；'
'指令对齐口径（skipdata 流式解码、只统计操作数为立即地址的 call/jmp/jcc）复算同为 0。正控同法 `0x7be940`/`0x7bea80`/`0x7befe0`/`0x7c3750` 各 **2/2/2/2** 命中。'
'反控：审计报 `0x7c3eb0` 有 1 条 `rel8` 到达，实测 `0x7c3e8a` 落在指令 `0x7c3e89..0x7c3e8d` 内部、非指令起点，指令对齐口径为 0（`m30`）。'
'⑥ **R224 计数订正 2 条**：（a）`0x6660xx` 那组 mov **不是函数指针安装**：`0x6660be b80000f03f mov eax,0x3ff00000` 后把 eax 写进 `0x76c/0x774/0x77c/0x784`，配合 `0x3fe00000`/`0x40080000`/`0x7d0`/`0x3e8` 与 `ebx` 构成五组「double 高字 + 0」成对初始化（`[+0x75c,+0x760]`/`[+0x764,+0x768]`/`[+0x76c,+0x770]`/`[+0x774,+0x778]`/`[+0x77c,+0x780]`）⇒ 真实安装点 0x77c **2** 处、0x780 **3** 处（R224 记 3/4 订正）；'
'（b）`byte[reg+0xea]` 的 byte 形态引用 **10** 处（`0x7be77d`/`0x7be802`/`0x7bef02`/`0x7bf821`/`0x7bff25`/`0x7c08f2`/`0x7c0b83`/`0x7c29a9`/`0x7c2c6c`/`0x7c316b`），其中直接对内存做位测试 **4** 处（掩码 `8`/`0x10`/`1`/`3`），另有 1 处 word 形态 `0x7bdc0f 668b86ea000000 mov ax,word[esi+0xea]` ⇒ 任意宽度合计 **11** 处；`byte[reg+0x108]` 的 esi 基址读取恰 **5** 处（`0x7bd6da`/`0x7be512`/`0x7be72a`/`0x7be7d0`/`0x7c312a`），全部只与字面量 `0`/`1`/`4` 比较。'
'⑦ **未取得**：两个消费者函数入口 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）**零 rel32 调用点、零 dword 出现**（全文件五节 dword 谱为 0）⇒ 其静态入口未定位，槽的到达性结论只在「槽 + 0x7be940」层闭合；'
'`0x108` 三值（0/1/4）与 `0xea` bit2/bit7/bit6 的上游语义；`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件。'
'**跨家族**：exec `#593`（hy4，11 回合 / 5.3′）P1–P7 **7 PASS / 0 FAIL / 2 UNDETERMINED**，数字全采纳；'
'审计 `#594`（deepseek，29 回合 / 9.65′，`[OVERTIME: 9.65\' vs 8.0\']`）**PASS 12 / PARTIAL 3 / FAIL 1**，三条订正（0xea 引用数应为 11、选择键非入参而是 f2/f3 重建、0x6660xx 需与 fmul/fstp 一并豁免）经主会话复算全部成立并写入正文；'
'其「顺序 disasm 会在首个坏字节停住」经实测确认（skipdata 口径 1394300 条 vs 无 skipdata 1150117 条，差 244183 条），本轮所有 census 均用 **skipdata** 口径。'
'**自错 4 条 0 进结论**：E1 `m2_scan` 匹配 `+0xNNN]` 未去空格致全 0 假命中；E2 `m13` 的 C2 把 `pe.sections` 的 raw 切片重复计数致「每节各 1 次」误报（正解 .text 1 次、其余 4 节 0 次）；'
'E3 `m21/m22` 仿真缺 ZF 维护（`sub`/`dec` 未置 ZF）致 72 组探针全走错分支（补 ZF 后收敛）；E4 `m24` 期望表把 `0x402/0x108=0/0xea.bit2=1/0x80=0x00` 的 0x788 写错（真值 `0x7c53a0`）。')
f29[4]=f29[4]+APP
out='\n'.join(['\t'.join(r) for r in rows])+'\n'
nb=out.encode('utf-8')
ck('W6 新 CR == 0',nb.count(b'\r')==0)
ck('W7 字节增长',len(nb)>len(raw),(len(raw),len(nb)))
ck('W8 行数仍 57',nb.count(b'\n')==57,nb.count(b'\n'))
if fails:
    print('[ABORT-before-write]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
open(NEW,'wb').write(nb)
ck('W9 回读一致',open(NEW,'rb').read()==nb)
print('[FACT] V605 %d B -> V606 %d B sha %s'%(len(raw),len(nb),hashlib.sha256(nb).hexdigest()[:16]))
