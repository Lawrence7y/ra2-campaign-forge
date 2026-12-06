# -*- coding: utf-8 -*-
"""R227 p2：GOAL §1285 / LEAD_LOCK QZE / STATUS_BOARD 第 227 轮。"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'; TIER=ROOT+'/lead/next_re_20261117_r14'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'; LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=TIER+'/STATUS_BOARD.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r227_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

GOAL_APP = """
## §1285 · R227（2026-11-29）· obj+0xf2/+0xf3 语义闭合为 VQHD 头 +0x0A/+0x0B + 槽对键 0x402/0x404 = (BlockW,BlockH) + 0x7c301c 静态不可达 + 0x408095 起点订正

- **目标一（gamemd.exe 静态本体，R226 待办①②关闭）**：
  1. 【obj+0xe8 = VQHD 42 B 头落点】`0x7c27dc cmp eax,0x44485156`(`VQHD`) → `0x7c2803 cmp edx,0x2a`(块长 42) → `0x7c280c lea esi,[ebx+0xe8]` → `push edx/esi/5/ebx` + `0x7c2817 call dword ptr [ebp]`。selector 5 在 `0x7bf374` 表取 idx 4 = `0x7bf289`，其体内 `0x7bf294 call 0x7d07df` → `0x7d0817 call 0x7d0844` → `0x7d08be call dword ptr [0x7e111c]`，**IAT 0x7e111c 实测导入名 = KERNEL32.dll!ReadFile** ⇒ selector 5 = 按长度读入到缓冲（R226 记「fread 形态」应订正为 ReadFile 链）。
  2. 【12 条字段搬移实测】`0x7c2825/28/2b/2f/32/36/3a/3e/42/47/4b/50`，目标偏移集合 = **{0x000,0x002,0x004,0x00c,0x00e,0x010}**，源偏移集合 = **{hdr+0x00,0x04,0x06,0x08,0x0c,0x20}**。⇒ **`hdr+0x0a`/`hdr+0x0b` 不在搬移集内**。
  3. 【核心闭合】`0xf2−0xe8 = 0x0a`、`0xf3−0xe8 = 0x0b` ⇒ **`obj+0xf2`/`obj+0xf3` 就是 VQHD 头第 10/11 字节**，代码从不搬移它们，故永久保持文件原值。三条佐证：工厂内 `ebx` 基址写 21 条 / 17 个偏移（最大 `+0x7bc`）中 `+0xee/+0xf0/+0xf2/+0xf3` **写点全 0**；工厂内 `lea reg,[ebx+N]` 只有 4 条（`+0x40/+0xc8/+0xe8/+0x7d0`）；唯一调用者 `0x7597a0` 体内对 `+0xf2/+0xf3` 访问 **0 次**。⇒ R226 的「写入者未定位」不是没找到，而是**对 VQA 对象不存在代码写入者**。
  4. 【全 .text 站点普查 + 起点订正】对齐口径 1 392 592 条中 `+0xf2` **10 处**（读 8 写 2：`0x6f07d9`/`0x6f138b`）、`+0xf3` **10 处**（读 7 写 3：`0x408095`/`0x6f07df`/`0x6f13ab`）。**R226 记的「0x408095 经线性重译码证伪为非指令起点」是错的**：该地址在基址流中即 `c6 86 f3 00 00 00 00`（`mov byte[esi+0xf3],0`），函数入口 `0x408080`，前一条 `0x408076 c3` 后接 **9 个 90**。三个写站点分属三类（`0x6f06e0` 系写 vftable `0x7f47d0`、`0x408080` 侧对象带 `+0xa4`），与 VQA 容器（`0x7f6bf4`）不同族，不构成反例。
  5. 【槽对键语义】注册器 `0x7be670`：`0x7be6b8 mov ch,byte[+0xf2]` + `0x7be6c3 mov cl,byte[+0xf3]`（`ecx` 已于 `0x7be6a7` 清零）⇒ 键 `(f2<<8)|f3`；`0x7be713 sub ecx,0x402` + `0x7be719 je`（键 0x402）/ `0x7be71f sub ecx,2` + `0x7be722 jne`（键 0x404，**累积值非立即数**）。同函数前段 `0x7be677 word[+0xee] / 0x7be67e byte[+0xf2]` → `0x7be685 idiv` → `[+0x6c4]`；`0x7be697 word[+0xf0] / 0x7be68f byte[+0xf3]` → `0x7be69f idiv` → `[+0x6c8]`，乘积 `[+0x6cc]` ⇒ 换算回头偏移即 `hdr+0x06`/`hdr+0x08` 两 word 尺寸 ÷ `hdr+0x0a`/`hdr+0x0b` 两 byte 因子 = **Width/BlockW、Height/BlockH、宏块总数**；键 `0x402`=(4,2)、`0x404`=(4,4) 与 VQA 4x2/4x4 宏块族一致。三处同构镜像互证：`0x7bd6bb`/`0x7bd6c6`（f2/f3 作 `imul` 因子，`(+0xf8*f2*f3+4) and 0xfc → [+0x774]`）、`0x7bda41/0x7bda4a/0x7bda5f/0x7bda55`（同形两次 idiv + `0x7bda6b imul`）、`0x7bda6e lea ecx,[ecx+ecx+4]` = 2×宏块数+4。
  6. 【`0x7c301c` 静态不可达】`0x7c2d00` 栈帧 = 入口 4 push + 中路 `0x7c2dc4 push ebp`，`0x7c3089 pop ebp` 对称，`0x7c30bf ret 4` ⇒ **单栈参** `[esp+0x18]`；`0x7c2d8b..0x7c2dc4` 的 5 条 jcc 目标全部 ≤ `0x7c2dc4` ⇒ `push ebp` 必经。5 个调用点实参：`0x759ac2 push ebx`（`ebx` 于 `0x759948 xor ebx,ebx` 置 0）、`0x759b41 push ebx`、`0x759d23/0x759dd7/0x759e2d push 0` ⇒ **5/5 arg1 bit1 = 0** ⇒ `0x7c3004 test byte[esp+0x18],2` + `0x7c3009 je 0x7c307e`（`mov edi,0xfffffff2` = −14）必跳 ⇒ `0x7c300b or ecx,0x14` 与 `0x7c301c call [esi+0x77c]` 整块只在 arg1 bit1=1 时可执行；而 `0x7c2d00` 作为 dword 在五节原始字节出现 **0 次**、对齐到达恰 5 个 ⇒ 该块静态不可达。第一处 `0x7c2f17` 则必经。
  7. 【0x7bf0b0/0x7bf190 分叉（含 R226 订正）】`0x7be940` 只 2 个调用点：`0x7bf112`（∈ `0x7bf0b0`，bit0=0 侧 0x780 包装）与 `0x7bf15f`（∈ **`0x7bf140`**，bit0=1 侧 0x77c 包装）。**R226 记「0x7bf190 一侧调用分派器」需订正：`0x7bf190` 体内零 `call 0x7be940`**，走的是 `0x7bf1e9 call eax` / `0x7bf1fa call eax`（`eax=[esi+0x48]`/`[esi+0x4c]` 对象内回调）。`0x7bf0b0` 侧调用**无条件**（`0x7bf0ba..0x7bf10e` 所有 jcc 汇聚，无 bypass）；`0x7bf140` 侧受 `0x7bf143 call 0x7bea80` 返回值控制（`0x7bf148 cmp eax,-1` + `0x7bf14b jne 0x7bf181`）。两侧判据不同源（`[esi+0x1a4]` bit0/mask 1 对 `eax==-1`），非同一位正反。首差字节 `+0x5f`，A 侧多 12 B（`8bd7 8bce e829f8ffff`）。
  8. 【两张 .rdata 表边界与双用途】`0x7f6bf4` 连续 `.text` 指针区 **`[0x7f6bf4,0x7f6dd8]` 122 项**（前邻 `0x7f6bf0=0x80d418`），**不含** `0x7c2590`/`0x7be940`/`0x7be670`/`0x7c2d00`；`mov [esi],0x7f6bf4` 形态 2 处 `0x75ea3f`/`0x75ecaa`。`0x7ed9bc` 连续区 **7 项 `[0x7ed9bc,0x7ed9d4]`**（`0x5ad570`/`0x589ca0`/`0x5ad010`/`0x5ac5a0`/`0x5ad0c0`/`0x5ac5d0`/`0x588ef0`），`mov [esi+0x1f0],0x7ed9bc` 恰 2 处 `0x75ea25`/`0x75ec90`，另 `0x763313 mov [esi],0x7ed9bc` ⇒ **既是某类 vftable 又被容器当第二接口表**（双用途）。容器构造序列实测 `[+0x1f0]` → `[+0x204]=0xa` → `[+0x200]=ebx` → `[esi]=0x7f6bf4`。
  9. 【工厂调用契约】全 .text 对齐到达 `0x7c2590` **恰 1 处 = `0x7597b4`**，函数入口 `0x7597a0`（前边界 `0x75979b..0x75979f` 5×90，两个 ret `0x7597c9`/`0x759803`，返回在 `al`），实参 `ecx=esi+0x71`（路径）、`edx=esi+0x178`（136 B 描述符）、`edi=esi+0x200`（出参槽）；该函数唯一调用点 `0x5bfbf9`，`this=[[esi]]`，前一条 `0x5bfbf2 call 0x759830`。
- **判据**：`_r227/` 36 个取证脚本；四套断言 `m20_suite` **39/0**、`m29_suite2` **19/0**、`m35_suite3` **12/0**、`m33_dead` **10/0** = **80 断言 / 0 FAIL**；另 `m37_audit_recheck` **11/0**（审计订正复算）。
- **跨家族（§2.12 规则 D 全复算）**：exec `#599`（hy4，8 回合 / 2.83′）10 项，`0x7f6bf4` 122 项与 `0x7ed9bc` 7 项两区间与主会话 `m26` 完全一致；其「`mov [esi+0x1f0],0x7ed9bc` 只 1 处」经 `m34` **订正为 2 处**（另 `0x75ea25`/`0x75ec90`，agent 未开 detail 只看尾部操作数而漏）。exec `#600`（hy4，23 回合 / 5.65′）8 项全采纳，其对卡面前提的正确否证（`0x7bf15f` ∈ `0x7bf140` 而非 `0x7bf190`）已写入第 7 条。审计 `#601`（deepseek，31 回合 / 12.48′，`[OVERTIME: 12.48' vs 8.0']`）**A 5 PASS / B 6 PASS 含 1 PARTIAL / C 3 PASS / D 3 PASS**，四条订正由 `m37` 复算：①I/O 链是 `ReadFile` 而非 fread —— **采纳**（IAT `0x7e111c` 实测 KERNEL32!ReadFile）；②0x404 是累积值 —— **采纳**；③`f2/f3 = BlockW/BlockH` 属命名推断、无字节级命名证据 —— **采纳为「语义推断」并已在第 5 条标注**；④「`+0x40` 不是 136 B 描述符副本」—— **否证**：`0x7c2648 mov edi,ebp` + `0x7c2654 rep movsd` 的 edi 即 `ebp = ebx+0x40`，副本存在，`0x7c2656`/`0x7c2664` 只是立刻把副本首两 dword 判 0 后补默认值，二者不矛盾。
- **自错 4 条 0 进结论**：E1 `m3_factory` 把 op_str 与含助记符的期望整串比对致 12 条映射判 0/12（改二元组后 12/12）；E2 `m20_suite` S1g 断言 `0x408076..0x408080` 8 B 全 90，实为 `c3` + 9×90（切片长度错 1 B）；E3 `m22_77c`/`m5_ctx` 从函数中部起 `md.disasm` 得到 `add byte[ebp-0x9e68b3b],al` 类乱码（改用基址 0x401000 顺序流后恢复）；E4 早期 `m1_recon` 把 VA 当 RVA（段表全 None、`0x6f07d9` 落在 .data），改用 IMAGEBASE 换算后 19 站点全命中。
- **未取得**：①`obj+0x108`(=VQHD+0x20) 与 `hdr+0x0c` 两字节的上游语义（只知 `0x108∈{0,1,4}`）；②`0x7bf140` 侧 `call 0x7bea80` 返回语义与 `0x7bf181` 落点；③`+0x7d0` 尾部字段；④`0x7ed9bc` 作 vftable 时 7 槽位含义；⑤`0x6f06e0` 默认头初始化函数（写 `+0xf2/+0xf3` 与 vftable `0x7f47d0`）的到达方式（对齐 call/jmp 0 处、dword 0 次）。
"""

LOCK_APP = """
## QZE · R227（2026-11-29）· f2/f3 = VQHD 头 +0x0A/+0x0B，槽对键 0x402/0x404 = (BlockW,BlockH)

**QZE1. 🔴 `obj+0xe8` = VQHD 42 B 头落点.** `0x7c27dc cmp eax,0x44485156`(`VQHD`) → `0x7c27e1 je 0x7c2803` → `0x7c2803 cmp edx,0x2a`（块长 **42**）→ `0x7c280c 8db3e8000000 lea esi,[ebx+0xe8]` → `0x7c2812 push edx` / `0x7c2813 push esi` / `0x7c2814 push 5` / `0x7c2816 push ebx` / `0x7c2817 ff5500 call dword ptr [ebp]`。
selector 5 → 默认分派器 `0x7bf240` 表 `0x7bf374`（9 项实测 `0x7bf36d`/`0x7bf36d`/`0x7bf263`/`0x7bf364`/`0x7bf289`/`0x7bf2a8`/`0x7bf2b0`/`0x7bf2bc`/`0x7bf350`）的 **idx 4 = `0x7bf289`**；其体内 `0x7bf294 call 0x7d07df` → `0x7d0817 call 0x7d0844` → `0x7d08be call dword ptr [0x7e111c]`，**IAT `0x7e111c` = KERNEL32.dll!ReadFile**。⇒ selector 5 = 按长度读入到缓冲；R226 记「fread 形态」订正为 ReadFile 链（3 实参计数不变）。

**QZE2. 🔴 12 条字段搬移，源只 6 个偏移.** `0x7c2825 mov dx,word[esi]` → `0x7c2828 mov word[ebx],dx`；`0x7c282b mov ax,word[esi+4]` → `0x7c282f mov dword[ebx+0x10],eax`；`0x7c2832 mov cx,word[esi+6]` → `0x7c2836 mov word[ebx+2],cx`；`0x7c283a mov dx,word[esi+8]` → `0x7c283e mov word[ebx+4],dx`；`0x7c2842 movzx ax,byte[esi+0x20]` → `0x7c2847 mov word[ebx+0xc],ax`；`0x7c284b movzx cx,byte[esi+0xc]` → `0x7c2850 mov word[ebx+0xe],cx`。目标偏移集合 `{0,2,4,0xc,0xe,0x10}`，源集合 `{hdr+0x00,0x04,0x06,0x08,0x0c,0x20}`。

**QZE3. 🔴 `obj+0xf2`/`obj+0xf3` = VQHD `+0x0A`/`+0x0B`（R226 待办①关闭）.** `0xf2−0xe8 = 0x0a`、`0xf3−0xe8 = 0x0b`，两字节**不在 QZE2 的搬移集内** ⇒ 永久保持 ReadFile 写入的文件原值。三条佐证：①工厂 `[0x7c2590,0x7c2c60)` 内 `ebx` 基址内存写 21 条 / 17 个偏移（最大 `+0x7bc`），**`+0xee/+0xf0/+0xf2/+0xf3` 写点全 0**；②工厂内 `lea reg,[ebx+N]` 只 4 条（`0x7c263e +0x40`、`0x7c26d1 +0xc8`、`0x7c280c +0xe8`、`0x7c2a6d +0x7d0`）；③唯一调用者 `0x7597a0` 体内 `+0xf2`/`+0xf3` 访问 **0 次**。⇒ 不是「写入者未找到」，而是**对 VQA 对象无代码写入者**。

**QZE4. 🔴 槽对键 = (BlockW,BlockH) 二元组.** 注册器 `0x7be670`：`0x7be6a7 xor ecx,ecx` 清零 → `0x7be6b8 mov ch,byte[+0xf2]` → `0x7be6c3 mov cl,byte[+0xf3]` ⇒ 键 `(f2<<8)|f3`；`0x7be713 sub ecx,0x402` + `0x7be719 je 0x7be7d0`（键 **0x402**）/ `0x7be71f sub ecx,2` + `0x7be722 jne 0x7be82a`（键 **0x404**，**累积值，无 0x404 立即数**）。
同函数前段：`0x7be677 mov ax,word[+0xee]` + `0x7be67e mov cl,byte[+0xf2]` + `0x7be685 idiv ecx` → `0x7be689 [+0x6c4]`；`0x7be697 mov ax,word[+0xf0]` + `0x7be68f mov cl,byte[+0xf3]` + `0x7be69f idiv ecx` → `0x7be6ac [+0x6c8]`；`0x7be6a9 imul edx,eax` + `0x7be6b2 [+0x6cc]`。换算回头偏移（`+0xee=hdr+0x06`、`+0xf0=hdr+0x08`、`+0xf2=hdr+0x0a`、`+0xf3=hdr+0x0b`）⇒ `+0x6c4 = Width/BlockW`、`+0x6c8 = Height/BlockH`、`+0x6cc` = 宏块总数；键 `0x402`=(4,2)、`0x404`=(4,4) 与 VQA 4x2/4x4 宏块族一致。
三处同构镜像互证：`0x7bd6bb`/`0x7bd6c6`（f2/f3 作 imul 因子，`(+0xf8*f2*f3+4) and 0xfc → [+0x774]`）、`0x7bda41/0x7bda4a/0x7bda5f/0x7bda55`（同形两次 idiv + `0x7bda6b imul ecx,eax`）、`0x7bda6e lea ecx,[ecx+ecx+4]`（= 2×宏块数 + 4 B）。
**边界**：`BlockW/BlockH` 是**语义命名推断**，字节级只证到「f2/f3 是 word[+ee]/word[+f0] 的除数」与「(f2<<8)|f3 == 0x402/0x404」。

**QZE5. 🟡 `0x7c301c` 静态不可达.** `0x7c2d00` 栈帧：入口 `51/53/56/57`（ecx/ebx/esi/edi）+ 中路 `0x7c2dc4 55 push ebp`，`0x7c3089 pop ebp` 对称，`0x7c30bf c20400 ret 4` ⇒ **单栈参** `[esp+0x18]`（0x10 局部 + 0x14 四 push + 4 返回地址）；`0x7c2d8b..0x7c2dc4` 的五条 jcc 目标全部 ≤ `0x7c2dc4` ⇒ `push ebp` 必经。
5 个调用点实参：`0x759ac2 push ebx`（`0x759948 xor ebx,ebx`）、`0x759b41 push ebx`、`0x759d23`/`0x759dd7`/`0x759e2d` 各 `push 0` ⇒ **5/5 arg1 bit1=0** ⇒ `0x7c3004 test byte[esp+0x18],2` + `0x7c3009 je 0x7c307e`（`0x7c307e mov edi,0xfffffff2` = −14）必跳 ⇒ `0x7c300b or ecx,0x14` 与 `0x7c301c call [esi+0x77c]` 只在 arg1 bit1=1 可执行。`0x7c2d00` 作为 dword 在五节原始字节 **0 次**、对齐到达恰 5 个 ⇒ 静态不可达；第一处 `0x7c2f17` 必经（`0x7c2ef1..0x7c2f15` 无跳过路径）。

**QZE6. 🟡 `0x7bf190` 零调用分派器（R226 订正）.** `0x7be940` 只 2 个调用点：`0x7bf112`（∈ `0x7bf0b0`，bit0=0 侧 0x780 包装）、`0x7bf15f`（∈ **`0x7bf140`**，bit0=1 侧 0x77c 包装）。**`0x7bf190` 体内零 `call 0x7be940`**，走 `0x7bf1e9 call eax` / `0x7bf1fa call eax`（`eax=[esi+0x48]`、`[esi+0x4c]`）。`0x7bf0b0` 侧调用**无条件**（`0x7bf0ba..0x7bf10e` 的 jcc 全汇聚）；`0x7bf140` 侧受 `0x7bf143 call 0x7bea80` 控制（`0x7bf148 cmp eax,-1` + `0x7bf14b jne 0x7bf181`）。两侧判据不同源（`[esi+0x1a4]` bit0 对 `eax==-1`），非同一位正反。首差字节 `+0x5f`，A 侧多 12 B `8bd7 8bce e829f8ffff`。

**QZE7. 🟡 两张 .rdata 表.** `0x7f6bf4` 连续 `.text` 区 **`[0x7f6bf4,0x7f6dd8]` 122 项**（前邻 `0x7f6bf0=0x80d418`，后邻 `0x7f6ddc` 非 .text），表内**不含** `0x7c2590`/`0x7be940`/`0x7be670`/`0x7c2d00`；写点 5 处，`mov [esi],0x7f6bf4` 形态 **2 处** `0x75ea3f`/`0x75ecaa`。`0x7ed9bc` 连续区 **7 项 `[0x7ed9bc,0x7ed9d4]`** = `0x5ad570`/`0x589ca0`/`0x5ad010`/`0x5ac5a0`/`0x5ad0c0`/`0x5ac5d0`/`0x588ef0`；`mov [esi+0x1f0],0x7ed9bc` 恰 **2 处** `0x75ea25`/`0x75ec90`，另有 `0x763313 mov [esi],0x7ed9bc` ⇒ **双用途（某类 vftable + 容器第二接口表）**。容器构造序列 `[+0x1f0]=0x7ed9bc` → `[+0x204]=0xa` → `[+0x200]=ebx` → `[esi]=0x7f6bf4`。

**QZE8. 🟡 全 .text `+0xf2/+0xf3` 站点与 `0x408095` 起点订正.** 对齐口径 1 392 592 条：`+0xf2` **10 处**（读 8 写 2 = `0x6f07d9`/`0x6f138b`）、`+0xf3` **10 处**（读 7 写 3 = `0x408095`/`0x6f07df`/`0x6f13ab`）。**R226「0x408095 非指令起点」是错的**：`0x408095` = `c6 86 f3 00 00 00 00`（`mov byte[esi+0xf3],0`），函数入口 `0x408080`（`56 8b f1` 起），前一条 `0x408076 c3` + 9×`90`。三个写站分属三类（`0x6f06e0` 系写 vftable `0x7f47d0`；`0x408080` 侧对象带 `+0xa4`），与 VQA 容器（`0x7f6bf4`）不同族。
`0x6f06e0` 是默认头初始化器（`0x6f07c3 [+0xec]=9`、`0x6f07cd..0x6f07f7` 逐字节写 `+0xf0..+0xf7`、`0x6f07fd [+0]=0x7f47d0`），但其**对齐 call/jmp 到达 0 处、dword 出现 0 次**（仅经间接/表到达）。

**QZE9. 🟡 工厂调用契约.** 全 .text 对齐到达 `0x7c2590` **恰 1 处 = `0x7597b4`**；函数入口 `0x7597a0`（前边界 `0x75979b..0x75979f` 5×`90`，两个 ret `0x7597c9`/`0x759803`，返回值在 `al`），实参 `ecx=esi+0x71`、`edx=esi+0x178`、`edi=esi+0x200`；该函数唯一调用点 `0x5bfbf9`，`this=[[esi]]`，前一条 `0x5bfbf2 call 0x759830`。

**QZE10. 🟡 跨家族与自错.** exec `#599`（hy4，8 回合 / 2.83′）10 项，两区间与 `m26` 一致；其「`[esi+0x1f0]` 同源只 1 处」经 `m34` 订正为 **2 处**。exec `#600`（hy4，23 回合 / 5.65′）8 项全采纳，其对卡面前提的否证（`0x7bf15f` ∈ `0x7bf140`）已入 QZE6。
审计 `#601`（deepseek，31 回合 / 12.48′，**`[OVERTIME: 12.48' vs 8.0']`**）A 5 / B 6（含 1 PARTIAL）/ C 3 / D 3 PASS，四条订正由 `m37_audit_recheck` **11/0** 复算：①I/O 链是 `ReadFile` 非 fread —— 采纳（IAT `0x7e111c` 实测）；②`0x404` 累积值 —— 采纳；③`BlockW/BlockH` 属命名推断 —— 采纳并在 QZE4 标注边界；④「`+0x40` 不是 136 B 描述符副本」—— **否证**（`0x7c2648 mov edi,ebp` + `0x7c2654 rep movsd` 的 edi 即 `ebp=ebx+0x40`，副本存在；`0x7c2656`/`0x7c2664` 只是把副本首两 dword 判 0 后补默认值）。
自错 4 条 0 进结论：E1 `m3_factory` 整串比对待助记符致 0/12；E2 S1g 切片错 1 B（`c3` + 9×90）；E3 从函数中部起 disasm 得乱码；E4 VA 当 RVA 用。

**QZE11. ⚪ 收口.** R14_COMMON **§2.235** CR 保持 **1081**（2004294→2014456 B）；GOAL **§1285** CR 保持 **337**；本段 **QZE** CR 保持 **137**；STATUS_BOARD 第 227 轮 CR 保持 **0**（开局 248 行 < 260，未触发归档，ARCH CR 保持 2952）。
`_r227/` 脚本数与本轮断言全套见 QZE10；`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。

**QZE12. ⚪ 未取得.** ①`obj+0x108`(=VQHD+0x20) 与 `hdr+0x0c` 的上游语义；②`0x7bf140` 侧 `call 0x7bea80` 返回语义与 `0x7bf181` 落点；③`+0x7d0` 尾部字段；④`0x7ed9bc` 作 vftable 时 7 槽具名含义；⑤`0x6f06e0` 默认头初始化器的到达方式（对齐 call/jmp 0、dword 0）。
"""

BOARD_APP = """
## 🟢 R17 第 227 轮（2026-11-29）· obj+0xf2/+0xf3 闭合为 VQHD 头 +0x0A/+0x0B + 槽对键 0x402/0x404 = (BlockW,BlockH) + 0x7c301c 静态不可达 + 0x408095 起点订正

**取得（新事实 5 条 + 订正 3 条）.** ①🔴 **`obj+0xe8` = VQHD 42 B 头落点**：`0x7c27dc cmp eax,0x44485156`(`VQHD`) → `0x7c2803 cmp edx,0x2a` → `0x7c280c lea esi,[ebx+0xe8]` → `push edx/esi/5/ebx` + `0x7c2817 call [ebp]`；selector 5 → `0x7bf374` 表 idx4 `0x7bf289` → `0x7bf294 call 0x7d07df` → `0x7d0817 call 0x7d0844` → `0x7d08be call [0x7e111c]`，**IAT `0x7e111c` = KERNEL32!ReadFile**（R226「fread」订正）。
②🔴 **`obj+0xf2/+0xf3` = VQHD `+0x0A/+0x0B`（R226 待办①关闭）**：12 条搬移 `0x7c2825..0x7c2850` 的源集合只有 `{hdr+0x00,0x04,0x06,0x08,0x0c,0x20}`，`0xf2−0xe8=0x0a`/`0xf3−0xe8=0x0b` 不在其中 ⇒ 永久保有文件原值。三佐证：工厂内 `ebx` 基址写 21 条 / 17 偏移（最大 `+0x7bc`）中该四字段写点全 0；工厂内 `lea reg,[ebx+N]` 只 4 条（`+0x40/+0xc8/+0xe8/+0x7d0`）；唯一调用者 `0x7597a0` 体内零访问 ⇒ **不是没找到写入者，而是对 VQA 对象不存在代码写入者**。
③🔴 **键 0x402/0x404 = (BlockW,BlockH)**：`0x7be6a7 xor ecx,ecx` → `0x7be6b8 ch←[+0xf2]` → `0x7be6c3 cl←[+0xf3]` → `0x7be713 sub ecx,0x402` + `je`（0x402）/ `0x7be71f sub ecx,2` + `jne`（0x404，**累积值无立即数**）；同函数 `0x7be677 word[+0xee]/0x7be67e byte[+0xf2]` → idiv → `[+0x6c4]`、`0x7be697 word[+0xf0]/0x7be68f byte[+0xf3]` → idiv → `[+0x6c8]`、乘积 `[+0x6cc]` ⇒ Width/BlockW、Height/BlockH、宏块总数；三处同构镜像 `0x7bd6bb/0x7bd6c6`（imul 因子 → `[+0x774]`）、`0x7bda41..0x7bda55`、`0x7bda6e lea ecx,[ecx+ecx+4]` 互证。命名属语义推断（字节级只证除法与键值）。
④🟡 **`0x7c301c` 静态不可达**：`0x7c2d00` 单栈参 `[esp+0x18]`（入口 4 push + `0x7c2dc4 push ebp`、`0x7c3089 pop ebp`、`ret 4`；`0x7c2d8b..0x7c2dc4` 五条 jcc 目标全 ≤ 0x7c2dc4）；5 调用点实参 `push ebx`(ebx 于 `0x759948` 置 0)×2 + `push 0`×3 ⇒ arg1 bit1 恒 0 ⇒ `0x7c3004 test &2` + `0x7c3009 je 0x7c307e`(edi=−14) 必跳；`0x7c2d00` dword 出现 0 次、对齐到达恰 5 个。第一处 `0x7c2f17` 必经。
⑤🟡 **`0x7bf190` 零调用分派器（R226 订正）**：`0x7be940` 只 2 调用点 `0x7bf112`(∈`0x7bf0b0`) 与 `0x7bf15f`(∈`0x7bf140`)；`0x7bf190` 走 `0x7bf1e9/0x7bf1fa call eax`（`[esi+0x48]`/`[esi+0x4c]`）；`0x7bf0b0` 侧无条件、`0x7bf140` 侧受 `0x7bf143 call 0x7bea80` 控制；首差字节 +0x5f。
⑥🟡 **两张 .rdata 表**：`0x7f6bf4` 连续 `.text` 区 `[0x7f6bf4,0x7f6dd8]` **122 项**、不含关键目标；`mov [esi],0x7f6bf4` **2 处**（`0x75ea3f`/`0x75ecaa`）。`0x7ed9bc` 连续区 **7 项**、`mov [esi+0x1f0],0x7ed9bc` **2 处**（`0x75ea25`/`0x75ec90`）+ `0x763313 mov [esi],0x7ed9bc` ⇒ **双用途**。
⑦🟡 **`0x408095` 起点订正**：全 .text 对齐口径 `+0xf2` 10 处（写 2）、`+0xf3` 10 处（写 3）；`0x408095` = `c6 86 f3 00 00 00 00` 真指令，所在函数 `0x408080`，前一条 `0x408076 c3` + 9×90 ⇒ R226「非指令起点」错。默认头初始化器 `0x6f06e0`（写 `+0xf0..+0xf7` 与 vftable `0x7f47d0`）对齐 call/jmp 到达 0、dword 0。
⑧🟡 **工厂调用契约**：唯一到达 `0x7597b4`，函数 `0x7597a0`（5×90 前边界、两 ret、返回 al），`ecx=esi+0x71`/`edx=esi+0x178`/`edi=esi+0x200`；唯一调用点 `0x5bfbf9`。

**跨家族（§2.12 规则 D 全复算）.** exec `#599`（hy4，8 回合 / 2.83′）两区间与 `m26` 一致；其「`[esi+0x1f0]` 只 1 处」经 `m34` 订正为 **2 处**。exec `#600`（hy4，23 回合 / 5.65′）8 项全采纳，含对卡面前提的正确否证（`0x7bf15f` ∈ `0x7bf140`）。审计 `#601`（deepseek，31 回合 / 12.48′，**`[OVERTIME: 12.48' vs 8.0']`**）A5/B6(1 PARTIAL)/C3/D3 PASS，四条订正由 `m37_audit_recheck` **11/0** 复算：ReadFile 链采纳、0x404 累积采纳、BlockW/BlockH 标注为推断、**「+0x40 非描述符副本」否证**（`0x7c2648 mov edi,ebp` + `rep movsd` 证实副本存在）。
**自错 4 条 0 进结论**：E1 `m3_factory` 整串含助记符比对致 0/12；E2 S1g 切片错 1 B；E3 函数中部起 disasm 得乱码；E4 VA 当 RVA。

**判据**：`_r227/` 36 取证脚本；`m20_suite` **39/0** + `m29_suite2` **19/0** + `m35_suite3` **12/0** + `m33_dead` **10/0** = **80 断言 / 0 FAIL**，另 `m37_audit_recheck` **11/0**。

**收口**：R14_COMMON **§2.235** CR 保持 **1081**（2004294→2014456 B）；GOAL **§1285** CR 保持 **337**；LEAD_LOCK **QZE** CR 保持 **137**；STATUS_BOARD 第 227 轮 CR 保持 **0**（开局 248 行 < 260，未触发归档，ARCH CR 保持 2952）。
"""

def append(path,tag,app,expect_cr,expect_bytes=None,headcheck=None):
    b,dst=bak(path,tag)
    ck('%s 备份独占创建'%tag,os.path.exists(dst),dst)
    ck('%s 旧 CR==%d'%(tag,expect_cr),b.count(b'\r')==expect_cr,b.count(b'\r'))
    if expect_bytes: ck('%s 旧字节==%d'%(tag,expect_bytes),len(b)==expect_bytes,len(b))
    s=b.decode('utf-8')
    if headcheck: ck('%s 旧尾符合预期'%tag,headcheck(s))
    if '\r' in app: ck('%s 追加段无 CR'%tag,False); return b
    ck('%s 追加段以空行开头'%tag,app.startswith('\n'))
    new=(s+app).encode('utf-8')
    ck('%s 新 CR 保持 %d'%(tag,expect_cr),new.count(b'\r')==expect_cr,new.count(b'\r'))
    open(path,'wb').write(new)
    chk=open(path,'rb').read()
    ck('%s 回读 sha 一致'%tag,hashlib.sha256(chk).hexdigest()==hashlib.sha256(new).hexdigest())
    print('[WROTE] %s %d -> %d B sha=%s'%(tag,len(b),len(new),hashlib.sha256(new).hexdigest()[:16]))
    return new

for t,a in (('GOAL',GOAL_APP),('LOCK',LOCK_APP),('BOARD',BOARD_APP)):
    if '\r' in a.replace('\r\n','\n'): ck('%s CRLF'%t,False)
    globals()[t+'_APP']=a.replace('\r\n','\n')

g=append(GOAL,'GOAL',GOAL_APP,337,5516901,lambda s: s.rstrip().rsplit('\n## §',1)[1].startswith('1284'))
ck('GOAL 末节 = §1285',[l for l in g.decode('utf-8').split('\n') if l.startswith('## §')][-1].startswith('## §1285'))
l=append(LOCK,'LOCK',LOCK_APP,137,1559612,lambda s: s.rstrip().rsplit('\n## QZ',1)[1].startswith('D'))
ck('LOCK 末段 = QZE',l.decode('utf-8').rstrip().rsplit('\n## QZ',1)[1].startswith('E'))
bb=open(BOARD,'rb').read()
ck('BOARD 开局行数 < 260 不触发归档', bb.count(b'\n')<260, bb.count(b'\n'))
b2=append(BOARD,'BOARD',BOARD_APP,0,87097,lambda s: '第 226 轮' in s)
ck('BOARD 含第 227 轮','第 227 轮' in b2.decode('utf-8'))
ck('BOARD 行数 <= 300',b2.count(b'\n')<=300,b2.count(b'\n'))
print('\nSUMMARY fails=%s'%(fails if fails else 'NONE'))
