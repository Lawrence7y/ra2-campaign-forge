# -*- coding: utf-8 -*-
"""R227 p1：R14_COMMON 追加 §2.235。独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读。"""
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

APP = """
## 2.235 · R227（2026-11-29）· obj+0xf2/+0xf3 语义闭合为 VQHD 头偏移 0x0A/0x0B（R226 待办①关闭）+ 槽对键 0x402/0x404 = (BlockW,BlockH) 二元组 + 0x7c301c 静态不可达 + 0x408095 起点订正

**一 · obj+0xe8 是 VQHD 42 字节头的落点（新取得）.** 工厂 `0x7c2590` 的 chunk 分派链：`0x7c27dc cmp eax,0x44485156`（`VQHD`）→ `0x7c27e1 je 0x7c2803` → `0x7c2803 cmp edx,0x2a`（**块长 42**）→ `0x7c280c lea esi,[ebx+0xe8]`（**头落对象 +0xe8**）→ `0x7c2812 push edx` / `0x7c2813 push esi` / `0x7c2814 push 5` / `0x7c2816 push ebx` / `0x7c2817 call dword ptr [ebp]`（`ebp = ebx+0x40`，见第三段）。selector `5` 在默认分派器 `0x7bf240` 的表 `0x7bf374` 中取 **idx 4 = `0x7bf289`**（表 9 项实测 = `0x7bf36d`/`0x7bf36d`/`0x7bf263`/`0x7bf364`/`0x7bf289`/`0x7bf2a8`/`0x7bf2b0`/`0x7bf2bc`/`0x7bf350`），该体内 `call 0x7d07df` 是 **fread 形态**（3 实参）⇒ **selector 5 = 按给定长度读入到给定缓冲**，与 "读 42 B 头到 obj+0xe8" 完全自洽。

**二 · 12 条字段搬移（`0x7c2825..0x7c2850`，op_str 逐条实测）.** `0x7c2825 mov dx,word[esi]` → `0x7c2828 mov word[ebx],dx`（hdr+0x00 → obj+0x00）；`0x7c282b mov ax,word[esi+4]` → `0x7c282f mov dword[ebx+0x10],eax`（hdr+0x04 零扩展 → obj+0x10）；`0x7c2832 mov cx,word[esi+6]` → `0x7c2836 mov word[ebx+2],cx`（hdr+0x06 → obj+0x02）；`0x7c283a mov dx,word[esi+8]` → `0x7c283e mov word[ebx+4],dx`（hdr+0x08 → obj+0x04）；`0x7c2842 movzx ax,byte[esi+0x20]` → `0x7c2847 mov word[ebx+0xc],ax`（hdr+0x20 → obj+0x0c）；`0x7c284b movzx cx,byte[esi+0xc]` → `0x7c2850 mov word[ebx+0xe],cx`（hdr+0x0c → obj+0x0e）。⇒ **被搬的源偏移只有 {0x00,0x04,0x06,0x08,0x0c,0x20} 六个，`+0x0a`/`+0x0b` 不在其中**。

**三 · obj+0xf2/+0xf3 = VQHD +0x0A/+0x0B（本轮核心，R226 待办①由此关闭）.** `0xf2 - 0xe8 = 0x0a`、`0xf3 - 0xe8 = 0x0b` ⇒ 这两个字节**就是文件头里的第 10、11 字节**，从未被代码搬移，因此**永久保持 fread 写入的原始文件值**。三项独立佐证：①工厂体内以 `ebx`（= 新对象）为基址的内存写共 **21 条 / 17 个不同偏移**，最大 `+0x7bc`，其中 **`+0xee`/`+0xf0`/`+0xf2`/`+0xf3` 写点全为 0**；②工厂内 `lea reg,[ebx+N]` 只有 4 条（`+0x40` `+0xc8` `+0xe8` `+0x7d0`），`+0xe8` 之后的写只有 hdr→obj 那 6 组搬移；③唯一调用者 `0x7597a0` 体内对 `+0xf2`/`+0xf3` 的访问次数为 **0**。⇒ R226 记的「写入者未定位」**不是没找到，而是对 VQA 对象不存在代码写入者**。

**四 · 全 .text 的 +0xf2/+0xf3 站点普查与 0x408095 起点订正.** 指令对齐口径（自 `0x401000` 顺序 skipdata 线性扫描，1 392 592 条）实测 **`+0xf2` 10 处**（读 8 写 2：写 `0x6f07d9`/`0x6f138b`）、**`+0xf3` 10 处**（读 7 写 3：写 `0x408095`/`0x6f07df`/`0x6f13ab`）。R226 记「`0x408095` 经线性重译码证伪为非指令起点」**是错的**：`0x408095` 在基址对齐流中就是 `c6 86 f3 00 00 00 00`（`mov byte[esi+0xf3],0`），所在函数入口 `0x408080`（`56 push esi`），前一可执行指令是 `0x408076 c3` 后接 **9 个 `0x90`**。三个写站分属三个不同类（`0x6f07fd` 写 vftable `0x7f47d0`、`0x408080` 侧对象带 `+0xa4` 字段），与 VQA 容器（vftable `0x7f6bf4`）**不同族**，不构成对 +0xf2/+0xf3 的反例。

**五 · 槽对键 0x402/0x404 = (BlockW,BlockH) 二元组的语义闭合.** 注册器 `0x7be670` 用 `0x7be6b8 mov ch,byte[esi+0xf2]` + `0x7be6c3 mov cl,byte[esi+0xf3]` 拼键 `(f2<<8)|f3`，`0x7be713 sub ecx,0x402` 后 `0x7be719 je`（键 0x402）/ `0x7be71f sub ecx,2` + `0x7be722 jne`（键 0x404）。同一函数前段 `0x7be677 mov ax,word[esi+0xee]` + `0x7be67e mov cl,byte[esi+0xf2]` + `0x7be685 idiv ecx` → 商存 `[esi+0x6c4]`；`0x7be697 mov ax,word[esi+0xf0]` + `0x7be68f mov cl,byte[esi+0xf3]` + `0x7be69f idiv ecx` → 商存 `[esi+0x6c8]`，两商乘积存 `[esi+0x6cc]`。把 `+0xee/+0xf0/+0xf2/+0xf3` 换算回头偏移：`hdr+0x06`/`hdr+0x08` 是两个 word 尺寸、`hdr+0x0a`/`hdr+0x0b` 是两个 byte 因子 ⇒ **`+0x6c4 = Width / BlockW`、`+0x6c8 = Height / BlockH`、`+0x6cc = 宏块总数`**，键 `0x402` = (BlockW 4, BlockH 2)、`0x404` = (4, 4) —— 与 VQA 的 4x2 / 4x4 宏块族一一对应。三处同构镜像互证：`0x7bd6bb`/`0x7bd6c6` 把 f2/f3 当 `imul` 因子（`+0xf8 * f2 * f3 + 4` 再 `and al,0xfc` → `[esi+0x774]`）、`0x7bda41`/`0x7bda4a`/`0x7bda5f`/`0x7bda55` 与注册器同形两次 `idiv` 后 `0x7bda6b imul ecx,eax`、`0x7bda6e lea ecx,[ecx+ecx+4]`（= 2×宏块数 + 4）。

**六 · `0x7c301c`（第二处 `call [esi+0x77c]`）静态不可达（新取得）.** `0x7c2d00` 的栈帧 = 入口 4 个 push（`ecx`/`ebx`/`esi`/`edi`）+ 中路 `0x7c2dc4 push ebp`，`0x7c3089 pop ebp` 对称，`0x7c30bf ret 4` ⇒ **恰 1 个栈参**，即 `[esp+0x18]`（= 0x10 局部 + 0x14 四个 push + 4 返回地址）。`0x7c2d8b..0x7c2dc4` 之间的 5 条 jcc 目标全部 ≤ `0x7c2dc4` ⇒ `push ebp` 必经。5 个调用点的实参实测：`0x759ac2 push ebx`（`ebx` 在 `0x759948 xor ebx,ebx` 置 0）、`0x759b41 push ebx`、`0x759d23`/`0x759dd7`/`0x759e2d` 三处 `push 0` ⇒ **5/5 的 arg1 bit1 = 0**。`0x7c3004 test byte[esp+0x18],2` + `0x7c3009 je 0x7c307e` ⇒ 必跳到 `0x7c307e mov edi,0xfffffff2`（−14）⇒ `0x7c300b or ecx,0x14` 与 `0x7c301c call [esi+0x77c]` 所在的整块**只在 arg1 bit1 = 1 时可执行**。而 `0x7c2d00` 作为 dword 在五节原始字节中出现 **0 次**（无间接调用/表项），对齐 call 站点恰 5 个 ⇒ 该块静态不可达。第一处 `0x7c2f17` 则必经（`0x7c2ef1..0x7c2f15` 无跳过路径）。

**七 · `0x7bf0b0` / `0x7bf190` 分叉条件（R226 待办②关闭，含一处订正）.** `0x7be940` 全 .text 只有 2 个调用点：`0x7bf112`（∈ `0x7bf0b0`，bit0=0 侧的 0x780 包装）与 `0x7bf15f`（∈ **`0x7bf140`**，bit0=1 侧的 0x77c 包装）。**R226 记的「`0x7bf190` 一侧调用分派器」需订正：`0x7bf190` 体内零 `call 0x7be940`**，它走的是 `0x7bf1e9 call eax` / `0x7bf1fa call eax`（`eax = [esi+0x48]` 与 `[esi+0x4c]` 两个对象内回调）。`0x7bf0b0` 侧对 `0x7be940` 的调用是**无条件**（`0x7bf0ba..0x7bf10e` 的所有 jcc 都汇聚到 `0x7bf10e`，无 bypass）；`0x7bf140` 侧受 `0x7bf143 call 0x7bea80` 的返回值控制（`0x7bf148 cmp eax,-1` / `0x7bf14b jne 0x7bf181`）。两侧判据不同源（`[esi+0x1a4]` bit0 / mask 1 对 `eax==-1`），**不是同一位的正反两面**。`0x7bf0b0` 与 `0x7bf190` 首差字节 `+0x5f`（A 侧多 12 B：`8bd7 8bce e829f8ffff` = `mov edx,edi` / `mov ecx,esi` / `call`）。

**八 · 两张 .rdata 表的实测边界与双用途.** `0x7f6bf4` 连续 `.text` 指针区 = **`[0x7f6bf4,0x7f6dd8]` 共 122 项**（前邻 `0x7f6bf0=0x80d418` 非 `.text`），**表内不含 `0x7c2590`/`0x7be940`/`0x7be670`/`0x7c2d00`**；写该表的 imm32 共 5 处，其中 `mov [esi],0x7f6bf4` 形态 2 处（`0x75ea3f`/`0x75ecaa`）。`0x7ed9bc` 连续区 = **7 项 `[0x7ed9bc,0x7ed9d4]`**（`0x5ad570`/`0x589ca0`/`0x5ad010`/`0x5ac5a0`/`0x5ad0c0`/`0x5ac5d0`/`0x588ef0`），写点 5 处且 **`mov [esi+0x1f0],0x7ed9bc` 恰 2 处 = `0x75ea25`/`0x75ec90`**，另 `0x763313 mov dword ptr [esi],0x7ed9bc` ⇒ 该表**既是某类的 vftable 又被容器当第二接口表**，双用途。容器构造完整序列实测为 `[esi+0x1f0]=0x7ed9bc` → `[esi+0x204]=0xa` → `[esi+0x200]=ebx` → `[esi]=0x7f6bf4`（`0x75ea25/0x75ea2f/0x75ea39/0x75ea3f`），与 `0x75ec8c` 起的镜像同形。

**九 · `0x7c2590` 的调用契约（新取得）.** 全 .text 对齐到达 `0x7c2590` **恰 1 处 = `0x7597b4`**，所在函数入口 `0x7597a0`（前边界 `0x75979b..0x75979f` 5×`90`，两个 ret `0x7597c9`/`0x759803`，返回值在 `al`），实参实测：`ecx = esi+0x71`（路径串）、`edx = esi+0x178`（136 B 描述符）、`push edi` 其中 `edi = esi+0x200`（出参槽）。该函数唯一调用点 `0x5bfbf9`，`this = [[esi]]`，前一条为 `0x5bfbf2 call 0x759830`。

**十 · 判据与跨家族.** `_r227/` 共 36 个脚本，四套带断言：`m20_suite` **39/0**、`m29_suite2` **19/0**、`m35_suite3` **12/0**、`m33_dead` **10/0**，合计 **80 断言 / 0 FAIL**。
跨家族：exec `#599`（hy4，8 回合 / 2.83′）A/B/C 三类 10 项，`0x7f6bf4` 122 项与 `0x7ed9bc` 7 项两支区间与主会话 `m26` 复算完全一致，采纳；其「B3 同源形态只在 `0x763313` 一处」经主会话 `m34` 复算**部分订正**（`[esi+0x1f0]` 形态另有 2 处 `0x75ea25`/`0x75ec90`，agent 因未开 detail 只看 op_str 尾部而漏）。exec `#600`（hy4，23 回合 / 5.65′）8 项全部采纳，其中「`0x7bf15f` 落在 `0x7bf140` 而非 `0x7bf190`」是对本卡前提的**正确否证**（见第七段）；「`0x7bf0b0` 无条件调用」经 `m21` A/B 两组复算成立。审计 `#601`（deepseek）复核见收口记录。
自错 4 条 **0 进结论**：E1 `m3_factory` 把 `op_str` 与含助记符的期望串整串比对致 12 条映射判 0/12 全 NG（改为 `(mnemonic, op_str)` 二元组后 12/12）；E2 `m20_suite` S1g 断言 `0x408076..0x408080` 8 B 全 `90`，实际该区间含 `c3`，是切片长度写错 1 B（改为 `c3 + 9×90`）；E3 `m22_77c`/`m5_ctx` 从函数中部起点 `0x7c2ed0`/`0x6f07c0` 起 `md.disasm`，得到 `add byte[ebp-0x9e68b3b],al` 一类乱码，改用基址 `0x401000` 顺序流的对齐结果后恢复正常；E4 早期 `m1_recon` 把 VA 当 RVA 用（段表全判 `None`、`0x6f07d9` 落在 `.data`），改用 `IMAGEBASE` 换算后 19 站点全命中。

**未取得**：①`obj+0x108`（键判据第三字节，= VQHD+0x20）与 `hdr+0x0c` 两个字节的上游语义（只知道 0x108 ∈ {0,1,4} 与注册器判据同源）；②`0x7bf140` 侧 `call 0x7bea80` 的返回语义与 `0x7bf181` 分支落点；③`+0x7d0` 尾部字段语义（工厂唯一 `lea edx,[ebx+0x7d0]`）；④`0x7ed9bc` 作为 vftable 时 7 个槽位的具名含义。
`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""
APP=APP.replace('\r\n','\n')
ck('A1 追加段无 CR','\r' not in APP)
ck('A2 追加段以空行开头',APP.startswith('\n## 2.235'))
b,dst=bak(RC,'R14')
ck('A3 备份已独占创建',os.path.exists(dst),dst)
ck('A4 旧 R14 CR==1081',b.count(b'\r')==1081,b.count(b'\r'))
ck('A5 旧 R14 字节==2004294',len(b)==2004294,len(b))
s=b.decode('utf-8')
ck('A6 旧 R14 末节为 2.234',[l for l in s.split('\n') if l.startswith('## 2.')][-1].startswith('## 2.234'))
ck('A7 旧 R14 无 2.235 重复',s.count('## 2.235')==0)
ck('A8 旧尾部以单换行结尾',s.endswith('\n') and not s.endswith('\n\n'))
if fails: print('[ABORT]',fails); raise SystemExit(1)
new=s+APP
fb=new.encode('utf-8')
ck('A9 新 CR 仍 1081',fb.count(b'\r')==1081)
ck('A10 新字节增长',len(fb)>len(b),(len(b),len(fb)))
open(RC,'wb').write(fb)
chk=open(RC,'rb').read()
ck('A11 回读 sha 一致',hashlib.sha256(chk).hexdigest()==hashlib.sha256(fb).hexdigest())
ck('A12 回读 CR 仍 1081',chk.count(b'\r')==1081,chk.count(b'\r'))
ck('A13 回读末节为 2.235',[l for l in chk.decode('utf-8').split('\n') if l.startswith('## 2.')][-1].startswith('## 2.235'))
open(ROOT+'/_r227/p1.json','w').write('{"r14_bytes":%d,"r14_sha":"%s"}'%(len(fb),hashlib.sha256(fb).hexdigest()))
print('[WROTE] R14_COMMON %d -> %d B sha=%s'%(len(b),len(fb),hashlib.sha256(fb).hexdigest()[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
