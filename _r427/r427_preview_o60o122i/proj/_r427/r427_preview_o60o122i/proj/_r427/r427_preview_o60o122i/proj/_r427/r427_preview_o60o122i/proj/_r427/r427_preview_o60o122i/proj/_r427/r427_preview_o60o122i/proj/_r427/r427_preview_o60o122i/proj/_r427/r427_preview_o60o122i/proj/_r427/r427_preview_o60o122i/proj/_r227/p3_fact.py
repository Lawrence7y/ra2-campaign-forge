# -*- coding: utf-8 -*-
"""R227 p3：FACT_INDEX V607 -> V608，只在 F29.limitations 追加 R227 实测段（先写新目录）。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
OLD=TIER+'/R17_R131_FACTINDEX_V607/FACT_INDEX.tsv'
NEWD=TIER+'/R17_R131_FACTINDEX_V608'; NEW=NEWD+'/FACT_INDEX.tsv'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
raw=open(OLD,'rb').read(); h=hashlib.sha256(raw).hexdigest()
ck('W1 旧 V607 326951 B / sha e1e464af',len(raw)==326951 and h.startswith('e1e464af'),(len(raw),h[:16]))
ck('W2 旧 CR == 0',raw.count(b'\r')==0)
txt=raw.decode('utf-8'); lines=txt.split('\n')
ck('W3 57 行 + 末空',len(lines)==58 and lines[-1]=='',len(lines))
rows=[l.split('\t') for l in lines[:57]]
ck('W4 每行 5 列',all(len(r)==5 for r in rows))
f29=[r for r in rows if r[0]=='F29'][0]
ck('W5 F29 lim > 80000 B',len(f29[4].encode())>80000,len(f29[4].encode()))
APP=('**【R227 实测·obj+0xf2/+0xf3 语义闭合为 VQHD 头 +0x0A/+0x0B；槽对键 0x402/0x404 = (BlockW,BlockH) 二元组；0x7c301c 静态不可达；0x408095 起点订正；statement 与 grade 均不改】** '
'R227 用 `_r227/` 36 个取证脚本、四套断言 `m20_suite` 39/0 + `m29_suite2` 19/0 + `m35_suite3` 12/0 + `m33_dead` 10/0 = **80 断言 / 0 FAIL**，另 `m37_audit_recheck` 11/0，在现盘 `ra2bench/gamemd.exe`（sha256 `73201cc0...f3fcf67476`）上重算：'
'① **`obj+0xe8` = VQHD 42 B 头落点**：`0x7c27dc cmp eax,0x44485156`(`VQHD`) → `0x7c2803 cmp edx,0x2a`（块长 42）→ `0x7c280c lea esi,[ebx+0xe8]` → `push edx`/`push esi`/`push 5`/`push ebx` + `0x7c2817 call dword ptr [ebp]`（`ebp = ebx+0x40`）。selector 5 在 `0x7bf240` 的表 `0x7bf374`（9 项）取 idx 4 = `0x7bf289`，其体内 `0x7bf294 call 0x7d07df` → `0x7d0817 call 0x7d0844` → `0x7d08be call dword ptr [0x7e111c]`，**IAT `0x7e111c` 实测 = KERNEL32.dll!ReadFile**（R226 记「fread 形态」订正为 ReadFile 链）。'
'② **`obj+0xf2`/`obj+0xf3` = VQHD `+0x0A`/`+0x0B`（R226 待办①关闭）**：`0x7c2825..0x7c2850` 共 12 条字段搬移，源偏移集合只有 `{hdr+0x00,0x04,0x06,0x08,0x0c,0x20}`，而 `0xf2-0xe8=0x0a`、`0xf3-0xe8=0x0b` 不在其中 ⇒ 两字节永久保持 ReadFile 写入的文件原值。三佐证：工厂 `[0x7c2590,0x7c2c60)` 内 `ebx` 基址内存写 21 条 / 17 个偏移（最大 `+0x7bc`）中 `+0xee/+0xf0/+0xf2/+0xf3` 写点全 0；工厂内 `lea reg,[ebx+N]` 只 4 条（`+0x40/+0xc8/+0xe8/+0x7d0`）；唯一调用者 `0x7597a0` 体内对该两字节访问 0 次。⇒ 「写入者未定位」不是没找到，而是**对 VQA 对象不存在代码写入者**。'
'③ **槽对键 = (BlockW,BlockH)**：注册器 `0x7be670` 在 `0x7be6a7 xor ecx,ecx` 后 `0x7be6b8 mov ch,byte[+0xf2]` + `0x7be6c3 mov cl,byte[+0xf3]` 得键 `(f2<<8)|f3`，`0x7be713 sub ecx,0x402` + `0x7be719 je`（键 0x402）/ `0x7be71f sub ecx,2` + `0x7be722 jne`（键 0x404，**累积值无 0x404 立即数**）；同函数 `0x7be677 word[+0xee]`/`0x7be67e byte[+0xf2]` → `0x7be685 idiv` → `[+0x6c4]`、`0x7be697 word[+0xf0]`/`0x7be68f byte[+0xf3]` → `0x7be69f idiv` → `[+0x6c8]`、乘积 `[+0x6cc]` ⇒ 换算回头偏移即 Width/BlockW、Height/BlockH、宏块总数；键 0x402=(4,2)、0x404=(4,4) 与 VQA 4x2/4x4 宏块族一致。三处同构镜像互证：`0x7bd6bb`/`0x7bd6c6`（imul 因子 `(+0xf8*f2*f3+4) and 0xfc → [+0x774]`）、`0x7bda41/0x7bda4a/0x7bda5f/0x7bda55`、`0x7bda6e lea ecx,[ecx+ecx+4]`。**边界：BlockW/BlockH 属语义命名推断，字节级只证到除法与键值。**'
'④ **`0x7c301c` 静态不可达**：`0x7c2d00` 单栈参 `[esp+0x18]`（入口 4 push + 中路 `0x7c2dc4 push ebp`、`0x7c3089 pop ebp` 对称、`0x7c30bf ret 4`；`0x7c2d8b..0x7c2dc4` 五条 jcc 目标全 <= 0x7c2dc4 ⇒ push ebp 必经）；5 个调用点实参 `push ebx`（ebx 于 `0x759948 xor ebx,ebx` 置 0）2 处 + `push 0` 3 处 ⇒ arg1 bit1 恒 0 ⇒ `0x7c3004 test byte[esp+0x18],2` + `0x7c3009 je 0x7c307e`（`mov edi,0xfffffff2` = -14）必跳；`0x7c2d00` 作为 dword 五节出现 0 次、对齐到达恰 5 个。第一处 `0x7c2f17` 必经。'
'⑤ **`0x7bf190` 零调用分派器（R226 订正）**：`0x7be940` 只 2 个调用点 `0x7bf112`（属 `0x7bf0b0`）与 `0x7bf15f`（属 `0x7bf140`）；`0x7bf190` 体内零 `call 0x7be940`，走 `0x7bf1e9 call eax`/`0x7bf1fa call eax`（eax = `[esi+0x48]`/`[esi+0x4c]`）；`0x7bf0b0` 侧无条件、`0x7bf140` 侧受 `0x7bf143 call 0x7bea80` 控制；首差字节 +0x5f、A 侧多 12 B `8bd7 8bce e829f8ffff`。'
'⑥ **两张 .rdata 表实测边界**：`0x7f6bf4` 连续 .text 指针区 `[0x7f6bf4,0x7f6dd8]` 共 122 项、表内不含 `0x7c2590/0x7be940/0x7be670/0x7c2d00`，`mov [esi],0x7f6bf4` 形态 2 处（`0x75ea3f`/`0x75ecaa`）；`0x7ed9bc` 连续区 7 项 `[0x7ed9bc,0x7ed9d4]`，`mov [esi+0x1f0],0x7ed9bc` 恰 2 处（`0x75ea25`/`0x75ec90`），另有 `0x763313 mov [esi],0x7ed9bc` ⇒ **双用途（某类 vftable + 容器第二接口表）**；容器构造序列 `[+0x1f0]=0x7ed9bc` → `[+0x204]=0xa` → `[+0x200]=ebx` → `[esi]=0x7f6bf4`。'
'⑦ **`0x408095` 起点订正**：全 .text 对齐口径（1392592 条）`+0xf2` 10 处（读 8 写 2 = `0x6f07d9`/`0x6f138b`）、`+0xf3` 10 处（读 7 写 3 = `0x408095`/`0x6f07df`/`0x6f13ab`）；`0x408095` 在基址流中即 `c6 86 f3 00 00 00 00`（`mov byte[esi+0xf3],0`），函数入口 `0x408080`、前一条 `0x408076 c3` + 9x90 ⇒ R226「非指令起点」错。默认头初始化器 `0x6f06e0`（`0x6f07c3 [+0xec]=9`、`0x6f07cd..0x6f07f7` 写 `+0xf0..+0xf7`、`0x6f07fd [+0]=0x7f47d0`）对齐 call/jmp 到达 0 处、dword 出现 0 次。'
'⑧ **工厂调用契约**：全 .text 对齐到达 `0x7c2590` 恰 1 处 = `0x7597b4`；函数入口 `0x7597a0`（前边界 `0x75979b..0x75979f` 5x90，两个 ret `0x7597c9`/`0x759803`，返回值在 al），实参 `ecx=esi+0x71`（路径）、`edx=esi+0x178`（136 B 描述符）、`edi=esi+0x200`（出参槽）；该函数唯一调用点 `0x5bfbf9`，this=[[esi]]。'
'⑨ **跨家族**：exec `#599`（hy4，8 回合）两区间与 `m26` 一致，其「`[esi+0x1f0]` 同源只 1 处」经 `m34` 订正为 2 处；exec `#600`（hy4，23 回合）8 项全采纳，含对卡面前提的正确否证（`0x7bf15f` 属 `0x7bf140`）；审计 `#601`（deepseek，31 回合 / 12.48 分，OVERTIME）A5/B6(1 PARTIAL)/C3/D3 PASS，四条订正由 `m37_audit_recheck` 11/0 复算：ReadFile 链采纳、0x404 累积值采纳、BlockW/BlockH 标注为推断、「+0x40 非 136 B 描述符副本」**否证**（`0x7c2648 mov edi,ebp` + `0x7c2654 rep movsd` 的 edi 即 ebp=ebx+0x40，副本存在；`0x7c2656`/`0x7c2664` 只是把副本首两 dword 判 0 后补默认值）。'
'⑩ **未取得**：`obj+0x108`(=VQHD+0x20) 与 `hdr+0x0c` 上游语义；`0x7bf140` 侧 `call 0x7bea80` 返回语义与 `0x7bf181` 落点；`+0x7d0` 尾部字段；`0x7ed9bc` 作 vftable 时 7 槽具名含义；`0x6f06e0` 默认头初始化器的到达方式。**')
f29[4]=f29[4]+APP
out='\n'.join('\t'.join(r) for r in rows)+'\n'
# 保真：原文件是 57 行 + 末空行 -> 逐行 join 后加 '\n'
nb=out.encode('utf-8')
ck('W6 新 CR == 0','\r' not in out)
ck('W7 新字节增长',len(nb)>len(raw),(len(raw),len(nb)))
ck('W8 行数仍 57',len(out.split('\n'))==58,len(out.split('\n')))
if fails: print('[ABORT]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
open(NEW,'wb').write(nb)
back=open(NEW,'rb').read()
ck('W9 回读 sha 一致',hashlib.sha256(back).hexdigest()==hashlib.sha256(nb).hexdigest())
ck('W10 旧 V607 未被改',len(open(OLD,'rb').read())==326951)
print('[WROTE] V608 %d -> %d B sha=%s'%(len(raw),len(nb),hashlib.sha256(nb).hexdigest()[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
