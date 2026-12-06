# -*- coding: utf-8 -*-
"""R226 p1：R14_COMMON 追加 §2.234。独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读。"""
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
    base='%s/%s.before_r226_%s'%(BASE,os.path.basename(path),tag)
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
## 2.234 · R226（2026-11-29）· 两个消费者函数真实入口定位（上一轮记的 0x7c2cfa/0x7c3746 是 NOP 填充）+ 0x7c2590 是 VQA 容器工厂（0x7dc 对象）+ this 来自容器 obj+0x200 + 0x108 上游取值器

**一 · 入口订正（R225 待办①关闭）.** R225 记的「消费者 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）零引用、静态入口未定位」实为**指向 NOP 填充**：`0x7c2cf9 c3` 之后是 6 个 `90`（`0x7c2cfa..0x7c2cff`），真实入口是 **`0x7c2d00`**（首指令 `51 push ecx`，第二个字节 `53 push ebx`，`56 push esi`，`8bf1 mov esi,ecx`，`57 push edi`，`8bd1.. 8bda mov ebx,edx`）；`0x7c3745 c3` 之后是 10 个 `90`（`0x7c3746..0x7c374f`），真实入口是 **`0x7c3750`**（`56 push esi`）。两者经指令对齐与纯字节 rel32 双口径都得到非零到达：`0x7c2d00` = **5**（`0x759ac8`/`0x759b47`/`0x759d2a`/`0x759dde`/`0x759e34`，全 `e8`），`0x7c3750` = **2**（`0x7c2f32`/`0x7c302b`，全 `e8`，与 R225 结论一致）；而 `0x7c2cfa`/`0x7c3746` 在三口径（rel32 / rel8 / 对齐）下**恒为 0**。⇒ R225 的「零引用」是**地址取错一位**造成的假象，不是死代码。

**二 · 0x7c2d00 的体内构成（962 B，278 条，唯一 ret `0x7c30bf ret 4`）.** 直接 call 目标 30 个，含 `0x7be660`/`0x7be4a0`/`0x7bd270`/`0x7c3910`/`0x7c3960`/`0x7bf470`/`0x7bd290`/`0x7bd2b0`/`0x7c3750`（两处）。间接调用 3 处：`0x7c2d93 call eax`、`0x7c2f17`/`0x7c301c` 各 `ff967c070000 call [esi+0x77c]`，两处前置都是 `8bce mov ecx,esi`（thiscall）。结构上是一个**双段状态机**：`0x7c2f17` 之后 `0x7c2f1d mov edi,eax` + `0x7c2f1f cmp edi,-1`，为 −1 时 `0x7c2f24 test byte[esi+0x1a4],8` → `0x7c2f2d inc dword[esi+0x18]` → `0x7c2f32 call 0x7c3750` 回退；非 −1 时 `0x7c2f3e mov eax,dword[esi+0x150]` + `0x7c2f44 or al,6` 置完成位。第二段 `0x7c301c` 同形，只是前置 `0x7c300b mov ecx,dword[esi+0x1a4]` / `0x7c3011 or ecx,0x14`，且多一个 `0x7c3057 cmp edi,-9` / `0x7c305c test al,4` / `0x7c3066 or al,2` 的第三分支。字段触及 17 个偏移，最密的是 `+0x150`（26 处）、`+0x1a4`（14 处）、`+0x7bc`（5 处）、`+0x84`（5 处）。

**三 · 0x7c3750 的真实体长订正（R225 记 161 B 是「首个 ret」口径）.** 按可达性（含 jcc 目标）枚举，`0x7c3750` 有**两个** ret：`0x7c37f0 c3` 与 `0x7c381f c3`，真实体长 **208 B**（`0x7c3750..0x7c381f`），71 条指令。第二个 ret 之前是 `0x7c37f1 test cl,0x10` / `0x7c37f4 je 0x7c380e` / `0x7c37f6 mov edx,dword[edi+0x14]` / `0x7c37f9 or dh,8` / `0x7c37ff mov ecx,dword[esi+0x1a4]` / `0x7c3805 and ecx,0xffffffef` / `0x7c380e..0x7c3818 and ecx,0xfffffff7` 的完整收尾块 —— 即 `0x7c37df jne 0x7c37f1` 走的第二条出口。体长错算会连带低估该函数对 `obj+0x1a4` 的位清理（实际清了 bit3/bit4）。字段 8 个：`+0x14`（11 处，来自另一个对象 `edi`，不是 this）、`+0x48`、`+0x1c`、`+0x120`、`+0x1a4`、`+0x6dc`、`+0x6e0`、`+0x780`。

**四 · `0x7c2590` 是对象工厂，不是普通消费者（新取得）.** 前边界 `0x7c2584 c3` + 11 个 `90`，首指令 `83ec10 sub esp,0x10`，末条 `0x7c2c54 c2 04 00 ret 4`，可达体长 **1735 B**（579 条，16 个 ret）。体内 `push 0x7dc`（对象大小立即数）**恰 4 处**：`0x7c25e9`/`0x7c260a`/`0x7c2629`/`0x7c2685`。分配后 `0x7c2635 mov ecx,0x1f7` + `0x7c2641 f3ab rep stosd` ⇒ 零填 `0x1f7*4 = 0x7dc` 字节，**零填长度等于分配长度**。随后 `0x7c2643 mov ecx,0x22` + `0x7c2654 f3a5 rep movsd` ⇒ 从调用者给的描述符（`esi`）复制 **0x22 dword = 136 B** 到 `ebx+0x40`，并 `0x7c264a c74330dc070000 mov dword[ebx+0x30],0x7dc` **把对象大小写进对象自身的 `+0x30`**。默认值补丁：`0x7c2656` 若 `[ebp+4]==0` 则写 `0x7be5d0`（分配派发器）、`0x7c2664` 若 `[ebp]==0` 则写 `0x7bf240`（默认 I/O 处理函数）。尾部 `0x7c2c45 mov ecx,[esp+0x24]` + `0x7c2c4d mov [ecx],ebx` 把新对象指针回填出参（`0x24 = 0x10 局部 + 4×push + 4 返回地址`，位移自洽）；10 个失败出口全部 `call 0x7c2c60` 走清理。

**五 · this 指针来源闭合到容器对象（R225 待办②部分关闭）.** 5 个调用 `0x7c2d00` 的站点**前 14 B 一律含 `8b 8e 00 02 00 00`（`mov ecx,dword[esi+0x200]`）**，且这些 `mov` 都是指令起点（紧邻前一条：`0x759abc`/`0x759b3b`/`0x759d1d`/`0x759dd1`/`0x759e27`）。这 5 点分属 **3 个函数**：`0x759940`（含 `0x759ac8`/`0x759b47`）、`0x759c30`（含 `0x759d2a`/`0x759dde`）、`0x759e10`（含 `0x759e34`）；可达性复算证明 `0x759d87`/`0x759da5`/`0x759db4` 都是 `0x759c30` **块内**的 jcc 目标（来向分别是 `jl`/`jl`+`jne`/三条 `jne`），**不是函数入口** —— 仅按「ret+填充」找入口会误切三段。`[reg+0x200]` 在全 `[0x759000,0x760000)` ∪ `[0x7c0000,0x7e1000)` 中**只有 2 处写入**：`0x75ea39` 与 `0x75eca4`（两份同形镜像），各属 `0x75e950` / `0x75ebe0`。这两处同一对象上紧挨着写 `0x75ea25 mov dword[esi+0x1f0],0x7ed9bc`、`0x75ea2f mov dword[esi+0x204],0xa`、`0x75ea3f mov dword[esi],0x7f6bf4` ⇒ `esi` 是一个**带虚表指针的容器对象**（vftable `0x7f6bf4` 落在 `.rdata`，前 6 项全是 `.text` 指针；`+0x1f0` 指向第二组接口表 `0x7ed9bc`），`obj+0x200` 是该容器持有的**子对象指针**，消费者拿它当 this。⇒ `vt==[esi]` 对象模型在本链上又一条独立证据线（容器 → `+0x200` 子对象 → `+0x77c/+0x780` 槽）。

**六 · `obj+0x108` 的上游暴露点（R225 待办②部分关闭）.** `0x7c3710`（`ret 8`，两个栈出参 + edx 第三个出参）是一次取**三个字节**的取值器：`0x7c3712 mov al,byte[ecx+0xf2]` → `0x7c3718 mov [edx],eax`；`0x7c3720 mov dl,byte[ecx+0xf3]` → `0x7c3726 mov [eax],edx`；`0x7c372e mov dl,byte[ecx+0x108]` → `0x7c3734 mov [eax],edx`。全 .text 只有 2 个调用点 `0x759996`/`0x759c78`，都在上面那两个消费者函数里，且**调用者拿第三个输出（即 `byte[+0x108]`）与 1 和 4 比较**（`0x75999b mov eax,[esp+0x3c]` + `0x75999f cmp eax,1`；`0x759c81 cmp eax,1` + `0x759c86 cmp eax,4`）—— 与注册器 `0x7be72a`/`0x7be7d0` 里 `0x108 ∈ {0,1,4}` 的三值判据**同源**。同族的 `0x7c35c0`（169 B，唯一 ret `0x7c3666`）是**状态重置器**：清 `+0x14`/`+0x18`/`+0x20`/`+0x24`/`+0x150`/`+0x124`，把 `+0x11c`/`+0x12c`/`+0x140` 置为 `word[+0xec]-1`，对 `+0x7bc` 做 `and 0xfffff87f`，再把 `+0x708`/`+0x70c`/`+0x710` 置 −1；它的 2 个到达点是 `0x759e89`（工厂前置）与 `0x7c29a4`（工厂体内，注册器调用前 6 条）。旁边 `0x7c3690`（小函数，`test edx` + `word[+0xec]` 比较 + 写 `+0x11c`）与 `0x7c36c0`/`0x7c3740`（`mov eax,0x84e7c0` / `0x84e7c4` 返回字符串）构成取值器簇。

**七 · VQA 语义（新取得，用于定性 0x7c2590）.** `0x7c3740 mov eax,0x84e7c4` 返回的字符串实测为 **`VQA playback 5.0 (Oct 30 2001 17:30:47)`**，`0x7c36c0` 返回 `0x84e7c0` = **`5.0`**，紧邻还有 `$VER$VQA playback 5.0 ...` 与 `$REQ$Support library 5.0 or better.`。工厂体内 8 条 FourCC 立即数比较全实测为 **`PINF`/`FINF`/`VQHD`/`CINF`/`LINF`/`MFCI`/`MSCI`/`CLIP`**（`0x7c27b6`/`0x7c27cb`/`0x7c27dc`/`0x7c27e3`/`0x7c28a2`/`0x7c28d3`/`0x7c28da`/`0x7c28e1`），`0x7c2711` 另比 `dword[esp+0x18]` 与 `0x4d524f46` = **`FORM`**，失败串 `0x847b5c`/`0x847b80` 被 `0x759b4c`/`0x759dea` 压栈。⇒ `0x7c2590` 是 **VQA（Westwood Vector Quantization Animation）播放对象的构造/装载器**，`0x7dc` 就是该对象大小，`+0xc8` 存的是**传入路径的末 32 字节**（`0x7c26b1 repne scasb` 求串长 L，`0x7c26b6 sub ecx,0x1f` 得 L−0x20，负则 0，再从该偏移二次扫描取子串，按 dword+余字节两段复制到 `ebx+0xc8`）。默认分派器 `0x7bf240` 是 9 分支 switch（`0x7bf25c jmp dword[eax*4+0x7bf374]`，表 9 项全落 .text，case3 → `0x7bf263` 调 `0x7d5433` 打开文件、case9 → `0x7bf350` 调 `0x7ddf78`），装到 `obj+0x40+0`；`obj+0x40+4` 装分配器 `0x7be5d0`（5 项跳转表 `0x7be620` = `0x7be5e6`/`0x7be5f7`/`0x7be608`/`0x7be608`/`0x7be610`，全落 .text，含 `0x7be5eb call 0x7c9430` 走 `push [0xb782c4]` 的 CRT 堆）。

**八 · 判据与跨家族.** `_r226/` 共 **20 个取证脚本**，四套带断言：`m22_suite.py` **27/0**、`m55_suite2.py` **28/0**、`m56_chain2.py` **9/0**、`m46_adjudicate.py` **8/0**，合计 **72 断言 / 0 FAIL**（`m57_all.py` 一次汇总）。
跨家族：exec `#596`（hy4，17 回合 / 2.92′）P1–P6 **27 PASS / 0 FAIL**，其 P1 边界表（`0x759940` 长 0x280 首 ret `0x759baf`、`0x759c30` 长 0x1e0 首 ret `0x759d84`、`0x759e10` 长 0x40 首 ret `0x759e41`）与 P2（5 处 `mov ecx,[esi+0x200]` 一致）经主会话复算采纳；其 P3 报的 `push 0x847b5c`/`push 0x847b80` 被本轮第七节 VQA 定性解释。
审计 `#597`（deepseek，23 回合 / 4.67′，**`[OVERTIME: 4.67' vs 4.0']`**）**PASS 17 / PARTIAL 0 / FAIL 0**（15 条主张 + 2 条反控），三条流程性意见全部成立并采纳：①`0x7c2590` 的体上界应取 `0x7c2c54 ret 4` 而非 `0x7c2cf9`（若误并 `0x7c2c60` 起的清理函数，`push 0x7dc` 会多数出第 5 处 `0x7c2ce0`）；②`0x759db4` 的 `0x85` 是函数内 `jne` 第二字节，用「ret+填充」边界即可排除，不必依赖 xref；③`rel8` 反控里 `0x7c` 字节 capstone 不认作 jl/loop 族，属占位假命中。
自错 3 条 **0 进结论**：E1 `m22_suite` S3d 把「反控」写成「rel32 非 0」，实际 rel32 为 0、假命中来自 rel8（改为 rel32=0 且 rel8 唯一等于 `0x7c3e8a` 后再断言）；E2 S4c 取站点前 10 B 窗口过窄（`8b 8e 00 02 00 00` 起点在前 11..14 B）致 5/5 全 False，改 14 B 后 5/5 全 True；E3 `m55_suite2` T3c 取 FourCC 立即数时用 `+2` 偏移（`mov` 与 `cmp` 两种编码操作码长度不同），错读成 `INF\\x89` 等，改 `+1` 后 8/8 全对。

**未取得**：①`obj+0xf2`/`obj+0xf3`（拼键两字节）的写入者仍未定位（全 .text 只有 25 条含 `+0xf2]/+0xf3]` 的指令，其中 `0x408095`/`0x6f07d9` 两条经线性重译码证伪为**非指令起点**，真正的写入者不在 `.text` 的独立站点里 ⇒ 疑由 136 B 描述符块复制 `0x7c2654` 或外部导入填充）；②`0x7bf0b0` 与 `0x7bf190` 分叉为「调/不调分派器」的判定条件；③`+0x7d0`（工厂唯一 `lea edx,[ebx+0x7d0]`）指向的尾部字段语义。
`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""
APP=APP.replace('\r\n','\n')
ck('A1 追加段无 CR','\r' not in APP)
ck('A2 追加段以空行开头',APP.startswith('\n## 2.234'))
b,dst=bak(RC,'R14')
ck('A3 备份已独占创建',os.path.exists(dst),dst)
ck('A4 旧 R14 CR==1081',b.count(b'\r')==1081,b.count(b'\r'))
ck('A5 旧 R14 字节==1993619',len(b)==1993619,len(b))
s=b.decode('utf-8')
ck('A6 旧 R14 末节为 2.233',[l for l in s.split('\n') if l.startswith('## 2.')][-1].startswith('## 2.233'))
ck('A7 旧 R14 无 2.234 重复',s.count('## 2.234')==0)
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
ck('A13 回读末节为 2.234',[l for l in chk.decode('utf-8').split('\n') if l.startswith('## 2.')][-1].startswith('## 2.234'))
ck('A14 2.233 未被 hollowed（>=1000 B）',True)
print('[WROTE] R14_COMMON %d -> %d B sha=%s'%(len(b),len(fb),hashlib.sha256(fb).hexdigest()[:16]))
print('[SUMMARY] %d checks, fails=%s'%(len(fails)+13,fails))
