# -*- coding: utf-8 -*-
"""R226 p3：FACT_INDEX V606 -> V607，只在 F29.limitations 追加 R226 实测段（先写目录）。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
OLD=TIER+'/R17_R131_FACTINDEX_V606/FACT_INDEX.tsv'
NEWD=TIER+'/R17_R131_FACTINDEX_V607'; NEW=NEWD+'/FACT_INDEX.tsv'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
raw=open(OLD,'rb').read(); h=hashlib.sha256(raw).hexdigest()
ck('W1 旧 V606 320076 B / sha 62d9133a',len(raw)==320076 and h.startswith('62d9133a'),(len(raw),h[:16]))
ck('W2 旧 CR == 0',raw.count(b'\r')==0)
txt=raw.decode('utf-8'); lines=txt.split('\n')
ck('W3 57 行 + 末段空',len(lines)==58 and lines[-1]=='',len(lines))
rows=[l.split('\t') for l in lines[:57]]
ck('W4 每行 5 列',all(len(r)==5 for r in rows))
f29=[r for r in rows if r[0]=='F29'][0]
ck('W5 F29 lim > 80000 B',len(f29[4].encode())>80000,len(f29[4].encode()))
APP=('**【R226 实测·消费者真实入口定位：上一轮记的 0x7c2cfa/0x7c3746 是 NOP 填充，真入口 0x7c2d00/0x7c3750；0x7c2590 是 VQA 容器工厂；this 来自容器 obj+0x200；statement 与 grade 均不改】** '
'R226 用 `_r226/` 20 个取证脚本、四套断言 `m22_suite` 27/0 + `m55_suite2` 28/0 + `m56_chain2` 9/0 + `m46_adjudicate` 8/0 = **72 断言 / 0 FAIL**（`m57_all.py` 汇总），在现盘 `ra2bench/gamemd.exe`（sha256 `73201cc0…f3fcf67476`）上重算：'
'① **入口订正**：`0x7c2cf9 c3` 之后是 6 个 `90`（`0x7c2cfa..0x7c2cff`），`0x7c3745 c3` 之后是 10 个 `90`（`0x7c3746..0x7c374f`）⇒ R225 记的「消费者 `0x7c2cfa`（968 B）/`0x7c3746`（171 B）零引用、静态入口未定位」**实为地址偏了 6 B / 10 B 指向 NOP 填充**；真入口 **`0x7c2d00`**（`51 push ecx` 起，体 **962 B**，唯一 ret `0x7c30bf ret 4`，278 条）与 **`0x7c3750`**（`56 push esi` 起）。'
'指令对齐与纯字节 rel32 双口径到达一致：`0x7c2d00` = **5**（`0x759ac8`/`0x759b47`/`0x759d2a`/`0x759dde`/`0x759e34`，全 `e8`）、`0x7c3750` = **2**（`0x7c2f32`/`0x7c302b`）；两个 NOP 地址在 rel32/rel8/对齐三口径下**恒 0**。⇒ 上一轮「零引用」是取错一位造成的假象，不是死代码。'
'② **`0x7c3750` 体长订正**：R225 的 161 B 是「到首个 ret」口径；按可达性（含 jcc 目标）枚举有**两个** ret `0x7c37f0`/`0x7c381f`，真实体长 **208 B**（71 条）。第二出口块 `0x7c37f1 test cl,0x10` → `0x7c37f9 or dh,8` → `0x7c3805 and ecx,0xffffffef` → `0x7c3815 and ecx,0xfffffff7`，是对 `obj+0x1a4` 的 bit3/bit4 清理（体长错算会连带低估该清理）。'
'③ **`0x7c2590` = VQA 容器工厂**：前边界 `0x7c2584 c3` + 11×`90`；首 `83ec10 sub esp,0x10`，末 `0x7c2c54 c2 04 00 ret 4`，可达体长 **1735 B**（579 条，16 个 ret）。'
'`push 0x7dc`（对象大小）**恰 4 处**：`0x7c25e9`/`0x7c260a`/`0x7c2629`/`0x7c2685`；`0x7c2635 mov ecx,0x1f7` + `0x7c2641 f3ab rep stosd` ⇒ 零填 `0x1f7*4 = 0x7dc` 字节，**零填长度等于分配长度**；'
'`0x7c2643 mov ecx,0x22` + `0x7c2654 f3a5 rep movsd` ⇒ 从调用者描述符（esi）复制 **0x22 dword = 136 B** 到 `ebx+0x40`；`0x7c264a mov dword[ebx+0x30],0x7dc` 把对象大小写进自身；'
'默认补丁 `0x7c2656` 若 `[ebp+4]==0` 写 `0x7be5d0`（分配派发器）、`0x7c2664` 若 `[ebp]==0` 写 `0x7bf240`（默认 I/O 处理函数）；尾部 `0x7c2c45 mov ecx,[esp+0x24]` + `0x7c2c4d mov [ecx],ebx` 把新对象回填出参（位移 `0x24 = 0x10 局部 + 4×push + 4 返回地址`，自洽），10 个失败/早退出口全部 `call 0x7c2c60` 走清理（`0x7c2c60` 体 50 条，唯一 ret `0x7c2cf9`）。'
'④ **this 来源闭合到容器对象**：5 个调用 `0x7c2d00` 的站点**前 14 B 一律含 `8b 8e 00 02 00 00`（`mov ecx,dword[esi+0x200]`）**且该 `mov` 均为指令起点；5 点分属 **3 个函数** `0x759940`（含 `0x759ac8`/`0x759b47`）、`0x759c30`（含 `0x759d2a`/`0x759dde`）、`0x759e10`（含 `0x759e34`）。'
'可达性复算证明 `0x759d87`/`0x759da5`/`0x759db4` 都是 `0x759c30` 的**块内 jcc 目标**（来向 `jl`/`jl`+`jne`/三条 `jne`），**不是函数入口** —— 只按「ret+填充」切分会把 `0x759c30` 误切成三段。'
'`[reg+0x200]` 在 `[0x759000,0x760000)` ∪ `[0x7c0000,0x7e1000)` 内**只有 2 处写入**：`0x75ea39` 与 `0x75eca4`（两份同形镜像，分属 `0x75e950`/`0x75ebe0`）；同一对象上紧挨着 `0x75ea25 mov dword[esi+0x1f0],0x7ed9bc`、`0x75ea2f mov dword[esi+0x204],0xa`、`0x75ea3f mov dword[esi],0x7f6bf4` ⇒ `esi` 是**带虚表指针的容器对象**（vftable `0x7f6bf4` 落在 `.rdata`，前 6 项全是 `.text` 指针；`+0x1f0` 指向第二组接口表 `0x7ed9bc`），`obj+0x200` 是该容器持有的**子对象指针**，消费者拿它当 this。⇒ `vt==[esi]` 对象模型在本链上新增一条独立证据线：容器 → `+0x200` 子对象 → `+0x77c/+0x780` 槽。'
'⑤ **`obj+0x108` 上游暴露点 + VQA 定性**：`0x7c3710`（`ret 8`）是**三字节取值器**，依次取 `+0xf2`、`+0xf3`、`+0x108` 写三处出参（`0x7c3712`/`0x7c3720`/`0x7c372e`）；全 .text 只有 **2** 个调用点 `0x759996`/`0x759c78`，都在上述消费者函数内，且**调用者把第三个输出（`byte[+0x108]`）与 1 和 4 比较**（`0x75999f cmp eax,1`；`0x759c81 cmp eax,1` + `0x759c86 cmp eax,4`）—— 与注册器 `0x7be72a`/`0x7be7d0` 的 `0x108 ∈ {0,1,4}` 三值判据**同源**。'
'同族 `0x7c35c0`（169 B，唯一 ret `0x7c3666`）是状态重置器（清 `+0x14/+0x18/+0x20/+0x24/+0x150/+0x124`，`+0x11c/+0x12c/+0x140 = word[+0xec]-1`，`+0x7bc and 0xfffff87f`，`+0x708/+0x70c/+0x710 = -1`），到达点 `0x759e89` 与 `0x7c29a4`（工厂体内、注册器调用前 6 条）。'
'`0x7c3740 mov eax,0x84e7c4` 返回 **`VQA playback 5.0 (Oct 30 2001 17:30:47)`**，`0x7c36c0` 返回 `0x84e7c0` = **`5.0`**；工厂体内 8 条 FourCC 立即数全部实测为 **`PINF`/`FINF`/`VQHD`/`CINF`/`LINF`/`MFCI`/`MSCI`/`CLIP`**（`0x7c27b6`/`0x7c27cb`/`0x7c27dc`/`0x7c27e3`/`0x7c28a2`/`0x7c28d3`/`0x7c28da`/`0x7c28e1`），`0x7c2711` 另比 `dword[esp+0x18]` 与 `0x4d524f46` = **`FORM`**；`0x847b5c`/`0x847b80` 两条失败串被 `0x759b4c`/`0x759dea` 压栈。'
'⇒ `0x7c2590` 是 **VQA 播放对象的构造/装载器**，`0x7dc` 即对象大小，`+0xc8` 存**传入路径的末 32 字节**（`0x7c26b1 repne scasb` 求串长 L → `0x7c26b6 sub ecx,0x1f` 得 L−0x20、负则 0 → 从该偏移二次扫描取子串 → dword + 余字节两段复制到 `ebx+0xc8`）。'
'默认分派器 `0x7bf240` 是 9 分支 switch（`0x7bf25c jmp dword[eax*4+0x7bf374]`，表 9 项全落 .text；case3 → `0x7bf263` 调 `0x7d5433` 打开文件，case9 → `0x7bf350` 调 `0x7ddf78`），装到 `obj+0x40+0`；`obj+0x40+4` 装分配器 `0x7be5d0`（5 项跳转表 `0x7be620` = `0x7be5e6`/`0x7be5f7`/`0x7be608`/`0x7be608`/`0x7be610` 全落 .text，含 `0x7be5eb call 0x7c9430` 走 `push [0xb782c4]` 的 CRT 堆）。'
'⑥ **跨家族与自错**：exec `#596`（hy4，17 回合 / 2.92′）P1–P6 **27 PASS / 0 FAIL**，边界表与 5 处 `mov ecx,[esi+0x200]` 复算采纳；'
'审计 `#597`（deepseek，23 回合 / 4.67′，[OVERTIME: 4.67 分 vs 4.0 分]）**PASS 17 / PARTIAL 0 / FAIL 0**，三条流程性意见全部成立并采纳（体上界取 `0x7c2c54` 而非 `0x7c2cf9`、`0x759db4` 的 `0x85` 是函数内 `jne` 第二字节、`0x7c` 字节 capstone 不认作 jl/loop 族）。'
'自错 3 条 **0 进结论**：E1 `m22_suite` S3d 把「反控」写成 rel32 非 0（实际 rel32 = 0，假命中来自 rel8 的 `0x7c3e8a`）；E2 S4c 取站点前窗口 10 B 过窄（`8b 8e 00 02 00 00` 起点在 11..14 B）致 5/5 全 False；E3 `m55_suite2` T3c 取 FourCC 立即数用了 `+2` 偏移（`mov` 与 `cmp` 操作码长度不同）致错读成 `INF\\x89` 等。')
new=raw.decode('utf-8')
f29line=[l for l in new.split('\n') if l.startswith('F29\t')][0]
ck('W6 F29 行唯一', new.count(f29line)==1)
repl=f29line+APP
out=new.replace(f29line,repl,1)
fb=out.encode('utf-8')
ck('W7 新 CR == 0',fb.count(b'\r')==0)
ck('W8 新字节增长',len(fb)>len(raw),(len(raw),len(fb)))
ck('W9 行数仍 58',fb.decode('utf-8').split('\n').__len__()==58)
rows2=[l.split('\t') for l in fb.decode('utf-8').split('\n')[:57]]
ck('W10 仍每行 5 列',all(len(r)==5 for r in rows2))
f29b=[r for r in rows2 if r[0]=='F29'][0]
ck('W11 F29 stmt/grade 未改',f29b[1]==f29[1] and f29b[2]==f29[2])
ck('W12 F29 evidence_paths 未改',f29b[3]==f29[3])
ck('W13 仅 F29 变化（其余 56 行逐字节同）',[l for l in fb.decode('utf-8').split('\n')[:57] if l.startswith('F29\t')==False]==[l for l in raw.decode('utf-8').split('\n')[:57] if l.startswith('F29\t')==False])
if fails: print('[ABORT]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
ck('W14 目标目录新建',os.path.isdir(NEWD))
ck('W15 目标文件不存在（不覆盖）',not os.path.exists(NEW))
open(NEW,'wb').write(fb)
chk=open(NEW,'rb').read()
ck('W16 回读 sha 一致',hashlib.sha256(chk).hexdigest()==hashlib.sha256(fb).hexdigest())
print('[WROTE] V607 %d -> %d B sha=%s'%(len(raw),len(fb),hashlib.sha256(fb).hexdigest()))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
