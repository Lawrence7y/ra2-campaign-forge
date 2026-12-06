# -*- coding: utf-8 -*-
"""R279 four-document append: R14 2.347 / ledger 1400 / LEAD_LOCK SE / board top record.
wx-exclusive backups, old sha+CR assertions, single write, readback verify."""
import hashlib,os,time,re
ROOT='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
os.makedirs(BASE,exist_ok=True)
TS=time.strftime('%Y%m%d_%H%M%S')
FILES={'R14':ROOT+'/R14_COMMON.md',
       'LED':'/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',
       'LOCK':'/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK',
       'BRD':ROOT+'/STATUS_BOARD.md'}
EXP_CR={'R14':1081,'LED':337,'LOCK':137,'BRD':0}
def stats(p):
    b=open(p,'rb').read(); return b.count(b'\r'), b.count(b'\n'), len(b), hashlib.sha256(b).hexdigest()
S0={k:stats(p) for k,p in FILES.items()}
for k,(cr,lf,sz,sha) in S0.items():
    assert cr==EXP_CR[k], (k,'CR',cr,EXP_CR[k])
    bak=os.path.join(BASE,'%s.before_R279_%s.bak'%(k,TS))
    with open(bak,'xb') as f: f.write(open(FILES[k],'rb').read())
    print('BACKUP',k,sz,sha[:16],'->',os.path.basename(bak))

R14 = """
## 2.347 · R279（harness 轮次 278 接续）AbstractTypeClass 27 槽逐槽语义定名 + 槽 25/26 = LoadFromINI/SaveToINI 方向律（13/13 用 CFG 体实测）+ 槽 11/12 = GetTypeID/GetObjectSize（12 叶子类立即数实测）+ 槽 18 默认 (0,0,0) 的 BSS 三寄存器机制 + 0x4109c0 摘除型析构变体 + 0x530460 MIX 装载器 24 个 ctor 站点与 12 个落点全局 + 段级硬提前返回 5 处

**A · 开局问题与判据.** R278 只给出 ATC 视图 0 的槽数 27 与物理上界，未给业务命名；未取得项①就是"27/24 槽各槽的业务命名"。本轮问题：27 个槽能否各自被**函数体语义**钉死，而不是靠继承来的 kb 旧表？判别观察三条：① ret N 的 N/4 必须等于实参个数，且与真实调用点的 push 计数分布主峰一致；② 同一槽在不同类里的覆写实现必须共享同一语义（否则"继承"读法错）；③ 若某槽的返回值在叶子类全是常量，且常量随类单调且唯一，则该槽是类别判别器而非业务动作。三条都可机械核验。

**B · 两表槽位与 ret 形式（实测）.**
- ATC 0x7e2000 n=27：slot0 0x410260 (ret 0xc) / 1 0x410300 (ret 4) / 2 0x410310 (ret 4) / 3 0x4c9150 (ret) / 4 0x410450 (ret 4) / 5 0x4c9150 / 6 0x4c9150 / 7 0x4103e0 (ret 8) / 8 0x410c30 (ret 4) / 9 0x410470 (ret) / 10 0x410480 (ret 8) / 11 0x4c9150 / 12 0x4c9150 / 13 0x410be0 (ret 4) / 14 0x410490 (ret) / 15 0x4104a0 (ret) / 16 0x4104b0 (ret) / 17 0x410440 (ret) / 18 0x4104c0 (ret 4) / 19 0x4104f0 (ret 8) / 20 0x410520 (ret) / 21 0x410530 (ret) / 22 0x410540 (ret 4) / 23 0x410570 (ret) / 24 0x410c20 (ret 4) / 25 0x410a60 (ret 4) / 26 0x410b90 (ret 4)。
- AC 0x7e1f50 n=24 与之逐槽相同，唯一两处差异是 **slot8**（ATC 0x410c30 / AC 0x4105a0）与 **slot13**（ATC 0x410be0 / AC 0x410410）。此前按"前 23 槽全同"的写法不成立，本轮订正为"0..22 里恰有 2 处不同"。
- 0x4c9150（33 c0 c3 = xor eax,eax; ret）在**两表都是槽 3/5/6/11/12** 共 5 处复用；基类只是抽象桩，5 个语义位点全由派生类覆写。

**C · 槽 25/26 = LoadFromINI / SaveToINI（13 类方向律 13/13）.**
用 CFG 体（fall-through + 体内分支可达，遇 ret 停，不走 call）而非"首个 ret 截断"计数：slot25 体内 call 0x528a10（ReadString）= 2/1/2/6/1/2/1/1/5/1/3/3/7（ATC/AITrigger/Campaign/House/Script/Side/Tag/TaskForce/Team/Tiberium/Trigger/Warhead/Weapon），call 0x528660（WriteString）恒 0；slot26 体内 call 0x528660 = 2/1/2/2/1/2/1/1/5/2/3/2/2，call 0x528a10 恒 0。**方向律 13/13 无例外；但"每次恰 2 读 0 写"只在 AbstractTypeClass / SideClass（同一函数）与 Campaign/Tiberium/Warhead/Weapon 的 2 写上成立，读次数在 1..7 之间浮动 ⇒ 台账只可写方向，不可写计数。**
配套：slot25 首调 0x526b00（xor eax,eax; mov [ecx+4],eax; mov [ecx+8],eax; ret）= INI 读对象复位；slot26 首调 0x5257c0 = INI 写对象复位。ATC slot25 的键串实测 0x817854 "Name" → [this+0x64]（push 0x31 = 49 字节缓冲）、0x81784c "UIName" → [this+0x3d]（push 0x20 = 32 字节，且由 byte[this+0x3d] 非零门控）；slot26 反向写同一对键。0x4a1db0 = 流写字符串（strlen 后调 0x4a1de0）、0x4a1d50 = 流写 4 字节、0x4a1ca0 = 流写 bit 并每 4 bit 打包成字节、0x7c91d0 = memcpy 类（第 3 参为长度）。

**D · 槽 11 = GetTypeID、槽 12 = GetObjectSize（12 叶子类立即数实测）.**
槽 11 返回值：Attack/Campaign 0x0a、HouseType 0x0e、Script 0x1b、Side 0x1c、TaskForce 0x21、TeamType 0x23、TriggerType 0x27、Tag 0x2d、Tiberium 0x2e、Weapon 0x31、Warhead 0x32、AITrigger 0x3b；槽 12 返回值：Tag 0xa4、Side 0xb4、TriggerType 0xb4、TaskForce 0xd4、TeamType 0xf8、AITrigger 0x110、Tiberium 0x128、Weapon 0x160、HouseType 0x1b0、Warhead 0x1d0、Script 0x234、Campaign 0x3a0。AbstractTypeClass 自身两槽仍是 0x4c9150 桩。**口significant 订正：SideClass 与 TriggerTypeClass 的尺寸同为 0xb4，"各返回互不相同的立即数"不成立**；类别 id 侧 12 个值互不相同成立。函数体形如 0x75e500 = b8 32 00 00 00 c3（mov eax,0x32; ret）与 0x75e4f0 = b8 d0 01 00 00 c3。

**E · 槽 18 默认 (0,0,0) 的机制与反控.** 0x4104c0 只做三件事：把 [0x887680]/[0x887684]/[0x887688] 三个 dword 依次写进 arg 的 [0..0xb]，ret 4。全镜像对这三个全局只有 6 条引用：3 条写（0x410112/0x410117/0x41011c，都在函数 0x410110 内，前一条 0x410110 是 xor eax,eax）与 3 条读（0x4104c4/0x4104ce/0x4104d7，都在 0x4104c0 内）。**机制有两层且必须分开写**：① 三个全局落在 .data 的 raw 之外（raw 到 VA 0x87e000 结束，rd(0x887680,4) 返回 None）⇒ 加载即零；② 清零函数 0x410110 在全 .text 的 call/jmp 引用数实测 **0**（只在 .data 指针表 0x812380 出现）⇒ 运行期没人执行它，零值来自 BSS 而非这段代码。此前若把"(0,0,0) 因为清零函数执行过"当理由，是错的。
槽 18 的覆写普查（view0 槽数 >= 19 的 125 张表）：默认 0x4104c0 占 56 张；另有 14 种覆写 0x5f65a0 x19（Actor/Foot/Infantry/Aircraft/Bullet/BuildingLight/IsometricTile 族）、0x4e1960 x17（DisplayClass 控件族）、0x4c9150 x9、0x5d6450 x8（Multiplayer 模式族）、0x7ba8c0 x3（BSurface/XSurface/DSurface）、0x557fd0 x3（List 族）、0x7aa6a0 x2、0x7b1740 x2、0x5bda80 / 0x422be0 / 0x447ac0 / 0x486840 / 0x540d80 / 0x7b4140 各 1。合计 56+19+17+9+8+3+3+2+2+1*6 = 125，闭合。

**F · 0x410170 基类构造与 +0x20 dirty 位.** 0x410170 先把 [this+8]=0x7e1fbc、[this+0xc]=0x7e1fb4（INoticeSink / INoticeSource 自有表），再在 0x4101a5 / 0x4101ac 覆盖为 0x7e1f2c / 0x7e1f24（AbstractClass 视图 8/12）——两次写之间无 call/jmp，死存储判据沿用 R278。同函数 0x410175..0x410198 区段还写 [this+0x18]=0、[this+0x1c]=0、**byte [this+0x20]=0**、[this+0x10]=0xffffffff、[this] = 0x7e1f50、[this+4] = 0x7e1f34，最后 0x41018b..0x4101b3 把 byte [this+0x14] 的 bit0..2 清零后回写。**槽 4 = 0x410450 读的正是这个 +0x20 字节**（mov dl,[ecx+0x20]; test dl,dl; sete al; ret 4）⇒ 槽 4 返回 `!dirty`，与 kb/22 的 IsDirty 定名一致，且现在有了"谁写这个位"的答案：基类构造清零，0x41036e 是唯一的另一条同区写（[edi+0x20]=0）。
0x4101c0 是 6 写短构造（0x7e1fbc / 0x7e1fb4 / 0x7e1f50 / 0x7e1f34 / 0x7e1f2c / 0x7e1f24，ret 4）；0x4101f0 是 4 写短构造（0x7e1f50 / 0x7e1f34 / 0x7e1f2c / 0x7e1f24，裸 ret）。

**G · 注册容器 0xa8e968 与两个析构形态.** 构造侧 0x410800 尾部 0x4108f5..0x410945：读 cap [0xa8e970]、比 count [0xa8e978]、若满且 [0xa8e975]==0 则经 vtable+8 扩容，然后 0x410930 mov ecx,[0xa8e978] / 0x410938 inc ecx / 0x410939 mov [0xa8e978],ecx / 0x41093f mov ecx,[0xa8e96c] / **0x410945 mov [ecx+eax*4],ebp** 追加 this。**析构侧有两个同构函数，此前只记了一个**：
- 0x410c30（ret 4）：写四 vptr（0x7e2000/0x7e1fe4/0x7e1fdc/0x7e1fd4）→ 0x410c58 取容器 vtable → call [edx+0x10] 求 this 下标 → 若 != -1 则在 0x410c80..0x410c96 用前移压实并 **dec [0xa8e978]** → 0x410c9a call 0x4101f0 回基类四写 → 0x410c9f test byte [esp+0xc],1 → 0x410ca7 call 0x7c8b3d 释放 → ret 4。
- **0x4109c0（裸 ret，无参数）**：同样写四 vptr、同样摘除压实，但**没有** test/释放，结尾 0x410a2a call 0x4101f0 后直接 ret。⇒ 前者是"标量删除析构"，后者是"仅摘除析构"，两者都调用基类四写构造 0x4101f0 覆盖 vptr（内联基类析构）。容器初始化侧在 0x4e7b67..0x4e7b91（0xa8e96c 数组、0xa8e970 cap=0xa、0xa8e978 count、0xa8e974=1、0xa8e975=0）与 atexit 0x4e7ba0（0xa8e968 从 0x7ea524 改 0x7ea544，并清 0xa8e96c/0xa8e970/0xa8e975）。全文对 0xa8e968..0xa8e97f 的引用共 118 条。

**H · 位移普查与 R278 的对账.** 按 `call/jmp dword ptr [reg(+disp)]`、disp ∈ {0x00..0x68 步长 4} 重算：合计 **11359**，其中 call 11332、jmp 27；逐槽 27 项与 R278 表**逐项相等（delta 全 0）**。⇒ R278 的 11359 是 call+jmp 口径，本轮给出其 call/jmp 拆分，两轮互证而非互相重复。仍须记住 capstone 对 <=9 位移输出十进制（[eax + 8]）的口径陷阱。

**I · 0x530460 MIX 批量装载器：24 个构造站点与 12 个落点全局.** 函数边界 [0x530460, 0x5312a0)，首条 81 ec 98 01 00 00 = sub esp,0x198，CFG 可达指令 1076 条（insn.tsv 区间统计），体内 ret 7 条：0x5304fe / 0x53067f / 0x530708 / 0x530791 / 0x530b75 / 0x530c08 / 0x531292，0x531293..0x53129f 为 90 填充，后继函数 0x5312a0（sub esp,0xa8）。
- call 0x5b3c20（MixFileClass 构造）站点 24 个：0x5304ca / 0x530529 / 0x530569 / 0x5305a9 / 0x5305e5 / 0x53064b / 0x5306d4 / 0x53075d / 0x53081c / 0x530871 / 0x53095b / 0x5309b0 / 0x530aa2 / 0x530b3a / 0x530bd4 / 0x530c6b / 0x530cd5 / 0x530f76 / 0x530fcb / 0x5310a1 / 0x5310f6 / 0x531257（另两处在 0x530460 体外）。
- 落点全局（ctor 返回后 8 条内实测）：CONQMD.MIX → **0x884e38**（0x5304cf 写 eax，0x5304d6 兜底写 ebp=0；0x5304ee cmp [0x884e38],ebp 失败则 0x5304fe 提前返回）；GENERMD.MIX → **0x884e18**（0x530535）；GENERIC.MIX → **0x884e14**（0x530575）；ISOGENMD.MIX → **0x884e28**（0x5305ae）；ISOGEN.MIX → **0x884e24**（0x5305ea）；CONQUER.MIX → **0x884e3c**（0x530650，失败 0x53067f 返回）；CAMEOMD.MIX → **0x884e40**（0x5306d9，失败 0x530708 返回）；CAMEO.MIX → **0x884e44**（0x530762，失败 0x530791 返回）；MAPSMD%02d.MIX 与 MAPS%02d.MIX → 同 **0x884e60 / 0x884e64**（0x530aa7 / 0x530b3f）；MULTIMD.MIX → **0x884dd8**（0x530bd9，失败 0x530c08 返回）；MOVMD03/MOVMD%02d/MOVIES%02d → **0x884e2c**（0x530f7b / 0x53125c）。
- 段级前置门：11 处 call 0x4739f0（0x530473 / 0x530600 / 0x530689 / 0x530712 / 0x530a50 / 0x530ae8 / 0x530b7f / 0x530c12 / 0x530c80 / 0x53119a / 0x531205）每次取回配置对象、经 [edx+0x14] 虚调用把布尔放进 bl，随后 `test bl,bl / je` 决定整段跳过。⇒ "哪段 MIX 装不装"由配置开关决定，"装失败"由 0x884e3x 哨兵决定，两者是不同层，写台账时不可合并。
- 硬提前返回只有 5 处（CONQMD / CONQUER / CAMEOMD / CAMEO / MULTIMD），其余段落失败只是把落点全局写 0 后顺序继续。

**J · 复算与控制.** _r279_lead/m17_final.py **41 项 PASS / 0 FAIL**（exit 0）；_r279_lead/m18_cfgbody.py 13 类方向律全过；_r279_lead/m02_recon_calljmp.py 27 槽逐项 delta 0；_r279_lead/m12_mixseg.py 与 m13_mixseg2.py 给 24 站点与 12 全局。正控：两表 slot0/1/2（0x410260/0x410300/0x410310）、AC slot8=0x4105a0、0x4c9150 字节 33c0c390、12 个类型 id、12 个尺寸、0x887680 三读三写恰 6 条、0x410170 的 INotice 两写早于视图两写、0x410945 追加、0x410c80 压实、0x530460 首条 81ec98010000、24 个 ctor 站点、11 处 0x4739f0。反控：0x410110 的 call/jmp 引用 0（清零函数没人调用）、rd(0x887680,4)=None（BSS）、AC slot23 = 0x410570 且 ACA 无 slot24、SideClass 与 TriggerTypeClass 尺寸同为 0xb4（"互不相同"被否）、ATC 槽 25 读次数 != House 读次数（"恒 2"被否）。

**K · 自抓缺陷 4 条.** ① 首版按"遇到第一个 ret 就停"取函数体，House s25 只数到 4 次 ReadString（真值 6）、Weapon s25 只数到 1（真值 7），因为这两个函数体内有提前 return 分支；改用 CFG 可达体后全部订正。② 自写 decode_window 时把 (lo,hi) 当成了 (lo,size)，导致 9 个类的函数体被解成 0 条，输出里出现成片 n=0 而脚本仍 exit 0 —— 这是"静默空结果"，必须靠 n=0 断言拦住。③ m17 首版两处断言用了列表下标（b170[3]/b170[11]）假设指令顺序，实际 0x410170 的 INotice 两写在 index 3/4 但视图两写在 11/12 之外，导致 2 条假 FAIL；改为"按值筛选后比序列"通过。④ 跨家族审计（#1026）对"槽 25 恒 2 读 0 写"判 REFUTED，**主会话复核后采纳**：方向律 13/13 成立，计数律只在 6/13 成立；审计同时指出 0x410110 的零值来自 BSS 而非清零函数执行，亦采纳。

**L · 未取得.** ① 27 槽中仍有 8 槽无语义：slot 7（0x4103e0，转调 arg 对象 vtable+0x30 后 +4）、slot 13 的 ATC 版（0x410be0，拷 +0x24/+0x64/+0x3d 三串）、slot 19/22 的三元组取用者、slot 24（0x410c20，裸 ret 4）、slot 3/5/6/11/12 桩在运行期由谁覆写；② 0x884e18 / 0x884e14 / 0x884e28 / 0x884e24 / 0x884e60 / 0x884e64 / 0x884dd8 / 0x884e2c 这 8 个落点全局各自的读者（本轮只给写者）；③ 0x530460 内 THEMEMD/THEME/MOVIES 段的 ctor 返回值无落点全局，是否走别的容器；④ 0x4109c0（仅摘除析构）的调用点与它相对 0x410c30 的使用场景；⑤ 槽 25/26 的键串全集（本轮只给 ATC 的 Name/UIName 一对）。
"""
LED = """
## §1400 · R279 AbstractTypeClass 27 槽定名主干（槽 11/12/18/25/26）+ 两表前缀差异订正为槽 8 与 13 + 注册容器 0xa8e968 两个析构形态 + 0x530460 MIX 装载器 24 ctor 站点 / 12 落点全局 / 5 处硬提前返回

- 表与 ret：ATC 0x7e2000 n=27（槽 0..26 依次 0x410260 r0xc / 0x410300 r4 / 0x410310 r4 / 0x4c9150 r / 0x410450 r4 / 0x4c9150 / 0x4c9150 / 0x4103e0 r8 / 0x410c30 r4 / 0x410470 r / 0x410480 r8 / 0x4c9150 / 0x4c9150 / 0x410be0 r4 / 0x410490 r / 0x4104a0 r / 0x4104b0 r / 0x410440 r / 0x4104c0 r4 / 0x4104f0 r8 / 0x410520 r / 0x410530 r / 0x410540 r4 / 0x410570 r / 0x410c20 r4 / 0x410a60 r4 / 0x410b90 r4）；AC 0x7e1f50 n=24 逐步相同。**前缀差异订正**：0..22 中恰有两处不同，slot8（0x410c30 vs 0x4105a0）与 slot13（0x410be0 vs 0x410410），旧写法"前 23 槽全同"不成立。0x4c9150（33c0c390）在两表都占槽 3/5/6/11/12。
- 槽 25/26 = LoadFromINI / SaveToINI：CFG 体实测 13 类，slot25 的 call 0x528a10 次数 = 2,1,2,6,1,2,1,1,5,1,3,3,7 且 call 0x528660 恒 0；slot26 反之（0x528660 = 2,1,2,2,1,2,1,1,5,2,3,2,2，0x528a10 恒 0）。**只可写方向律 13/13，不可写"恒 2 读 0 写"**（跨家族审计 #1026 判该计数律 REFUTED，主会话复核采纳）。配套 slot25 首调 0x526b00（复位 +4/+8）、slot26 首调 0x5257c0；ATC 键串 0x817854 "Name"→[+0x64]（49 字节）与 0x81784c "UIName"→[+0x3d]（32 字节，byte[+0x3d] 门控）。
- 槽 11/12 = GetTypeID / GetObjectSize：12 叶子类类型 id 0x0a/0x0e/0x1b/0x1c/0x21/0x23/0x27/0x2d/0x2e/0x31/0x32/0x3b 全互异；尺寸 0xa4/0xb4/0xb4/0xd4/0xf8/0x110/0x128/0x160/0x1b0/0x1d0/0x234/0x3a0，**Side 与 TriggerType 同为 0xb4 ⇒ 尺寸不互异**。基类两槽仍是 0x4c9150 桩。函数形 0x75e500 = b8 32 00 00 00 c3。
- 槽 18 默认 (0,0,0)：0x4104c0 把 [0x887680]/[0x887684]/[0x887688] 三 dword 写到 arg[0..0xb]，ret 4。三全局全镜像仅 6 条引用（3 写在 0x410110 内 0x410112/17/1c，3 读在 0x4104c0 内）。**机制订正**：零值来自 BSS（.data raw 止于 VA 0x87e000，rd 返回 None），清零函数 0x410110 的 call/jmp 引用数为 0（只在 .data 指针表 0x812380 出现）⇒ 不是"清零函数执行过"。view0 槽数 >= 19 的 125 张表中，0x4104c0 占 56，其余 14 种覆写 19/17/9/8/3/3/2/2/1x6，合计 125 闭合。
- 0x410170 基类构造：先写 INotice 两表（[+8]=0x7e1fbc、[+0xc]=0x7e1fb4）后覆盖为视图表 0x7e1f2c/0x7e1f24（死存储判据沿用 R278）；同函数写 byte[+0x20]=0，而槽 4 = 0x410450 读 [ecx+0x20] 后 sete ⇒ 槽 4 返 !dirty，这条链现在闭合。0x4101c0 为 6 写短构造、0x4101f0 为 4 写短构造。
- 注册容器 0xa8e968：ctor 0x410945 mov [ecx+eax*4],ebp 追加、0x410939 递增 [0xa8e978]；**两个析构形态**：0x410c30（ret 4，压实 + call 0x4101f0 + test byte[esp+0xc],1 后 0x7c8b3d 释放）与 0x4109c0（裸 ret，同样压实与 call 0x4101f0，但无释放）。容器初始化 0x4e7b67..0x4e7b91，atexit 0x4e7ba0 把 0xa8e968 由 0x7ea524 改 0x7ea544。全 0xa8e968..0xa8e97f 引用 118 条。
- 位移对账：27 槽合计 11359 = call 11332 + jmp 27，逐槽与 R278 表 delta 全 0（R278 该数是 call+jmp 口径）。
- 0x530460 MIX 批量装载器：[0x530460,0x5312a0)，1076 条可达指令，ret 7 条（0x5304fe/0x53067f/0x530708/0x530791/0x530b75/0x530c08/0x531292），后继 0x5312a0。ctor 0x5b3c20 站点 24 个；落点全局 CONQMD→0x884e38 / GENERMD→0x884e18 / GENERIC→0x884e14 / ISOGENMD→0x884e28 / ISOGEN→0x884e24 / CONQUER→0x884e3c / CAMEOMD→0x884e40 / CAMEO→0x884e44 / MAPSMD 与 MAPS→0x884e60 与 0x884e64 / MULTIMD→0x884dd8 / MOVMD 与 MOVIES→0x884e2c。前置开关 11 处 call 0x4739f0 后 [edx+0x14] 取布尔入 bl；硬提前返回仅 5 段（CONQMD/CONQUER/CAMEOMD/CAMEO/MULTIMD），其余失败只把落点写 0 后顺序继续。
- 复算：_r279_lead/m17_final.py 41 PASS / 0 FAIL；m18_cfgbody.py 13 类方向律全过；m02_recon_calljmp.py 逐槽 delta 0。
- 自抓缺陷：① 首个 ret 截断取体致 House/Weapon 的 ReadString 次数少计（4→6、1→7），改 CFG 可达体订正；② decode_window 把 (lo,hi) 当 (lo,size) 使 9 个类体解成 0 条且脚本仍 exit 0（静默空结果，靠 n=0 断言拦）；③ m17 两处断言用列表下标假设指令顺序致 2 条假 FAIL；④ 审计对"恒 2 读 0 写"判 REFUTED 采纳。
- 未取得：8 个槽仍无语义（7/13-ATC/19/22 消费者/24 及 5 个桩的覆写者）；8 个落点全局的读者；THEMEMD/THEME/MOVIES 段 ctor 返回值的去向；0x4109c0 的调用点；槽 25/26 键串全集。
"""
LOCK = """
## SE · R17 第 279 轮（2026-12-02）· AbstractTypeClass 27 槽定名主干（11/12/18/25/26 五槽闭合）+ 前缀差异订正为槽 8 与 13 + 0x410170 的 +0x20 dirty 位链 + 注册容器两析构形态 + 0x530460 MIX 装载器 24 ctor 站点与 12 落点全局

**A · 开局问题与判据.** R278 只给 ATC 视图 0 的槽数 27 与物理上界，未取得项①即"27/24 槽各槽业务命名"。本轮问题：27 槽可否各自由函数体语义钉死，而非沿用 kb 旧表？判据三条：① ret N 的 N/4 = 实参个数且与调用点 push 分布主峰一致；② 同槽在各类的覆写实现语义一致；③ 叶子类返回常量且随类唯一时该槽是类别判别器。三条均可机械核验。

**B · 两表与 ret 形式.** ATC 0x7e2000 n=27，AC 0x7e1f50 n=24，逐槽 ret 形式已实测（见 §1400 与 R14 2.347 B 节）。**订正 R278 遗留读法**：0..22 中并非全同，差异恰两处 slot8（ATC 0x410c30 / AC 0x4105a0）与 slot13（ATC 0x410be0 / AC 0x410410）。0x4c9150（33c0c390）在两表都占槽 3/5/6/11/12，是五处抽象桩。

**C · 槽 25/26 方向律（CFG 体，13/13）.** slot25 体内 call 0x528a10（ReadString）次数 2,1,2,6,1,2,1,1,5,1,3,3,7，call 0x528660（WriteString）恒 0；slot26 反向。**只可写方向，不可写计数**——"恒 2 读 0 写"被跨家族审计 #1026 判 REFUTED，主会话复核采纳（该计数仅在 ATC/Side 与 4 个 2 写类上成立）。配套：slot25 首调 0x526b00 复位 INI 读对象 +4/+8；slot26 首调 0x5257c0 复位写对象（内含 0x7c8b3d 释放 +0x28 缓冲）。ATC 键串 0x817854 "Name" → [this+0x64]（push 0x31 = 49 字节）、0x81784c "UIName" → [this+0x3d]（push 0x20 = 32 字节，byte[this+0x3d] 门控）。流写原语 0x4a1db0（串）/0x4a1d50（4 字节）/0x4a1ca0（bit 打包）/0x7c91d0（memcpy 类）。

**D · 槽 11/12 = GetTypeID / GetObjectSize.** 12 叶子类类型 id：0x0a Campaign / 0x0e HouseType / 0x1b Script / 0x1c Side / 0x21 TaskForce / 0x23 TeamType / 0x27 TriggerType / 0x2d Tag / 0x2e Tiberium / 0x31 Weapon / 0x32 Warhead / 0x3b AITrigger，全互异。尺寸：0xa4 Tag / 0xb4 Side / 0xb4 TriggerType / 0xd4 TaskForce / 0xf8 TeamType / 0x110 AITrigger / 0x128 Tiberium / 0x160 Weapon / 0x1b0 HouseType / 0x1d0 Warhead / 0x234 Script / 0x3a0 Campaign，**Side 与 TriggerType 同为 0xb4 ⇒ 不互异**。基类两槽仍 0x4c9150。函数形 0x75e500 = b8 32 00 00 00 c3、0x75e4f0 = b8 d0 01 00 00 c3。

**E · 槽 18 默认 (0,0,0) 的两层机制.** 0x4104c0：把 [0x887680]/[0x887684]/[0x887688] 三 dword 写入 arg 的 0/4/8，ret 4。三全局全镜像 6 条引用：写 0x410112/0x410117/0x41011c（函数 0x410110，前一条 0x410110 为 xor eax,eax），读 0x4104c4/0x4104ce/0x4104d7（全在 0x4104c0 内）。**订正**：零值来自 BSS（.data raw 止于 VA 0x87e000，rd 返回 None），而非清零函数被执行 —— 0x410110 的 call/jmp 引用数实测 0（只出现在 .data 指针表 0x812380）。125 张 view0（槽数 >= 19）表中 0x4104c0 占 56，其余 14 种覆写按 19/17/9/8/3/3/2/2/1x6 分布，合计 125 闭合。

**F · 0x410170 与 +0x20 dirty 链.** 0x410170 先写 INotice 两表（[+8]=0x7e1fbc、[+0xc]=0x7e1fb4）后被 0x4101a5/0x4101ac 覆盖为视图表 0x7e1f2c/0x7e1f24（区间无 call/jmp，死存储）。同函数 0x410175..0x4101b3 写 [+0x18]=0、[+0x1c]=0、**byte[+0x20]=0**、[+0x10]=0xffffffff、[+0]=0x7e1f50、[+4]=0x7e1f34，并把 byte[+0x14] 的 bit0..2 清后回写。槽 4 = 0x410450（mov dl,[ecx+0x20]; test dl,dl; sete al; ret 4）读的正是该字节 ⇒ **槽 4 返 !dirty，且写者已定位**（基类构造清 0，另一条同区写 0x41036e [edi+0x20]=0）。0x4101c0 = 6 写短构造（含 INotice 两表），0x4101f0 = 4 写短构造（视图四表，裸 ret）。

**G · 注册容器 0xa8e968 与两个析构形态.** ctor 0x410800：0x4108f5..0x410929 做容量检查（cap [0xa8e970]、count [0xa8e978]、[0xa8e975] 允许扩容标志、vtable+8 扩容），0x410930..0x410945 递增计数并 0x410945 mov [ecx+eax*4],ebp 追加。**析构有两个同构函数**：0x410c30（ret 4）写四 vptr → call [edx+0x10] 求下标 → 0x410c80..0x410c96 前移压实并 dec 计数 → 0x410c9a call 0x4101f0 → 0x410c9f test byte[esp+0xc],1 → 0x410ca7 call 0x7c8b3d 释放；**0x4109c0（裸 ret）**同样写四 vptr、同样压实、同样 0x410a2a call 0x4101f0，但没有释放调用 ⇒ 前者是标量删除析构，后者是仅摘除析构。容器初始化 0x4e7b67..0x4e7b91（数组 0xa8e96c、cap 0xa、count、[0xa8e974]=1、[0xa8e975]=0），atexit 0x4e7ba0 把 0xa8e968 由 0x7ea524 改 0x7ea544 并清 0xa8e96c/0xa8e970/0xa8e975。全 0xa8e968..0xa8e97f 引用 118 条。

**H · 位移对账.** 27 槽合计 11359 = call 11332 + jmp 27；逐槽与 R278 表 delta 全 0 ⇒ R278 该数为 call+jmp 口径，本轮给拆分，属互证不属重复。capstone 对 <=9 位移打十进制的陷阱继续写死。

**I · 0x530460 MIX 批量装载器.** 边界 [0x530460,0x5312a0)，首条 81 ec 98 01 00 00（sub esp,0x198），CFG 可达 1076 条，ret 7 处（0x5304fe/0x53067f/0x530708/0x530791/0x530b75/0x530c08/0x531292），0x531293..0x53129f 为 90 填充，后继 0x5312a0。call 0x5b3c20 站点 24 个（0x5304ca/529/569/5a9/5e5/64b/6d4/75d/81c/871/95b/9b0/aa2/b3a/bd4/c6b/cd5/f76/fcb/10a1/10f6/1257 等）。落点全局：CONQMD→0x884e38、GENERMD→0x884e18、GENERIC→0x884e14、ISOGENMD→0x884e28、ISOGEN→0x884e24、CONQUER→0x884e3c、CAMEOMD→0x884e40、CAMEO→0x884e44、MAPSMD/MAPS→0x884e60/0x884e64、MULTIMD→0x884dd8、MOVMD/MOVIES→0x884e2c；每处先写 eax 再写 ebp(=0) 兜底。前置开关：11 处 call 0x4739f0（0x530473/600/689/712/a50/ae8/b7f/c12/c80/119a/1205）取配置对象后经 [edx+0x14] 虚调用把布尔放进 bl，`test bl,bl / je` 决定整段跳过。**层次分离**：装不装由配置开关决定，装失败由 0x884e3x 哨兵决定。硬提前返回仅 5 段（CONQMD 0x5304fe、CONQUER 0x53067f、CAMEOMD 0x530708、CAMEO 0x530791、MULTIMD 0x530c08），其余段落失败只把落点写 0 后顺序继续。

**J · 复算与控制.** _r279_lead/m17_final.py 41 项 PASS / 0 FAIL（exit 0）；m18_cfgbody.py 13 类方向律零违例；m02_recon_calljmp.py 逐槽 delta 0；m12/m13 给 24 站点与 12 落点。正控：两表 slot0/1/2、AC slot8=0x4105a0、0x4c9150 字节、12 个类型 id、12 个尺寸、0x88768x 恰 6 条引用、INotice 两写早于视图两写、0x410945 追加、0x410c80 压实、0x530460 首条、24 个 ctor 站点、11 处 0x4739f0。反控：0x410110 call/jmp 引用 0、rd(0x887680,4)=None、AC slot23=0x410570 且 AC 无 slot24、Side 与 TriggerType 尺寸同为 0xb4（"互异"被否）、House 与 ATC 的 slot25 读次数不同（"恒 2"被否）。

**K · 自抓缺陷 4 条.** ① 首版"遇首个 ret 即停"取体，House s25 只数到 4（真值 6）、Weapon s25 只数到 1（真值 7），因体内有提前 return 分支；改 CFG 可达体订正。② 自写 decode_window 把 (lo,hi) 当 (lo,size)，9 个类体解成 0 条而脚本仍 exit 0（静默空结果），已加 n=0 断言。③ m17 两处断言用列表下标假设指令顺序，造成 2 条假 FAIL，改为按值筛选后比序列。④ 跨家族审计 #1026 对"槽 25 恒 2 读 0 写"判 REFUTED，并指出 0x410110 的零值来自 BSS 而非清零函数执行，两条均复核采纳。

**L · 未取得.** ① 8 个槽仍无语义：slot7（0x4103e0 转调 arg 对象 vtable+0x30 后 +4）、slot13 的 ATC 版（0x410be0 拷三串）、slot19/22 三元组取用者、slot24（0x410c20 裸 ret 4）、以及槽 3/5/6/11/12 桩的运行期覆写者；② 0x884e18/0x884e14/0x884e28/0x884e24/0x884e60/0x884e64/0x884dd8/0x884e2c 八个落点全局的读者；③ THEMEMD/THEME/MOVIES 段 ctor 返回值无落点全局，去向未定；④ 0x4109c0（仅摘除析构）的调用点与其相对 0x410c30 的使用场景；⑤ 槽 25/26 键串全集（本轮只给 ATC 的 Name/UIName）。
"""
BRD = """## R279（2026-12-02）· AbstractTypeClass 27 槽定名主干：槽 11 = GetTypeID（12 类立即数互异）/ 槽 12 = GetObjectSize（Side 与 TriggerType 同为 0xb4）/ 槽 25 = LoadFromINI、槽 26 = SaveToINI（方向律 13/13，计数律被审计否证）/ 槽 18 默认 (0,0,0) 证明为 BSS 而非清零函数 / 0x410170 的 +0x20 dirty 链闭合 / 注册容器 0xa8e968 两个析构形态 / 0x530460 MIX 装载器 24 ctor 站点 + 12 落点全局 + 5 处硬提前返回
- 基线状态：R14_COMMON 2.347 (CR=1081) | 台账 §1400 (CR=337) | LEAD_LOCK SE (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：R278 只给出 ATC 视图 0 的槽数 27 与物理上界，27 个槽的业务命名仍是未取得项①。本轮问题：27 槽能否各自由函数体语义钉死，而不是沿用 kb 旧表？判据三条：ret N 的 N/4 必须等于实参个数且与调用点 push 分布主峰一致；同槽在不同类的覆写实现语义必须一致；若某槽返回值在叶子类全是随类唯一的常量，则该槽是类别判别器而非业务动作
- 主结果 1（两表与 ret）：ATC 0x7e2000 n=27 与 AC 0x7e1f50 n=24 的逐槽函数与 ret 形式全表实测；0..22 中差异恰两处 slot8（ATC 0x410c30 / AC 0x4105a0）与 slot13（ATC 0x410be0 / AC 0x410410）⇒ 旧写法"前 23 槽全同"订正。0x4c9150（33c0c390 = xor eax,eax; ret）在两表都占槽 3/5/6/11/12 共 5 处
- 主结果 2（槽 25/26 = LoadFromINI / SaveToINI）：CFG 可达体（fall-through + 体内分支，不走 call）实测 13 类，slot25 的 call 0x528a10 次数 2,1,2,6,1,2,1,1,5,1,3,3,7 而 call 0x528660 恒 0；slot26 反向。故只可写方向律（13/13），不可写"恒 2 读 0 写"——跨家族审计 #1026 判该计数律 REFUTED，主会话复核采纳。ATC 键串 0x817854 "Name"→[this+0x64]（49 字节）、0x81784c "UIName"→[this+0x3d]（32 字节，byte[+0x3d] 门控）；slot25 首调 0x526b00、slot26 首调 0x5257c0
- 主结果 3（槽 11/12）：类型 id 0x0a/0x0e/0x1b/0x1c/0x21/0x23/0x27/0x2d/0x2e/0x31/0x32/0x3b 全互异；尺寸 0xa4/0xb4/0xb4/0xd4/0xf8/0x110/0x128/0x160/0x1b0/0x1d0/0x234/0x3a0，其中 Side 与 TriggerType 同为 0xb4 ⇒ 尺寸不互异。基类两槽仍 0x4c9150 桩。函数形 0x75e500 = mov eax,0x32; ret
- 主结果 4（槽 18 默认 (0,0,0)）：0x4104c0 把 [0x887680]/[0x887684]/[0x887688] 三 dword 依次写 arg 的 0/4/8，ret 4。三全局全镜像 6 条引用：写 0x410112/0x410117/0x41011c（函数 0x410110），读 0x4104c4/0x4104ce/0x4104d7（全在 0x4104c0 内）。零值来自 BSS（.data raw 止于 VA 0x87e000，rd 返回 None），清零函数 0x410110 的 call/jmp 引用数实测 0（只出现在 .data 指针表 0x812380）⇒ 不是"清零函数执行过"
- 主结果 5（槽 18 覆写普查）：view0 槽数 >= 19 的 125 张表中默认 0x4104c0 占 56，其余 14 种覆写 0x5f65a0 x19 / 0x4e1960 x17 / 0x4c9150 x9 / 0x5d6450 x8 / 0x7ba8c0 x3 / 0x557fd0 x3 / 0x7aa6a0 x2 / 0x7b1740 x2 / 0x5bda80 与 0x422be0 与 0x447ac0 与 0x486840 与 0x540d80 与 0x7b4140 各 1，合计 125 闭合
- 主结果 6（0x410170 与 +0x20 dirty 链）：先写 INotice 两表 [this+8]=0x7e1fbc、[this+0xc]=0x7e1fb4，再 0x4101a5/0x4101ac 覆盖为视图表 0x7e1f2c/0x7e1f24（区间无 call/jmp）；同函数写 byte[this+0x20]=0，而槽 4 = 0x410450 读 [ecx+0x20] 后 sete ⇒ 槽 4 返 !dirty，写者与读者首次闭合。0x4101c0 为 6 写短构造、0x4101f0 为 4 写短构造
- 主结果 7（注册容器 0xa8e968 两析构形态）：ctor 0x410945 mov [ecx+eax*4],ebp 追加、0x410939 递增 [0xa8e978]；0x410c30（ret 4）= 写四 vptr + 压实 + call 0x4101f0 + test byte[esp+0xc],1 后 0x7c8b3d 释放；0x4109c0（裸 ret）= 同样四写与压实、同样 call 0x4101f0，但无释放 ⇒ 标量删除析构 vs 仅摘除析构。容器初始化 0x4e7b67..0x4e7b91，atexit 0x4e7ba0 把 0xa8e968 由 0x7ea524 改 0x7ea544。全 0xa8e968..0xa8e97f 引用 118 条
- 主结果 8（位移对账）：27 槽合计 11359 = call 11332 + jmp 27，逐槽与 R278 表 delta 全 0 ⇒ R278 该数为 call+jmp 口径，本轮给拆分，互证而非重复
- 主结果 9（0x530460 MIX 装载器）：边界 [0x530460,0x5312a0)，首条 81 ec 98 01 00 00，CFG 可达 1076 条，ret 7 处（0x5304fe/0x53067f/0x530708/0x530791/0x530b75/0x530c08/0x531292），0x531293..0x53129f 为 90 填充，后继 0x5312a0。call 0x5b3c20 站点 24 个；落点全局 CONQMD→0x884e38 / GENERMD→0x884e18 / GENERIC→0x884e14 / ISOGENMD→0x884e28 / ISOGEN→0x884e24 / CONQUER→0x884e3c / CAMEOMD→0x884e40 / CAMEO→0x884e44 / MAPSMD 与 MAPS→0x884e60 与 0x884e64 / MULTIMD→0x884dd8 / MOVMD 与 MOVIES→0x884e2c。前置开关 11 处 call 0x4739f0 后经 [edx+0x14] 取布尔入 bl；硬提前返回仅 5 段，其余失败只把落点写 0 后顺序继续
- 复算与控制：_r279_lead/m17_final.py 41 PASS / 0 FAIL（exit 0）；m18_cfgbody.py 13 类方向律零违例；m02_recon_calljmp.py 27 槽 delta 全 0。正控含两表 slot0/1/2、AC slot8=0x4105a0、0x4c9150 字节、12 个类型 id、12 个尺寸、0x88768x 恰 6 条引用、INotice 两写早于视图两写、0x410945 追加、0x410c80 压实、0x530460 首条、24 个 ctor 站点、11 处 0x4739f0；反控含 0x410110 call/jmp 引用 0、rd(0x887680,4)=None、AC slot23=0x410570 且 AC 无 slot24、Side 与 TriggerType 尺寸同为 0xb4、House 与 ATC 的 slot25 读次数不同
- 自抓缺陷 4 条：① 首版"遇首个 ret 即停"取函数体，House s25 只数到 4 次 ReadString（真值 6）、Weapon s25 只数到 1（真值 7），因体内有提前 return 分支，改 CFG 可达体订正；② 自写 decode_window 把 (lo,hi) 当 (lo,size)，9 个类体解成 0 条而脚本仍 exit 0（静默空结果），已加 n=0 断言；③ m17 两处断言用列表下标假设指令顺序，造成 2 条假 FAIL，改为按值筛选后比序列；④ 审计 #1026 对"恒 2 读 0 写"判 REFUTED 且指出零值来自 BSS，两条均复核采纳
- 子代理：#1024 hy4flash-free/exec（R279-A-SLOTNAME，80 轮配额，实际 17 轮 / 292 s，交付 _r279d/d1_slotname.py + .txt 969 行，27 槽表与三高频槽调用点统计，其"前 23 项全同"正控自报不成立并被主会话订正为差异槽 8 与 13）；#1025 hy4flash-free/exec（R279-B-MIXORDER，80 轮配额，实际 40 轮 / 339 s，交付 _r279e/e1_mixorder.py + .txt 290 行，0x530460 边界与 17 段顺序、11 处 0x4739f0、字段写入表）；#1026 deepseek-v4.1-flash/audit（R279-H-AUDIT，50 轮配额，实际 19 轮 / 275 s，P1/P2/P4/P5/P6/P7/P8/P9 全 CONFIRMED、P3 REFUTED + 一处机制收窄）。并发峰值 3 <= MAX_SUBAGENTS=3，无 OVERTIME
- 门禁现态：本轮按 C16b 上限显式重钉新节 2.347 的下限并更新 C16_FLOORS_SHA256；五项 CR 不变量写入后复测在位；看板归档两段后加本节仍 <= 300 行
- 未取得：① 8 个槽仍无语义（slot7 / slot13-ATC / slot19-22 消费者 / slot24 / 五处桩的运行期覆写者）；② 8 个 MIX 落点全局的读者（本轮只给写者）；③ THEMEMD/THEME/MOVIES 段 ctor 返回值去向；④ 0x4109c0 仅摘除析构的调用点；⑤ 槽 25/26 键串全集（只给 ATC 的 Name/UIName）
- 下轮待办：R280 gamemd.exe 静态本体取证：(1)【最高】把 8 个 MIX 落点全局（0x884e18/0x884e14/0x884e28/0x884e24/0x884e60/0x884e64/0x884dd8/0x884e2c）的全镜像读者逐一定位，给出装载优先级与"读不到 MIX 时"的回退路径；(2) 槽 7 / 19 / 22 / 24 的语义与消费者，优先 slot7（转调 vtable+0x30 后 +4）与 slot19/22（call [eax+0x48] 三元组）；(3) 0x4109c0 的调用点与其相对 0x410c30 的使用场景（容器摘除的两条路径）；(4) 次优先门禁：C11 十二个永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变

"""

def append(path,text,exp_cr,label):
    b=open(path,'rb').read()
    cr0=b.count(b'\r'); assert cr0==exp_cr,(label,'pre CR',cr0,exp_cr)
    add=text.replace('\r','').encode('utf-8')
    if not b.endswith(b'\n'): add=b'\n'+add
    newb=b+add
    assert b'\r' not in newb[len(b):], 'CR LF safety'
    h=hashlib.sha256(newb).hexdigest()
    with open(path,'wb') as f: f.write(newb)
    back=open(path,'rb').read()
    assert back==newb and hashlib.sha256(back).hexdigest()==h,(label,'readback')
    cr1=back.count(b'\r'); assert cr1==exp_cr,(label,'CR drift',cr1,exp_cr)
    print('APPEND',label,'bytes+',len(newb)-len(b),'lines',back.count(b'\n'),'CR',cr1,'sha',h[:16])
    return len(newb)-len(b)

def prepend_board(path,text,exp_cr):
    b=open(path,'rb').read(); cr0=b.count(b'\r'); assert cr0==exp_cr
    add=text.replace('\r','').encode('utf-8')
    newb=add+b
    assert b'\r' not in add
    h=hashlib.sha256(newb).hexdigest()
    with open(path,'wb') as f: f.write(newb)
    back=open(path,'rb').read()
    assert back==newb and hashlib.sha256(back).hexdigest()==h
    assert back.count(b'\r')==exp_cr
    nl=back.count(b'\n'); assert nl<=300,(nl,)
    print('PREPEND BRD bytes+',len(add),'lines',nl,'CR',back.count(b'\r'))
    return len(add)

s14=append(FILES['R14'],R14,1081,'R14 2.347')
sled=append(FILES['LED'],LED,337,'LED 1400')
slock=append(FILES['LOCK'],LOCK,137,'LOCK SE')
sbrd=prepend_board(FILES['BRD'],BRD,0)
open('/home/t628/projects/ra2-campaign-forge/_r279_lead/w2_four.txt','w').write(
 'R14 +%d B\nLED +%d B\nLOCK +%d B\nBRD +%d B\n'%(s14,sled,slock,sbrd))
print('sizes',s14,sled,slock,sbrd)
