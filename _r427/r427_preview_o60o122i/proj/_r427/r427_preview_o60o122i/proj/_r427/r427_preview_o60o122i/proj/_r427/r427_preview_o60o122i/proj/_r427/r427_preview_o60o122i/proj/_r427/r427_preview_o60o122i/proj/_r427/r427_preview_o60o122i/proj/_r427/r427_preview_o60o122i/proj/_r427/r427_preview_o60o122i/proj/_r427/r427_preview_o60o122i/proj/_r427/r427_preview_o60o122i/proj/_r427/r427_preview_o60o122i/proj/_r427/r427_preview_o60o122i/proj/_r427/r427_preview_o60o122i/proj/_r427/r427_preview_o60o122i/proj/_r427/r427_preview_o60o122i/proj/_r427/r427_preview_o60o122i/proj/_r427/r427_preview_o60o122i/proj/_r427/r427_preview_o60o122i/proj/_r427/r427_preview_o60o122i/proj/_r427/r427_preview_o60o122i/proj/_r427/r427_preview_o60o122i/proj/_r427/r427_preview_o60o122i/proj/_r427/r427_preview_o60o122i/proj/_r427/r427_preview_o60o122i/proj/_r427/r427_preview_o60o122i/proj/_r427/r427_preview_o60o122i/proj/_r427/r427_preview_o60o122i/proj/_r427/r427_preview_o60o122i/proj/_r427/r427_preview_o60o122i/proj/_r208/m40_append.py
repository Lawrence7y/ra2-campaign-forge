# -*- coding: utf-8 -*-
"""R208 第二段落盘：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib,os,sys,time
ROOT='/home/t628/projects/ra2-campaign-forge'
os.chdir(ROOT)
BASE='R17_LEAD_BASELINE'
os.makedirs(BASE,exist_ok=True)
STAMP=time.strftime('%Y%m%d_%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,exp_sha,exp_cr,tag):
    d=open(path,'rb').read()
    assert sha(d)==exp_sha, (path,'sha mismatch',sha(d),exp_sha)
    assert d.count(b'\r')==exp_cr, (path,'CR mismatch',d.count(b'\r'),exp_cr)
    b=os.path.join(BASE,'%s.before_r208b_%s_%s.bak'%(os.path.basename(path),tag,STAMP))
    fd=os.open(b,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)   # wx
    with os.fdopen(fd,'wb') as f: f.write(d)
    assert sha(open(b,'rb').read())==exp_sha
    return b
def commit(path,before,add,exp_cr,name):
    d=open(path,'rb').read()
    assert sha(d)==before,(path,'changed under us')
    new=d+add
    assert new.count(b'\r')==exp_cr,(name,'CR drift',new.count(b'\r'),exp_cr)
    open(path,'wb').write(new)
    chk=open(path,'rb').read()
    assert sha(chk)==sha(new) and chk.count(b'\r')==exp_cr
    print('OK %-22s %d -> %d B  CR=%d  sha=%s'%(name,len(d),len(chk),chk.count(b'\r'),sha(chk)[:16]))
    return sha(new)

RC='lead/next_re_20261117_r14/R14_COMMON.md'
GO='lead/GOAL_THREE_TARGETS_20261018.md'
LK='lead/LEAD_LOCK'
BR='lead/next_re_20261117_r14/STATUS_BOARD.md'
S_RC='13990c6e640e33b9'; S_GO='f1b248a3fb1619c8'; S_LK='92dfa8a94da47939'; S_BR='596398833f9d7504'
H_RC=sha(open(RC,'rb').read()); H_GO=sha(open(GO,'rb').read()); H_LK=sha(open(LK,'rb').read()); H_BR=sha(open(BR,'rb').read())
for p,e in ((RC,H_RC),(GO,H_GO),(LK,H_LK),(BR,H_BR)):
    print('pre %s %s'%(p,e[:16]))
for p,h,cr,t in ((RC,H_RC,1081,'RC'),(GO,H_GO,337,'GO'),(LK,H_LK,137,'LK'),(BR,H_BR,0,'BR')):
    print('bak',backup(p,h,cr,t))

SEC_RC = '''
## 2.240 · R208（2026-11-29）· 0x7be670 二分派两支全跨度 + 0x7be940 把 +0x6c4/+0x6c8 作为第 4/5 实参下传 + +0xf0/+0xf5 读写分工 + 0x408080 三宿主定位（三宿主体内零 vftable 安装）

**A. 0x7be670 两支真实跨度（新口径：显式字节区间，不用 ret-定尾）.** 0x402 支 `[0x7be7d0,0x7be82a)` 恰 **21** 条，0x404 支 `[0x7be728,0x7be7d0)` 恰 **44** 条；两区间首尾相接且都以 `ret` 结束于各自区间内（0x7be7f7 / 0x7be7cf 等共 6 个 ret）。**R208 前段的口径陷阱**：对 0x7be728 / 0x7be7d0 直接调用「ret 后接 nop/非 call 目标即定尾」的 body() 会顺着 `je` 目标穿到公共失败尾 `0x7be82a`，从而得 68 / 24 条（子代理 #620 的 T3 即此数）——**该口径对分体不成立**，本段改用显式区间后与 `0x7be82a` 失败尾（3 条 `or eax,-1`/`pop esi`/`ret`）三分闭合。两支 imm32 槽写：0x402 支 **5** 条（`0x7be7df→0x784=0x7c4260`、`0x7be7e9→0x788=0x7c43a0`、`0x7be7f8→0x784=0x7c6d40`、`0x7be811→0x788=0x7c57d0`、`0x7be820→0x788=0x7c53a0`），0x404 支 **9** 条（`0x7be741→0x784=0x7c3d60`、`0x7be74b→0x788=0x7c3eb0`、`0x7be75a→0x784=0x7c6fc8`、`0x7be764→0x788=0x7c39c0`、`0x7be773→0x784=0x7c6dd6`、`0x7be78c→0x788=0x7c4b80`、`0x7be79f→0x788=0x7c4f90`、`0x7be7ae→0x788=0x7c4730`、`0x7be7c1→0x784=0x7c6e94`）。两槽去重 **6+8=14** 个目标、交集为空、且**两支都不含占位器 `0x7bf220`**（占位器只由分支前的 `0x7be6be b820f27b00` 装载）⇒ 与 R224 记的「14 解码器 + 1 占位器」在**分支粒度**上一致且更强：占位器不进分支。选择子：0x402 支 `0x7be7d0 mov cl,byte[esi+0x108]`，0x404 支 `0x7be72a` 同读；两支持续读 `byte[+0xea]`（0x7be802 / 0x7be77d）并各 `test cl,4`（0x7be808 / 0x7be783）。

**B. `+0x6c4/+0x6c8/+0x6cc` 的下游消费者（R208 前段待办②，本轮取得）.** 在解码器簇 `[0x7be400,0x7c4000)` 内三偏移共 **6** 站点：`+0x6c4` 3 条（写 `0x7be689`、读 `0x7be6a1`、读 `0x7be988`）、`+0x6c8` 2 条（写 `0x7be6ac`、读 `0x7be98e`）、`+0x6cc` **1 条**（只有写 `0x7be6b2`，**簇内零读者**）。唯一簇内消费者 = `0x7be940`（体 **90** 条 `[0x7be940,0x7bea33)`）：`0x7be988 ecx=[esi+0x6c4]`、`0x7be98e edx=[esi+0x6c8]` → 溢出 `0x7be9a2 [esp+0x18]=ecx`、`0x7be9a6 [esp+0x14]=edx` → 在六参压栈前回读 `0x7be9e6 edx=[esp+0x24]`、`0x7be9ea ecx=[esp+0x28]` → 压栈序列 `0x7bea00 push edx`、`0x7bea01 push ecx`（cdecl 逆序 ⇒ **arg4 = +0x6c4（宏块列数）、arg5 = +0x6c8（宏块行数）**），六参 = `[esi+0x1ac]`、`+0x6c8`、`+0x6c4`、`edi`、`ebp`、`ebx`（`0x7be9f9 eax=[esi+0x1ac]` + `0x7be9ff push eax` … `0x7bea04 push ebx`），`0x7bea18 add esp,0x18` 消费 6 参。⇒ R227「`(f2<<8)|f3` 判 0x402/0x404 = (BlockW,BlockH)、word[+0xee]/word[+0xf0] 除得宏块网格」在本轮获得**跨函数证据链**：网格二维量在原函数算完并存进 `+0x6c4/+0x6c8`，由 90 条的 `0x7be940` 作为「第 4/5 实参」下传给它二选一调用的 `[esi+0x784]` / `[esi+0x788]` 解码器。`+0x6cc`（两商之积 = 宏块总数）簇内**只有写没有读**——是死存（DST 冗余），不得据此反推语义。

**C. `0x7bd6b0` 尺寸链 = 同一网格换算的第二份实现（R208 前段待办③前半）.** `[0x7bda37,0x7bda78)` 内：`0x7bda37 mov dword[esi+0x770],0x3fc`（默认 1020）；`0x7bda41 ax=word[+0xee]` + `0x7bda4a cl=byte[+0xf2]` → `0x7bda53 idiv ecx`；`0x7bda55 bl=byte[+0xf3]` + `0x7bda5f ax=word[+0xf0]` → `0x7bda67 idiv ebx`；`0x7bda6b imul ecx,eax` → `0x7bda6e lea ecx,[ecx+ecx+4]` → `0x7bda72 and ecx,0xfffffffc` → `0x7bda75 mov dword[esi+0x778],ecx`。⇒ 与 `0x7be670` 的 `+0x6c4/+0x6c8/+0x6cc` 三写站**算子完全相同、落点不同**：`0x7be670` 存三个整数（列/行/积），`0x7bd6b0` 存**行对齐字节数** `((cols*rows)*2+4)&~3` 到 `+0x778`。四偏移站点数 `+0x76c=7`、`+0x770=6`、`+0x774=6`、`+0x778=4`（体 709 条 `[0x7bd6b0,0x7bdf72)`，`imul` 6 条：0x7bd6c1/0x7bd6cc/0x7bda6b/0x7bdc9c/0x7bdca7/0x7bdccf）。

**D. `+0xf0` 与 `+0xf5` 不是同一开关（R208 前段待办④关闭）.** ctor `0x6f06e0` 把 `+0xf0` 与 `+0xf5` **同源**写 `al`（`0x6f07cd` / `0x6f07eb`，`al`=1），但后续读写面完全不同：两个 TeamTypeClass 读槽对 `byte[+0xf0]` **零站点**（槽[25] `[0x6f1090,0x6f1542)` 336 条、槽[26] `[0x6f1550,0x6f1861)` 247 条全零），而 `byte[+0xf5]` 有 3 站点：槽[25] `0x6f13f3 mov cl,byte[esi+0xf5]`（读）与 `0x6f141a mov byte[esi+0xf5],al`（写），槽[26] `0x6f1792 mov cl,byte[esi+0xf5]`（只读）。写点键串 `0x842fac = "AreTeamMembersRecruitable"`，与 R208 前段定的 `+0xf5` 键名同一 ⇒ **`+0xf5` = 该 INI 布尔键的落地字节，读-改-写对在槽[25] 内闭合、槽[26] 只读**。`+0xf0` 的真相是 **word 字段的低字节**：`word[+0xf0]` 在 `0x7be697` / `0x7be4bb` / `0x7bda5f` / `0x7c3321` 等多处按 **16 位**读，而 ctor 只写低字节且 `+0xf1` 被 `0x6f07d3 mov byte[esi+0xf1],bl`（bl=0）清零 ⇒ `word[+0xf0]` 高字节恒 0、值等于低字节。另 `[+0xec]=9` 是 **dword** 写（`0x6f07c3`），覆盖 `+0xed/+0xee/+0xef` ⇒ `word[+0xee]` 初值 0（`0x0009` 的高 16 位）——这解释了两处 idiv 的被除数初值。

**E. `0x408080` 三到达点的宿主定位（R208 前段待办①：未闭合，但范围收敛）.** 三个直接调用点 `0x72073e` / `0x752311` / `0x752afc` 的宿主分别为 `0x720590`（体 **156** 条 `[0x720590,0x720769)`，体内 `push 0x844760` 且该串 = `"Themes"`，是 Themes 段枚举器）、`0x752290`（体 **39** 条 `[0x752290,0x75233e)`，`audio`/`AUDIO.MIX`/`AUDIOMD.MIX` 三串 + 9 个 `0x4072c0` 哨兵初始化）、`0x752ad0`（体 **24** 条 `[0x752ad0,0x752b33)`）。**三宿主体内「`mov dword ptr [reg(+off)],imm32` 且该 imm32 首槽在 `.text`」的 vftable 安装数 = 0 / 0 / 0**；且 `0x408080` 与 `0x407860` 在 `.rdata+.data` 中的 dword 引用数各 **0**（正控 `0x7fa590` = TeamTypeClass COL 引用 1）⇒ **两者都不是任何 vftable 槽，不能作虚函数**，宿主类名由「三条不同调用链」收敛为「三宿主 + 统一初始化器 `0x406ce1`」：`0x752290`/`0x752ad0` 的**唯一**调用者同为 `0x406ce1`（体 22 条 `[0x406ce1,0x406d32)`，序列 `call 0x4011c0`(读键 `audio`) → `0x403ed0` → `0x752290`(0x406d14) → `0x752ad0`(0x406d19)），`0x720590` 的调用者是 `0x52c70c`（体 256 条）。三处 `call 0x408080` 前均紧跟 `call 0x407860`（`0x72072b` / `0x7522fb` / `0x752ae6`，rel32 三处一律解到 `0x407860`），返回值落点 `[ebx+0x2c]` / `[0xb1d4cc]` / `[0xb1d4d8]`。`0x408080` 体 11 条 `[0x408080,0x40809e)`，前驱 `0x408076 = c3` + 9×`90`（真入口判据）。

**F. `obj+0xd4` 不是 imm32 安装的（否决一条可能路径）.** 全 `.text` 内 `mov dword ptr [reg(+off)],imm32` 且 imm32 能解析出 `. ?A` 类名的站点 **0** 处（287 条 `+ 0xd4]` 站点中两条 imm 写是 `0x62b640`/`0x62bb78` 的 `0xbf800000` = 浮点 -1.0f，非表）；`+0xd4` 的 69 条寄存器源写站中无一条落在 `0x407860`/`0x4036c0`/`0x4072d0`/`0x4035f0` 四函数体内（`0x402440` 内 3 站点全为读：`0x402443`/`0x402458`/`0x402463`）⇒ R230 未取得①（`obj+0x14` 子对象类名）**不能靠 imm32 反查**，只见 `0x402115 mov dword[ebx+0xd4],ecx` 一条同族候选（属 `0x4021xx` 邻域，非本链）。

**G. 判据与自错.** `_r208/m39_suite.py` **60 断言 0 FAIL**（S1 9 / S2 6 / S3 4 / S4 3 / S5 8 / S6 6 / S7 10 / S8 9 / S9 5，含 5 条反控：簇内 `+0x6d4` 0 命中、无关簇三偏移 0、`body(0x7be672)` 105≠106、首 64KB `+0x6cc` 0、`0x408080` 前驱字节）。全段扫描一律 `md.disasm_lite()` 按 64KB 分块（本轮 `ins=1150117`），仅命中地址单开 `disasm`，无整段 `detail=True`。**自错 4 条 0 进结论**：E1 `m38` S1-3 期望 2 条实为 4 条（漏 `0x7be6c3` 拼键那条）；E2 `m38` S1-4 用 `'word ptr [esi + 0x'` 过滤，而它是 `'dword ptr [esi + 0x'` 的子串，把 dword 站点一并捞入；E3 `m38` S2-1/S2-2/S2-4 用 ret-定尾 body() 判分体得 24/68 与「14 条 imm 写」，按 A 段口径应为 21/44 与 5+9 条——**这是本轮最主要的方法论自错**，已由显式区间 `slicebody` 订正；E4 `m38` S1-5 期望 5 条实为 4 条。跨家族：exec `#620`（hy4，4 回合 / 2.9 分钟，无 OVERTIME）T1/T2/T4/T8/T9/T11 与主会话复算逐条一致（三写站地址、两支选择子同为 `+0x108`、槽[25] `+0xf5` 读写各 1、槽[26] 只读、四偏移 7/6/6/4、imul 6 条），其 T3 因穿透口径给 24/68（已按 E3 订正）；审计 `#621`（deepseek，只读，无 OVERTIME）15 条中 12 TRUE / 3 FALSE，三条 **FALSE 全为卡面措辞或审计口径问题、不订正数字**：① A7 卡面把六参首要写成「`push dword [esi+0x1ac]`」，实际是 `0x7be9f9 mov eax,[esi+0x1ac]` + `0x7be9ff push eax`（S5-5/S5-6 已改按「先 mov 后 push」口径断言）；② A8 卡面「中间无对 ecx/edx 改写」被审计按「含穿过 ecx 的内存写 `0x7be9d8 mov [ecx+0xc],eax`」判 FALSE，主会话口径为**寄存器值**，S5-3/S5-4 以溢出/回读四条字节钉复算成立；③ A14 审计报 `0x752ae6`「MISSING」，主会话 `m39` S7-7 用 rel32 解算三处一律为 `0x407860`（字节 `e8 60 55 cb ff` / `e8 30 71 ce ff` / `e8 75 4d cb ff`），故该 FALSE 系审计搜索口径漏检；另 A12 审计自打印「三宿主 vftable 安装 = 0」却判 FALSE，属其自身判定与打印不一致，主会话 S7-3 独立复算 0/0/0。Q1/Q2/Q3 一致。

**H. 未取得.** ① 三宿主（`0x720590`/`0x752290`/`0x752ad0`）的宿主类名——三者体内零 vftable 安装、`0x408080`/`0x407860` 零表引用，类名仍开放；② `+0x6cc` 若确为死存，其设计意图（是否曾用于断言/日志）不可静态判定；③ `0x4035f0` 的 `0x7f` 上限与 `0x666` 阈值常量语义（R230 遗留）；④ `0x4093f0` 的 `[0x7e1760]`/`[0x7e1764]` 双指针宿主（R230 遗留）；⑤ `+0x0c` 守卫字节置位者（R228 遗留）。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
'''
SEC_GO = '''
## §1290 · R208（2026-11-29）· 0x7be670 两支真实跨度（21/44）与 14 目标分支粒度闭合 + 0x7be940 把 +0x6c4/+0x6c8 作为 arg4/arg5 下传解码器 + +0xf0 是 word 低字节而 +0xf5 是 AreTeamMembersRecruitable 落地字节 + 0x408080 三宿主零 vftable 安装

本段接 R208 前段（§1289）。**核心订正**：对 `0x7be728` / `0x7be7d0` 这两个 **je 落点**用「ret 后接 nop/非 call 目标定尾」的 body() 会穿透到公共失败尾 `0x7be82a`，得 68/24 条（子代理 #620 T3 即此数）；改用**显式字节区间**后为 **0x402 支 21 条 `[0x7be7d0,0x7be82a)`、0x404 支 44 条 `[0x7be728,0x7be7d0)`**，两区间首尾相接、失败尾另有 3 条 `or eax,-1`/`pop esi`/`ret` 于 `[0x7be82a,0x7be82f)` 三分闭合。imm32 槽写 5 条（0x402 支）与 9 条（0x404 支），两槽去重 **6+8=14** 目标、交集空，且**两支均不含占位器 `0x7bf220`**（只由分支前 `0x7be6be b820f27b00` 装载）⇒ R224「14 解码器 + 1 占位器」在分支粒度上被加强而非改写。选择子两支同读 `byte[+0x108]`（`0x7be7d0` / `0x7be72a`），并各读 `byte[+0xea]`（`0x7be802` / `0x7be77d`）+ `test cl,4`（`0x7be808` / `0x7be783`）。

**下游消费者已取得（R208 前段待办②关闭）**：解码器簇 `[0x7be400,0x7c4000)` 内 `+0x6c4` 3 站点 / `+0x6c8` 2 站点 / `+0x6cc` **1 站点且只有写无读**；唯一簇内消费者 `0x7be940`（90 条 `[0x7be940,0x7bea33)`）在 `0x7be988`/`0x7be98e` 读出 `+0x6c4`/`+0x6c8`，溢出到 `[esp+0x18]`/`[esp+0x14]`，再于 `0x7be9e6`/`0x7be9ea` 回读并作为**第 4/5 实参**压栈（六参 cdecl 逆序 ⇒ arg1..arg6 = `ebx, ebp, edi, +0x6c4, +0x6c8, [esi+0x1ac]`，`0x7bea18 add esp,0x18`），随后 `0x7bea05 jne` 二选一调 `[esi+0x784]`（`0x7bea07`）或 `[esi+0x788]`（`0x7bea0f`）。⇒ 宏块二维量确实是喂给解码器的参数，R227 的「宏块网格」判据获得跨函数证据。

**`0x7bd6b0` 是同一换算的第二份实现**：`0x7bda41 ax=word[+0xee]` + `0x7bda4a cl=byte[+0xf2]` → `0x7bda53 idiv`；`0x7bda5f ax=word[+0xf0]` + `0x7bda55 bl=byte[+0xf3]` → `0x7bda67 idiv ebx`；`0x7bda6b imul ecx,eax` → `lea [ecx+ecx+4]` → `and ecx,0xfffffffc` → 写 `[esi+0x778]`（行对齐字节数），并与 `0x7bda37 mov [esi+0x770],0x3fc`（默认 1020）配合。四偏移站点数 `+0x76c=7`/`+0x770=6`/`+0x774=6`/`+0x778=4`，体内 `imul` 6 条。

**`+0xf0` 与 `+0xf5` 非同源开关（R208 前段待办④关闭）**：ctor `0x6f06e0` 用同一 `al`(=1) 写两者（`0x6f07cd`/`0x6f07eb`），但两读槽对（336 条 + 247 条）对 `byte[+0xf0]` **零站点**，对 `byte[+0xf5]` 共 3 站点（槽[25] `0x6f13f3` 读 / `0x6f141a` 写；槽[26] `0x6f1792` 只读），写点键串 `0x842fac = "AreTeamMembersRecruitable"` ⇒ `+0xf5` 是该 INI 布尔键的落地字节、读-改-写对在槽[25] 闭合。`+0xf0` 实为 **word[+0xf0] 的低字节**（`word[+0xf0]` 在 `0x7be697`/`0x7be4bb`/`0x7bda5f`/`0x7c3321` 按 16 位读，`+0xf1` 由 `0x6f07d3` 清 0 ⇒ 高字节恒 0）；`dword[+0xec]=9`（`0x6f07c3`）覆盖 `+0xed..+0xef` ⇒ `word[+0xee]` 初值 0，解释两处 idiv 被除数初值。

**`0x408080` 归属范围收敛但未闭合**：三到达点宿主 `0x720590`（156 条，`push 0x844760` = `"Themes"` 枚举器）/ `0x752290`（39 条，`audio`/`AUDIO.MIX`/`AUDIOMD.MIX`）/ `0x752ad0`（24 条）三宿主体内 **vftable 立即数安装 0/0/0**，且 `0x408080`/`0x407860` 在 `.rdata+.data` 的 dword 引用各 **0**（正控 `0x7fa590` 引用 1）⇒ 二者**不是任何 vftable 槽**。`0x752290`/`0x752ad0` 唯一调用者同为 `0x406ce1`（22 条，`0x406d14`/`0x406d19`），`0x720590` 调用者 `0x52c70c`（256 条）。三处 `call 0x408080` 前均紧跟 `call 0x407860`（rel32 三处全解到 `0x407860`）。附否决：`obj+0xd4` 的 imm32 安装 **0** 处（两条 imm 写是 `0xbf800000` = -1.0f），`+0xd4` 69 条寄存器写站无一落在四工厂体内 ⇒ R230 未取得①不能靠 imm32 反查。

判据 `_r208/m39_suite.py` **60 断言 0 FAIL**（含 5 反控）；`ins=1150117` 全程 `disasm_lite` 分块。自错 4 条 0 进结论（E1 漏拼键站点计数、E2 `word ptr` 是 `dword ptr` 子串致过滤过宽、E3 分体定尾口径错致 24/68 与「14 条 imm 写」、E4 站点数期望错）。跨家族：exec `#620`（hy4，4 回合/2.9 分钟，无 OVERTIME）T1/T2/T4/T8/T9/T11 复算全一致，T3 因穿透口径 24/68 按 E3 订正；审计 `#621`（deepseek，无 OVERTIME）12 TRUE / 3 FALSE，三 FALSE 均为卡面措辞（A7「push dword [esi+0x1ac]」实为 mov+push；A8「寄存器值」口径被判为含穿寄存器内存写）或审计漏检（A14 报 `0x752ae6` MISSING，rel32 实测为 `0x407860`），另 A12 审计自打印「安装 0」却判 FALSE 属其自身不一致，主会话 S7-3 独立复算 0/0/0。
'''
SEC_LK = '''
## QZI · R208 第二段（2026-11-29）· 0x7be670 两支 21/44 真跨度 + 0x7be940 arg4/arg5 = +0x6c4/+0x6c8 + +0xf0(word 低字节)/+0xf5(INI 落地字节) 分工 + 0x408080 三宿主零 vftable 安装

**QZI1. 🔴 分体定尾口径错（本轮方法论主错，E3）.** 对 `0x7be728` / `0x7be7d0` 这两个 **je 落点**沿用「ret 后接 nop/非 call 目标即定尾」的 body() 会顺着 `je` 穿过各自的 `ret` 继续解码到公共失败尾 `0x7be82a`，得 **68 / 24** 条（子代理 #620 的 T3 即此数，非其算错，是口径不适用于分体）。改用**显式字节区间**（`slicebody(a,hi)`）后：**0x402 支 21 条 `[0x7be7d0,0x7be82a)`**、**0x404 支 44 条 `[0x7be728,0x7be7d0)`**、失败尾 3 条 `[0x7be82a,0x7be82f)`（`or eax,-1`/`pop esi`/`ret`）三分闭合，三者首尾相接覆盖 `[0x7be728,0x7be82f)`。分支内部 ret 共 6 处（0x7be759/0x7be772/0x7be79a/0x7be7ad/0x7be7bc/0x7be7cf/0x7be7f7/0x7be7f1 系）。**教训写法**：分体跨度断言必须用显式区间，`body()` 只用于「整函数」与「连续性未知」的场合。

**QZI2. 🔴 两支槽写全表（分支粒度，R224 的加强版）.** 0x402 支 imm32 **5** 条：`0x7be7df [+0x784]=0x7c4260`、`0x7be7e9 [+0x788]=0x7c43a0`、`0x7be7f8 [+0x784]=0x7c6d40`、`0x7be811 [+0x788]=0x7c57d0`、`0x7be820 [+0x788]=0x7c53a0`。0x404 支 imm32 **9** 条：`0x7be741 [+0x784]=0x7c3d60`、`0x7be74b [+0x788]=0x7c3eb0`、`0x7be75a [+0x784]=0x7c6fc8`、`0x7be764 [+0x788]=0x7c39c0`、`0x7be773 [+0x784]=0x7c6dd6`、`0x7be78c [+0x788]=0x7c4b80`、`0x7be79f [+0x788]=0x7c4f90`、`0x7be7ae [+0x788]=0x7c4730`、`0x7be7c1 [+0x784]=0x7c6e94`。去重 `+0x784` **6** 目标、`+0x788` **8** 目标、交集空、合计 **14**；**两支都不含占位器 `0x7bf220`**（它只在分支前由 `0x7be6be b820f27b00` 装进两槽）⇒ R224 的「14 解码器 + 1 占位器」在分支粒度上成立且更强。选择子两支同读 `byte[+0x108]`（`0x7be7d0` / `0x7be72a`），并各读 `byte[+0xea]`（`0x7be802` / `0x7be77d`）+ `test cl,4`（`0x7be808` / `0x7be783`）。分派骨架 `0x7be713 sub ecx,0x402` / `0x7be719 je 0x7be7d0` / `0x7be71f sub ecx,2` / `0x7be722 jne 0x7be82a`。

**QZI3. 🔴 `+0x6c4/+0x6c8` 下游消费者 = 0x7be940 的 arg4/arg5（前段待办②关闭）.** 解码器簇 `[0x7be400,0x7c4000)` 内：`+0x6c4` **3** 站点（写 `0x7be689`；读 `0x7be6a1`、`0x7be988`）、`+0x6c8` **2** 站点（写 `0x7be6ac`；读 `0x7be98e`）、`+0x6cc` **1** 站点（只有写 `0x7be6b2`，**簇内零读者**）。`0x7be940`（体 **90** 条 `[0x7be940,0x7bea33)`）：`0x7be988 mov ecx,[esi+0x6c4]`、`0x7be98e mov edx,[esi+0x6c8]` → `0x7be9a2 mov [esp+0x18],ecx`、`0x7be9a6 mov [esp+0x14],edx` → `0x7be9e6 mov edx,[esp+0x24]`、`0x7be9ea mov ecx,[esp+0x28]` → `0x7bea00 push edx`、`0x7bea01 push ecx`。六参 cdecl 逆序还原 = **arg1 `ebx`、arg2 `ebp`、arg3 `edi`、arg4 `+0x6c4`、arg5 `+0x6c8`、arg6 `[esi+0x1ac]`**（`0x7be9f9 mov eax,[esi+0x1ac]` + `0x7be9ff push eax` … `0x7bea04 push ebx`；`0x7bea18 add esp,0x18`）。随后 `0x7bea05 jne 0x7bea0f` 二选一：`0x7bea07 call [esi+0x784]` / `0x7bea0f call [esi+0x788]`。⇒ 宏块列/行数**确实作为解码器第 4/5 实参**下传，R227「word[+0xee]/word[+0xf0] 除得宏块网格」获得跨函数证据链。`+0x6cc` = 两商之积在簇内是**死存**（write-only），不得据此反推语义。

**QZI4. 🔴 `0x7bd6b0` 是同一网格换算的第二份实现.** `0x7bda37 mov dword[esi+0x770],0x3fc`（默认 1020）；`0x7bda41 ax=word[+0xee]` + `0x7bda4a cl=byte[+0xf2]` → `0x7bda53 idiv ecx`；`0x7bda55 bl=byte[+0xf3]` + `0x7bda5f ax=word[+0xf0]` → `0x7bda67 idiv ebx`；`0x7bda6b imul ecx,eax` → `0x7bda6e lea ecx,[ecx+ecx+4]` → `0x7bda72 and ecx,0xfffffffc` → `0x7bda75 mov [esi+0x778],ecx`。算子与 `0x7be670` 的 `+0x6c4/+0x6c8/+0x6cc` 三站**完全相同、落点不同**：前者存三个整数，后者存**行对齐字节数** `((cols*rows)*2+4)&~3`。四偏移站点数 `+0x76c=7` / `+0x770=6` / `+0x774=6` / `+0x778=4`；体 709 条 `[0x7bd6b0,0x7bdf72)`，`imul` 6 条（0x7bd6c1/0x7bd6cc/0x7bda6b/0x7bdc9c/0x7bdca7/0x7bdccf）。

**QZI5. 🔴 `+0xf0` 与 `+0xf5` 不是同一开关（前段待办④关闭）.** ctor `0x6f06e0` 用同一 `al`(=1) 写两者：`0x6f07cd mov byte[esi+0xf0],al`、`0x6f07eb mov byte[esi+0xf5],al`。但两读槽对（槽[25] 336 条 `[0x6f1090,0x6f1542)`、槽[26] 247 条 `[0x6f1550,0x6f1861)`）对 `byte[+0xf0]` **零站点**，对 `byte[+0xf5]` 共 **3** 站点：`0x6f13f3 mov cl,byte[esi+0xf5]`（读）、`0x6f141a mov byte[esi+0xf5],al`（写）、`0x6f1792 mov cl,byte[esi+0xf5]`（只读）。写点键串 `0x842fac = "AreTeamMembersRecruitable"` ⇒ **`+0xf5` = 该 INI 布尔键的落地字节，读-改-写对在槽[25] 内闭合、槽[26] 只读**。`+0xf0` 实为 **word[+0xf0] 的低字节**：`word[+0xf0]` 在 `0x7be697` / `0x7be4bb` / `0x7bda5f` / `0x7c3321` / `0x7c329b` 按 16 位读，而 `+0xf1` 由 `0x6f07d3 mov byte[esi+0xf1],bl`（bl=0）清零 ⇒ 高字节恒 0。另 `0x6f07c3 mov dword[esi+0xec],9` 是 **dword** 写、覆盖 `+0xed/+0xee/+0xef` ⇒ `word[+0xee]` 初值 0（0x0009 的高 16 位），与两处 idiv 被除数初值自洽。

**QZI6. 🟡 `0x408080` 三宿主定位（前段待办①：范围收敛、未闭合）.** `0x72073e` 宿主 `0x720590`（**156** 条 `[0x720590,0x720769)`，体内 `push 0x844760` 且 `0x844760="Themes"` ⇒ Themes 段枚举器，体内含 `0x7206d1 call [edx+8]`）；`0x752311` 宿主 `0x752290`（**39** 条 `[0x752290,0x75233e)`，`0x7522d0..` 读 `[0xb1d4cc]`，体内 9 处 `call 0x4072c0` 哨兵初始化 + `0x4011c0` 上游读键 `0x81626c="audio"`）；`0x752afc` 宿主 `0x752ad0`（**24** 条 `[0x752ad0,0x752b33)`）。**三宿主体内 vftable 立即数安装 = 0 / 0 / 0**；`0x408080` 与 `0x407860` 在 `.rdata+.data` 的 dword 引用数各 **0**（正控 `0x7fa590`=TeamTypeClass COL 引用 **1**）⇒ **二者不是任何 vftable 槽、不能作虚函数**。`0x752290`/`0x752ad0` 的**唯一**调用者同为 `0x406ce1`（22 条 `[0x406ce1,0x406d32)`：`0x406ce8 call 0x4011c0` → `0x406d09 call 0x403ed0` → `0x406d14 call 0x752290` → `0x406d19 call 0x752ad0`），`0x720590` 调用者 `0x52c70c`（256 条）。三处 `call 0x408080` 前均紧跟 `call 0x407860`（`0x72072b`/`0x7522fb`/`0x752ae6`，rel32 三处一律解到 `0x407860`），返回值落点 `[ebx+0x2c]` / `[0xb1d4cc]` / `[0xb1d4d8]`。

**QZI7. 🟡 `obj+0xd4` 不是 imm32 安装（否决一条路径）.** 全 `.text` 内 `mov dword ptr [reg(+off)],imm32` 且 imm32 解析出 `. ?A` 类名的站点 **0** 处：287 条 `+ 0xd4]` 站点中仅两条 imm 写（`0x62b640`/`0x62bb78`），值均为 `0xbf800000` = 浮点 -1.0f、非表。`+0xd4` 的 69 条寄存器源写站无一落在 `0x407860`/`0x4036c0`/`0x4072d0`/`0x4035f0` 体内；`0x402440` 内 3 站点全为**读**（`0x402443`/`0x402458`/`0x402463`）。邻域唯一同族候选 `0x402115 mov dword[ebx+0xd4],ecx` ⇒ R230 未取得①（`obj+0x14` 子对象类名）**不能靠 imm32 反查**。

**QZI8. 🟡 跨家族与自错（§2.12 规则 D 全复算）.** exec `#620`（hy4，4 回合 / 2.9 分钟，无 OVERTIME）：T1 三写站 `0x7be689`/`0x7be6ac`/`0x7be6b2` 一致；T2 四 `+0xf2/+0xf3` 读点与 `sub ecx,0x402`/`je`/`sub 2`/`jne` 序列一致；T3 因穿透口径给 24/68 与「14 条 imm 写」——**数字不采纳、按 QZI1 口径订正为 21/44 与 5+9**；T4「两支同读 `+0x108`：YES」复算一致；T8「槽[25] `+0xf0` NO / `+0xf5` YES（0x6f13f3 读、0x6f141a 写）」一致；T9「槽[26] `+0xf0` NO / `+0xf5` YES（0x6f1792 只读）」一致；T11 四偏移 7/6/6/4 与 imul 6 条一致。审计 `#621`（deepseek，只读，无 OVERTIME）**12 TRUE / 3 FALSE**，三 FALSE 全部为**卡面措辞或审计口径**、不订正数字：① A7 卡面写「`push dword [esi+0x1ac]`」，实际是 `0x7be9f9 mov eax,[esi+0x1ac]` + `0x7be9ff push eax`（S5-5/S5-6 改按先 mov 后 push 断言）；② A8 卡面「中间无对 ecx/edx 改写」，审计按「含穿 ecx 的内存写 `0x7be9d8 mov [ecx+0xc],eax`」判 FALSE，主会话口径为**寄存器值**，S5-3/S5-4 四条字节钉复算成立；③ A14 审计报 `0x752ae6`「MISSING」，主会话 S7-7 用 rel32 解算三处字节 `e8 30 71 ce ff`/`e8 60 55 cb ff`/`e8 75 4d cb ff` 一律落到 `0x407860` ⇒ 审计漏检。另 A12 审计自打印「三宿主 vftable 安装 = 0」却判 FALSE，属其自身判定与打印不一致，主会话 S7-3 独立复算为 0/0/0。Q1/Q2/Q3 一致。**自错 4 条 0 进结论**：E1 `m38` S1-3 站点数期望 2 实为 4（漏 `0x7be6c3` 拼键那条）；E2 `m38` S1-4 的 `'word ptr [esi + 0x'` 是 `'dword ptr [esi + 0x'` 的子串，过滤过宽；E3 分体定尾口径错（QZI1）；E4 `m38` S1-5 站点数期望 5 实为 4。

**QZI9. ⚪ 收口与门禁.** R14_COMMON **§2.240** CR 保持 **1081**；GOAL **§1290** CR 保持 **337**；本段 **QZI** CR 保持 **137**；STATUS_BOARD 第 208 轮（第二段）CR 保持 **0**（开局 **251 行 < 260**，不触发归档，ARCH CR 保持 **2952**）。**如实登记**：本轮新增节 `2.240` 属 C16 表外未钉节 ⇒ 未钉节数由 0 增至 **1**，仍 **≤ C16_UNPINNED_MAX=2**，故**无需重钉 `C16_FLOORS`**（与上一段 2.239 首跑撞 `C16b unpinned 3>2` 需显式重钉的情形不同），门禁三段实跑 exit 0。

**QZI10. ⚪ 未取得.** ① 三宿主 `0x720590`/`0x752290`/`0x752ad0` 的宿主类名（体内零 vftable 安装、`0x408080`/`0x407860` 零表引用、无 imm32 可反查）；② `+0x6cc` 死存的设计意图（静态不可判）；③ `0x4035f0` 的 `0x7f` 上限与 `0x666` 阈值常量语义（R230 遗留）；④ `0x4093f0` 的 `[0x7e1760]`/`[0x7e1764]` 双指针宿主（R230 遗留）；⑤ `+0x0c` 守卫字节置位者（R228 遗留）。`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
'''
SEC_BR = '''
## 🟢 R17 第 208 轮 · 第二段（2026-11-29）· 0x7be670 两支真跨度 21/44（订正穿透口径 24/68）+ 0x7be940 把 +0x6c4/+0x6c8 作 arg4/arg5 下传 + +0xf0 是 word 低字节而 +0xf5 是 INI 落地字节 + 0x408080 三宿主零 vftable 安装

- **方法论主错 E3（已订正）**：对 je 落点 `0x7be728`/`0x7be7d0` 用「ret 后接 nop/非 call 目标定尾」的 body() 会穿到公共失败尾 `0x7be82a`，得 **68/24**（子代理 #620 T3 即此数）。改用**显式区间**后：0x402 支 **21** 条 `[0x7be7d0,0x7be82a)`、0x404 支 **44** 条 `[0x7be728,0x7be7d0)`、失败尾 3 条 `[0x7be82a,0x7be82f)` 三分闭合。**分体跨度必须用显式区间，body() 只用于整函数**。
- **槽写全表**：0x402 支 imm32 **5** 条、0x404 支 **9** 条；去重 `+0x784` **6** + `+0x788` **8** = **14** 目标、交集空、**两支均不含占位器 `0x7bf220`**（只由分支前 `0x7be6be` 装载）⇒ R224「14 解码器 + 1 占位器」在分支粒度被加强。
- **下游消费者（待办②关闭）**：解码器簇内 `+0x6c4` 3 站 / `+0x6c8` 2 站 / `+0x6cc` **1 站且只有写**。唯一消费者 `0x7be940`（90 条）：`0x7be988`/`0x7be98e` 读出两值 → `[esp+0x18]`/`[esp+0x14]` 溢出 → `0x7be9e6`/`0x7be9ea` 回读 → **六参 cdecl 的 arg4/arg5**（arg1..6 = ebx, ebp, edi, +0x6c4, +0x6c8, [esi+0x1ac]）→ `0x7bea05 jne` 二选一调 `[+0x784]`/`[+0x788]`。`+0x6cc` = 死存。
- **`0x7bd6b0` = 同一换算第二实现**：`0x7bda53`/`0x7bda67` 两条 idiv + `0x7bda6b imul` + `lea [ecx+ecx+4]` + `and 0xfffffffc` → 写 `+0x778`（行对齐字节数）；`+0x770=0x3fc` 默认 1020；四偏移站点 7/6/6/4、imul 6 条。
- **`+0xf0` / `+0xf5` 非同源开关（待办④关闭）**：两读槽对（336+247 条）对 `+0xf0` **零站点**、对 `+0xf5` **3** 站点（`0x6f13f3` 读 / `0x6f141a` 写 / `0x6f1792` 只读），写点键串 `0x842fac="AreTeamMembersRecruitable"` ⇒ `+0xf5` 是该 INI 键落地字节、读改写对在槽[25] 闭合；`+0xf0` 是 `word[+0xf0]` 低字节（`+0xf1` 已由 `0x6f07d3` 清 0），`dword[+0xec]=9` 覆盖 `+0xed..+0xef` 使 `word[+0xee]` 初值 0。
- **`0x408080` 归属收敛未闭合**：三宿主 `0x720590`(156 条,Themes)/`0x752290`(39 条,audio)/`0x752ad0`(24 条) 体内 **vftable 安装 0/0/0**，`0x408080`/`0x407860` 在 `.rdata+.data` dword 引用各 **0**（正控 `0x7fa590`=1）⇒ 二者**不能作虚函数**；`0x752290`/`0x752ad0` 唯一调用者同为 `0x406ce1`。附否决：`obj+0xd4` imm32 安装 **0** 处（两条 imm 写是 `0xbf800000`=-1.0f）。
- **判据**：`_r208/m39_suite.py` **60 断言 0 FAIL**（S1 9 / S2 6 / S3 4 / S4 3 / S5 8 / S6 6 / S7 10 / S8 9 / S9 5，含 **5 条反控**）；`ins=1150117` 全程 `disasm_lite` 64KB 分块，无整段 `detail=True`；无孤儿进程。
- **跨家族**：exec `#620`（hy4，4 回合/2.9 分钟，无 OVERTIME）T1/T2/T4/T8/T9/T11 复算全一致，T3 的 24/68 按 E3 订正；审计 `#621`（deepseek，无 OVERTIME）**12 TRUE / 3 FALSE**，三 FALSE 均属卡面措辞（A7 mov+push、A8 寄存器值口径）或审计漏检（A14 报 `0x752ae6` MISSING，rel32 实测 `0x407860`），A12 审计自打印「安装 0」却判 FALSE 属其自身不一致（S7-3 复算 0/0/0）。
- **自错 4 条 0 进结论**：E1 站点数期望 2 实为 4（漏拼键那条）；E2 `'word ptr'` 是 `'dword ptr'` 子串致过滤过宽；E3 分体定尾口径错；E4 站点数期望 5 实为 4。
- **落盘**：R14_COMMON §2.240 **CR 保持 1081**；GOAL §1290 **CR 保持 337**；LEAD_LOCK **QZH→QZI CR 保持 137**；STATUS_BOARD 第 208 轮第二段 **CR 保持 0**（开局 **251 行 < 260** 未触发归档，ARCH CR 保持 **2952**）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
- **门禁**：新节 `2.240` 为 C16 表外未钉节 ⇒ 未钉节数 0→**1**，仍 **≤ C16_UNPINNED_MAX=2**，故**未重钉 `C16_FLOORS`**（与上一段 2.239 首跑撞 `C16b unpinned 3>2` 需显式重钉不同）；三段实跑 exit 0。
- **下轮优先（业务）**：① 三宿主 `0x720590`/`0x752290`/`0x752ad0` 的类名改判据（间接槽读点 + 对象成员偏移结构收敛；`0x408080`/`0x407860` 零表引用已排 imm32 路径）；② `0x408080` 三到达点里 `0x720590` 的 `push 0x4e20` 与 `0x7522xx` 的 `push 0xbb8` 两容量常量语义；③ `0x7bda37 [+0x770]=0x3fc` 与 `+0x778` 的对齐关系下游缓冲分配点；④ `+0xf5` 写入者 `0x6f141a` 的 `0x763610` 调用语义（R209 起）。禁止元审计跑偏；已判死线继续禁投。
'''
open('_r208/sec_rc.txt','w').write(SEC_RC)
open('_r208/sec_go.txt','w').write(SEC_GO)
open('_r208/sec_lk.txt','w').write(SEC_LK)
open('_r208/sec_br.txt','w').write(SEC_BR)
h1=commit(RC,H_RC,SEC_RC.encode(),1081,'R14_COMMON')
h2=commit(GO,H_GO,SEC_GO.encode(),337,'GOAL')
h3=commit(LK,H_LK,SEC_LK.encode(),137,'LEAD_LOCK')
h4=commit(BR,H_BR,SEC_BR.encode(),0,'STATUS_BOARD')
print('SHA',h1[:16],h2[:16],h3[:16],h4[:16])
