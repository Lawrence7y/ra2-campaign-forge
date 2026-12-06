# -*- coding: utf-8 -*-
"""R280 四件套文本生成（纯数据，不做写入）"""

R14 = """
## 2.348 · R280（harness 轮次 279 接续）gamemd.exe MIX 落点全局读者普查收口（12 全局 · 无外部读者 4 个）+ 0x531680 四 CD-MIX 非空守卫 + 0x4791f0 = .?AVCD@@ slot2 热重装（7 释放 / 8 重建 / 3 失败出口）+ 关机释放段实测 35 条 + 四个登记向量同构 + ATC slot7/13/19/22/24 定名与 slot9/10/14/15/16/17 首次实测 + 0x4a1d50/0x4a1ca0/0x4a1db0 语义订正为 CRC32 累加（撤回"写流"）

**A · 开局问题与判据.** R279 的未取得项①是"8 个 MIX 落点全局的读者"。本轮问题：这些全局的读者是谁，读不到 MIX 时是硬失败还是降级，是否存在"装载前先读"的错序？判据三条：① 全指令表按地址字面量检索，命中按所在函数分窗（装载器 / 热重装 / 关机 / 守卫 / 其它），其它为空才可写"无外部读者"；② 读到全局后紧跟 (cmp reg,0 或 test reg,reg) 且随后有 je/jne 的，判"有零判分支"并给出跳转目标；③ 硬失败只认函数内 xor al,al 后紧跟 pop/add esp/ret 的出口，降级只认 je 跳过后续解引用。三条均可机械核验。

**B · 12 个 MIX 落点全局的读者分布（实测）.** 窗口定义：装载器 [0x530460,0x5312a0)、热重装 [0x4791f0,0x4796d6)、关机 [0x6be5c0,0x6be9f0)、守卫 [0x531680,0x5318c0)。

| 全局 | 名称 | 总命中 | 装载 | 热重装 | 关机 | 守卫 | 其它 |
|---|---|---|---|---|---|---|---|
| 0x884e38 | CONQMD | 6 | 3 | 0 | 2 | 1 | 0 |
| 0x884e18 | GENERMD | 4 | 2 | 0 | 2 | 0 | 0 |
| 0x884e14 | GENERIC | 4 | 2 | 0 | 2 | 0 | 0 |
| 0x884e28 | ISOGENMD | 5 | 3 | 0 | 2 | 0 | 0 |
| 0x884e24 | ISOGEN | 5 | 3 | 0 | 2 | 0 | 0 |
| 0x884e3c | CONQUER | 6 | 3 | 0 | 2 | 1 | 0 |
| 0x884e40 | CAMEOMD | 6 | 3 | 0 | 2 | 1 | 0 |
| 0x884e44 | CAMEO | 6 | 3 | 0 | 2 | 1 | 0 |
| 0x884e60 | MAPSMD | 12 | 5 | 5 | 2 | 0 | 0 |
| 0x884e64 | MAPS | 11 | 4 | 5 | 2 | 0 | 0 |
| 0x884dd8 | MULTIMD | 10 | 3 | 5 | 2 | 0 | 0 |
| 0x884e2c | MOVMD/MOVIES | 14 | 7 | 5 | 2 | 0 | 0 |

⇒ **GENERMD / GENERIC / ISOGENMD / ISOGEN 四个全局除装载器写入与关机释放外，全镜像无任何其它访问**（"其它"列全 0，且"守卫"列全 0）。这四个 MIX 加载后指针即弃用，只作为"装过没装过"的副产物存在；其内容由 0x884d90 登记向量与 MixFileClass 链表承担（R278/R279 已证 0x5b3c20 把对象挂进 0xabeff0 链）。附：0x87e738（THEME/THEMEMD 共用落点）11 条命中 = 装载 3 + 热重装 6 + 关机 0 + 其它 2（0x406da0/0x406db0，属 0x406d00 段的自带释放块，与 MIX 段落共用同一"判空→call [vptr]→写 0"形态）；0x884ddc（MULTI）7 条 = 热重装 5 + 关机 2（装载器不写它）；0x884e34（MAIN）6 条 = 热重装 4 + 关机 2（装载器不写它）。

**C · 0x531680 = 四 CD-MIX 非空守卫.** 0x531680 开始依次 mov ecx,[0x884e38] / [0x884e3c] / [0x884e40] / [0x884e44]（0x531680 / 0x5316a5 / 0x5316c1 / 0x5316dd），每段后接 cmp ecx,ebx（ebx=0）→ **je 0x5318a7**，非零则 push ebx; call 0x5b43f0; test al,al → 再 je 0x5318a7。0x5b43f0 字节 b0 01 c2 04 00 = mov al,1; ret 4 ⇒ **恒真桩**（桩的返回值恒 1，故四段实际只由"指针非空"一项决定，第二道 test 是死条件）。四段全过才 0x5316f9 起继续初始化（0x48d080 / 0x5bdf30 0x87f7e8 / 0x5fa430 0xa8eb60 / 0x697ad0 0xa8b238 …）。任一段失败 → 0x5318a7 = 32 c0 5b 81 c4 d8 00 00 00 c3 = xor al,al; pop ebx; add esp,0xd8; ret（返 false）。成功出口 0x53189d = b0 01（mov al,1）。唯一调用者 0x52c946（0x52c939 先 push 0x825d44 = "Init Bulk Data"），失败后 0x52c94d je 0x52c972 直接进对象析构（0x5256f0 / 0x535a70 四次），**不打印错误**；"Failed to initialize Rules!"（0x825d18）属 0x52cd70 的另一条失败路径（0x52c963 jne 0x52c9c4 之后 0x52c965 push 0x825d18），跨家族审计 #1030 对此收窄成立。

**D · 0x4791f0 = .?AVCD@@ 虚表 0x7e4c30 的 slot2（热重装）.** u32(0x7e4c30-4)=0x7fcc60 (COL)，u32(0x7fcc60+0xc)=0x81b940，u32(0x81b940)=0x7f9594（pTD 魔数）、0x81b948=".?AVCD@@"。表长 3：slot0=0x4790e0、slot1=0x479110、slot2=0x4791f0。首条 81 ec ac 00 00 00（sub esp,0xac），体止于 0x4796d5（c2 04 00），其后 0x4796e0 / 0x479710 是两个独立小函数（0x4796fd c3 / 0x479721 c3），不得并入。

- **释放 7 个全局，顺序固定**：0x884e2c MOVMD（0x47924e）→ 0x87e738 THEME（0x47927e）→ 0x884ddc MULTI（0x4792ae）→ 0x884dd8 MULTIMD（0x4792de）→ 0x884e64 MAPS（0x47930e）→ 0x884e60 MAPSMD（0x47933e）→ 0x884e34 MAIN（0x47936e）。每个形态为 mov eax,[G]; cmp eax,ebp(0); je 跳过; mov eax,[eax+0xc]; push eax; push 0x81c320 "     Releasing %s\\n"; call 0x4068e0; mov ecx,[G]; cmp ecx,ebp; je 跳过; mov edx,[ecx]; push 1; call [edx]; mov [G],0。
- **重建 8 个 ctor 站点**（call 0x5b3c20）：0x4793b8 MAIN.MIX(0x81c314) → [0x884e34]、0x479415 MAPSMD%02d.MIX(0x81c2ec) → [0x884e60]、0x479460 MAPS%02d.MIX(0x81c2c4) → [0x884e64]、0x4794b5 MULTIMD.MIX(0x81c284) → [0x884dd8]、0x4794eb MULTI.MIX(0x81c258) → [0x884ddc]、0x47958b THEMEMD.MIX(0x81c24c) → [0x87e738]、0x4795b6 THEME.MIX(0x81c220) → [0x87e738]、0x479656 MOVMD%02d.MIX(0x81c210) → [0x884e2c]。THEME 段由配置布尔择 MD 或非 MD：0x479530 call [edx+0x14]（0x4739f0 取到的配置对象）→ 0x47953f mov bl,al → 0x479563 test bl,bl → 0x47956a je 0x479597（非 MD 分支）。
- **失败出口实测 3 处**（不是 2 处）：0x47947b（MULTI.MIX 建失败，主会话首版漏记，审计 #1030 指出）、0x479506（MAPS%02d 建失败）、0x479671（MOVMD%02d 建失败）。三处均为 xor al,al 后接 5f 5e 5d 81 c4 ac 00 00 00 c2 04 00，且都 push 同一个串 0x81c2b4 = "     FAILED!"。⇒ **热重装是"要么 7 项全成，要么返 false"的原子操作**，不是逐项降级。
- 反控：0x4791f0 内 8 个 ctor 站点无一写 0x884e38/0x884e3c/0x884e40/0x884e44 ⇒ 四个 CD-MIX 不参与热重装，只在启动期装一次、由 0x531680 守卫。

**E · 关机释放段实测 35 条 MIX 全局.** 段起点首条释放 0x6be5db = [0x884e0c]，末条 0x6be9e9 = [0x884e04]。形态与 D 的释放一致（判空 → mov reg,[ecx] → push 1 → call [reg] → 写 0），只是跳过打印。35 个全局按序：0x884e0c / 0x884e10 / 0x884e14 / 0x884e18 / 0x884e1c / 0x884e20 / 0x884e24 / 0x884e28 / 0x887320 / 0x884e2c / 0x884e30 / 0x884e34 / 0x884e3c / 0x884e38 / 0x884e44 / 0x884e40 / 0x884e4c / 0x884e48 / 0x884e54 / 0x884e50 / 0x884e5c / 0x884e58 / 0x884e68 / 0x884e6c / 0x884e64 / 0x884e60 / 0x884ddc / 0x884dd8 / 0x884e74 / 0x884e70 / 0x884e78 / 0x884dfc / 0x884df8 / 0x884e00 / 0x884e04。紧随 0x6be9ff = [0x887324] 起转为非 MIX 释放弃用。**订正两处**：① R280 首版把窗口截在 0x6be8d0 得 24 条（截断口径），实测应以 35 条为准；② 跨家族审计 #1030 的"33 条"亦非终值，主会话逐条复算为 35。0x884e30 与 0x884e6c 全镜像各 2 条引用（本条释放 + 紧随的写 0），**无任何外部置值者**，二者在启动期恒为 0 ⇒ 对应 MIX 从未被装载，关机时的判空跳总是走跳过分支。

**F · 四个登记向量同构（含 R279 未记的 0x884dc0）.** 结构均为 DynamicVectorClass：+0 vtable、+4 数组基址、+8 容量、+0xc 允许扩容字节、+0xd 标志、+0x10 计数、+0x14 max（0xa）。

| 向量 | ctor | atexit | 数组 | 容量 | 计数 |
|---|---|---|---|---|---|
| 0x884d90 | 0x40d340 | 0x40d380 | 0x884d94?→0x884d98 | 0x884d94 | 0x884d98 |
| 0x884da8 | 0x40d440 | 0x40d480 | 0x884dac | 0x884db0 | 0x884db8 |
| 0x884dc0 | 0x40d3c0 | 0x40d400 | 0x884dc4 | 0x884dc8 | 0x884dd0 |
| 0x884de0 | 0x40d4c0 | 0x40d500 | 0x884de4 | 0x884de8 | 0x884df0 |

四个 ctor 都写 vtable 0x7e1a44、max=0xa、容量=0、计数=0，atexit 都把 vtable 改成 0x7e1a64 并清数组/容量。push_back 形态（0x53087c..0x5308ce 与 0x5309bb..0x530a0d）：读容量 [vec+8]、读计数 [vec+0x10]、cmp 后 jl 走扩容（call [vtable+8]）、否则 计数++ 并 mov [数组基址+计数*4]=obj。**0x884da8 的 push_back 站点为 0x5308ce 与 0x530a0d（MAPSMD 段与 MAPS 段）；0x884de0 的为 0x531028 与 0x531153**。反控：0x884da0（属 0x884d90 向量）与 0x884db8 不同址，两个向量不共享计数。

**G · ATC 槽语义本轮新增 11 槽.** 承 R279 的 11/12/18/25/26 五槽，本轮首次实测以下六槽并复核三槽：

| 槽 | 实现 | 字节 | 语义 |
|---|---|---|---|
| 7 | 0x4103e0 | 56 8b 74 24 0c 85 f6 75 09 b8 03 40 00 80 5e c2 08 00 / 8b 4c 24 08 8b 01 ff 50 30 83 c0 04 89 06 c7 46 04 0 33 c0 c2 08 00 | **取 arg1 的 vptr[12]（=slot12 GetObjectSize）返回值 +4 写入 arg2[0]，arg2[4]=0，返 0；arg2 空返 0x80004003**；ret 8 |
| 9 | 0x410470 | c3 | 纯 ret（无返回约定，无实参） |
| 10 | 0x410480 | c2 08 00 | ret 8（空体，吃 8 字节参数） |
| 13 | 0x410be0（ATC）/ 0x410410（AC） | ATC：56 57 8b 7c 24 0c 8b f1 57 e8→0x410410 … 三次 e8→0x4a1db0，c2 04 00 | **CRC32 累加槽**（见 H），非"写流" |
| 14 | 0x410490 | 83 c8 ff c3 | 恒返 -1（or eax,-1; ret） |
| 15 | 0x4104a0 | 33 c0 c3 | 恒返 0 |
| 16 | 0x4104b0 | 33 c0 c3 | 恒返 0（与 slot15 同字节但**不同地址**，两个独立桩） |
| 17 | 0x410440 | b0 01 c3 | 恒返 true |
| 19 | 0x4104f0 | 8b 01 83 ec 0c 8d 54 24 00 56 52 ff 50 48 … c2 08 00 | 调 this->vptr[18] 取 12 字节三元组拷到 arg1[0..8]，ret 8 |
| 22 | 0x410540 | 同 19 但 c2 04 00 | 同体，ret 4 |
| 24 | 0x410c20 | c2 04 00 | 纯 ret 4；13 个同构类**全部不覆写** |

slot19/slot22 的 call [eax+0x48] 中 eax=[ecx]=this 的 vptr、ecx=this ⇒ **0x48/4 = slot18**（即 R279 已定的默认 (0,0,0) 三元组源 0x4104c0）。slot15 与 slot16 字节相同但地址不同，不可互换。反控：AC 表长 24，u32(0x7e1f50+96) 越界读得 0x7fb160（INoticeSource COL），非 .text 地址。

**H · 0x4a1d50 / 0x4a1ca0 / 0x4a1db0 语义订正为 CRC32（撤回 R279 "写流"表述）.** R279 把三者记为"写字符串流 / 写 4 字节 / bit 打包"。本轮实测其共同下游 0x4a1de0 的全部 21 条 store 目标只有 [esi]/[esi+4]/[esi+8]/[esi+0xc] 与栈，**无任何对外缓冲写出**；0x4a1de0 尾部 0x4a1e4b call 0x4a1fb0，而 0x4a1fb0 是标准 CRC32 内层循环（not eax / and edx,0xff / xor / shr eax,8 / mov edx,[edx*4+0x81f7b4] / xor eax,edx / 收尾 not eax），表基址 0x81f7b4 的首个有效项 u32(0x81f7b8)=0x77073096（标准 CRC32 表项 1）。三者语义：0x4a1d50 = 把栈上 4 字节喂给 0x4a1de0（push 4 / push &tmp / call）；0x4a1ca0 = 单 bit 打包成字节后喂（setne bl → 计数到 4 → 搬字节 → 0x4a1d50 同源）；0x4a1db0 = repne scasb 求长后喂（strlen 版）。⇒ **ATC slot13 是把 [+0x10] dword、[+0x20] dirty 位、三串 [+0x24]/[+0x64]/[+0x3d] 累加进 CRC32 的校验槽**，与 slot26（SaveToINI）分工不同，也与"存档写流"不同。跨家族审计 #1030 独立提出该收窄，主会话复算采纳并撤回 R279 表述。

**I · 复算与控制.** _r280/m01_verify.py 45 项 PASS / 0 FAIL（读者普查 + 守卫 + 热重装 + 关机 + 向量 + slot7/13/24）；_r280/m02_exits.py 27 项 PASS / 0 FAIL（装载器 7 ret / 6 失败出口 / 11 开关 / CD 热重装 8 站点 / 四向量同构）；_r280/m03_audit_recalc.py 24 项 PASS / 0 FAIL（审计三条收窄复算 + 六槽首次实测）。正控：insn.tsv 行数 1392706、0x884d90 vtable 写链、0x884e2c 等 7 项释放序、0x81c2b4 串值、35 条释放首末地址、CRC 表项 0x77073096、0x5b3c20 全镜像 60 处。反控：0x884e68 不是"错误地址"而是独立落点（5 条：0x535010/0x53502a/0x53503d 的 0x535xxx MIX 建站点 + 关机 0x6be88c/0x6be89c）——执行卡 A 把 0x884e68 当反控前提有误，已在 A_census.txt 如实标注；0x884e6c 仅关机两条；0x5b43e0 是 b0 01 c3（裸 ret）而非 ret 4；0x531292 是 setne 出口不是失败出口；0x4791f0 内的 0x4796e0/0x479710 是两个独立函数。

**J · 跨家族审计与自抓缺陷.** 审计 #1030（deepseek，12 轮 / 563 s，OVERTIME 9.38' vs 8.0'）P1/P3/P4/P5/P6/P7 CONFIRMED，P2 结构 CONFIRMED 末句 REFUTED。三条收窄经复算采纳：① 0x4791f0 失败出口 3 处非 2 处（补 MULTI.MIX 0x4794f9）；② 0x6be5c0 之后释放序号不止 24（审计报 33，主会话复算 35，取 35）；③ 0x4a1d50/0x4a1ca0/0x4a1db0 是 CRC32 累加非写流。审计另指出"0x884e30/0x884e6c 无写者"表述不成立（0x6be73f / 0x6be8b2 就是写 0），本轮改写为"无外部置值者"。主会话自抓 5 条：① 关机窗口截在 0x6be8d0 得 24 条（真值 35）；② 0x4791f0 失败出口只数 2 处（真值 3）；③ 卡 A 给的 0x884e68 反控前提错误（该址是活跃落点），主会话改用 0x884e6c 作反控；④ 0x4103e0 的 ret 8 字节断言用 endswith 截 0x2b 长度漏掉尾部，改 0x2d；⑤ 0x4a1fb0 后的 90 填充首版数成 16 个（真值 9 个）。

**K · 未取得.** ① 0x884dc0（第三个登记向量）无任何释放点，其生命周期未定；② 0x884ddc（MULTI）与 0x884e34（MAIN）在装载器内不写，只在 0x4791f0 写，其初装路径未定；③ 0x87e738 的"其它"两条（0x406da0/0x406db0）属哪个上级函数未定界；④ ATC slot9（纯 ret）与 slot10（ret 8 空体）的实参语义与消费者；⑤ slot7 返回的 size+4 的用途（推测分配头，缺分配点交叉证据）；⑥ 0x531680 守卫失败后 0x52c972 起的析构序列对 0x530460 已建对象是否全清（本轮回溯到 0x5256f0/0x535a70 四次即止）。
"""

LEDGER = """
## §1401 · R280 MIX 落点全局读者普查收口（12 全局）＋ 0x531680 四 CD-MIX 非空守卫（0x5b43f0 恒真桩 ⇒ 第二道 test 死条件）＋ 0x4791f0 = .?AVCD@@ slot2 热重装（7 释放 / 8 重建 / 3 失败出口 = 原子）＋ 关机释放段 35 条（0x884e30/0x884e6c 无外部置值者）＋ 四个登记向量同构（补 0x884dc0）＋ ATC slot 7/9/10/14/15/16/17/19/22/24 定名 ＋ 0x4a1d50/0x4a1ca0/0x4a1db0 语义订正为 CRC32 累加
- 开局问题：R279 未取得项①"8 个 MIX 落点全局的读者"。判据：全指令表按地址字面量检索 → 按函数分窗（装载器 / 热重装 / 关机 / 守卫 / 其它）→ 其它为空才可称"无外部读者"；零判分支只认 cmp/test 后紧跟 je/jne；硬失败只认 xor al,al 后接 pop/add esp/ret 的出口。
- 读者普查（总命中/装载/热重装/关机/守卫/其它）：0x884e38 CONQMD 6/3/0/2/1/0；0x884e18 GENERMD 4/2/0/2/0/0；0x884e14 GENERIC 4/2/0/2/0/0；0x884e28 ISOGENMD 5/3/0/2/0/0；0x884e24 ISOGEN 5/3/0/2/0/0；0x884e3c CONQUER 6/3/0/2/1/0；0x884e40 CAMEOMD 6/3/0/2/1/0；0x884e44 CAMEO 6/3/0/2/1/0；0x884e60 MAPSMD 12/5/5/2/0/0；0x884e64 MAPS 11/4/5/2/0/0；0x884dd8 MULTIMD 10/3/5/2/0/0；0x884e2c MOVMD 14/7/5/2/0/0。附：0x87e738 THEME 11 = 装载 3 + 热重装 6 + 其它 2（0x406da0/0x406db0）；0x884ddc MULTI 7 = 热重装 5 + 关机 2；0x884e34 MAIN 6 = 热重装 4 + 关机 2。⇒ GENERMD/GENERIC/ISOGENMD/ISOGEN 四个全局装完即弃指针，无外部读者。
- 0x531680 守卫：mov ecx,[0x884e38]（0x531680）→ cmp ecx,ebx → je 0x5318a7；非零 push ebx; call 0x5b43f0; test al,al → 再 je 0x5318a7；四段 [0x884e38]/[0x884e3c]/[0x884e40]/[0x884e44] 顺序同构（0x531680/0x5316a5/0x5316c1/0x5316dd），全过才 0x5316f9 继续初始化。0x5b43f0 字节 b0 01 c2 04 00 = mov al,1; ret 4 ⇒ 恒真桩，第二道 test 是死条件（判据：桩体无读入参、无分支、al 恒 1）。成功出口 0x53189d = b0 01；失败出口 0x5318a7 = 32 c0 5b 81 c4 d8 00 00 00 c3。唯一调用者 0x52c946（前一条 0x52c939 push 0x825d44 "Init Bulk Data"）；失败后 0x52c94d je 0x52c972 直接析构，不打印；"Failed to initialize Rules!"（0x825d18）属 0x52cd70 的另一失败路径。
- 0x4791f0 = .?AVCD@@ slot2：u32(0x7e4c30-4)=0x7fcc60 (COL)，u32(0x7fcc60+0xc)=0x81b940，u32(0x81b940)=0x7f9594，0x81b948=".?AVCD@@"；表长 3（slot0=0x4790e0、slot1=0x479110、slot2=0x4791f0）；首条 81 ec ac 00 00 00，体止 0x4796d5（c2 04 00），0x4796e0/0x479710 是两个独立函数。
- 热重装释放序（7）：0x884e2c(0x47924e) → 0x87e738(0x47927e) → 0x884ddc(0x4792ae) → 0x884dd8(0x4792de) → 0x884e64(0x47930e) → 0x884e60(0x47933e) → 0x884e34(0x47936e)。重建 8 站点：0x4793b8 MAIN.MIX(0x81c314)→0x884e34、0x479415 MAPSMD%02d(0x81c2ec)→0x884e60、0x479460 MAPS%02d(0x81c2c4)→0x884e64、0x4794b5 MULTIMD(0x81c284)→0x884dd8、0x4794eb MULTI(0x81c258)→0x884ddc、0x47958b THEMEMD(0x81c24c)→0x87e738、0x4795b6 THEME(0x81c220)→0x87e738、0x479656 MOVMD%02d(0x81c210)→0x884e2c；THEME 段按配置布尔择 MD/非 MD（0x479530 call [edx+0x14] → 0x47953f mov bl,al → 0x479563 test bl,bl → 0x47956a je 0x479597）。
- 热重装失败出口实测 3 处：0x47947b（MULTI，首版漏记）、0x479506（MAPS%02d）、0x479671（MOVMD%02d）；三处均 xor al,al 后接 5f 5e 5d 81 c4 ac 00 00 00 c2 04 00，且 push 同一串 0x81c2b4 "     FAILED!" ⇒ 7 项全成或返 false，无逐项降级。反控：8 个 ctor 无一写 0x884e38/3c/40/44 ⇒ 四个 CD-MIX 不参与热重装。
- 关机释放段 35 条（0x6be5db [0x884e0c] … 0x6be9e9 [0x884e04]），紧随 0x6be9ff [0x887324] 转非 MIX 释放。0x884e30 与 0x884e6c 全镜像各 2 条（本条释放 + 紧随写 0），无外部置值者 ⇒ 启动期恒 0，关机判空总走跳过分支。订正：主会话首版窗口截在 0x6be8d0 得 24 条、审计 #1030 报 33 条，实测终值 35。
- 四个登记向量同构：0x884d90(ctor 0x40d340/atexit 0x40d380/数组 0x884d98/容量 0x884d94/计数 0x884d98)、0x884da8(0x40d440/0x40d480/0x884dac/0x884db0/0x884db8)、**0x884dc0(0x40d3c0/0x40d400/0x884dc4/0x884dc8/0x884dd0)**（R279 未记）、0x884de0(0x40d4c0/0x40d500/0x884de4/0x884de8/0x884df0)；四者均写 vtable 0x7e1a44、max=0xa、容量 0、计数 0，atexit 改 0x7e1a64。push_back：0x5308ce / 0x530a0d（0x884da8 向量）与 0x531028 / 0x531153（0x884de0 向量），形态为读容量/计数 → jl 走扩容 [vtable+8] → 计数++ → mov [基址+计数*4]=obj。
- ATC 槽本轮新增：slot7=0x4103e0（取 arg1 的 vptr[12] 即 slot12 GetObjectSize 返回值 +4 写 arg2[0]，arg2[4]=0，arg2 空返 0x80004003，ret 8）；slot9=0x410470（c3 纯 ret）；slot10=0x410480（c2 08 00 空体 ret 8）；slot14=0x410490（83 c8 ff c3 恒 -1）；slot15=0x4104a0（33 c0 c3 恒 0）；slot16=0x4104b0（33 c0 c3 恒 0，与 slot15 同字节不同址）；slot17=0x410440（b0 01 c3 恒真）；slot19=0x4104f0（call [vptr+0x48]=slot18 取三元组拷 12 字节，ret 8）；slot22=0x410540（同体 ret 4）；slot24=0x410c20（c2 04 00，13 类全不覆写）。反控：AC 表长 24，u32(0x7e1f50+96)=0x7fb160 越界读，非 .text。
- 语义订正（撤回 R279）：0x4a1d50 / 0x4a1ca0 / 0x4a1db0 不是"写流"，是 CRC32 累加。依据：共同下游 0x4a1de0 的 21 条 store 全部落在 [esi..]/[esp..]，无对外缓冲；0x4a1e4b call 0x4a1fb0，后者为 CRC32 内层循环（not eax / and 0xff / xor / shr 8 / 查表 [edx*4+0x81f7b4] / 收尾 not eax），u32(0x81f7b8)=0x77073096 = 标准表项 1。三者：0x4a1d50 喂 4 字节；0x4a1ca0 单 bit 打包后喂；0x4a1db0 repne scasb 求长后喂。⇒ ATC slot13 是把 [+0x10] dword / [+0x20] dirty 位 / 三串 [+0x24]/[+0x64]/[+0x3d] 累加进 CRC32 的校验槽。
- 复算与控制：_r280/m01_verify.py 45 PASS / 0 FAIL、m02_exits.py 27 PASS / 0 FAIL、m03_audit_recalc.py 24 PASS / 0 FAIL，三者 exit 0。正控含 insn.tsv 1392706 行、35 条释放首末地址、CRC 表项 0x77073096、ctor 0x5b3c20 全镜像 60 处（装载器 22 / 热重装 8）。反控：0x884e68 是活跃落点非错误地址（5 条，0x535010/2a/3d + 0x6be88c/89c）、0x884e6c 仅关机 2 条、0x5b43e0 = b0 01 c3 裸 ret ≠ ret 4、0x531292 是 setne 出口非失败出口、0x4796e0/0x479710 是独立函数。
- 审计 #1030（deepseek 12 轮 563 s，OVERTIME 9.38' vs 8.0'）：P1/P3/P4/P5/P6/P7 CONFIRMED，P2 结构 CONFIRMED 末句 REFUTED。采纳三条收窄（失败出口 3 处 / 关机释放 > 24 条 / CRC32 语义）与一条措辞订正（0x884e30/0x884e6c 改称"无外部置值者"）。自抓 5 条：关机窗口截断 24→35；失败出口 2→3；卡 A 的 0x884e68 反控前提错；0x4103e0 断言长度 0x2b→0x2d；0x4a1fb0 后 90 填充 16→9。
- 未取得：① 0x884dc0 向量无释放点；② MULTI/MAIN 的初装路径（装载器不写）；③ 0x87e738 的"其它"两条（0x406da0/0x406db0）上级函数未定界；④ slot9/slot10 实参语义与消费者；⑤ slot7 的 size+4 用途；⑥ 守卫失败后 0x52c972 析构是否全清 0x530460 已建对象。
"""

LOCK = """
## SF · R17 第 280 轮（2026-12-02）· MIX 落点全局读者普查收口（12 全局；GENERMD/GENERIC/ISOGENMD/ISOGEN 装完即弃）+ 0x531680 四 CD-MIX 非空守卫（0x5b43f0 恒真桩 ⇒ 第二道 test 死条件）+ 0x4791f0 = .?AVCD@@ slot2 热重装（7 释放 / 8 重建 / 3 失败出口 = 全成或全败）+ 关机释放段 35 条 + 四个登记向量同构（补 0x884dc0）+ ATC slot 7/9/10/14/15/16/17/19/22/24 定名 + 0x4a1d50/0x4a1ca0/0x4a1db0 订正为 CRC32 累加（撤回"写流"）

**A · 开局问题与判据.** R279 未取得①"8 个 MIX 落点全局的读者"。本轮问题：这些全局的读者是谁、读不到是硬失败还是降级、有无"装载前先读"错序。判据：① 全指令表按地址字面量检索后按函数分窗（装载器 [0x530460,0x5312a0) / 热重装 [0x4791f0,0x4796d6) / 关机 [0x6be5c0,0x6be9f0) / 守卫 [0x531680,0x5318c0) / 其它），其它为空才可称"无外部读者"；② 零判只认 cmp/test 后紧跟 je/jne；③ 硬失败只认 xor al,al 后接 pop/add esp/ret。

**B · 12 个落点全局实测读者分布.** 总命中/装载/热重装/关机/守卫/其它：CONQMD 0x884e38 = 6/3/0/2/1/0；GENERMD 0x884e18 = 4/2/0/2/0/0；GENERIC 0x884e14 = 4/2/0/2/0/0；ISOGENMD 0x884e28 = 5/3/0/2/0/0；ISOGEN 0x884e24 = 5/3/0/2/0/0；CONQUER 0x884e3c = 6/3/0/2/1/0；CAMEOMD 0x884e40 = 6/3/0/2/1/0；CAMEO 0x884e44 = 6/3/0/2/1/0；MAPSMD 0x884e60 = 12/5/5/2/0/0；MAPS 0x884e64 = 11/4/5/2/0/0；MULTIMD 0x884dd8 = 10/3/5/2/0/0；MOVMD 0x884e2c = 14/7/5/2/0/0。附 THEME 0x87e738 = 11（3/6/0/0/2：0x406da0/0x406db0）、MULTI 0x884ddc = 7（0/5/2）、MAIN 0x884e34 = 6（0/4/2）。⇒ **GENERMD / GENERIC / ISOGENMD / ISOGEN 四个全局装完即弃指针，全镜像无外部读者**；其内容由 0x884d90 登记向量与 0xabeff0 MixFileClass 链承担。

**C · 0x531680 = 四 CD-MIX 非空守卫.** 0x531680 / 0x5316a5 / 0x5316c1 / 0x5316dd 依次 mov ecx,[0x884e38]/[0x884e3c]/[0x884e40]/[0x884e44]，每段 cmp ecx,ebx → je 0x5318a7；非零 push ebx; call 0x5b43f0; test al,al → 再 je 0x5318a7。0x5b43f0 = b0 01 c2 04 00（mov al,1; ret 4）⇒ **恒真桩，第二道 test 是死条件**（桩无入参、无分支、al 恒 1）。全过才 0x5316f9 继续初始化。失败出口 0x5318a7 = 32 c0 5b 81 c4 d8 00 00 00 c3；成功出口 0x53189d = b0 01。唯一调用者 0x52c946（前一条 0x52c939 push 0x825d44 "Init Bulk Data"），失败后 0x52c94d je 0x52c972 直接析构不打印；"Failed to initialize Rules!"（0x825d18）属 0x52cd70 的另一失败路径。

**D · 0x4791f0 = .?AVCD@@ slot2 热重装.** COL u32(0x7e4c30-4)=0x7fcc60，u32(0x7fcc60+0xc)=0x81b940，u32(0x81b940)=0x7f9594，0x81b948=".?AVCD@@"；表长 3。首条 81 ec ac 00 00 00，体止 0x4796d5（c2 04 00）；0x4796e0 / 0x479710 是两个独立函数（0x4796fd c3 / 0x479721 c3）。释放 7 序：0x884e2c → 0x87e738 → 0x884ddc → 0x884dd8 → 0x884e64 → 0x884e60 → 0x884e34（站点 0x47924e/27e/2ae/2de/30e/33e/36e）。重建 8 站点：0x4793b8 MAIN.MIX → 0x884e34、0x479415 MAPSMD%02d → 0x884e60、0x479460 MAPS%02d → 0x884e64、0x4794b5 MULTIMD → 0x884dd8、0x4794eb MULTI → 0x884ddc、0x47958b THEMEMD → 0x87e738、0x4795b6 THEME → 0x87e738、0x479656 MOVMD%02d → 0x884e2c。THEME 段按配置布尔择 MD/非 MD（0x479530 call [edx+0x14] → 0x47953f mov bl,al → 0x479563 test bl,bl → 0x47956a je 0x479597）。**失败出口 3 处**：0x47947b（MULTI，首版漏记）、0x479506（MAPS%02d）、0x479671（MOVMD%02d），三处均 xor al,al 接 5f 5e 5d 81 c4 ac 00 00 00 c2 04 00 且 push 同一串 0x81c2b4 "     FAILED!" ⇒ 7 项全成或返 false，无逐项降级。反控：8 个 ctor 无一写 0x884e38/3c/40/44 ⇒ 四个 CD-MIX 不参与热重装。

**E · 关机释放段 35 条.** 0x6be5db [0x884e0c] … 0x6be9e9 [0x884e04] 共 35 条（形态：判空 → mov reg,[ecx] → push 1 → call [reg] → 写 0，无打印），紧随 0x6be9ff [0x887324] 转非 MIX 释放。清单末 8 项：0x884e70 / 0x884e78 / 0x884dfc / 0x884df8 / 0x884e00 / 0x884e04。0x884e30 与 0x884e6c 全镜像各 2 条（本条释放 + 紧随写 0），**无外部置值者** ⇒ 启动期恒 0，关机判空总走跳过分支。订正：主会话首版截在 0x6be8d0 得 24 条、审计 #1030 报 33 条，实测终值 35。

**F · 四个登记向量同构.** 0x884d90（ctor 0x40d340 / atexit 0x40d380 / 数组 0x884d98 / 容量 0x884d94 / 计数 0x884d98）、0x884da8（0x40d440 / 0x40d480 / 0x884dac / 0x884db0 / 0x884db8）、**0x884dc0（0x40d3c0 / 0x40d400 / 0x884dc4 / 0x884dc8 / 0x884dd0，R279 未记）**、0x884de0（0x40d4c0 / 0x40d500 / 0x884de4 / 0x884de8 / 0x884df0）。四者均写 vtable 0x7e1a44、max=0xa、容量 0、计数 0，atexit 改 0x7e1a64。push_back 站点：0x5308ce / 0x530a0d（0x884da8）与 0x531028 / 0x531153（0x884de0），形态 读容量 → jl 扩容 call [vtable+8] → 计数++ → mov [基址+计数*4]=obj。反控：0x884da0（属 0x884d90）≠ 0x884db8，两向量不共享计数。

**G · ATC 槽新增 9 槽定名.** slot7 = 0x4103e0（取 arg1 的 vptr[12] = slot12 GetObjectSize 返回值 +4 写 arg2[0]、arg2[4]=0，arg2 空返 0x80004003，ret 8）；slot9 = 0x410470（c3 纯 ret）；slot10 = 0x410480（c2 08 00 空体 ret 8）；slot14 = 0x410490（83 c8 ff c3 恒 -1）；slot15 = 0x4104a0（33 c0 c3 恒 0）；slot16 = 0x4104b0（33 c0 c3 恒 0，与 slot15 同字节不同址，不可互换）；slot17 = 0x410440（b0 01 c3 恒真）；slot19 = 0x4104f0（call [vptr+0x48] = slot18 取三元组拷 12 字节，ret 8）；slot22 = 0x410540（同体 ret 4）；slot24 = 0x410c20（c2 04 00，13 类全不覆写）。反控：AC 表长 24，u32(0x7e1f50+96)=0x7fb160 越界读，非 .text。

**H · 语义订正：0x4a1d50/0x4a1ca0/0x4a1db0 = CRC32 累加（撤回 R279 "写流"）.** 共同下游 0x4a1de0 的 21 条 store 全部落在 [esi..] / [esp..]，无对外缓冲；0x4a1e4b call 0x4a1fb0，后者是 CRC32 内层循环（not eax / and 0xff / xor / shr 8 / 查表 [edx*4+0x81f7b4] / 收尾 not eax），u32(0x81f7b8) = 0x77073096（标准表项 1）。三者：0x4a1d50 喂 4 字节（push 4 / push &tmp / call）；0x4a1ca0 单 bit 打包成字节后喂（setne → 4 位 → 搬字节）；0x4a1db0 repne scasb 求长后喂。⇒ **ATC slot13 = 把 [+0x10] dword / [+0x20] dirty 位 / 三串 [+0x24]/[+0x64]/[+0x3d] 累加进 CRC32 的校验槽**，既非存档写流也非 INI（slot26）。

**I · 复算与控制.** _r280/m01_verify.py 45 PASS / 0 FAIL、_r280/m02_exits.py 27 PASS / 0 FAIL、_r280/m03_audit_recalc.py 24 PASS / 0 FAIL，三者 exit 0。正控：insn.tsv 1392706 行、35 条释放首末地址、CRC 表项 0x77073096、ctor 0x5b3c20 全镜像 60 处（装载器 22 / 热重装 8）、装载器 7 ret 与 6 失败出口、11 处 call 0x4739f0。反控：0x884e68 是活跃落点（5 条 0x535010/2a/3d + 0x6be88c/89c），执行卡 A 的反控前提有误并已在其产物中如实标注；0x884e6c 仅关机 2 条；0x5b43e0 = b0 01 c3 裸 ret ≠ ret 4；0x531292 是 setne 出口非失败出口；0x4796e0/0x479710 是独立函数。

**J · 审计与自抓缺陷.** 审计 #1030（deepseek，12 轮 / 563 s，OVERTIME 9.38' vs 8.0'）：P1/P3/P4/P5/P6/P7 CONFIRMED，P2 结构 CONFIRMED 末句 REFUTED（日志归属）。采纳三条收窄（热重装失败出口 3 处、关机释放远超 24 条、CRC32 语义）与一条措辞订正（0x884e30/0x884e6c 由"无写者"改称"无外部置值者"，因 0x6be73f/0x6be8b2 本身就是写 0）。执子代理：#1028 hy4flash-free/exec R280A 14 轮 598 s、#1029 hy4flash-free/exec R280B 20 轮 356 s。主会话自抓 5 条：① 关机窗口截断 24→35；② 热重装失败出口 2→3；③ 卡 A 的 0x884e68 反控前提错（该址活跃），改用 0x884e6c；④ 0x4103e0 断言长度 0x2b 漏尾，改 0x2d；⑤ 0x4a1fb0 后 90 填充首版 16 个，真值 9 个。

**K · 未取得.** ① 0x884dc0 向量无任何释放点；② MULTI 0x884ddc 与 MAIN 0x884e34 的初装路径（装载器不写，只在热重装写）；③ 0x87e738 的"其它"两条（0x406da0/0x406db0）上级函数未定界；④ slot9（纯 ret）与 slot10（ret 8 空体）的实参语义与消费者；⑤ slot7 返回 size+4 的用途（推测分配头，缺分配点交叉证据）；⑥ 守卫失败后 0x52c972 的析构是否全清 0x530460 已建对象（本轮回溯到 0x5256f0/0x535a70 四次即止）。
"""

BOARD = """## R280（2026-12-02）· MIX 落点全局读者普查收口（12 全局；GENERMD/GENERIC/ISOGENMD/ISOGEN 装完即弃）+ 0x531680 四 CD-MIX 非空守卫（0x5b43f0 恒真桩 ⇒ 第二道 test 死条件）+ 0x4791f0 = .?AVCD@@ slot2 热重装（7 释放 / 8 重建 / 3 失败出口 = 全成或全败）+ 关机释放段 35 条 + 四个登记向量同构（补 0x884dc0）+ ATC slot 7/9/10/14/15/16/17/19/22/24 定名 + 0x4a1d50/0x4a1ca0/0x4a1db0 订正为 CRC32 累加（撤回"写流"）
- 基线状态：R14_COMMON 2.348 (CR=1081) | 台账 §1401 (CR=337) | LEAD_LOCK SF (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：R279 未取得①"8 个 MIX 落点全局的读者"。判据：全指令表按地址字面量检索后按函数分窗（装载器 / 热重装 / 关机 / 守卫 / 其它），其它为空才可称"无外部读者"；零判只认 cmp/test 后紧跟 je/jne；硬失败只认 xor al,al 后接 pop/add esp/ret
- 主结果 1（12 落点全局读者分布，总命中/装载/热重装/关机/守卫/其它）：CONQMD 6/3/0/2/1/0、GENERMD 4/2/0/2/0/0、GENERIC 4/2/0/2/0/0、ISOGENMD 5/3/0/2/0/0、ISOGEN 5/3/0/2/0/0、CONQUER 6/3/0/2/1/0、CAMEOMD 6/3/0/2/1/0、CAMEO 6/3/0/2/1/0、MAPSMD 12/5/5/2/0/0、MAPS 11/4/5/2/0/0、MULTIMD 10/3/5/2/0/0、MOVMD 14/7/5/2/0/0 ⇒ GENERMD/GENERIC/ISOGENMD/ISOGEN 装完即弃指针，全镜像无外部读者
- 主结果 2（0x531680 四 CD-MIX 守卫）：依次读 0x884e38/3c/40/44，每段 cmp ecx,ebx → je 0x5318a7；非零 push ebx; call 0x5b43f0; test al,al → 再 je。0x5b43f0 = b0 01 c2 04 00（mov al,1; ret 4）⇒ 恒真桩，第二道 test 是死条件。失败出口 0x5318a7 = 32 c0 5b 81 c4 d8 00 00 00 c3，成功出口 0x53189d = b0 01；唯一调用者 0x52c946（先 push 0x825d44 "Init Bulk Data"），失败后 0x52c972 直接析构不打印
- 主结果 3（0x4791f0 = .?AVCD@@ slot2 热重装）：COL 0x7fcc60 → pTD 0x81b940（魔数 0x7f9594）→ 名 0x81b948，表长 3。释放 7 序 0x884e2c/0x87e738/0x884ddc/0x884dd8/0x884e64/0x884e60/0x884e34；重建 8 站点 MAIN.MIX→0x884e34、MAPSMD%02d→0x884e60、MAPS%02d→0x884e64、MULTIMD→0x884dd8、MULTI→0x884ddc、THEMEMD 与 THEME→0x87e738、MOVMD%02d→0x884e2c；THEME 按配置布尔择 MD/非 MD。失败出口 3 处 0x47947b/0x479506/0x479671 均 push 0x81c2b4 "     FAILED!" ⇒ 7 项全成或返 false；反控：8 个 ctor 无一写 0x884e38/3c/40/44
- 主结果 4（关机释放段 35 条）：0x6be5db [0x884e0c] … 0x6be9e9 [0x884e04]，紧随 0x6be9ff [0x887324] 转非 MIX。0x884e30 与 0x884e6c 各 2 条（释放 + 写 0），无外部置值者 ⇒ 启动期恒 0。订正：首版截 0x6be8d0 得 24、审计报 33，实测终值 35
- 主结果 5（四个登记向量同构）：0x884d90（0x40d340/0x40d380）、0x884da8（0x40d440/0x40d480）、0x884dc0（0x40d3c0/0x40d400，R279 未记）、0x884de0（0x40d4c0/0x40d500）；均写 vtable 0x7e1a44、max=0xa，atexit 改 0x7e1a64。push_back 站点 0x5308ce/0x530a0d 与 0x531028/0x531153
- 主结果 6（ATC 9 槽定名）：slot7=0x4103e0（取 arg1 的 vptr[12]=slot12 GetObjectSize 后 +4 写 arg2[0]、arg2[4]=0，空返 0x80004003，ret 8）；slot9=0x410470（c3）；slot10=0x410480（c2 08 00）；slot14=0x410490（83 c8 ff c3 恒 -1）；slot15=0x4104a0（33 c0 c3 恒 0）；slot16=0x4104b0（33 c0 c3 恒 0，与 slot15 同字节不同址）；slot17=0x410440（b0 01 c3 恒真）；slot19=0x4104f0（call [vptr+0x48]=slot18 拷 12 字节，ret 8）；slot22=0x410540（同体 ret 4）；slot24=0x410c20（c2 04 00，13 类全不覆写）
- 主结果 7（语义订正）：0x4a1d50/0x4a1ca0/0x4a1db0 是 CRC32 累加而非"写流"。0x4a1de0 的 21 条 store 全在 [esi..]/[esp..] 无对外缓冲；0x4a1e4b call 0x4a1fb0 = CRC32 内层循环，查表 [edx*4+0x81f7b4]，u32(0x81f7b8)=0x77073096。⇒ ATC slot13 = [+0x10] dword / [+0x20] dirty 位 / 三串 [+0x24]/[+0x64]/[+0x3d] 的 CRC32 校验槽
- 复算与门禁：_r280/m01_verify.py 45 PASS / 0 FAIL、m02_exits.py 27 PASS / 0 FAIL、m03_audit_recalc.py 24 PASS / 0 FAIL，exit 0；check_disc exit 0（C16 新节 2.348 重钉后复测）；五项 CR 1081 / 337 / 137 / 0 / 2952 写入后在位
- 子代理：#1028 hy4flash-free/exec R280A-MIXREADERS 14 轮 598 s（OVERTIME 9.97' vs 8.0'）、#1029 hy4flash-free/exec R280B-ATCSLOTS 20 轮 356 s、#1030 deepseek-v4.1-flash/audit R280H-AUDIT 12 轮 563 s（OVERTIME 9.38' vs 8.0'）
- 未取得：① 0x884dc0 向量无释放点；② MULTI/MAIN 初装路径（装载器不写）；③ 0x87e738 的"其它"两条 0x406da0/0x406db0 上级函数未定界；④ slot9/slot10 实参语义与消费者；⑤ slot7 的 size+4 用途；⑥ 守卫失败后 0x52c972 析构是否全清 0x530460 已建对象
- 下轮待办：R281 gamemd.exe 静态本体取证：(1)【最高】守卫失败路径 0x52c972 起的析构序列，判定 0x530460 已建的 12 个 MixFileClass 是否被全清（否则是泄漏点）；(2) MULTI 0x884ddc 与 MAIN 0x884e34 的初装路径；(3) 0x884dc0 向量的用途与缺失释放点；(4) slot9/slot10 的实参语义与消费者；(5) 0x4a1ca0 bit 打包槽在 13 类各喂入哪几位。次优先门禁：C11 十二个永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变。
"""
