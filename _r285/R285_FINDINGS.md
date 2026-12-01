# R285 · gamemd.exe 热键命令表：INI 键串 → 注册 → 查找 → 执行

镜像 ra2bench/gamemd.exe，sha256 前 16 位 73201cc021497c95，ImageBase 0x400000。
本轮问题：0x87f680 的 8 字节记录到底是什么，46 个命令类的 INI 键串从哪来，热键按下后如何查到并执行命令。

## 1 · 0x87f680 记录布局（订正 R284 的推测方向）

插入侧（0x533d20 体内）：
- 0x533e74 `mov dword ptr [edx + eax*8], edi` —— 写记录 +0，edi = 0x5276d0 返回的 INI 值指针
- 0x533e83 `mov dword ptr [edx + ecx*8 + 4], esi` —— 写记录 +4，esi = `[0x87f65c + i*4]` 命令对象指针

查找侧（0x5fb320 体内）：
- 0x5fbbf7 `mov ecx, dword ptr [ebp + esi*8 + 4]` —— 用记录 +4 与输入键比较
- 0x5fbc0b `mov esi, dword ptr [ebp + esi*8]` —— 从记录 +0 取命令对象

结论：记录 = { +0 : INI 热键值指针（小写折叠后的键串）, +4 : CommandClass 对象指针 }。
R284-A 卡面把两字段方向记反了一格，本轮以字节序订正。

排序键（0x48bc20）只解引用记录 +0，故表按 INI 键串字典序，不按命令对象。

## 2 · 46 个命令类的 INI 键串（slot1）

槽 1 有两种形态：
- 字面量形态：`mov eax, <静态串地址> ; ret`（41 类），如 0x535ea0 → 0x827048 "InfantryTab"
- 格式串形态：`mov eax,[ecx+4] ; push eax ; push <fmt> ; push 0xa8f5b4 ; call 0x7c8ef4 ; mov eax,0xa8f5b4 ; ret`（5 类）
  CreateTeam 0x535c20 → "TeamCreate_%d"，SelectTeam 0x535fe0 → "TeamSelect_%d"，AddTeam 0x5360d0 → "TeamAddSelect_%d"，
  CenterTeam 0x5361c0 → "TeamCenter_%d"，Taunt 0x5362b0 → "Taunt_%d"。
  共用格式化缓冲 0xa8f5b4（10 处 dword 引用，全部落在这 10 个槽 1 函数内）。

键串均唯一：46 个类 → 46 个不同键串（Team 家族靠 %d 后缀区分实例，与 R284 的「id 是类内变体序号」一致）。

INI 上下文：文件名 0x827b88 "KEYBOARDMD.INI"，节名 0x827b80 "Hotkey"，失败串 0x827b60 "Unable to load KEYBOARDMD.INI"。
消费链：0x4739f0 载入 INI → 0x4741f0(ecx=INI 对象, arg1=节名, arg2=缓存指针, arg3=?) 枚举节，返回 0 失败 / 非 0 成功 /
2 表示 "Digest" 校验串（0x81bfe0）不匹配且该串是 MD5 形态常量 0x67452301/0xefcdab89/0x98badcfe/0x10325476/0xc3d2e1f0。

## 3 · 注册与查找的四个容器成员

- 0x538980（find4）：在 0x87f658 命令对象数组里按键名找对象
- 0x5388a0（sortedfind）：先 0x7c8b48 排序（比较器 0x48bc20）再二分
- 0x5387d0（insert8）：8 字节记录插入
- 0x538b80（grow8）：扩容，0xa 为默认增量

0x87f680 的五个全局：base 0x87f680 / count 0x87f684 / cap 0x87f688 / sortedflag byte 0x87f68c / step 0x87f690。
全镜像指令级引用 137 处（m6 实测）：base 47、count 41、cap 5、sortedflag 20、step 24。
消费者函数：0x48bb60（按键查记录）、0x55dee0（槽 1 写回 INI）、0x5fb320（消息 0xa3 热键分发）。

## 4 · 分发函数 0x5fb320

- 唯一注册点 0x5fbef0：`mov edx, 0x5fb320 ; mov ecx, 0xa3 ; ... ; call 0x622650`，即消息 id 0xa3 的处理函数。
  0x5fb320 在全镜像作为 dword 常量只出现 1 次（m20 G1）。
- 入口 0x5fb320 先做一次 0x622b50 判定，再按 edi 键码分派（0x466 / 0x111 / 0x464 / 0x465 / 0x467 / 0x497 等）。
- 查表段 0x5fbbac：count<=0 直接返回；sortedflag==0 则 `push 0x48bc20 ; push 8 ; push count ; push base ; call 0x7c8b48`，
  随后置 step=0、sortedflag=1，再线性扫记录 +4 找键。
- 命中后 0x5fbc0b 取记录 +0 的命令对象，0x5fbc4e `call 0x5fc120` 做 8 字节粒度二分定位，
  0x5fbc71..0x5fbc8d 逐记录 8 字节前移压缩，0x5fbc98 递减 count，0x5fbcad 清尾记录 +4，0x5fbdea 清 sortedflag —— 这是"一键解绑/重绑"路径。
- 插入路径 0x5fbd92：容量不足时 `push 0xa ; call 0x538b80` 扩容，写 +0/+4，count++，sortedflag 清 0。
- 成功返回 `mov eax,1 ; ret 0x10`（0x5fbdf1 / 0x5fbdfd）。

## 5 · 46 类 9 槽虚表语义（以 0x7eb84c CreateTeam 与 0x7eb874 SetInfantryTab 双类实测）

| 槽 | CreateTeam | SetInfantryTab | 语义 |
|---|---|---|---|
| 0 | 0x535cd0 | 0x538420 | 删除析构：写基类表 0x7ebe3c，flag&1 时 0x7c8b3d 释放，ret 4 |
| 1 | 0x535c20 | 0x535ea0 | INI 键串生成（字面量或 sprintf 到 0xa8f5b4） |
| 2 | 0x535c40 | 0x535eb0 | 显示名键串（TXT_* / Cmnd:* / GUI:* 三族），44/46 有值 |
| 3 | 0x535c70 | 0x535ed0 | 描述键串（TXT_*_DESC） |
| 4 | 0x535c90 | 0x535ef0 | 描述串第二形态（TXT_*_DESC 长名） |
| 5 | 0x535bd0 | 0x535bd0 | 可用性判定 1：`xor al,al ; ret 4`（33 类共用），5 类覆写为位测试 |
| 6 | 0x535be0 | 0x535be0 | 可用性判定 2：`not eax ; shr eax,0xb ; and eax,1 ; ret 4`（36 类共用），2 类覆写 |
| 7 | 0x535bf0 | 0x535bf0 | 可用性判定 3：`xor al,al ; ret 4`（全类共用） |
| 8 | 0x535cc0 | 0x535f10 | 执行体：46 类各不相同（如 CreateTeam `mov ecx,[ecx+4] ; call 0x731060`；Delete `call 0x731a10`） |

槽 5 的 5 个覆写：0x536710 PlanningMode（`test ah,7`）、0x5367e0 CombatantSelect、0x536880 TypeSelect、0x536940 HealthNav、
0x5369e0 VeterancyNav（后四个均为 `shr eax,8 ; and eax,1`）。槽 6 的 2 个覆写：0x536730 PlanningMode、0x536890 TypeSelect。

## 6 · 查找 → 执行的实际调用点

0x48bb60 是唯一按键查表的函数（唯一调用者 0x5fbb66）。它在命中后：
- 0x48bc01 判命中项非空 → 0x48bc05 写 step 缓存 → 0x48bc0b `lea eax,[ecx+4]`（命令对象）→
- 0x48bc10 `mov edx,[ecx]` → 0x48bc13 `call dword ptr [edx + 0x14]` —— **槽 5**，即执行前先问"该命令此刻可用否"。

Card B 报的「0x5fb995 call [edx+4] 是分发时调用 Execute」经主会话复算证伪：
该指令在 0x5fb98b 取记录 +4（命令对象）、0x5fb993 `mov edx,[ecx]`（取 vtable）后调 **槽 1**，
紧跟 0x5fb998 push eax（键串）与 0x5fb999 push 0x827b80（"Hotkey"）、0x5fb9a2 call 0x5275c0 —— 这是**把键串写回 INI**，
不是执行。执行侧调用槽 8 的站点不在此函数内。

## 7 · 复算终态

- _r285/m22_final.py：38 PASS / 0 FAIL
- _r285/m25_slotmap_fixed.py：8 PASS / 0 FAIL
- _r285/m23_auditrecalc.py：5 PASS / 0 FAIL（对 Card A/B 结论的独立复算）
- 全局引用普查 m6：137 处，五个全局各自的读写分布实测

## 8 · 本轮排除与仍缺

已排除：槽 1 不是执行入口；`call [reg]`（disp=0）在消费者函数体内为 0 处；0x535cd0 是代码不是 dword 表；
R284 记录的记录字段方向（+0 命令对象 / +4 键）被字节序推翻。

仍缺：① 槽 8（Execute）的调用站点（不在 0x5fb320 内，需追 0x731060/0x7311c0 一族）；② 0x4741f0 返回 2 的 Digest 校验路径消费者；
③ 0x533d20 的第三个调用者 0x5fb6dd / 0x5fba32 与 0x5fb320 的关系；④ 槽 2 的 2 个无显示名类（MultiplayerSync / MultiplayerDebug）原因。
