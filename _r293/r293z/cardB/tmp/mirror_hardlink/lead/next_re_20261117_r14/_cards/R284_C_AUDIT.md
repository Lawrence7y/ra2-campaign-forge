# R284-C-AUDIT · 跨家族只读复核（46 类槽 8 归属 + 分发器 id 映射 + 槽 2 形态）

## 角色
只读审计，不写任何 _r287b 产物以外的文件，不改四件套，不改 _r284/_r286。用一条命令完成全部核验。

## 被审主张（逐条判 CONFIRMED / PARTIAL / REFUTED，附你自己跑出的数字）
A1. 46 个派生命令类 vtable 在 0x7eb84c..0x7ebf7c 步长 0x28，加基类 0x7ebe3c 共 47 个；RTTI 47/47 可解析（口径：vt-4 是 .rdata 的 COL，COL+12 是 TypeDescriptor，名字从 TD+8 起，TD 落 .data）。
A2. 46 个派生类的槽 8 互不相同；基类槽 8 = 0x4c9150，其体为 xor eax,eax ; ret（不是单字节 ret 桩）。
A3. 46 个派生类中恰有 23 个的槽 8 体是「一条 call 0x73xxxx + ret 4」或近似极短转发，映射为：Deploy->0x730af0、Guard->0x730d60、Stop->0x730ea0、AllToCheer->0x730f30、Scatter->0x730fe0、CreateTeam->0x731060、SelectTeam->0x7311c0、CenterTeam->0x7313a0、AddTeam->0x7314c0、CenterBase->0x7315a0、Alliance->0x7318f0、Delete->0x731a10、BeaconPlacement->0x731a30、PlanningMode->0x731a70、CombatantSelect->0x732280、TypeSelect->0x732cc0、HealthNav->0x733380、VeterancyNav->0x7336c0、CenterREvent->0x734120、SetStructureTab->0x7342a0、SetDefenseTab->0x7342b0、Taunt->0x7350c0、MultiplayerSync->0x735120。
A4. 其余 23 个派生类的槽 8 是自身体（不转发到 0x73xxxx）。
A5. 分发器 0x6d0680 体为 0x6d0680..0x6d09b3，末条 ret 8 @0x6d09b3，ret 前 228 条指令；公共尾起始 0x6d0995。
A6. 分发器体内对 0x73xxxx 的直接 call 共 15 处且互异，其中落在上述 23 个槽 8 处理函数上的只有 9 个（0x730af0、0x730d60、0x730ea0、0x730f30、0x731060、0x7311c0、0x7313a0、0x731a30、0x731a70）；另 6 个目标 0x730990、0x730a10、0x7310d0、0x731a50、0x731af0、0x732950 不是任何槽 8 的转发目标。
A7. 分发器体内有 6 处间接 call：0x6d06ba [eax+0x38]、0x6d0883 [edx+0x34]、0x6d08c8 [edx+0x30]、0x6d08e6 [eax+0x38]、0x6d0932 [edx+0x34]、0x6d095e [eax+0x38]。
A8. 分发器体内 cmp eax,dword ptr [0xb0cXXX] 形式的全局 id 分支共 6 处，分别落在 0xb0cb3c、0xb0c1b8、0xb0cb20、0xb0cb68、0xb0cb6c、0xb0cb38。
A9. 槽 2 形态计数：39 个纯 TXT 模板体（push TXT id / push 0x825fb8 源码串 / mov ecx,TXT 键 / call 0x734e60）、5 个 Team 类先取 [ecx+4] 再拼串、2 个直接返回静态宽字符串指针（MultiplayerSync 0x82794c "Game sync logging"、MultiplayerDebug 0x8278c0 "Multiplayer debug info"，UTF-16LE）、1 个基类转发 0x535cf0。合计 47。
A10. 44 个 TXT id 互不重复，范围 0x1815..0x2027。

## 核验要求
1. 你自己写脚本（放 _r287b/C_audit.py，输出 _r287b/C_audit.txt），一条命令跑完，不要逐条试探。
2. 每条主张给 CONFIRMED / PARTIAL / REFUTED + 你自己的实测数字。PARTIAL 要说清哪部分不成立。
3. 特别复核这三处易错点：
   - 0x4c9150 是 xor eax,eax ; ret 两条指令（历史上有人误标为单字节 ret 桩）。
   - 段归必须按 RVA（VA = 0x400000 + RVA），用 VA 直接比段会把 .text 地址误归 .data。
   - 函数体定界不能停在第一个 ret 就跨函数；对带多分支的函数要按可达路径走。
4. 反控：至少对 3 条主张给出「若成立则应观察到 X，实测 X 不成立/成立」的字节级证据。
5. 额外报告：你如果发现被审主张之外的错误，单列一节 REFUTED-EXTRA。

## 输出与交付
- cd /home/t628/projects/ra2-campaign-forge && timeout 900 python3 _r287b/C_audit.py > _r287b/C_audit.txt 2>&1
- 最终回答给出：10 条判定表、3 条反控证据、REFUTED-EXTRA 节、PASS/FAIL 汇总。
- 不得修改 _r287b/ 以外任何文件。不得运行 re-tool。不得触碰 lead/ 下任何文件。
