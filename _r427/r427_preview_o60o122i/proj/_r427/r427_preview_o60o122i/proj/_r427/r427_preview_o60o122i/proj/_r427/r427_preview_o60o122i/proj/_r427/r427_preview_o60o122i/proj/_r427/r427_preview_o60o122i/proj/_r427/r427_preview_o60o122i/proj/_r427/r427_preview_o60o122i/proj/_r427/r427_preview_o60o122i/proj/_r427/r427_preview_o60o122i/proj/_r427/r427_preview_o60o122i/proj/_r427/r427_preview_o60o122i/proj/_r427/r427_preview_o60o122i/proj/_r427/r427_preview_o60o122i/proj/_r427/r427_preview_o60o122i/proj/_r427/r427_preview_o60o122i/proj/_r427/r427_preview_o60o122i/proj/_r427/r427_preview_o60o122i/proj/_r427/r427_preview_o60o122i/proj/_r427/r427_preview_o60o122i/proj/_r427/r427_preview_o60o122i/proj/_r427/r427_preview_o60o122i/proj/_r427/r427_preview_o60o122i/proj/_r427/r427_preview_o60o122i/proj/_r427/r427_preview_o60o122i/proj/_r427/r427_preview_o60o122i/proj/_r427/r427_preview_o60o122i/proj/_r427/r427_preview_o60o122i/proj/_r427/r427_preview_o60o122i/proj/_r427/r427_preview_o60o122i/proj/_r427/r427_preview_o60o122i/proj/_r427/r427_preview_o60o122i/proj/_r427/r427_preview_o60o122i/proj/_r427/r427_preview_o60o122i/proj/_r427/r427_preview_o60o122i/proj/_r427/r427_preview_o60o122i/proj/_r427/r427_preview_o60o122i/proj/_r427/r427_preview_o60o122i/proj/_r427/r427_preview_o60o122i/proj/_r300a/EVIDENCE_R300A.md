# R300a 静态本体证据：vt==[esi] 虚表安装器与初始化器家族

轮次 R300a（当前轮次计数 296）。方法：单次流式扫描 insn.tsv + 有界 PE 小窗口读取；无 gamemd.exe 启动，无整段 .text detail 反汇编，无动态取证。

## 本轮两问与判词

问题一：0x499cc0 与 0x499da0 两个写 0x7e5b88 / 0x7e5ba0 的小函数是同一安装器克隆，还是不同的初始化器变体？
判词：H1 成立。PE 16 字节虚表块不同、首槽值不同、两个函数体立即数不同；且首槽值分别指回各自函数体本身，构成自引用初始化器(self-referential initializer)模式。

问题二：0x45eb78 写 0x7e2104 与 0x45eb9a 写 0x7e2070 是同一对象生命周期的两个阶段，还是两个无关类的二选一？
判词：卡 B 的 H2 字面表述（unrelated classes）被主会话规则 D 否证。两写确实在同一 ret 界定函数内（无中间 ret），但两张虚表前 8 槽仅 slot0 不同、slot1-7 完全相同，且两个 slot0 函数体都写回共同后继 0x7e2198。结论订正为：同族变体(shared-tail family)，共享 7 个虚方法槽与共同构造后继，仅首槽分发不同。

## 语料锚点

- TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，行数 1392706，单调，malformed 0。
- PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。

## 卡 A：自引用初始化器对

- 0x499cc9 bytes c706885b7e00，mov dword ptr [esi], 0x7e5b88；函数 0x499cc0 共 12 行，末行 c20400 ret 4。
- 0x499da9 bytes c706a05b7e00，mov dword ptr [esi], 0x7e5ba0；函数 0x499da0 共 12 行，末行 c20400 ret 4。
- PE 0x7e5b88 16 字节 c09c490050914c0050914c0050914c00，slot0 = 0x499cc0；PE 0x7e5ba0 16 字节 a09d490050914c0050914c0000000000，slot0 = 0x499da0。
- 两个 slot0 值恰为写入该虚表的函数入口地址：先写虚表指针到对象 [esi]，虚表首槽又指回该写函数，形成自引用初始化器。这是 H1 的区分性观察。
- 操作数引用计数：0x7e5b88 共 58 行、0x7e5ba0 共 52 行，全部为 mov；对 0x499cc0 / 0x499da0 的直接 call/jmp 引用均为 0（经虚表间接调用，落点留 win-main 动态）。
- 两函数体除虚表立即数外同形；PE writer 字节与 TSV 字节列逐字一致；+1 负控全部不同。
- 卡 A verdict H1，requested 80 / actual 20 轮 273 秒，无 OVERTIME（re-tool 回收数）。
- 卡 B verdict H1（同函数两阶段），requested 80 / actual 30 轮 398 秒，无 OVERTIME（re-tool 回收数）；其字面 H2 unrelated-classes 被主会话规则 D 否证，改判 shared-tail family。
- 审计 #1567 actual 24 轮 436 秒，无 OVERTIME，requested 50；P1-P7 全 PASS，附地址校正：0x7bbb01 与 0x535cf2 才是 call/jmp 行，0x7bbaf0 与 0x535cf0 是函数入口；并注明 TSV 域止于 0x7e038c，.rdata 锚点无 TSV 行是构造性限制。审计还指出卡 A 三个 PE 匹配正控因读取长度把 hex 字符串 64 当字节而误显 no，按指令前 6 字节比对实际逐字一致。

## 卡 B：共享尾部的虚表安装家族（含主会话订正）

- 0x45eb78 bytes c70604217e00，mov dword ptr [esi], 0x7e2104；0x45eb9a bytes c70670207e00，mov dword ptr [esi], 0x7e2070；同一 dword ptr [esi] 槽。
- ret 界定：最近前 ret 0x45e961，两写之间无 ret，下一 ret 0x45ebb0，故同属一个函数。
- 全局指针 0x89ddc0：0x45eb4e 读、0x45eba0 写回 esi、0x45ebb1 写 ebx（函数尾分支）。
- PE 0x7e2104 前 8 槽：0x4115a0, 0x7bbaf0, 0x7bbb90, 0x7bbcf0, 0x7bb050, 0x7bb020, 0x7bbab0, 0x7bb340。
- PE 0x7e2070 前 8 槽：0x411650, 0x7bbaf0, 0x7bbb90, 0x7bbcf0, 0x7bb050, 0x7bb020, 0x7bbab0, 0x7bb340。
- 实测：slot0 不同，slot1-7 完全相同。0x4115a0 与 0x411650 两个首槽函数体均在 [esi] 写 0x7e2198；语料中 0x7e2198 引用共 10 行。故二者是同族变体，共享 7 槽与共同后继，非无关类。卡 B 原 H2 字面（unrelated classes）被否证，改判为 shared-tail family。
- 分发槽计数：call dword ptr [eax + 0x78] 共 112 行；jmp dword ptr [eax + 0x10] 共 3 行。0x7bbafc mov eax,[esi] 后 0x7bbb01 call [eax+0x78]；0x535cf0 mov eax,[ecx] 后 0x535cf2 jmp [eax+0x10]。
- 两写与四个 PE 锚点的 +1 负控全部不同。

## 主会话规则 D 复算

- lead_recompute.py 单次流式扫描 + 有界 PE seek，1316 行结果，sha256 931d500936cab58ca97549693f33dac8ae00195cdfdbfc025c821ee54753b6ab。
- P1-P7 复算判定：P1 PASS（四写字节逐字匹配）、P2 PASS（两块不同且首槽 0x499cc0/0x499da0）、P3 PASS（自引用）、P4 PASS（同函数无中间 ret）、P5 PASS（0x7e2104 slot0=0x4115a0, slot1=0x7bbaf0）、P6 PASS（0x7bbafc 8b06 + 0x7bbb01 ff5078；0x535cf2 ff6010）、P7 PASS（八锚点 +1 负控不同）。
- ruleD_checks.txt sha256 74d0655a61741eb85a51d183c8156aefc86738ba982de111c018323e63bac07e，独立记录 P1/P4 的 ret 边界与写字节。
- 门禁复测 check_disc.py：仍恰 2 FAIL（C16 348/350 空心段，C16b 68 个未钉段）；C11 十二个 claims-none id 3,4,11,12,13,14,15,17,22,26,27,28 结构上永不 FAIL，R137 的 5 FAIL 描述已过期。本轮未改门禁与 FACT_INDEX。

## 边界与未决

- 间接调用运行期落点、对象身份、分配结果、.detour 段解码均属 win-main 动态，本静态轮不推断。
- 0x7e5b88 / 0x7e5ba0 的两个自引用初始化器由谁触发（直接引用为 0），仍需动态或外部调用者证据。
