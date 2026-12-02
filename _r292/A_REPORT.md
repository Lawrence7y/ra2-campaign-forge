# R292-A 报告：HouseClass 偏移 +0x1EC 定名

## 0 结论

判定：两者都成立；名称 B 需收窄为 EXIT 移除玩家路径上的受控位重置，而不是泛化的回放启动全量重置。

定名：+0x1EC 与 +0x1ED 同族，均为玩家控制权位。+0x1EC 是本局候选/可选且仍在线的人类玩家侧标志，即运行时受控位；+0x1ED 是 INI 键 PlayerControl 的落点，即已确认/静态配置的玩家控制位。

字节级区分：+0x1EC 在 0x689e90 读 Header/StartX/StartY 并选择起始房后由 0x68ad0c 置 1，在 0x64c9f4 的 EXIT 移除玩家路径清 0，并被 0x50b730 在非单人模式下原样返回；+0x1ED 在 0x500bdd 由 PlayerControl 读取结果直接写入，在 0x5012ec 被保存，并在 0x50b743 至 0x50b74b 作为单人模式回退项。

反控：扫描口径严格匹配偏移 0x1ec，不相干偏移 0x1ee 未被命中；0x689e90 函数体内仅 1 处 +0x1EC 引用且为写，0x64c380 函数体内仅 2 处引用且为 1 读 1 写。

## 1 取证口径与复算基座

函数归属口径：从 insn.tsv 的全部 call 字面量目标构造有序集合 CALLT，对地址 a 取不大于 a 的最大 call 目标作为 fent(a)。调用者口径：穷举 call 操作数等于函数入口的指令。函数体上限取下一个 call 目标减 1。该口径与 R291 的 m21_census.py 一致。

完整入口到首条 ret 反汇编只对命中区域调用 lib.show，未对整段 .text 开 detail=True：0x689e90 至 0x68ad65 共 0x0ed8 字节，见 a_probe.txt 第 183 至 1146 行；0x64c380 至 0x64cc5e 共 0x08e1 字节，见 a_probe.txt 第 1228 至 1821 行。

| 项目 | 值 |
|---|---|
| gamemd.exe sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| insn.tsv 行数 | 1392706 |
| insn.tsv sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| EVIDENCE_R291.md sha256 | 515baa8f6d90af2f4990c911119588ff8c44f2af9d352f8e00e0f0c2831b63db |
| m21_census.py sha256 | 3c98eff481c4e34f78728dc93ade59c60f4f6f665b0fd6111506672fd0e8d9c3 |
| lib.py sha256 | a83c0afc6c7e6561a8070ffa33f56fa072b173db23bf4fc5e3c18256183aa34d |


## 2 0x689e90 函数定位与调用上下文

| 属性 | 结果 |
|---|---|
| fent(0x68ad0c) | 0x689e90 |
| 下一个 call 目标 | 0x68ad70 |
| 函数体 | 0x689e90 至 0x68ad6f，段 .text |
| ret 全集 | 0x68ad65，共 1 条 |
| 直接调用者 | 0x687853，共 1 条；所属 fent(0x687853)=0x686b20 |
| +0x1EC 引用 | 仅 0x68ad0c 一处写，无读点 |


调用者上下文三件套：

| 地址 | 原始字节 | 反汇编文本 | 说明 |
|---|---|---|---|
| 0x0068784c | 8b0d30b2a800 | mov ecx, dword ptr [0xa8b230] | caller 0x687853 in fent 0x686b20 |
| 0x00687852 | 57 | push edi | caller 0x687853 in fent 0x686b20 |
| 0x00687853 | e838260000 | call 0x689e90 | caller 0x687853 in fent 0x686b20 |
| 0x00687858 | 84c0 | test al, al | caller 0x687853 in fent 0x686b20 |
| 0x0068785a | 7472 | je 0x6878ce | caller 0x687853 in fent 0x686b20 |

读 Header/StartX/StartY 与置位链三件套：

| 地址 | 原始字节 | 反汇编文本 | 说明 |
|---|---|---|---|
| 0x00689eb9 | 6870de8300 | push 0x83de70 | push 0x83de70，解出 StartX |
| 0x00689ebe | 6868de8300 | push 0x83de68 | push 0x83de68，解出 Header |
| 0x00689ed5 | 6860de8300 | push 0x83de60 | push 0x83de60，解出 StartY |
| 0x0068ace9 | a34c3da800 | mov dword ptr [0xa83d4c], eax | 把起始房指针写入全局当前房 0xa83d4c |
| 0x0068ad04 | 8b154c3da800 | mov edx, dword ptr [0xa83d4c] | 取当前房指针到 edx |
| 0x0068ad0c | c682ec01000001 | mov byte ptr [edx + 0x1ec], 1 | 写 +0x1EC = 1，写点本体 |
| 0x0068ad18 | c680ed01000001 | mov byte ptr [eax + 0x1ed], 1 | 紧随其后写 +0x1ED = 1，双位同置 |
| 0x0068ad65 | c20400 | ret 4 | 首条 ret |

说明：0x689e90 函数体内对 +0x1EC 只有这一处写，没有读点。判据 A 所说的读完 Header/StartX/StartY 指的是函数前段对场景 INI 键的读取，不是对 +0x1EC 的读取。

## 3 0x689e90 函数体内字符串字面量全表

共 145 条 push 0x8xxxxx 形态字面量，全部解码如下。非打印字符以反斜杠转义表示。完整机器可读输出见 a_probe.txt 第 19 至 163 行。

| 地址 | 原始字节 | VA | 文本 |
|---|---|---|---|
| 0x00689eb9 | 6870de8300 | 0x83de70 | StartX |
| 0x00689ebe | 6868de8300 | 0x83de68 | Header |
| 0x00689ed5 | 6860de8300 | 0x83de60 | StartY |
| 0x00689eda | 6868de8300 | 0x83de68 | Header |
| 0x00689ef3 | 68e4bb8200 | 0x82bbe4 | Width |
| 0x00689ef8 | 6868de8300 | 0x83de68 | Header |
| 0x00689f11 | 68a8a78100 | 0x81a7a8 | Height |
| 0x00689f16 | 6868de8300 | 0x83de68 | Header |
| 0x00689f2f | 6848de8300 | 0x83de48 | NumberStartingPoints |
| 0x00689f34 | 6868de8300 | 0x83de68 | Header |
| 0x00689f4d | 6830de8300 | 0x83de30 | NumCoopHumanStartSpots |
| 0x00689f52 | 6868de8300 | 0x83de68 | Header |
| 0x00689f80 | 6824de8300 | 0x83de24 | Waypoint%d |
| 0x00689f98 | 6868de8300 | 0x83de68 | Header |
| 0x00689fca | 689ce18300 | 0x83e19c | NextScenario |
| 0x00689fcf | 689cbf8200 | 0x82bf9c | Basic |
| 0x00689fe8 | 688ce18300 | 0x83e18c | AltNextScenario |
| 0x00689fed | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a002 | 68c0418200 | 0x8241c0 | Intro |
| 0x0068a007 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a01e | 68a8d88300 | 0x83d8a8 | Brief |
| 0x0068a023 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a03c | 6888e18300 | 0x83e188 | Win |
| 0x0068a041 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a05a | 6880e18300 | 0x83e180 | Lose |
| 0x0068a05f | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a078 | 6870728100 | 0x817270 | Action |
| 0x0068a07d | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a096 | 6874e18300 | 0x83e174 | PostScore |
| 0x0068a09b | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a0b4 | 6864e18300 | 0x83e164 | PreMapSelect |
| 0x0068a0b9 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a0d2 | 6854e18300 | 0x83e154 | MultiplayerOnly |
| 0x0068a0d7 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a0f0 | 6844e18300 | 0x83e144 | TimerInherit |
| 0x0068a0f5 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a10e | 6838e18300 | 0x83e138 | EndOfGame |
| 0x0068a113 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a12c | 6894418200 | 0x824194 | Theme |
| 0x0068a131 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a13f | 6828e18300 | 0x83e128 | NewINIFormat |
| 0x0068a144 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a169 | 6818e18300 | 0x83e118 | CarryOverMoney |
| 0x0068a16e | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a1a6 | 6808e18300 | 0x83e108 | CarryOverCap |
| 0x0068a1ab | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a1c4 | 68fce08300 | 0x83e0fc | SkipScore |
| 0x0068a1c9 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a1e2 | 68f0e08300 | 0x83e0f0 | OneTimeOnly |
| 0x0068a1e7 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a200 | 68e0e08300 | 0x83e0e0 | SkipMapSelect |
| 0x0068a205 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a21e | 68d4e08300 | 0x83e0d4 | TruckCrate |
| 0x0068a223 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a23c | 68c8e08300 | 0x83e0c8 | TrainCrate |
| 0x0068a241 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a25a | 68bce08300 | 0x83e0bc | FillSilos |
| 0x0068a25f | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a278 | 68a4e08300 | 0x83e0a4 | IgnoreGlobalAITriggers |
| 0x0068a27d | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a296 | 689ce08300 | 0x83e09c | Percent |
| 0x0068a29b | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a2b4 | 6888e08300 | 0x83e088 | StartingDropships |
| 0x0068a2b9 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a352 | 6878e08300 | 0x83e078 | AllowableUnits |
| 0x0068a364 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a4ad | 6860e08300 | 0x83e060 | AllowableUnitMaximums |
| 0x0068a4c5 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a57a | 6848e08300 | 0x83e048 | TiberiumGrowthEnabled |
| 0x0068a57f | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a596 | 6834e08300 | 0x83e034 | VeinGrowthEnabled |
| 0x0068a59b | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a5b0 | 6820e08300 | 0x83e020 | IceGrowthEnabled |
| 0x0068a5b5 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a5d2 | 6804e08300 | 0x83e004 | TiberiumDeathToVisceroid |
| 0x0068a5d7 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a5f0 | 68f8df8300 | 0x83dff8 | FreeRadar |
| 0x0068a5f5 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a60a | 68ecdf8300 | 0x83dfec | HomeCell |
| 0x0068a60f | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a62c | 68e0df8300 | 0x83dfe0 | AltHomeCell |
| 0x0068a631 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a63f | 68d8df8300 | 0x83dfd8 | CivEvac |
| 0x0068a644 | 689cbf8200 | 0x82bf9c | Basic |
| 0x0068a74a | 68ccdf8300 | 0x83dfcc | ParTimeEasy |
| 0x0068a74f | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a766 | 68b4df8300 | 0x83dfb4 | ParTimeMedium |
| 0x0068a76b | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a780 | 68a8df8300 | 0x83dfa8 | ParTimeHard |
| 0x0068a785 | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a7a4 | 6894df8300 | 0x83df94 | GUI:NoUnderParTitle |
| 0x0068a7a9 | 6884df8300 | 0x83df84 | UnderParTitle |
| 0x0068a7ae | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a7c3 | 686cdf8300 | 0x83df6c | GUI:NoUnderParMessage |
| 0x0068a7c8 | 685cdf8300 | 0x83df5c | UnderParMessage |
| 0x0068a7cd | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a7e2 | 6848df8300 | 0x83df48 | GUI:NoOverParTitle |
| 0x0068a7e7 | 6838df8300 | 0x83df38 | OverParTitle |
| 0x0068a7ec | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a801 | 6820df8300 | 0x83df20 | GUI:NoOverParMessage |
| 0x0068a806 | 6810df8300 | 0x83df10 | OverParMessage |
| 0x0068a80b | 68c4df8300 | 0x83dfc4 | Ranking |
| 0x0068a82b | 6894bf8200 | 0x82bf94 | Ambient |
| 0x0068a830 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a871 | 6838058200 | 0x820538 | Red |
| 0x0068a876 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a8ab | 683c058200 | 0x82053c | Green |
| 0x0068a8b0 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a8e5 | 68dc078200 | 0x8207dc | Blue |
| 0x0068a8ea | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a91f | 6884db8100 | 0x81db84 | Ground |
| 0x0068a924 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a959 | 68d4b08100 | 0x81b0d4 | Level |
| 0x0068a95e | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a993 | 685cbf8200 | 0x82bf5c | IonAmbient |
| 0x0068a998 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068a9cd | 6854bf8200 | 0x82bf54 | IonRed |
| 0x0068a9d2 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068aa07 | 6848bf8200 | 0x82bf48 | IonGreen |
| 0x0068aa0c | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068aa41 | 6840bf8200 | 0x82bf40 | IonBlue |
| 0x0068aa46 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068aa7b | 6834bf8200 | 0x82bf34 | IonGround |
| 0x0068aa80 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068aab5 | 6828bf8200 | 0x82bf28 | IonLevel |
| 0x0068aaba | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068aae9 | 68f8de8300 | 0x83def8 | NukeAmbientChangeRate |
| 0x0068aaee | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068ab17 | 68e4de8300 | 0x83dee4 | DominatorAmbient |
| 0x0068ab1c | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068ab51 | 68d4de8300 | 0x83ded4 | DominatorRed |
| 0x0068ab56 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068ab8b | 68c4de8300 | 0x83dec4 | DominatorGreen |
| 0x0068ab90 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068abc5 | 68b4de8300 | 0x83deb4 | DominatorBlue |
| 0x0068abca | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068abff | 68a4de8300 | 0x83dea4 | DominatorGround |
| 0x0068ac04 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068ac39 | 6894de8300 | 0x83de94 | DominatorLevel |
| 0x0068ac3e | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068ac73 | 6878de8300 | 0x83de78 | DominatorAmbientChangeRate |
| 0x0068ac78 | 6888bf8200 | 0x82bf88 | Lighting |
| 0x0068acba | 68649f8800 | 0x889f64 | \x90 |
| 0x0068acbf | 68a4bf8200 | 0x82bfa4 | Player |
| 0x0068acc4 | 689cbf8200 | 0x82bf9c | Basic |


## 4 0x64c380 函数定位、调用与字符串全表

| 属性 | 结果 |
|---|---|
| fent(0x64c9f4) | 0x64c380 |
| 下一个 call 目标 | 0x64cda0 |
| 函数体 | 0x64c380 至 0x64cd9f，段 .text |
| ret 全集 | 0x64cc5e、0x64cd27、0x64cd97，共 3 条 |
| 直接调用者 | 0x6474a0、0x6475ae、0x64822f，共 3 条 |
| +0x1EC 引用 | 0x64c4fb 读，0x64c9f4 写 |


调用者上下文三件套：

| 地址 | 原始字节 | 反汇编文本 | 说明 |
|---|---|---|---|
| 0x006474a0 | e8db4e0000 | call 0x64c380 | direct caller of 0x64c380 |
| 0x006475ae | e8cd4d0000 | call 0x64c380 | direct caller of 0x64c380 |
| 0x0064822f | e84c410000 | call 0x64c380 | direct caller of 0x64c380 |
| 0x00648234 | 85c0 | test eax, eax | direct caller of 0x64c380 |

函数体内字符串字面量共 19 条，全部解码如下：

| 地址 | 原始字节 | VA | 文本 |
|---|---|---|---|
| 0x0064c3dc | 68787f8300 | 0x837f78 | DoList: Moving event from frame %d to frame %d\\n |
| 0x0064c47f | 68407f8300 | 0x837f40 | DoList: Moving EXIT event from frame %d to frame %d\\n |
| 0x0064c5af | 68247f8300 | 0x837f24 | Packet received too late!\\n |
| 0x0064c5b9 | 68f87e8300 | 0x837ef8 | --------- Event data: -------------------\\n |
| 0x0064c5cf | 68e87e8300 | 0x837ee8 | Type:       %s\\n |
| 0x0064c5dd | 68d87e8300 | 0x837ed8 | Frame:      %d\\n |
| 0x0064c5ec | 68c87e8300 | 0x837ec8 | ID:         %d\\n |
| 0x0064c5fd | 68b87e8300 | 0x837eb8 | MaxAhead=%d\\n |
| 0x0064c60e | 68ac7e8300 | 0x837eac | Frame=%d\\n |
| 0x0064c61e | 68987e8300 | 0x837e98 | FrameSendRate=%d\\n |
| 0x0064c83c | 68587e8300 | 0x837e58 | Sending game results because I quit, but didn't see completion |
| 0x0064c8ae | 68207e8300 | 0x837e20 | Exit Event: ID:%d (%s),  Event Frame:%d,  My Frame:%d\\n |
| 0x0064c930 | 680c0e8200 | 0x820e0c | Processing EXIT event on frame %d\\n |
| 0x0064ca27 | 68d84f8200 | 0x824fd8 | Computer |
| 0x0064ca5f | 68a0748300 | 0x8374a0 | D:\\ra2mdpost\\Queue.CPP |
| 0x0064ca82 | 68a0748300 | 0x8374a0 | D:\\ra2mdpost\\Queue.CPP |
| 0x0064ca87 | 68047e8300 | 0x837e04 | Removing a player %s:%d\\n |
| 0x0064ccd1 | 68a0748300 | 0x8374a0 | D:\\ra2mdpost\\Queue.CPP |
| 0x0064ccfd | 68a0748300 | 0x8374a0 | D:\\ra2mdpost\\Queue.CPP |


## 5 两个函数体内 +0x1EC 读写点与使用方式

0x689e90：唯一引用 0x68ad0c 是写。函数内没有 mov al/byte ptr [reg+0x1ec] 形式的读点，因此置 1 之后该函数不再消费该位，消费发生在 0x50b730 等外部谓词。

0x64c380：两个引用。0x64c4fb 为读，读后 test cl,cl 并以 jne 形成布尔分支，若 +0x1EC 为 0 则继续读 +0x1ED 并再次 test；两者都为 0 时跳 0x64cc3d 跳过该房事件处理，否则进入 0x64c513 处理该房事件。该位参与的是布尔选择，不参与算术，也不作数组下标。

| 地址 | 原始字节 | 反汇编文本 | 说明 |
|---|---|---|---|
| 0x0064c4fb | 8a88ec010000 | mov cl, byte ptr [eax + 0x1ec] | 读 +0x1EC 到 cl |
| 0x0064c501 | 84c9 | test cl, cl | test cl,cl |
| 0x0064c503 | 750e | jne 0x64c513 | jne 0x64c513，进入玩家侧事件处理 |
| 0x0064c505 | 8a88ed010000 | mov cl, byte ptr [eax + 0x1ed] | +0x1EC 为 0 时回退读 +0x1ED |
| 0x0064c50b | 84c9 | test cl, cl | test +0x1ED |
| 0x0064c50d | 0f842a070000 | je 0x64cc3d | 两者皆 0 则跳 0x64cc3d |
| 0x0064c513 | 8b44241c | mov eax, dword ptr [esp + 0x1c] | 玩家侧事件处理入口 |
| 0x0064cc3d | 8b442410 | mov eax, dword ptr [esp + 0x10] | 非玩家侧分支，递增循环索引 |
| 0x0064c9f4 | c686ec01000000 | mov byte ptr [esi + 0x1ec], 0 | EXIT 移除路径写 +0x1EC = 0 |
| 0x0064ca0d | e82e4cebff | call 0x501640 | 清零后调用 0x501640 |
| 0x0064ca27 | 68d84f8200 | push 0x824fd8 | push Computer 字面量 |
| 0x0064ca87 | 68047e8300 | push 0x837e04 | Removing a player 日志字面量 |

清零点路径证据：0x64c930 的日志字面量为 Processing EXIT event on frame %d；0x64c91b 与 0x64c9e2 两次比较事件类型 0x13；0x64c9f4 清零后紧跟 0x64ca0d 调用 0x501640，并把 Computer 文本拷入该房 0x15ff4 偏移，0x64ca87 记录 Removing a player。因此这是玩家退出时把该房转为电脑控制的受控位重置。

## 6 0x50b730 谓词与双字节语义

0x50b730 共 139 个直接调用点。其核心三件套如下：

| 地址 | 原始字节 | 反汇编文本 | 说明 |
|---|---|---|---|
| 0x0050b730 | a138b2a800 | mov eax, dword ptr [0xa8b238] | 读全局模式 0xa8b238 |
| 0x0050b735 | 85c0 | test eax, eax | test eax,eax，区分模式 |
| 0x0050b737 | 8a81ec010000 | mov al, byte ptr [ecx + 0x1ec] | 读 +0x1EC 到 al |
| 0x0050b73d | 7513 | jne 0x50b752 | 模式非 0 时跳 0x50b752 原样返回 al |
| 0x0050b73f | 84c0 | test al, al | 模式为 0 时测试 +0x1EC |
| 0x0050b743 | 8a81ed010000 | mov al, byte ptr [ecx + 0x1ed] | 回退读 +0x1ED |
| 0x0050b74b | 7503 | jne 0x50b750 | +0x1ED 为真则置 1 |
| 0x0050b74d | 32c0 | xor al, al | 两者皆 0 则 xor al,al |
| 0x0050b750 | b001 | mov al, 1 | mov al,1 |
| 0x0050b752 | c3 | ret  | ret |

解释：模式非 0 时谓词直接返回 +0x1EC，模式为 0 时返回 +0x1EC 或 +0x1ED。这使 +0x1EC 成为运行时玩家侧位，+0x1ED 成为静态配置的回退位。

静态配置与转换链三件套：

| 地址 | 原始字节 | 反汇编文本 | 说明 |
|---|---|---|---|
| 0x00500bbe | 68284e8200 | push 0x824e28 | push PlayerControl 键字面量 |
| 0x00500bd6 | e8158a0200 | call 0x5295f0 | call 0x5295f0 读 INI 键 |
| 0x00500bdd | 8883ed010000 | mov byte ptr [ebx + 0x1ed], al | 返回值 al 写入 +0x1ED |
| 0x005012ec | 68284e8200 | push 0x824e28 | 存档侧 push PlayerControl 键字面量 |
| 0x0050a5d0 | 8a85ec010000 | mov al, byte ptr [ebp + 0x1ec] | 转电脑前读 +0x1EC |
| 0x0050a5f4 | c685ec01000000 | mov byte ptr [ebp + 0x1ec], 0 | 转电脑清 +0x1EC |
| 0x0050a5fb | c685ed01000000 | mov byte ptr [ebp + 0x1ed], 0 | 转电脑清 +0x1ED |
| 0x0050a607 | bad84f8200 | mov edx, 0x824fd8 | mov edx, 0x824fd8，即 Computer 字面量 |

## 7 全语料写站点与读站点统计

写站点与 R291 的 m21_census 表完全对齐：对象字节写 6 处，对象 dword 写 7 处，栈局部形态排除 4 处，word 写 0 处。

| 宽度 | 数量 | 地址清单 |
|---|---|---|
| byte | 6 | 0x004f56e5 0x0050a5f4 0x0064c9f4 0x006880ad 0x006881b1 0x0068ad0c |
| dword | 7 | 0x005f7134 0x005f8bea 0x005f92b5 0x006112ec 0x00665916 0x00669805 0x006f2cd5 |


读站点统计：byte 读 92 处，dword 读 68 处，word 读 0 处。dword 读点按 R291 m17/m26/m29 的归属属于跨类偏移复用，不作为 HouseClass +0x1EC 的证据。

byte 读地址清单（92）：

0x00424af2 0x0044dbe0 0x004580d1 0x00472431 0x0049b810 0x004dbf19 0x004f19a6 0x004f7b76 0x004f856b 0x004f8668 0x004f86ce 0x004f8788 0x004f8a2e 0x004f8fe8 0x004f903f 0x004f9411 0x004f9c37 0x004f9d54 0x004f9ed2 0x004f9f0c 0x004fa0fe 0x004fa19e 0x004fa1f4 0x004fa63a 0x004faf18 0x004fb5cf 0x004fc0dd 0x004fc423 0x004fc43d 0x004fc63f 0x004fc659 0x004fcb21 0x004fcd0a 0x004fcee0 0x004fcefc 0x004fd9b0 0x004feb8c 0x00500aad 0x005016b5 0x00501705 0x00502740 0x00502e4a 0x00505189 0x00508cc7 0x00508ed1 0x00508fab 0x005094d9 0x0050970b 0x005098fe 0x0050a5d0 0x0050a7a1 0x0050b6f9 0x0050b737 0x0050c2be 0x0050e09a 0x0050e165 0x0050e232 0x0050e2f2 0x005229ec 0x00522d7b 0x0054da9b 0x005c328f 0x005c32df 0x005c33dc 0x005c342b 0x005da78f 0x005e2bbd 0x005eea33 0x005eeb0b 0x005f01a5 0x0064b331 0x0064c4fb 0x0064e299 0x00650bd3 0x006868d1 0x006869ea 0x00697ee1 0x0069b2b9 0x0069b397 0x006a55bf 0x006a57f6 0x006b1040 0x006c73f8 0x006f9f48 0x006faa37 0x006fc230 0x00701070 0x00708817 0x00710398 0x00731938 0x0073e3d5 0x00741623

dword 读地址清单（68）：

0x00415058 0x00417b63 0x00417b9b 0x00419262 0x0041aba8 0x0041b3f8 0x00422d14 0x0043fe43 0x0043ffa3 0x00443c54 0x0044533f 0x00446eb1 0x0044718f 0x0044979c 0x0044af73 0x0044afda 0x0044b148 0x0044dd75 0x004525d6 0x004832e4 0x004b5e76 0x004c7696 0x004ccbad 0x004d5461 0x004d54b3 0x004d6d45 0x004d9082 0x004d91db 0x004d9466 0x004ddfd0 0x0051812e 0x0051a8c5 0x0051bc51 0x0051bf03 0x0051feb0 0x0054b4b1 0x005b363b 0x00611338 0x0065dcf9 0x0065e46b 0x0065e809 0x0065ea62 0x0065ebe9 0x0065f2a9 0x006697cf 0x006cddb7 0x006ebe3c 0x006ef3d6 0x006f6e49 0x006f84de 0x00700287 0x0070ed8e 0x0070ee34 0x00718c9f 0x00736473 0x007366fd 0x00737af6 0x0073aa70 0x0073acd1 0x0073d6db 0x0073de34 0x0073decb 0x0073df43 0x0073e12f 0x0073e174 0x0073e283 0x0074363b 0x00747590

## 8 判据逐条核对

| 判据 | 核对 | 结论 |
|---|---|---|
| 名称 A | 0x689e90 前段读 Header/StartX/StartY 后由 0x68ad0c 置 +0x1EC=1；0x50b737 读该位，0x50b73d 在非 0 模式原样返回；0x64c4fb 与 0x64c505 将其作为玩家侧布尔。 | 成立 |
| 名称 B | 0x64c9f4 的清零位于 EXIT 事件移除玩家并转电脑的路径；同函数 0x64c4fb 用该位选择是否按玩家侧处理该房事件。需注意它不是泛化回放重置，而是 EXIT 分支上的受控位重置。 | 成立，但需收窄表述 |
| 合并判据 | +0x1EC 与 +0x1ED 同族且均为控制权位；+0x1EC 由场景起始房选择与在线状态驱动，+0x1ED 由 INI PlayerControl 驱动。 | 成立采纳 |


区分两者的字节级证据：0x68ad0c 的 c6 82 ec 01 00 00 01 置 +0x1EC，紧邻 0x68ad18 的 c6 80 ed 01 00 00 01 置 +0x1ED；但 0x500bdd 的 88 83 ed 01 00 00 只写 +0x1ED，0x64c9f4 的 c6 86 ec 01 00 00 00 只清 +0x1EC。0x50b73d 的非 0 模式裸返回只依赖 +0x1EC，模式 0 才由 0x50b743 回退到 +0x1ED。

## 9 反控与边界

- 断言 0x1ee 不被 +0x1EC 精确偏移扫描命中：PASS
- 断言 byte/dword 写站点与 R291 六加七地址集合一致：PASS
- 断言 fent(0x68ad0c)=0x689e90 且 fent(0x64c9f4)=0x64c380：PASS
- 断言 0x689e90 字面量 145 条、0x64c380 字面量 19 条：PASS
- 断言 0x689e90 无 +0x1EC 读点，仅 1 处写：PASS
- 断言 0x64c380 仅 2 处 +0x1EC 引用，1 读 1 写：PASS

边界：本卡为静态取证，未启动 gamemd.exe。名称 B 的回放重置只在 EXIT 事件类型 0x13 分支成立，不外推为所有回放启动路径。

## 10 产物清单

| 文件 | sha256 |
|---|---|
| _r292/a_probe.py | f9e2d65366d1487867c8e91b1edb991d52eb4827bfdbecd676a73868250e6035 |
| _r292/a_context.py | 4bce0520f899ca10a0ddbc1e222b684030ad27ba39b2b555ae317f42fa38c257 |
| _r292/a_probe.txt | 53e395a86e30cf1cc8495359a23d91afc4fe28f8d2d45b2fc6332bdd36f7ae6f |
| _r292/a_context.txt | 2d4cd7d049716c88076187477af7c8ddd41b53a3b022a499044ee25dd238c8b8 |


报告由 _r292/a_report.py 依据 a_probe.txt 与 a_context.txt 生成，生成时再次执行 0x1ee 反控断言。

