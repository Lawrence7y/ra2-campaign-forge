# R291 卡 C 跨家族只读审计报告（家族 deepseek · model work/cn:deepseek-v4.1-flash）

角色 = audit，只读。本轮未修改任何仓库文件，唯一写入产物即本文件。
未派发子代理（harness-mem-budget 报 MemAvailable=1166.1MB, MAX_SUBAGENTS=3，本任务无需并发）。

## 0. 取证基座与输入状态

- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  - 大小 4825360 字节，sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 指令索引 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  - 41996367 字节，1392706 行，sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- 主会话脚本 _r291/m01..m14 全部存在；m14_verify.py 已读，其断言值与本审计逐条对照过（见第 5 节）。
- 执行卡 A 产物 _r291a/ 为空目录，执行卡 B 产物 _r291b/ 为空目录：按调度卡「缺则跳过并注明」处理，本报告不引用二者。

PE 辅助 _r287b/lib.py 的 r2o/rd/dis 本轮用于按需小窗口反汇编（每窗口 <=0x320 字节，capstone detail=False），未对 .text 整段开 detail。

## 1. P1 —— +0x1ED 来自 INI 键 PlayerControl

### 主会话断言
0x500bbe push 0x824e28（该地址字符串等于 PlayerControl）→ 0x500bd6 call 0x5295f0 → 0x500bdd mov byte ptr [ebx + 0x1ed], al。

### 我算出的值
- rd(0x500bbe,5) = 68 28 4e 82 00，即 push 0x824e28。
- rd(0x824e28,14) = b"PlayerControl\x00"，字符串相等成立。
- rd(0x500bd6,5) = e8 15 8a 02 00，rel32 = 0x500bdb + 0x00028a15 = 0x5295f0，与 insn.tsv 第 4 列 0x5295f0 一致。
- rd(0x500bdd,6) = 88 83 ed 01 00 00，即 mov byte ptr [ebx+0x1ed], al。
- 基址：0x500b4d mov ebx, ecx（函数入口 0x500b40 的 this），0x500b40 有 3 个调用者（500a9f / 500b25 / 59a1a8），符合 House INI 读取成员的调用形态；0x824724 = D:\ra2mdpost\House.CPP。
- 字节序链完整：0x500bb4 call 0x5276d0（取节名到 [esp+0x38]）→ 0x500bbc push 0 → 0x500bbe push 0x824e28 → 0x500bcf push eax(节名缓冲) → 0x500bd6 call 0x5295f0 → 0x500bdb test al,al → 0x500bdd 存 al → 0x500be3 je 0x500c51。
- 被调 0x5295f0 的形态：入口 83 ec 0c / 33 c0 / push ebx / push ebp / mov ebp,[esp+0x18]=入口[esp+4] 为第一参数（节名串）；0x529607 mov edx,[esp+0x24]=入口[esp+8] 为第二参数（键名串）；结尾 0x529756 ret 0xc，即三参数 cdecl；0x52974b mov al, byte ptr [esp+0x28]，此时 esp = 入口-0x1c，故 [esp+0x28] = 入口[esp+0xc] = 第三参数的低字节。调用点在 0x500bbc 压 0，故缺省返回 0。结论：0x5295f0 形如「(节名, 键名, 缺省字节) → 布尔字节」的通用 INI 取值 helper，0x5295f0 在整张索引中有 651 个直接调用者，是库函数而非 House 专用。
- +0x1ED 的全部字节写站点（位移恰为 +0x1ed 且写字节，共 5 处，其余 3 处为 cmp 读）：
  - 0x4f56eb mov byte ptr [ebp+0x1ed], bl        —— ctor 0x4f54a0，bl=0，清
  - 0x500bdd mov byte ptr [ebx+0x1ed], al        —— 本条命题，INI 值
  - 0x50a5fb mov byte ptr [ebp+0x1ed], 0         —— 清
  - 0x68810f mov byte ptr [ebp+0x1ed], 1         —— 循环 1 内，与 0x688109 mov [0xa83d4c],ebp 相邻，把被选中房强制置 1
  - 0x68ad18 mov byte ptr [eax+0x1ed], 1         —— eax = [0xa83d4c]（玩家指针），强制置 1
  - 读站点（非写）：0x4fc42c、0x4fc648 cmp byte ptr [eax+0x1ed],0；0x508ccf cmp byte ptr [esi+0x1ed],bl。

### 判定：CONFIRMED
三处字节、目标地址、字符串内容、基址身份均复算一致；+0x1ED 的写站点清单已穷举（5 写 3 读）。

### 口径风险
1. 「来源」一词过强。INI 值只是初值：0x68810f 与 0x68ad18 都会把玩家房无条件强制置 1，0x50a5fb 会清 0。所以 +0x1ED 的最终语义是「当前玩家」，而不是「INI 键 PlayerControl 的值」；INI 键只是其中一条写入路径，且可被后续强制写覆盖。
2. 哪些写入路径在运行时先后执行，静态数据无法定序（本轮禁止动态验证），因此不能断言 INI 是 authoritative 来源。
3. 0x50a5fb / 0x50a5f4 所在函数的 ebp 是否为 HouseClass 我未在本轮预算内证明（该函数是读 [0xa8b238] 的那一族，启始点最近的直接 call 目标是 0x50a5c0，属跳转目标而非函数入口）。此点不影响本条判定，但列写入站点归属时属未证项。

## 2. P2 —— 两循环与 +0x1EC 的 1/0 两值

### 主会话断言
0x687f10 第一循环（元素 0xa8da78 / 计数 0xa8da84）建的每个 HouseClass 在 0x6880ad 置 +0x1EC=1；第二循环（元素 0xa8b29c / 计数 0xa8b274 / 上界 0xa8b2bc 即 8 槽）建的每个 HouseClass 在 0x6881b1 置 +0x1EC=0。

### 我算出的值
第一循环（0x687f10 函数体内）：
- 0x687f15 mov edi, dword ptr [0xa8da84]          计数
- 0x687f23 jle 0x687f3f                            计数<=0 时跳过预扫描
- 0x687f25 / 0x687f2a / 0x687f2d                 元素表 0xa8da78 + esi*4，预扫描 cmp [ecx+0x4b], -3
- 0x687f53 jle 0x68814c                            计数<=0 时直接跳到 0x68814c
- 0x687f5d mov esi, dword ptr [0xa8da78]           主循环元素基
- 0x687f9b-0x687fa0 push 0x160b8 / mov ebx,[esi+eax*4]  取被选中元素，分配 90296 字节（0x160b8）
- 0x687fc3 call 0x4f54a0 → 0x687fc8 mov ebp,eax    HouseClass 构造，ebp 为对象
- 0x6880ad c6 85 ec 01 00 00 01                   mov byte ptr [ebp+0x1ec], 1
- 0x688141 dec eax / 0x688146 jne 0x687f5d         每轮递减计数，回边到 0x687f5d
  结论：计数 0xa8da84、元素 0xa8da78、每轮 ctor 成功路径必过 0x6880ad，均成立。
- 附带发现（不改变命题）：0x6880f8-0x68810f 内 test eax,eax / jne 0x688116，仅在 [esp+0x10]==0（即本轮被选中的那一个）时执行 0x688109 mov [0xa83d4c],ebp 与 0x68810f mov byte [ebp+0x1ed],1。这才是「玩家房」的落点。

第二循环：
- 0x68814c mov ecx, dword ptr [0xa8b274]           计数
- 0x688154 mov dword ptr [esp+0x20], ecx
- 0x688158 mov ebx, 0xa8b29c                        元素基指针
- 0x68815d cmp eax, dword ptr [esp+0x20] / 0x688161 jge 0x6882c2
- 0x688167 mov edi, [ebx]；0x688169 cmp edi,-1 je 0x6882c2；0x688172 cmp edi,-3 je 0x6882c2（跳过空/无效槽）
- 0x68817b mov esi, [ebx+0x20]；0x6881a0 call 0x4f54a0 → 0x6881a5 mov ebp,eax
- 0x6881b1 c6 85 ec 01 00 00 00                   mov byte ptr [ebp+0x1ec], 0
- 0x6882c2 add ebx,4 / 0x6882c5 cmp ebx, 0xa8b2bc / 0x6882cb jl 0x68815d   回边
- 0xa8b2bc - 0xa8b29c = 32，32/4 = 8 槽，成立。

### 判定：字节与边界 CONFIRMED；语义解释 PARTIAL
- 事实层成立：两循环的 ctor 返回值分别被 0x6880ad 置 1、0x6881b1 置 0，字节 885 与 c6 85 形式均已复算（含 0x6881b1 的 c6 85 ec 01 00 00 00）。
- 但「+0x1EC 区分场景房与槽位房」这一解释只被代码结构「支持」，未被静态证据「证明」：
  a) +0x1EC 的字节写站点共 6 处（ctor 清 0 / 0x6880ad 置 1 / 0x6881b1 置 0 / 0x68ad0c 置 1 / 0x50a5f4 清 0 / 0x64c9f4 清 0），并非只有两处，所以它不是二值划分的不动点，运行期可被 0x68ad0c（对 [0xa83d4c] 玩家房）与 0x50a5f4 / 0x64c9f4 改写。
  b) 两循环的差异还可能只是「按场景 Houses 列表造房」与「按 8 个国家槽造房」的创建来源差异，而不是该字节的语义；命名「场景房/槽位房」属推断，静态证据只能给出「由哪个循环创建」。
- 精度修正（重要，主会话未提）：第二循环的计数 0xa8b274 不是有效上界。0x688161 jge 与 0x688169/0x688175 的 je 都跳到 0x6882c2，而 0x6882c2 是回边（add ebx,4 / cmp ebx,0xa8b2bc / jl 0x68815d）。因此计数耗尽或遇到 -1/-3 槽都不会退出循环，只是继续推进 ebx，循环必然走满 8 槽（0xa8b29c → 0xa8b2bc）才结束。命题写「计数 0xa8b274 / 上界 0xa8b2bc 即 8 槽」在结果上正确（有效界就是 8 槽），但把计数当成上界会误导：计数只决定「空转次数」，不决定终止。

## 3. P3 —— 0x50b6f0 双分支与区分力

### 主会话断言
模式全局 [0xa8b238] 为 0 时返回 (byte[ecx+0x1EC] || byte[ecx+0x1ED])；非 0 时返回 (ecx == [0xa83d4c])。

### 我算出的值（逐字节）
- 0x50b6f0 a1 38 b2 a8 00        mov eax, dword ptr [0xa8b238]
- 0x50b6f5 85 c0                 test eax,eax
- 0x50b6f7 75 1d                 jne 0x50b716
- 0x50b6f9 8a 81 ec 01 00 00     mov al, byte ptr [ecx+0x1ec]
- 0x50b6ff 84 c0                 test al,al
- 0x50b701 75 0d                 jne 0x50b710
- 0x50b703 8a 81 ed 01 00 00     mov al, byte ptr [ecx+0x1ed]
- 0x50b709 84 c0                 test al,al
- 0x50b70b 75 03                 jne 0x50b710
- 0x50b70d 33 c0                 xor eax,eax
- 0x50b70f c3                    ret                     ← ret #1（返回 0）
- 0x50b710 b8 01 00 00 00        mov eax,1
- 0x50b715 c3                    ret                     ← ret #2（返回 1）
- 0x50b716 8b 15 4c 3d a8 00     mov edx, dword ptr [0xa83d4c]
- 0x50b71c 33 c0                 xor eax,eax
- 0x50b71e 3b ca                 cmp ecx,edx
- 0x50b720 0f 94 c0              sete al
- 0x50b723 c3                    ret                     ← ret #3
- 该区间内 ret 恰为 3 条（0x50b70f / 0x50b715 / 0x50b723），无第 4 条出口。
- 0x50b6f0 在索引中共 217 个直接调用点，是热点谓词；0xa83d4c 在 0x68ace9 由 mov eax,[edx+eax*4] 赋值、并在 0x688109 被赋 ebp，与玩家指针吻合。

### 判定：字节与双分支结构 CONFIRMED；命名与「区分力」PARTIAL / 高风险
静态事实：
- 模式 0 分支确实等价于 (ecx+0x1ec != 0) || (ecx+0x1ed != 0)。
- 模式非 0 分支确实等价于 (ecx == 玩家指针)。
- 两者语义不同，同一函数在不同全局模式返回不同含义。

区分力评估（自行计算，不复述主会话）：
- 0x6880ad 对第一循环造的每个房都置 +0x1EC=1，而战役场景里的房全部出自第一循环，故模式 0 下该谓词对「所有场景房」都为真。
- 唯一能把玩家房与 AI 房分开的位是 +0x1ED：其 5 个写站点中，置 1 的两处（0x68810f、0x68ad18）都以 [0xa83d4c] 玩家房为对象，据此 +0x1ED 实际就是「本地玩家」位。
- 于是模式 0 下本谓词的判别力坍缩为：返回 1 = 「玩家 或 任一场景房」，在战役场景中几乎恒真；它能区分的是「场景房 vs 无房的空槽」，不是「玩家 vs 非玩家」。模式非 0 分支才给出真正的玩家判定。

口径风险（我认为本轮最需要写进卡面的一条）：
1. 历史命名 HouseClass::IsPlayerControl 只在模式非 0 分支下成立。若把该名字当成模式 0 的语义，就会得出「AI 房也是受控玩家」的错误结论，217 个调用点中任何在战役路径上被走到的地方都会被误标。建议卡面改口径为「模式相关谓词：模式非 0 → 指针等于玩家；模式 0 → 玩家位或场景房标记位」，或直接拆成两个语义条目。
2. +0x1EC 在模式 0 分支里对战役路径是冗余项（因为恒真），因此不能把「0x1EC=1」当作玩家/可控制性的判据；它更可能是「本房由场景 Houses 列表实例化」的标记，或「该房参与战役逻辑」的标记，具体语义需要更多写站点（0x68ad0c、0x50a5f4、0x64c9f4 三处）的调用上下文才能定，不在本卡范围。
3. 模式全局 0xa8b238 取值语义（0=战役 / 非 0=遭遇战或联机）本轮未验证，只依据主会话命名；这是整条命题的上游假设，建议卡面显式标注为「待定」。

## 4. P4 —— ctor 用 bl（ebx=0）清三个字节

### 主会话断言
0x4f56e5 / 0x4f56eb / 0x4f56f1 是 HouseClass ctor 0x4f54a0 用 bl（此时 ebx=0）清 +0x1EC / +0x1ED / +0x1EE。

### 我算出的值
- rd(0x4f56e5,6) = 88 9d ec 01 00 00   mov byte ptr [ebp+0x1ec], bl
- rd(0x4f56eb,6) = 88 9d ed 01 00 00   mov byte ptr [ebp+0x1ed], bl
- rd(0x4f56f1,6) = 88 9d ee 01 00 00   mov byte ptr [ebp+0x1ee], bl
- rd(0x4f54a7,3) = 8b e9   mov ebp,ecx，即 ebp = this，三处基址同源。
- rd(0x4f54b2,2) = 33 db   xor ebx,ebx，恰恰就在 ctor 开头（0x4f54a2 之后、0x4f54b4 之前）。
- ebx 在 0x4f54b2..0x4f571f 区间内没有任何「目的操作数为 ebx/bl/bh/bx」的写入指令：严格过滤（mov/or/and/xor/add/sub/inc/dec/lea/pop/shl/shr/sar，第一操作数为 ebx 族）后仅剩 0x4f54b2 xor 与若干 push ebx（push 的 ebx 是源不是目的）。0x4f54b7 起到 0x4f561d 的 13 次 push ebx 全是把 0 当实参传下去。
- 区间内 13 次 call 不破坏 ebx：
  - 0x510640 自身有 push ebx @0x5106e0 与 pop ebx @0x510726，保存/恢复；
  - 0x510550 全程（多个 ret 落在 0x51057e..0x510637，函数长约 0xE7 字节，已全扫）既没有 push ebx 也没有任何 ebx 目的写入，只用 eax/edx/esi/ecx，实际不碰 ebx；
  - 0x510690 亦在 push ebx / pop ebx 对之间。
  故到 0x4f56e5 时 ebx 仍为 0，bl=0。
- 上下文旁证：0x4f56cd/0x4f56d3/0x4f56df 亦把 ebx 存入 [ebp+0x1d8]/[ebp+0x1dc]/[ebp+0x1e4]（零初始化一族），0x4f56f7 清 +0x1ef、0x4f56fd 置 +0x1f0=1，构成连续字段初始化块。

### 判定：CONFIRMED
三处字节、ebp=this、ebx=0 均复算成立；且 ebx 零值在区间内不被任何指令或 13 个被调函数破坏，这一点比主会话仅指出 0x4f54b2 更强。

### 口径风险
无实质风险，仅一处措辞：三字节是 +0x1EC/+0x1ED/+0x1EE 依次清零，但 +0x1EE 与 +0x1EF 都被清、+0x1F0 被置 1，说明该字段块并非「三字节组」，引用时不要把它当独立结构体。

## 5. 与主会话 m14_verify.py 的一致性核对

我读了 _r291/m14_verify.py，其 V2 段断言值与我的复算逐条相同（含 0x500bbe=68284e8200、0x500bd6=e8158a0200、0x500bdd=8883ed010000、0x6880ad=c685ec01000001、0x6881b1=c685ec01000000、0x68810f=c685ed01000001、0x68ad0c=c682ec01000001、0x68ad18=c680ed01000001、0x50a5f4/0x50a5fb 皆清、0x64c9f4=c686ec01000000、0x4f56e5..f1=889dec/ed/ee010000）。m14 的 V5 断言「0x500b40 恰好 3 个直接调用者」我也复算为 3（500a9f / 500b25 / 59a1a8），一致。
不一致或主会话未覆盖之处只有 2 点，均为口径而非字节：
1. m14 V1 的引用地址表里含 0x68810f 但未把 0x68810f 列入「+0x1EC 写站点」讨论，导致卡面可能漏掉「+0x1ED 被强制置 1」这条关键路径（本报告第 1、3 节已补）。
2. 第二循环计数不是有效上界（见 2 节精度修正），m14 未涉及。

（m14 的 V2.6 用 'c685ec010000 01'.replace(' ','') 与直接量比较，拼出的 14 位十六进制串与 rd(0x6880ad,7).hex() 相等，写法绕但结论正确，非缺陷。）

## 6. 判定汇总

- P1 CONFIRMED（字节、字符串、基址、写站点清单全部复算一致）；风险：来源一词过强，INI 值可被 0x68810f / 0x68ad18 覆盖。
- P2 字节与两循环边界 CONFIRMED；「+0x1EC 区分场景房与槽位房」PARTIAL（结构支持、未证明，且 +0x1EC 另有 4 个写站点）；附带精度修正：第二循环计数 0xa8b274 非有效上界，循环必然走满 8 槽。
- P3 字节、三条 ret、双分支 CONFIRMED；命名 IsPlayerControl 与区分力评估 PARTIAL / 高风险：模式 0 分支对战役房几乎恒真，判别力坍缩到 +0x1ED，建议改口径。
- P4 CONFIRMED（并补强 ebx 零值在区间内不被 13 次 call 与全部指令破坏）。

## 7. 复算最小命令（在 /home/t628/projects/ra2-campaign-forge 下执行，只读）

字节与字符串（一次输出全部锚点）：

    timeout 120 python3 -c "import sys;sys.path.insert(0,'_r287b');from lib import rd;print('push',rd(0x500bbe,5).hex());print('call',rd(0x500bd6,5).hex());print('mov',rd(0x500bdd,6).hex());print('str',rd(0x824e28,14));print('xor',rd(0x4f54b2,2).hex());print('ec',rd(0x4f56e5,6).hex());print('ed',rd(0x4f56eb,6).hex());print('ee',rd(0x4f56f1,6).hex());print('1ec1',rd(0x6880ad,7).hex());print('1ec0',rd(0x6881b1,7).hex())"

预期：push 68284e8200 / call e8158a0200 / mov 8883ed010000 / str b'PlayerControl\x00' / xor 33db / ec 889dec010000 / ed 889ded010000 / ee 889dee010000 / 1ec1 c685ec01000001 / 1ec0 c685ec01000000

+0x1ED 与 +0x1EC 的字节写站点穷举（含 cmp 读，需自行按助记符区分）：

    awk -F'\t' '$4 ~ /^byte ptr \[[a-z0-9]+ \+ 0x1ed\],/' _r281_lead/insn.tsv
    awk -F'\t' '$4 ~ /^byte ptr \[[a-z0-9]+ \+ 0x1ec\],/' _r281_lead/insn.tsv

预期 +0x1ed 共 8 行（5 mov 写 / 3 cmp 读），+0x1ec 共 15 行（6 mov 写 / 9 cmp 读）。

调用点计数：

    for t in 0x5295f0 0x4f54a0 0x50b6f0 0x687f10 0x500b40; do printf "  %s = %s\n" "$t" "$(awk -F'\t' -v t=$t '$3=="call" && $4==t{n++} END{print n+0}' _r281_lead/insn.tsv)"; done

预期 651 / 8 / 217 / 2 / 3。

两循环关键控制流（模式全局与两表边界）：

    awk -F'\t' '$1>="687fce" && $1<="6882d0" && $4 ~ /0xa8b238|0xa8b274|0xa8b2bc|0xa8b29c|0xa8da78|0xa8da84/' _r281_lead/insn.tsv

预期 8 行，含 0x687fce cmp [0xa8b238],4、0x68814c mov ecx,[0xa8b274]、0x688158 mov ebx,0xa8b29c、0x6882c5 cmp ebx,0xa8b2bc、0x688293 mov ecx,[0xa8da84]。

三条 ret：

    awk -F'\t' '$1=="50b70f" || $1=="50b715" || $1=="50b723"' _r281_lead/insn.tsv

预期三行同为 c3 ret。

槽数算术：0xa8b2bc - 0xa8b29c = 32，32/4 = 8；分配大小 0x160b8 = 90296 字节（两循环共用同一 cl）。

基座校验：

    sha256sum ra2bench/gamemd.exe; wc -l < _r281_lead/insn.tsv

预期 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 与 1392706。
