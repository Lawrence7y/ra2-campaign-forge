# R292-C · 只读跨家族审计（A/B 两份报告）

审计员：R17 子代理，角色 audit，家族 deepseek。
基座：gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；
insn.tsv 1392706 行 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e；
_r287b/lib.py sha256 a83c0afc6c7e6561a8070ffa33f56fa072b173db23bf4fc5e3c18256183aa34d。
审计对象：A_REPORT.md sha256 72c04b55577fed30a2e50fa1f90075e1cf0de0f24b57d0da673a37f4f73f929f（373 行）；
B_REPORT.md sha256 2fa7cde4d5bc25b7b762532e0fb5f853eef25a2193d5eb98fa7ef5791f57814e（280 行）。
全程只读：只读 insn.tsv 与 lib.py 的等价逻辑，未开 detail=True，未重扫整段 .text，未启动 gamemd.exe。

## 0 结论总表

| 命题 | 判定 | 一句话 |
|---|---|---|
| A1 | CONFIRMED | fent 归属与「仅 1 处、且为写」全部复算成立 |
| A2 | CONFIRMED | 2 处引用、1 读 1 写成立；+0x1ED 另有 1 读未计入 A2 但 A 报告别处已列 |
| A3 | CONFIRMED | 六条指令字节与偏移全对 |
| A4 | PARTIAL | 事件类型与路径成立，但清零点另受 (0xa8d5f8 & 2) 门控，A 未记；卡片给的三元顺序与真实字节序不符 |
| A5 | CONFIRMED | 145 / 19 可精确复算 |
| A6 | PARTIAL | 92/68/0 三个数字可复现，但口径未写明且不对称；68 中 60 条是间接 call 穿越，不是字段读 |
| B1 | CONFIRMED | push 0x85 → alloc → lea +0x28 → ctor 0x53ecb0 全对 |
| B2 | PARTIAL | 0xff 填充与比较成立；但「10 字节」被同族体 0x5e1360 的 12 字节写回推翻，「无 vtable」论据是无效推理 |
| B3 | PARTIAL | 0x696f90 语义全对；HouseType 索引有 0xa83c9c 指针表作硬证；但字段行只给 3 个写站点，其自述 §3 为 25 处 |
| B4 | CONFIRMED | 取最小循环与「非数组下标」成立，有 0x687fa0 反证 |
| B5 | CONFIRMED | -1 语义成立；补注另有三处插入路径用立即数而非 ebx |
| B6 | REJECTED | 「0x7f..0x84 无字段」被 0x5dcfa2 推翻（+0x7f 是活字段）；且漏掉 +0x48 / +0x49 两个 byte 字段 |

## 1 复算基座与一条式命令

下列命令全部可单独复现本报告任一数字，均在仓库根目录执行。

    # 字面量计数（A5、B §6 反控1）
    rg -c $'\tpush\t0x85$'         _r281_lead/insn.tsv     -> 30
    rg -c $'\tcall\t0x7c8e17$'     _r281_lead/insn.tsv     -> 2832
    rg -c $'\tcall\t0x53ecb0$'     _r281_lead/insn.tsv     -> 64
    rg -c $'\tcall\t0x50b730$'     _r281_lead/insn.tsv     -> 139

    # 两条 +0x1EC 读写点的原始字节（A1/A2/A3/A4）
    rg -n "68ad0c|c686ec01000000|8a88ec010000" _r281_lead/insn.tsv

函数归属口径与 A 报告 _r292/A_REPORT.md:33 一致：由全部 call 字面量目标构造有序集 CALLT，
fent(a) 取不大于 a 的最大 call 目标，函数体上界为下一个 call 目标减 1。本审计独立重算后：

    CALLT=6728   （A 报告未给该数，仅给判定结果）
    fent(0x689e90)=0x689e90  next=0x68ad70   体 0x689e90..0x68ad6f = 0xee0 字节
    fent(0x68ad0c)=0x689e90
    fent(0x64c380)=0x64c380  next=0x64cda0   体 0x64c380..0x64cd9f = 0xa20 字节
    fent(0x64c9f4)=0x64c380   fent(0x64c4fb)=0x64c380   fent(0x64c505)=0x64c380
    fent(0x687853)=0x686b20   （与 A_REPORT.md:56 一致）
    fent(0x50b6f9)=0x50b6f0   （注意：不是 0x50b730，见 §2.6）
    fent(0x50b730)=0x50b730  next=0x50b760

体 A 内 call 目标数 0，ret 仅 0x68ad65 一条，直接调用者仅 0x687853 一条。
体 B 内 call 目标数 0，ret 集合 {0x64cc5e, 0x64cd27, 0x64cd97} 三条，
直接调用者 {0x6474a0, 0x6475ae, 0x64822f} 三条。A_REPORT.md:55 与 :245 的这三项全对。

## 2 A 报告逐条

### 2.1 A1 · 0x689e90 与 +0x1EC 单写点 —— CONFIRMED

复算命令：

    python3 - <<'EOF'
    import re,bisect
    T=sorted({int(l.split('\t')[3],16) for l in open('_r281_lead/insn.tsv')
              if l.split('\t')[2]=='call' and re.match(r'^0x[0-9a-f]+$',l.split('\t')[3])})
    f=lambda a:T[bisect.bisect_right(T,a)-1]
    print(hex(f(0x68ad0c)), hex(T[bisect.bisect_right(T,f(0x68ad0c))]))
    EOF

输出：

    0x689e90 0x68ad70

站点与原始字节（0x0068ad0c）：

    0068ad04  8b154c3da800        mov edx, dword ptr [0xa83d4c]
    0068ad0a  6a3a                push 0x3a
    0068ad0c  c682ec01000001      mov byte ptr [edx + 0x1ec], 1
    0068ad13  a14c3da800          mov eax, dword ptr [0xa83d4c]
    0068ad18  c680ed01000001      mov byte ptr [eax + 0x1ed], 1

体 A 内 +0x1EC 引用数 = 1，全部为写；+0x1ED 引用数 = 1（0x68ad18，亦为写）；
+0x1EE 引用数 = 0；+0x1EF 引用数 = 0。A1 成立。

一处需更正（不影响判定）：A_REPORT.md:36 称「0x689e90 至 0x68ad65 共 0x0ed8 字节」。
0x68ad65 - 0x689e90 + 1 = 0xed6，差 2 字节。函数体本身是 0xee0 字节（到 0x68ad6f），也不是 0xed8。
同类问题见 §2.2 的 0x08e1 对 0x08df，同为差 2。属于区间端点记法不严谨，数字不可原样复算。

### 2.2 A2 · 0x64c380 与两处引用 —— CONFIRMED

站点与原始字节：

    0064c4fb  8a88ec010000        mov cl, byte ptr [eax + 0x1ec]      ; 读
    0064c9f4  c686ec01000000      mov byte ptr [esi + 0x1ec], 0       ; 写

体 B 内 +0x1EC 引用 = 2（1 读 1 写），与 A_REPORT.md:247 完全一致。
补注：体 B 内 +0x1ED 引用 = 1，即 0x64c505 的读。A2 命题限定在 +0x1EC，故不构成反例；
但 A_REPORT.md:247 那一行的列名是「+0x1EC 引用」，读者容易误以为体 B 对该偏移族只有 2 处。
区间端点同样差 2：0x64cc5e - 0x64c380 + 1 = 0x8df，报告写 0x08e1。

### 2.3 A3 · 「+0x1EC 或 +0x1ED」布尔回退 —— CONFIRMED

原始字节逐条比对，A_REPORT.md:292 至 :297 的六行字节与反汇编全部逐字相符：

    0064c4fb  8a88ec010000        mov cl, byte ptr [eax + 0x1ec]
    0064c501  84c9                test cl, cl
    0064c503  750e                jne 0x64c513
    0064c505  8a88ed010000        mov cl, byte ptr [eax + 0x1ed]
    0064c50b  84c9                test cl, cl
    0064c50d  0f842a070000        je 0x64cc3d

跳转目标亦核对：0x64c513 为 8b44241c mov eax, dword ptr [esp + 0x1c]；
0x64cc3d 为 8b442410 mov eax, dword ptr [esp + 0x10] 后 inc eax，即循环索引递增。
A3 成立，且可加一句更强的反证：0x64c4f5 处另有一条 0f8442070000 je 0x64cc3d，
其条件是对 0x64c4ef test eax,eax 的空指针判断。也就是说跳 0x64cc3d 有两条来源，
「两者皆 0 则跳」不是唯一入口。A3 的表述没错，A_REPORT.md:288 的「两者都为 0 时跳 0x64cc3d」
若被读成「仅此一条路径」，则略超出证据。

### 2.4 A4 · 清零点位于 EXIT(0x13) 移除玩家路径 —— PARTIAL

成立的部分（原始字节）：

    0064c91b  80bc4904428b0013    cmp byte ptr [ecx + ecx*2 + 0x8b4204], 0x13
    0064c923  0f857f010000        jne 0x64caa8
    0064c930  680c0e8200          push 0x820e0c          ; "Processing EXIT event on frame %d\n"
    0064c9f4  c686ec01000000      mov byte ptr [esi + 0x1ec], 0
    0064ca0d  e82e4cebff          call 0x501640
    0064ca27  68d84f8200          push 0x824fd8          ; "Computer"
    0064ca87  68047e8300          push 0x837e04          ; "Removing a player %s:%d\n"

字符串逐字节确认：0x820e0c = 50 72 6f 63 65 73 73 69 6e 67 20 45 58 49 54 ...
（"Processing EXIT event on frame %d\n"）、0x824fd8 = "Computer"、
0x837e04 = "Removing a player %s:%d\n"。事件类型 0x13 与 EXIT 语义绑定成立。

不足之一（门控未记）：清零点并不只受 0x13 约束，前面还有一道全局开关：

    0064c9c3  f605f8d5a80002      test byte ptr [0xa8d5f8], 2
    0064c9ca  0f84d8000000        je 0x64caa8
    0064c9e2  80bc4004428b0013    cmp byte ptr [eax + eax*2 + 0x8b4204], 0x13
    0064c9ea  0f85b8000000        jne 0x64caa8
    0064c9f4  c686ec01000000      mov byte ptr [esi + 0x1ec], 0

即 0x64c9f4 实际条件是「(0xa8d5f8 & 2) 非 0 且 事件类型 0x13」。A_REPORT.md:305 只写了
「0x64c91b 与 0x64c9e2 两次比较事件类型 0x13」，未提 0x64c9c3 的位测试，也未说明
0x64c9e2 这一侧的交易缓存索引是重新计算出来的（0x64c9d0 至 0x64c9df 的 add/and/lea 链），
与 0x64c91b 侧的索引来源不同。这条遗漏会让人把「EXIT 分支」理解得比实际更宽。

不足之二（卡片命题的字节序与真实序不符）：
调度卡 A4 描述为「紧邻 push 0x824fd8 Computer、call 0x501640、push 0x837e04」。
真实字节序是 call 0x501640（0x64ca0d）→ Computer 字面量（0x64ca12 与 0x64ca27）
→ push 0x837e04（0x64ca87）。三者确实都在同一基本块内、跨度 0x9b 字节，
故「紧邻」在宽松意义上成立，但按字面顺序读会得出错误因果。

另有 A_REPORT.md:305「把 Computer 文本拷入该房 0x15ff4 偏移」需要收窄：
0x824fd8 是被 push 0x14（20）与调用 0x7c91d0 做有界拷贝的来源，
0x64ca3a 的 lea edi,[esi+0x15ff4] 之后是 rep movsd 5 次加 1 次 movsb，共 21 字节。
也就是说目标缓冲区长度 21，语义上是「把 Computer 写进该房的玩家名缓冲区」，
而非「拷入 +0x15ff4 这个字段」。字段边界报告未给，本审计亦未展开。

### 2.5 A5 · 145 / 19 条 push 0x8xxxxx —— CONFIRMED

    rg -n $'\tpush\t0x8' _r281_lead/insn.tsv | awk -F'\t' \
      '{a=strtonum("0x"$1); if(a>=0x689e90 && a<=0x68ad6f) n++} END{print n}'

等价的一次到位命令与输出（用 python 单跑）：

    body A push 0x8xxxxx = 145
    body B push 0x8xxxxx = 19

与 A_REPORT.md:87 的 145、:259 的 19 完全一致。该口径为「操作数是以 0x8 开头的绝对立即数」，
不区分是否真的是字符串首地址；全语料此类 push 共 12308 条，函数内占比合理。
抽查 0x68acba 的 68904f88900 与目标 0x889f64（内容为 0x90 NOP），A_REPORT.md:233 把它
当字面量列出而没有硬说它是字符串，处理是诚实的。

### 2.6 A6 · byte 读 92 / dword 读 68 / word 读 0 —— PARTIAL

三个数字都能复现，但必须补三条 A 从未写下的口径约束。先给全集：

    0x1EC 访问全语料（尺寸/读写）：
      byte  R = 104   byte  W = 6
      dword R =  74   dword W = 11（另有 60 条 call dword ptr [reg+0x1ec]，非写）
      word  R =   0   word  W = 0
      none  R =  12（[esp + 0x1ec] 无尺寸前缀形态，如 0x4648b9 mov ecx,[esp+0x1ec]）

字面量 92 的来历：104 减去 12 条基址为 esp 的读。

    被排除的 12 条（全部基址 esp，函数 0x6cc390 内的数组遍历）：
      0x6cc463 0x6ccd08 0x6ccd86 0x6cce2d 0x6cd03b 0x6cd2b7
      0x6cd500 0x6cd6e9 0x6cd7c4 0x6cda44 0x6cdcb3 0x6cde06
    被保留的 12 条（基址 ebp）：
      0x4f7b76 0x4f9f0c 0x4faf18 0x4fb5cf 0x4fcd0a 0x4fd9b0
      0x4feb8c 0x50a5d0 0x50a7a1 0x50e165 0x50e232 0x50e2f2

问题一（口径不对称）：A 排除 esp 基址却保留 ebp 基址。而 ebp 在这 12 条里两种用法都有，
逐个回溯前 40 条指令的 ebp 赋值结果如下：

    帧局部（ebp 取自栈）： 0x4f7b76   （0x4f7b58 mov ebp, dword ptr [esp + 0x10]）
    对象基址（ebp 取自 ecx）：0x4faf18 0x4fd9b0 0x50a5d0 0x50e232 0x50e2f2
    前 40 条内无 ebp 赋值：0x4f9f0c 0x4fb5cf 0x4fcd0a 0x4feb8c 0x50a7a1 0x50e165

即 1 条确定是栈帧局部、5 条确定是对象、6 条未定。A_REPORT.md:341 只写
「栈局部形态排除 4 处」，从未定义什么算栈局部，实际执行的是「按基址寄存器名排除 esp」，
这个规则既不是「栈局部」也不是「非对象」。若严格按「栈局部一律排除」，92 应再减 1 至 7 条。

问题二（cmp 形态含在内）：92 里有 9 条是 cmp 形态，且 A 的清单里全部收录：

    0x49b810 0x4f19a6 0x4fc423 0x4fc63f 0x508cc7 0x5229ec 0x54da9b 0x6a55bf 0x6a57f6

即 byte 读口径确实「含 cmp」。这一点 A_REPORT.md:349 完全没写。
反过来说，A 的 byte 清单里 104 条全是 mov 或 cmp，没有 test/bt 形态，
因为该偏移在本语料中本来也没有 test byte ptr [reg+0x1ec] 的写法。

问题三（dword 68 的构成被掩盖）：68 = 74 减 6 条 esp 基址，且含 60 条间接 call 穿越：

    0x415058 0x417b63 0x417b9b 0x419262 0x41aba8 0x41b3f8 0x422d14 0x43fe43 ... （共 60 条）
    形态一律为 ff90ec010000 call dword ptr [eax + 0x1ec]

真正的字段读只有 14 条：60 条 call 之外余 14 条，其中 1 条是 cmp 形态
（0x5dfa95 cmp dword ptr [esp + 0x1ec], ebx，esp 基址，不在 68 内），
13 条 mov 形态，再剔除 5 条 esp 基址后，68 里的 mov 字段读实为 8 条：

    0x4832e4 0x611338 0x6697cf 0x6f84de 0x700287 0x70ed8e 0x70ee34 0x747590

A_REPORT.md:349 用一句「dword 读点按 R291 m17/m26/m29 的归属属于跨类偏移复用」
把它整体打折，但那是事后解释，不是口径声明。把 60 条虚表间接调用与 92 条字节字段读
并列在同一张统计表里，读者会自然把 68 当成同质字段读，这是本报告最容易误导的一处。

问题四（列表成员跨函数）：A 的 92 条清单里含 0x50b6f9，而它的 fent 是 0x50b6f0，不是
0x50b730。两个函数是同一模式的两份近邻拷贝（0x50b6f9 与 0x50b737 同为 mov al,[reg+0x1ec]，
0x50b703 与 0x50b743 同为回退读 +0x1ed）。A_REPORT.md:309 称「0x50b730 共 139 个直接调用点」，
该数经 rg 复算确为 139，但 0x50b6f0 的调用点未计入，而它的读点又被计入 92。统计口径在两处不一致。

word 读 0：CONFIRMED，全语料 +0x1EC 无任何 word 形态访问。

### 2.7 A 报告自述的写站点表 —— CONFIRMED（这条口径反而是严谨的）

    byte  写 6：0x4f56e5 0x50a5f4 0x64c9f4 0x6880ad 0x6881b1 0x68ad0c
    dword 写 7：0x5f7134 0x5f8bea 0x5f92b5 0x6112ec 0x665916 0x669805 0x6f2cd5

复算正好对上 A_REPORT.md:341 的「字节写 6、dword 写 7、栈局部排除 4」：
dword 写形态的 mov 共 11 条（含 0x4b860c 0x4b8618 0x5901f5 0x68e56e 四条 esp 基址），
11 - 4 = 7，与清单一一对应。byte 写 6 条无一 esp 基址。
唯一需要指出的是：这 7 条 dword 写里 0x5f7134、0x5f8bea 等是否真属于 HouseClass，
本审计按 A 的说法归属而未独立验证类身份，属未复算项。

## 3 B 报告逐条

### 3.1 B1 · 0x5b70ac 分配链 —— CONFIRMED

原始字节与反汇编（0x005b70a5 至 0x005b70f6）：

    005b70ac  6885000000          push 0x85
    005b70bb  e8571d2100          call 0x7c8e17
    005b70c0  8bf0                mov esi, eax
    005b70c2  83c404              add esp, 4
    005b70c5  83cbff              or ebx, 0xffffffff
    005b70c8  85f6                test esi, esi
    005b70ca  0f8485000000        je 0x5b7155
    005b70d0  8d4e28              lea ecx, [esi + 0x28]
    005b70d3  e8d87bf8ff          call 0x53ecb0
    005b70d8  53                  push ebx
    005b70d9  ba80b3a800          mov edx, 0xa8b380
    005b70de  8bce                mov ecx, esi
    005b70e0  e87bdf1700          call 0x735060
    005b70e5  a1acb3a800          mov eax, dword ptr [0xa8b3ac]
    005b70ea  89464b              mov dword ptr [esi + 0x4b], eax
    005b70ed  8b0d94b3a800        mov ecx, dword ptr [0xa8b394]
    005b70f3  894e53              mov dword ptr [esi + 0x53], ecx
    005b70f6  895e73              mov dword ptr [esi + 0x73], ebx

0x7c8e17 本体确为分配包装（push 1 / push [esp+8] / call 0x7c9442 / ret），
0x53ecb0 本体为 10 次 mov byte ptr [eax+n], cl（n=0..9，cl=0xff）后 ret。B1 成立。

顺带确认 B_REPORT.md:398 的「133 字节对象」：0x85 = 133，正确。
B_REPORT.md:425 关于「0x5b7090 入口首条 ret 在 0x5b70a2」也正确：

    005b7090  8a442404            mov al, byte ptr [esp + 4]
    005b7097  3c01                cmp al, 1
    005b7099  8bf9                mov edi, ecx
    005b709b  7508                jne 0x5b70a5
    005b709d  5f                  pop edi
    005b709e  5e                  pop esi
    005b709f  32c0                xor al, al
    005b70a1  5b                  pop ebx
    005b70a2  c20400              ret 4

注意 0x5b70a2 是 ret 4，位于 jne 的跳过分支，插入路径确实跨过它。

### 3.2 B2 · +0x28 子对象是 10 字节 POD 键 —— PARTIAL

成立部分：0x53ecb0 十次写 0xff，覆盖 [ecx+0] 至 [ecx+9]，无 vtable 写、无 mov [eax],imm。
0x53ee70 的比较逻辑逐分支核对：

    0053ee73  8b0d40818200        mov ecx, dword ptr [0x828140]
    0053ee7a  83f902              cmp ecx, 2
    0053ee7d  7527                jne 0x53eea6
    0053ee86  8b7004              mov esi, dword ptr [eax + 4]
    0053ee89  8b7904              mov edi, dword ptr [ecx + 4]
    0053ee8f  3bf7                cmp esi, edi
    0053ee97  668b00              mov ax, word ptr [eax]
    0053ee9a  663b01              cmp ax, word ptr [ecx]
    0053eea6  8a08                mov cl, byte ptr [eax]
    0053eeec  66f3a7              repe cmpsw word ptr [esi], word ptr es:[edi]

推翻「10 字节」的证据（B 报告完全未提）：同一族体的插入路径 0x5e00b0 内，
在 ctor 之后把 12 字节写进 +0x28：

    005e12b9  8d4e28              lea ecx, [esi + 0x28]
    005e12bc  e8efd9f5ff          call 0x53ecb0
    005e135a  8b0d04d8a800        mov ecx, dword ptr [0xa8d804]
    005e1360  8d4628              lea eax, [esi + 0x28]
    005e1366  8908                mov dword ptr [eax], ecx
    005e136e  895004              mov dword ptr [eax + 4], edx
    005e1377  894808              mov dword ptr [eax + 8], ecx

写入区间 +0x28..+0x33 共 12 字节，越过 +0x31/+0x32 两字节 padding。若这些路径是同一类型，
「10 字节子对象」作为字段尺寸不成立，至少是 12 字节；B_REPORT.md:403 的「10 字节」只在
「构造子涂了 10 个 0xff」这个更弱的意义上成立。同一 +0x28 块还有另一个消费者 0x53ed60
（全语料 7 个调用点），它按 [ecx+4] dword + [ecx+4] word + [ecx] word 分两次读出，
B 报告从未提及 0x53ed60，字段尺寸结论因此缺一块。

另需指出 B_REPORT.md:403 与 :532 的推理瑕疵：「无 vtable」的论据是
「前 16 dword 不存在合法函数指针；构造子不含 mov [eax],imm」。
构造子不含 mov [eax],imm 只能证明该构造子不装 vtable，不能证明对象没有 vtable
（vtable 可能由基类构造子装入）。这是无效推理，结论可能对，论据不成立。
而 0x5e1360 的 12 字节写（三个 dword 分别取自 0xa8d804/0xa8d808/0xa8d80c）
恰好提示这个位置可能装的是三个全局值而非纯数据键，与「POD 键」的语义判断有张力。

### 3.3 B3 · +0x4b 为 HouseType 索引 —— PARTIAL

成立部分，setter 0x696f90 逐字节核对无误：

    00696f90  8b442404            mov eax, dword ptr [esp + 4]
    00696f94  83f8fe              cmp eax, -2
    00696f97  750d                jne 0x696fa6
    00696f99  c7414b00000000      mov dword ptr [ecx + 0x4b], 0
    00696fa0  89414f              mov dword ptr [ecx + 0x4f], eax
    00696fa3  c20400              ret 4
    00696fa6  89414b              mov dword ptr [ecx + 0x4b], eax
    00696fa9  c7414fffffffff      mov dword ptr [ecx + 0x4f], 0xffffffff
    00696fb0  c20400              ret 4

B_REPORT.md:542 的「arg=-2 写 +0x4b=0、+0x4f=-2；否则写 +0x4b=arg、+0x4f=-1」逐字成立。

-3 哨兵成立：

    00687f23  7e1a                jle 0x687f3f
    00687f25  a178daa800          mov eax, dword ptr [0xa8da78]
    00687f2a  8b0cb0              mov ecx, dword ptr [eax + esi*4]
    00687f2d  83794bfd            cmp dword ptr [ecx + 0x4b], -3
    00687f31  7507                jne 0x687f3a
    00687f33  6a00                push 0
    00687f35  e856f00000          call 0x696f90

注意此处 push 的是立即数 0，所以「修复」实际写入 +0x4b=0、+0x4f=0（走 else 分支）。
B_REPORT.md:542 说「调用 0x696f90 修复」，未说明修复值恒为 0，读者可能以为会按某种规则重算。

HouseType 索引的硬证（B 报告给了但没强调强度）：

    00687fb4  8b4b4b              mov ecx, dword ptr [ebx + 0x4b]
    00687fb7  8b159c3ca800        mov edx, dword ptr [0xa83c9c]
    00687fbd  8b0c8a              mov ecx, dword ptr [edx + ecx*4]

0xa83c9c 是全局指针，其指向被当作基址、以 +0x4b 为下标做 *4 索引，且此前无边界检查。
全语料对 0xa83c9c 的引用共 56 处，确为表型全局。这一条足以支撑「HouseType 索引」，
比 B 报告给出的另两条（0x696f99/0x696fa6 只是 setter 自身）更有力。

不足（内部不一致）：B_REPORT.md:407 的 +0x4b 行只列「005b70ea；00696f99；00696fa6」三个写站点，
而同一报告 §3 的 §495 表格自述 +0x4b 命中 25 处。字段表行没有写「抽样」，
却与自述统计差 22 处，属于表述不严谨。0x5b7184（第二条插入路径）与 0x5c4d61（拷贝构造）
这两个写站点本可以从其 §1 与 §3 直接搬进字段行。

### 3.4 B4 · +0x53 顺序号而非数组下标 —— CONFIRMED

取最小循环逐条核对（0x00687f63 至 0x00687fa0）：

    00687f63  83caff              or edx, 0xffffffff
    00687f66  c7442410ffffffff    mov dword ptr [esp + 0x10], 0xffffffff
    00687f72  8a5c0424            mov bl, byte ptr [esp + eax + 0x24]
    00687f76  84db                test bl, bl
    00687f78  7515                jne 0x687f8f
    00687f7a  83faff              cmp edx, -1
    00687f7d  7407                je 0x687f86
    00687f7f  8b19                mov ebx, dword ptr [ecx]
    00687f81  395353              cmp dword ptr [ebx + 0x53], edx
    00687f84  7d09                jge 0x687f8f
    00687f86  8b11                mov edx, dword ptr [ecx]
    00687f88  89442410            mov dword ptr [esp + 0x10], eax
    00687f8c  8b5253              mov edx, dword ptr [edx + 0x53]
    00687f8f  40                  inc eax
    00687f90  83c104              add ecx, 4
    00687f93  3bc7                cmp eax, edi
    00687f95  7cdb                jl 0x687f72
    00687f97  8b442410            mov eax, dword ptr [esp + 0x10]
    00687fa0  8b1c86              mov ebx, dword ptr [esi + eax*4]

反证清晰：+0x53 只参与 cmp 与 mov 到 edx 做比较；真正取描述符用的是循环计数器 eax
（0x687fa0 的 [esi + eax*4]），不是 +0x53。所以 +0x53 不可能是本向量的下标。
另有 0x687fa3 c644042801 mov byte ptr [esp + eax + 0x28], 1，用同一 eax 在栈上标记已用。
B_REPORT.md:561 的「索引不会在全球向量里按最小值选主项」这一论证同样成立。
配套 setter 0x696fc0 亦核对无误（arg=-2 → +0x53=-1、+0x57=-2；否则 +0x53=arg、+0x57=-1）。

### 3.5 B5 · +0x73 插入置 -1 —— CONFIRMED（补三处注记）

    005b70c5  83cbff              or ebx, 0xffffffff
    005b70f6  895e73              mov dword ptr [esi + 0x73], ebx
    00697d2d  c74273ffffffff      mov dword ptr [edx + 0x73], 0xffffffff

-1 的来源链完整：0x5b70c5 把 ebx 置 -1，0x5b70f6 存入。
0x697d2d 复位为立即数 -1，正确。B_REPORT.md:417 与 :583 的行文无误。

补注（不改判定）：全语料非栈基址的 +0x73 写共 8 条（另有一条 or byte 形态与一条 arpl，
属于不同对象或错位解码，不计）：

    0x5b70f6 mov [esi+0x73],ebx            ebx=-1
    0x5b718d mov [esi+0x73],ebx            ebx=-1
    0x5bad67 mov [esi+0x73],0xffffffff     立即数
    0x5badff mov [esi+0x73],0xffffffff     立即数
    0x6ad69c mov [esi+0x73],0xffffffff     立即数
    0x5c4dca mov [esi+0x73],eax            拷贝来源值
    0x697d2d mov [edx+0x73],0xffffffff     复位
    0x4c80eb mov [edx+0x73],ecx            异类（fent 不在 13 个描述符体内）

因此「插入置 -1」在 3 个插入路径中只有 0x5b70 一系靠 ebx 寄存器，其余直接用立即数。
B 报告 §4 的「插入和移除都归 -1」在效果上对，但没有说明值来源有两种写法，
若有人想改插入初值，只改 0x5b70c5 会漏掉 3 处。

### 3.6 B6 · 字段覆盖 +0x00..+0x7b，0x7f..0x84 无字段写站点 —— REJECTED

审计方法（可复算）：先按 B 自己的 29 个配对点求 fent 并集，得到 13 个描述符体：

    0x5b7090..0x5b7360  0x5bac60..0x5bb290  0x5c3ec0..0x5c4f30  0x5dc350..0x5dd8a0
    0x5dd8a0..0x5de360  0x5e00b0..0x5e2340  0x5e87a0..0x5e8a20  0x6acee0..0x6adc20
    0x789b60..0x78a470  0x796de0..0x796ed0  0x796ed0..0x796fc0  0x796fc0..0x797640
    0x7a41a0..0x7ac500

在这 13 个体内穷举所有「byte ptr / word ptr + 非 esp/ebp 基址 + 位移 <= 0x90」的访问，
共 19 条，其中与 B 字段表冲突的有：

漏掉的字段一（+0x48，byte）：

    005c401e  8a4648              mov al, byte ptr [esi + 0x48]

漏掉的字段二（+0x49，byte，有读有写）：

    005c3f96  8a4649              mov al, byte ptr [esi + 0x49]
    005c400a  c6464900            mov byte ptr [esi + 0x49], 0
    005c4196  8a4649              mov al, byte ptr [esi + 0x49]
    005c4282  c6424901            mov byte ptr [edx + 0x49], 1

这两个偏移落在 B 声称已覆盖的 +0x00..+0x7b 区间内，B 的字段表却完全没有 +0x48/+0x49 行。
这是「133 字节内是否存在被漏掉的 byte/word 形态字段」这一问的直接答案：存在，至少两个。

推翻「0x7f..0x84 无字段」的证据（读而非写，但足以否定「仅为分配尺寸余量」）：

    005dcf99  8b1578daa800        mov edx, dword ptr [0xa8da78]
    005dcf9f  8b04b2              mov eax, dword ptr [edx + esi*4]
    005dcfa2  8b507f              mov edx, dword ptr [eax + 0x7f]
    005dcfa5  85d2                test edx, edx
    005dcfa7  7529                jne 0x5dcfd2
    005dcfa9  6822b3a800          push 0xa8b322
    005dcfae  50                  push eax
    005dcfaf  6854070000          push 0x754
    005dcfb4  6888128300          push 0x831288          ; "D:\ra2mdpost\netdlg2.cpp"
    005dcfbb  b960148300          mov ecx, 0x831460      ; "GUI:HostNoMap"
    005dcfc0  e89b7e1500          call 0x734e60

eax 取自 0xa8da78 的元素，正是 B 认定的描述符向量；+0x7f 处是 dword 指针，
判空失败即走 GUI:HostNoMap 致命错误路径。所以 0x7f..0x82 是一个活字段（dword），
不是分配余量。B_REPORT.md:421 的「0x7f..0x84 未见明确对象字段写站点，可能仅为分配尺寸余量」
前半句（无写站点）在字面上成立，后半句（尺寸余量）被推翻。这条是 B 报告最实质的错误，
且它直接影响「133 字节对象」的字段表完整性结论：字段至少延伸到 +0x82。

同区间还查出两处 B 未列的非写访问，供其收敛表述：

    0078a3f6  ff507c              call dword ptr [eax + 0x7c]
    007a5457  ff9284000000        call dword ptr [edx + 0x84]

前者在 0x789b60..0x78a470 体内，eax 取自 0xa8b23c 指向对象的虚表，不是描述符；
后者 edx 取自 0xac116c 的虚表，也不是描述符。这两条我判为跨类虚表穿越，不作为字段证据。
剩下 0x69b84b 的 lea edx,[ebx+0x84] 同样是假线索：

    0069b84b  8d9384000000        lea edx, [ebx + 0x84]
    0069b851  3902                cmp dword ptr [edx], eax
    0069b855  41                  inc ecx
    0069b856  83c204              add edx, 4
    0069b859  83f908              cmp ecx, 8
    0069b85c  7cf3                jl 0x69b851

这是对某对象 +0x84 起 8 个 dword 的线性扫描，而紧邻的 0x69b829 循环用 +0x57/+0x53
识别描述符，ebx 与描述符基址不同源。判为跨类，不计入字段表。

字段表另有一处转录错误（B_REPORT.md:404 的 +0x34 行）：

    B 报告写：005e130f 894130 mov [eax+0x30],edi
    实际字节：005e130f 897834 mov dword ptr [eax + 0x34], edi

894130 与 [eax+0x30] 两处都错，正确编码是 89 78 34。这类错误会让读者去 +0x30 找不存在的字段。

还有一处语义冲突值得单列：+0x34 在同一批体内既有 dword 写（0x5e130f、0x5e139c 写指针 edi），
也有 byte 写（0x5dce08 byte [esi+0x34],1；0x5de215 byte [edi+0x34],0；
0x5e022f byte [eax+0x34],dl；0x5e0367 byte [esi+0x34],dl）。
同一偏移在同一「类型」上既存指针又存布尔，说明 29 个分配点并非同一类型，
或该偏移是 union。这直接削弱 B_REPORT.md:651 的结论
「全部 29 处均为同一对象类型（同一分配器 + 同一 +0x28 ctor）」。
同一分配器加同一构造子只能证明分配尺寸与子对象布局一致，不能证明整体类型一致；
+0x34 的 dword/byte 冲突就是反例。

## 4 反控（含自证伪）

反控 1 · 换不相干偏移确认不被命中。对 +0x1EE 与 +0x1EF 用完全相同的匹配逻辑：

    体 A：+0x1EE 引用 0，+0x1EF 引用 0
    体 B：+0x1EE 引用 0，+0x1EF 引用 0
    全语料 +0x1EE：byte R=3，byte W=8（站点互不重叠，无一落在两个体内）
    全语料 +0x1EF：byte R=1

说明 +0x1EC 的命中不是宽松匹配的副产物。命令：

    python3 - <<'EOF'
    import re
    M=re.compile(r'(byte ptr |word ptr |dword ptr )?\[([^\]]*)\]')
    for L in open("_r281_lead/insn.tsv"):
        p=L.rstrip("\n").split("\t")
        if len(p)<4 or "[" not in p[3]: continue
        m=M.search(p[3]); mm=re.search(r'[+-] 0x([0-9a-f]+)$',m.group(2))
        if mm and int(mm.group(1),16) in (0x1ee,0x1ef):
            print(p[0],p[2],p[3])
    EOF

反控 2 · 用只含 cmp 的口径确认数字会变。byte 读在四种口径下的结果：

    全部 mov+cmp，不排除任何基址           = 104
    排除 esp 基址（A 的口径）              =  92
    排除 esp 且排除 ebp                    =  80
    只统计 mov、排除 esp 与 ebp            =  71
    只统计 cmp                            =   9

所以 92 是一个需要三条隐含约定才能复现的数字（含 cmp、排除 esp、保留 ebp）。
B 报告的任何数字都不受此影响，但 A 报告 §7 若被引用为「语料里有 92 处读 +0x1EC」，
在没有口径说明的情况下是不可复算的。

反控 3 · 确认某地址不属于所称函数。A_REPORT.md:353 的 92 条清单里有 0x50b6f9，
其 fent 为 0x50b6f0，不是报告正文反复讨论的 0x50b730：

    0050b6f9  8a81ec010000        mov al, byte ptr [ecx + 0x1ec]
    0050b703  8a81ed010000        mov al, byte ptr [ecx + 0x1ed]

而 0x50b730 的同构指令在 0x50b737 与 0x50b743。两个函数是近邻重复实现，
A 报告把它们混在同一张统计表里，但没有说明。

反控 4 · 确认某地址属于所称函数（正向）。0x5dcfa2 的 fent 是 0x5dc350，
正是 13 个 0x85 描述符体之一，且其基址来自 0xa8da78。这一条同时是 B6 的推翻证据，
也证明我的扫描没有把 0x5dcfa2 误分到别的类。

反控 5 · 自我证伪（记录一条我先怀疑后排除的线索）。0x69b84b 的
lea edx,[ebx+0x84] 一度看起来像 +0x84 字段，进一步读上下文（0x69b829..0x69b85c）
确认 ebx 不是描述符基址，该指令是 8 dword 线性扫描，判为跨类并从 B6 证据里剔除。
保留这条是为了说明 B6 的「0x7f..0x84」问题不是靠单条可疑指令定案的，
真正的定案证据是 0x5dcfa2（读）+0x48/+0x49（字段表漏项）。

## 5 口径含糊、数字不可复算、结论超出证据的清单

对 A 报告：

1. A_REPORT.md:36 的 0x0ed8 与 :36 的 0x08e1 均比实际多 2 字节（应为 0xed6 / 0x8df）。
2. A_REPORT.md:341 的「栈局部形态排除 4 处」只对 dword 写成立，
   而读侧的「栈局部」排除规则从未定义，实际执行的是按寄存器名排除 esp。
3. A_REPORT.md:349 把 92 与 68 并列，但 68 中 60 条是 call dword ptr [reg+0x1ec] 的
   间接虚表调用，只有 8 条是字段读。同质并列会误导。
4. A_REPORT.md:349 未声明 byte 读含 9 条 cmp 形态。
5. A_REPORT.md:353 的清单含 0x50b6f9（fent 0x50b6f0），与正文讨论的 0x50b730 混表。
6. A_REPORT.md:305 未记 0x64c9c3 的 test byte [0xa8d5f8],2 门控，
   而它是 0x64c9f4 清零点的必要条件之一。
7. A_REPORT.md:305 「把 Computer 文本拷入该房 0x15ff4 偏移」应改为
   「写入以 +0x15ff4 起始、长度 21 字节的玩家名缓冲区」，字段边界未给。
8. A_REPORT.md:11 的「+0x1EC 是本局候选/可选且仍在线的人类玩家侧标志」这个语义
   结论本身缺少单一决定性证据（0x68ad0c 只是置 1，未约束「人类玩家」），
   属于合理推断而非字节级定论。本审计不判它错，但提醒它超出 0x689e90 的字节证据。

对 B 报告：

1. B_REPORT.md:421 「0x7f..0x84 可能仅为分配尺寸余量」被 0x5dcfa2 推翻。
2. B_REPORT.md:403 「10 字节子对象」被 0x5e1360 的 12 字节写回推翻（至少 12 字节）。
3. B_REPORT.md:532 「无 vtable」的论据（构造子不含 mov [eax],imm）是无效推理。
4. B_REPORT.md:404 的 +0x34 行字节 894130 与位移 [eax+0x30] 双错，实为 897834 / [eax+0x34]。
5. 字段表漏掉 +0x48、+0x49 两个 byte 字段（均为体内非栈访问，共 5 条站点）。
6. B_REPORT.md:407 的 +0x4b 行给 3 个写站点，其自述 §3 为 25 处，未标抽样。
7. B_REPORT.md:651 「全部 29 处均为同一对象类型」超出证据：+0x34 同时存在
   dword 指针写与 byte 布尔写，与同一类型假设冲突。
8. B_REPORT.md:597 「0xa8b380 共 33 个 setter 站点」本审计未复算（超出本轮范围），
   标记为未验证数字。
9. B_REPORT.md:668 引用的 b_verify.py sha256 与 31/31 PASS 未在只读权限内复跑，
   标记为未验证。
10. B_REPORT.md:523 与 :569 对 0x53ee70 的「否则逐字节比较」不完整：
    else 分支的尾段 0x53eef7..0x53ef11 用 repe cmpsw 比 3 个 word 再比 1 个 dword，
    不是纯逐字节。

## 6 最小复算命令集（每条一次到位）

注意：不要用 rg 统计操作数字段（会跨字段误匹配，且对 1ec010000 这类字节串存在计数偏差，
实测 rg 给 11、grep 与 awk 给 231）。统计一律走 awk 精确字段匹配。

    # 1) 基座
    sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv _r287b/lib.py _r292/A_REPORT.md _r292/B_REPORT.md
    wc -l _r281_lead/insn.tsv

    # 2) A1/A2/A3/A4 四个关键站点原始字节
    awk -F'\t' '$1=="68ad0c"||$1=="64c9f4"||$1=="64c4fb"||$1=="64c505"||$1=="64c503"||$1=="64c50d"||$1=="64c9c3"' _r281_lead/insn.tsv

    # 3) A5 与 B 反控1 的字面量
    rg -c $'\tpush\t0x85$'      _r281_lead/insn.tsv      -> 30
    rg -c $'\tcall\t0x7c8e17$'  _r281_lead/insn.tsv      -> 2832
    rg -c $'\tcall\t0x53ecb0$'  _r281_lead/insn.tsv      -> 64

    # 4) A6 三个数字（含 cmp、排除 esp 口径），一次给出全部
    awk -F'\t' '$4 ~ /0x1ec\]/ {
        s=($4 ~ /^byte ptr \[/)?"bW":($4 ~ /^dword ptr \[/)?"dW":
          ($4 ~ /byte ptr/)?"bR":($4 ~ /dword ptr/)?"dR":"nR";
        if (s ~ /R/ && $4 ~ /esp/) e[s]++;
        t[s]++ }
      END{printf "byteR=%d(-esp=%d) dwordR=%d(-esp=%d) wordR=0 bW=%d dW=%d nR=%d\n",
          t["bR"],e["bR"],t["dR"],e["dR"],t["bW"],t["dW"],t["nR"]}' _r281_lead/insn.tsv
    输出：byteR=104(-esp=12) dwordR=74(-esp=6) wordR=0 bW=6 dW=11 nR=12
    即 A 的 92 = 104-12，68 = 74-6。

    # 5) B6 的两条推翻证据
    awk -F'\t' '$1=="5dcfa2"||$1=="5c401e"||$1=="5c400a"||$1=="5c4282"||$1=="5e130f"' _r281_lead/insn.tsv

本审计使用的脚本（只读，不含写操作，可复跑）：_r292/c_audit.py、c_audit2.py、c_audit3.py、
c_audit4.py、c_audit5.py、c_audit6.py、c_audit7.py。其中 c_audit3.py 为口径重建主脚本，
c_audit5.py 与 c_audit6.py 覆盖 B6 与 B1 配对细节。
