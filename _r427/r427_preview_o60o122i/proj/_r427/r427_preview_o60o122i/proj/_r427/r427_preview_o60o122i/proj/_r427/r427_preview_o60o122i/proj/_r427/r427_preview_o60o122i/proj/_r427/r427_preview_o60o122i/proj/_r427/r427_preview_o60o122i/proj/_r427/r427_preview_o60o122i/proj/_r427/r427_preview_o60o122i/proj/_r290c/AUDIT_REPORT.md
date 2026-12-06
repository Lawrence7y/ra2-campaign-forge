# R290 卡 C · 跨家族只读审计报告（deepseek-v4.1-flash）

角色 audit / 家族 deepseek / provider magpie-anthropic / model work/cn:deepseek-v4.1-flash。
本报告只读取证，未修改仓库任何既有文件；唯一写入是本文件 _r290c/AUDIT_REPORT.md。
未派发子代理（harness-mem-budget 显示 MAX_SUBAGENTS=4，但卡面禁止派发）。

## 0 取证基线

输入指纹（本轮实测）：

| 文件 | sha256 | 规模 |
|---|---|---|
| ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 4825360 字节，ImageBase 0x400000 |
| _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 1392706 行 |
| _r287b/lib.py | a83c0afc6c7e6561a8070ffa33f56fa072b173db23bf4fc5e3c18256183aa34d | 906 字节 |

段表实测：.text VA 0x1000 VSz 0x3e0000 Raw 0x1000；.rdata 0x3e1000/0x31000；.data 0x412000 VSz 0x367be4 Raw 0x6c000（raw 末端 0x47e000，故 0xa80228 等落 BSS）；.rsrc 0x77a000；.detour 0x793000。

扫描完整性自检（关键，用来支撑“全语料 N 处”这类结论）：
对每个目标地址取小端 4 字节模式在整文件里做原始子串计数，与 TSV 解码出的操作数引用数比对，二者逐项相等（0xa80228 7/7、0xa8022c 217/217、0xa80238 146/146、0xa83d4c 534/534、0xa8b238 790 解码 vs 791 原始字节命中）。唯一差值来自 0x5098f1 处指令字节 38b2a80083ec 内的巧合子串（该指令文本为 cmp byte ptr [edx - 0x137cff58], dh），属指令内数据巧合，非引用。因此以 TSV 操作数文本检索作为“全集”口径在本轮成立。

## 1 断言总表

| 命题 | 主会话断言要点 | 我算出 | 判定 |
|---|---|---|---|
| P1 | 0x50c170 是按名查索引，两 ret / eax 来源 / 步长 4 / 名字偏移 0x15ff4 | 两 ret 0x50c202、0x50c20c；eax 分别来自 or eax,-1 与 mov eax,edx；步长 add ebp,4 + inc edx；名字偏移 0x15ff4 | CONFIRMED（比较对象是名字字段的栈拷贝，措辞需微调） |
| P2 | 8 个调用点，7 个紧跟 cmp x,-1，唯一不判空的 0x4752ad 用返回值作移位位数，-1 不作数组下标 | 8 点全复现；7 点确实判 -1；0x4752ad 为 shl edx,cl；-1 从不进入数组索引 | CONFIRMED（另发现 2 处上界检查用 jg 造成 +1 越界读，见 P2 风险） |
| P3 | ctor 0x4e6ce0 / dtor 0x4e6d20 与三段 RTTI、六偏移 | 两 RTTI 名复现（DynamicVectorClass@PAVHouseClass、VectorClass@PAVHouseClass）；六偏移 0/4/8/0xc/0xd/0x10/0x14 与指令一致 | CONFIRMED（+8 的 Capacity 语义来自 YRpp 约定，非静态可证） |
| P4 | 0xa83d4c 全语料只有 4 个 mov 写站点，无其它形态 | 4 个 mov 写站点复现；但存在 1 条 push 地址后 call 的间接写路径（0x67fa04 push 0xa83d4c → 0x6cf240 内 0x6cf2a8 mov dword ptr [edi],0 命中该地址），另有 3 处地址被 push 交给虚调用 | PARTIAL（写站点清单不完整） |
| P5 | 三条 ret、217 调用点、0 处立即数引用 | ret 0x50b70f/0x50b715/0x50b723；217 个 call；0x0050b6f0 在全文件原始字节出现 0 次 | CONFIRMED |
| P6 | +0x1ec 13 个写站点跨 ≥5 类 RTTI；+0x1ed 5 个、+0x1ee 8 个全 byte | 13/5/8 复现，byte 宽度复现；但“所属函数第一条 RTTI 立即数写”判据可证伪地误判类名 | PARTIAL（计数 CONFIRMED，类归属判据 REFUTED，结论另证） |
| P7 | 30 写站点，值集合含 0/3/4/5，117 处 cmp ...,4，0 处 cmp ...,0 | 30 / {0,3,4,5}+寄存器 / 117 / 字面 0 为 0 处 | CONFIRMED（但存在 2 处“与必然为 0 的寄存器比较”的等价 ==0，见风险） |

## 2 P1 · 0x50c170 按名查索引

我算出的函数体（TSV 与 capstone 双源一致，入口 0x50c170，结束 0x50c202/0x50c20c，71 条指令）：

    50c170  83ec18            sub   esp, 0x18
    50c173  a13802a800        mov   eax, dword ptr [0xa80238]      ; Count
    50c17a  33d2              xor   edx, edx                      ; idx = 0
    50c17e  85c0              test  eax, eax
    50c180  894c2410          mov   dword ptr [esp + 0x10], ecx    ; 存名字串指针
    50c184  7e72              jle   0x50c1f8
    50c186  8b2d2c02a800      mov   ebp, dword ptr [0xa8022c]      ; Items
    50c18c  8b7d00            mov   edi, dword ptr [ebp]           ; 循环体内取当前元素
    50c192  81c7f45f0100      add   edi, 0x15ff4                   ; HouseClass 名字字段
    50c19a  f2ae              repne scasb al, ...                 ; 求 strlen+1
    50c1a0  8d5c2414          lea   ebx, [esp + 0x14]              ; 栈上拷贝目的
    50c1ad  f3a5              rep movsd / 50c1b8 rep movsb         ; 名字拷到栈
    50c1ba  8b742410          mov   esi, dword ptr [esp + 0x10]
    50c1be..50c1dc          逐字节（每轮 2 字节展开）比较拷贝与入参
    50c1e7  85c0  test eax,eax / 50c1e9 7418 je 0x50c203         ; 相等 -> 命中
    50c1f0  42                inc   edx
    50c1f1  83c504            add   ebp, 4                        ; 步长 4
    50c1f4  3bd0              cmp   edx, eax
    50c1f6  7c94              jl    0x50c18c
    50c1fb  83c8ff            or    eax, 0xffffffff                ; -1
    50c202  c3                ret
    50c206  8bc2              mov   eax, edx                      ; 命中返回 idx
    50c20c  c3                ret

复算值：

| 项 | 我算出 | 依据 |
|---|---|---|
| ret 1 | 0x50c202，eax 来自 0x50c1fb 的 or eax,0xffffffff（字节 83 c8 ff） | 指令直读 |
| ret 2 | 0x50c20c，eax 来自 0x50c206 的 mov eax,edx（字节 8b c2），edx 为循环计数 | 指令直读 |
| 两 ret 之间的 pop 序列 | 0x50c1f8-0x50c1fb 与 0x50c203-0x50c206 各 pop edi/esi/ebp，pop ebx 与 add esp,0x18 后置 | 栈平衡自洽 |
| 循环步长 | 元素步长 4（0x50c1f1 add ebp,4）；下标步长 1（0x50c1f0 inc edx）；循环头 0x50c18c，尾 0x50c1f6 jl 回跳 | 指令直读 |
| 名字字段偏移 | 0x15ff4（0x50c192 add edi,0x15ff4，edi=[ebp]=元素指针） | 指令直读 |
| 循环上界 | 0x50c1f4 cmp edx,[0xa80238]，即 Count；count<=0 时 0x50c184 jle 直接返回 -1 | 指令直读 |

判定：CONFIRMED。主会话四条子断言（mov ebp,[0xa8022c] 取 Items、mov edi,[ebp] 取元素、add edi,0x15ff4、命中返回 edx 未命中 -1）全部成立。

措辞差异（属精度而非错误）：0x50c18c 的 mov edi,[ebp] 位于循环体内，每次迭代都重新取“当前”元素指针，不只取首元素；另外比较并非直接把入参和名字字段逐字节比，而是先把名字字段整串拷到 [esp+0x14] 再与入参比。拷贝长度取名字字段的 strlen+1，无 20 字节截断。

口径风险（未计入判定，供后续注意）：栈框仅 sub esp,0x18，而 0x50c180 已把入参存到 [esp+0x10]（对应局部区起点），拷贝目的 [esp+0x14] 起只剩 0x14 字节。若某 house 名恰为 20 字符（HouseClass 名字字段按 0x688038/0x68803a 是 20 字节 movsd 加 1 字节 movsb），则第 21 字节（NUL）落在局部区之外，理论上压到返回地址最低字节。我未在运行时验证该路径，仅记录静态算式。

## 3 P2 · 0x68ace9 索引链与 8 个调用点

8 个直接调用点（TSV 全语料，且 0x0050c170 在整文件原始字节出现 0 次，说明没有 vtable/函数指针形式的间接调用，8 个即全集）：

| 站点 | 判空指令（紧随或隔一条 mov） | 未判空时如何用 | 判空后行为 |
|---|---|---|---|
| 0x41b17d | 0x41b182 mov esi,eax；0x41b184 cmp esi,-1；0x41b187 je 0x41b409 | 0x41b1b9 mov esi,[edx+esi*4] | 跳转退出 |
| 0x44f8a8 | 0x44f8ad cmp eax,-1；0x44f8b0 je 0x44fe32 | 0x44f8bc mov eax,[ecx+eax*4] | 跳转退出 |
| 0x4752ad | 无任何 cmp/jl/jg | 0x4752b7 mov ecx,eax；0x4752b9 shl edx,cl | 不做下标，-1 被 CL 掩码成 31 |
| 0x51fb6d | 0x51fb72 cmp eax,-1；0x51fb75 je 0x51fec1 | 0x51fb88 mov edi,[edx+eax*4] | 跳转退出 |
| 0x6877e9 | 0x6877ee cmp eax,-1；0x6877f1 je 0x68780f | 0x6877f3 cmp eax,[0xa80238] 后 0x6877fb mov edx,[0xa8022c] | 跳转退出 |
| 0x68789b | 0x6878a0 cmp eax,-1；0x6878a3 je 0x6878c1 | 0x6878a5 cmp eax,[0xa80238] 后 0x6878ad mov ecx,[0xa8022c] | 跳转退出 |
| 0x68acd4 | 0x68acd9 cmp eax,-1；0x68acdc jne +2；0x68acde xor eax,eax | 0x68ace6 mov eax,[edx+eax*4]（-1 已改写成 0） | 把 -1 归零后按下标 0 取值 |
| 0x74330f | 0x743314 mov esi,eax；0x743316 cmp esi,-1；0x743319 je 0x74364c | 0x74333f mov esi,[edx+esi*4] | 跳转退出 |

0x68ace9 链路复算（字节逐条核验）：

    68acd0  8d4c2424          lea   ecx, [esp + 0x24]
    68acd4  e89714e8ff        call  0x50c170
    68acd9  83f8ff            cmp   eax, -1
    68acdc  7502              jne   0x68ace0
    68acde  33c0              xor   eax, eax
    68ace0  8b152c02a800      mov   edx, dword ptr [0xa8022c]
    68ace6  8b0482            mov   eax, dword ptr [edx + eax*4]
    68ace9  a34c3da800        mov   dword ptr [0xa83d4c], eax

判定：CONFIRMED。写入值确实来自 Items[idx]（idx = 0x50c170 返回值，-1 归零成 0 再索引）；-1 不可能被当作数组下标使用（7 个判空点中 6 个直接跳走，1 个把 -1 清零；0x4752ad 用移位位数，x86 CL 掩码到 5 位，-1 变 31，只影响 esi 的 bit31 累加，不触内存）。

口径风险（新发现，主会话未提）：0x6877f3 与 0x6878a5 的上界检查用 jg 而非 jge。对照 0x6877f9 7f14 jg、0x6878ab 7f14 jg，可推出 eax == Count 时判定“未越界”，随后以 eax 作下标读 Items[Count]，即读末元素后一个槽位。这不是 -1 问题，但是真实的 +1 越界读路径。是否可达取决于 0x50c170 永不返回 Count（它只返回 0..Count-1 或 -1），所以实际不可触发，属“冗余判空逻辑写错但不致命”。仍建议后续轮次把这两处记成“防护代码有 off-by-one，但被调用方值域兜住”。

## 4 P3 · 0xa80228 容器身份与字段布局

ctor 0x4e6ce0（0x4e6ce0..0x4e6d1c）：

    4e6ce0  33c0                    xor  eax, eax
    4e6ce2  68206d4e00              push 0x4e6d20            ; 注册析构
    4e6ce7  a32c02a800              mov  [0xa8022c], eax     ; Items = 0
    4e6cec  a33002a800              mov  [0xa80230], eax     ; +8 = 0
    4e6cf1  c6053402a80001          mov  byte [0xa80234], 1  ; +0xc = 1
    4e6cf8  a23502a800              mov  byte [0xa80235], al ; +0xd = 0
    4e6cfd  c7052802a800e49e7e00    mov  dword [0xa80228], 0x7e9ee4
    4e6d07  c7053c02a8000a000000    mov  dword [0xa8023c], 0xa
    4e6d11  a33802a800              mov  [0xa80238], eax     ; Count = 0

dtor 0x4e6d20：0x4e6d28 先把 [0xa80228] 改为 0x7e9f04，0x4e6d32 cmp eax,ebx / je 0x4e6d4d，0x4e6d36 cmp byte [0xa80235],bl，0x4e6d3f call 0x7c8b3d 释放旧数组，0x4e6d47 mov [0xa8022c],ebx，0x4e6d4d mov byte [0xa80235],bl，0x4e6d53 mov [0xa80230],ebx。

RTTI 解析（vt-4 = COL，COL+0xc = TD，TD+8 = 名字）：

| vtable | COL | TD | 名字 |
|---|---|---|---|
| 0x7e9ee4 | 0x801448 | 0x8233a8 | .?AV?$DynamicVectorClass@PAVHouseClass@@@@ |
| 0x7e9f04 | 0x801478 | 0x823378 | .?AV?$VectorClass@PAVHouseClass@@@@ |

字段布局复算（基址 0xa80228 = this+0）：

| this 偏移 | 全局地址 | ctor 写值 | dtor 写/读 | 卡面语义 |
|---|---|---|---|---|
| +0 | 0xa80228 | 0x7e9ee4 | 改 0x7e9f04 | vptr |
| +4 | 0xa8022c | 0 | 释放后清 0 | Items |
| +8 | 0xa80230 | 0 | 清 0 | Capacity |
| +0xc | 0xa80234 | byte 1 | 未动 | 标志字节 |
| +0xd | 0xa80235 | byte 0 | 清 0 + 读 | 标志字节 |
| +0x10 | 0xa80238 | 0 | 未动 | Count |
| +0x14 | 0xa8023c | 0xa | 未动 | Growth |

判定：CONFIRMED。六偏移（0/4/8/0xc/0xd/0x10/0x14）与三段 RTTI（含基类视图）全部复现，布局无错。

口径风险：+8 记为 Capacity、+0xc/+0xd 记为两标志、+0x10 记为 Count、+0x14 记为 Growth，是照 YRpp VectorClass/DynamicVectorClass 约定命名的；二进制侧只能证明 ctor 写 0、dtor 清 0（+8）、ctor 写 0xa（+0x14）与 0x50c170 以 [0xa80238] 作循环上界（+0x10 一定是元素个数）。因此布局“偏移”可证，“语义标签”部分依赖外部头文件约定，不应写进结论当做纯静态事实。

## 5 P4 · 0xa83d4c 写站点与标志位

4 个 mov dword ptr 写站点复现（全语料 TSV，字节逐一核对）：

| 地址 | 字节 | 指令 | 上下文 |
|---|---|---|---|
| 0x52d9de | 891d4c3da800 | mov dword ptr [0xa83d4c], ebx | 0x52d9c4 xor ebx,ebx（相距 4 条） |
| 0x685231 | 891d4c3da800 | mov dword ptr [0xa83d4c], ebx | 0x68522f xor ebx,ebx（紧邻） |
| 0x688109 | 892d4c3da800 | mov dword ptr [0xa83d4c], ebp | ebp 来自 0x687fc8 mov ebp,eax，eax 来自 0x687fc3 call 0x4f54a0（HouseClass ctor） |
| 0x68ace9 | a34c3da800 | mov dword ptr [0xa83d4c], eax | 向量元素 Items[idx] |

4 条标志位指令复现：

| 地址 | 字节 | 指令 | 相对写入点距离 |
|---|---|---|---|
| 0x68810f | c685ed01000001 | mov byte ptr [ebp+0x1ed], 1 | 距 0x688109 仅 1 条指令（0x6 字节） |
| 0x68ad0c | c682ec01000001 | mov byte ptr [edx+0x1ec], 1 | 距 0x68ace9 8 条指令（0x23 字节） |
| 0x68ad18 | c680ed01000001 | mov byte ptr [eax+0x1ed], 1 | 距 0x68ace9 10 条指令（0x2f 字节） |

判定：PARTIAL。4 个 mov 写站点与 4 条标志位地址全部复现无误，但“全语料只有 4 个写站点”这一完整性结论不成立：

1. 确认的间接写路径（推翻了“无其它形态”）：0x67fa04 push 0xa83d4c；0x67fa09 push 0xb0c110；0x67fa0e call 0x6cf240。进入 0x6cf240 后 0x6cf242 mov edi,[esp+0x10] 即取第二实参 0xa83d4c（push 顺序 0xa83d4c 后 push 0xb0c110，故 [esp0+4]=0xb0c110、[esp0+8]=0xa83d4c；两次 push 后 [esp+0x10]=0xa83d4c），0x6cf254 mov ebx,[edi] 取值，若为非 0 走查表，最后 0x6cf2a8 mov dword ptr [edi], 0 把 0 写回 0xa83d4c。也就是说“push 地址后 call 写”这一形态确实存在，主会话的 4 站点清单漏了它。
2. 另外 3 处地址被当参数放进虚调用：0x67f802 push 0xa83d4c + 0x67f800 push 4 + 0x67f7fe push 0，随后 0x67f808 call dword ptr [ecx+0x10]；0x67f9f3 同形，随后 0x67f9f9 call dword ptr [ecx+0xc]。这两个虚调用（同一 esi 对象、+0xc/+0x10 槽）以“指针 + 元素大小 4 + 0”为参数，属 INI 类读写包装，静态无法排除其写入。按写入能力计，0xa83d4c 的可写路径至少 4 + 1 + 3（两个虚槽）。
3. 我另行检查了 inc/dec/xchg/add/or/and/xor 直接内存形态与 byte/word 存储形态，均 0 处。

因此正确表述应为：直接 mov dword ptr 写 4 处；其中 2 处写 0、1 处写 HouseClass ctor 返回值、1 处写向量元素；此外存在至少 1 条间接写 0 的路径与 3 处地址外传点。

## 6 P5 · 0x50b6f0 三返回谓词

函数体（0x50b6f0..0x50b723）：

    50b6f0  a138b2a800        mov   eax, dword ptr [0xa8b238]
    50b6f5  85c0              test  eax, eax
    50b6f7  751d              jne   0x50b716
    50b6f9  8a81ec010000      mov   al, byte ptr [ecx + 0x1ec]
    50b6ff  84c0              test  al, al
    50b701  750d              jne   0x50b710
    50b703  8a81ed010000      mov   al, byte ptr [ecx + 0x1ed]
    50b709  84c0              test  al, al
    50b70b  7503              jne   0x50b710
    50b70d  33c0              xor   eax, eax
    50b70f  c3                ret              ; 返回 0
    50b710  b801000000        mov   eax, 1
    50b715  c3                ret              ; 返回 1
    50b716  8b154c3da800      mov   edx, dword ptr [0xa83d4c]
    50b71c  33c0              xor   eax, eax
    50b71e  3bca              cmp   ecx, edx
    50b720  0f94c0            sete  al
    50b723  c3                ret              ; 返回 ecx == [0xa83d4c]

复算值：

| 项 | 我算出 |
|---|---|
| ret 地址 | 0x50b70f、0x50b715、0x50b723（恰好 3 条） |
| 直接调用点 | 217（TSV 中 call 操作数为 0x50b6f0 的行数；去重后仍 217） |
| 立即数引用 | 0x0050b6f0 小端字节在整文件出现 0 次；TSV 中除 call 外 0 处 push/lea/mov 引用；函数体 0x50b6f0..0x50b723 内无把自身地址写入 vtable 的 mov dword ptr [reg], 0x50b6f0 |

判定：CONFIRMED。三条断言（三 ret、217 直接调用点、0 处立即数引用即不进 vtable）全部成立。

附注（不影响判定）：0x50b730 起是逻辑同族的第二个函数（同样先 mov eax,[0xa8b238]，0x50b737 读 [ecx+0x1ec]，后续在 [0xa8b238]!=0 分支另有走向），说明“该谓词只有一份”不成立，存在至少两个变体；主会话只统计了 0x50b6f0 一个地址，若后续要把“谓词”当语义单例使用，需把 0x50b730 等变体一并纳入。

## 7 P6 · +0x1ec / +0x1ed / +0x1ee 写站点与类归属

写站点计数（剔除 [esp+...] 栈相对与纯比较/读取后，按“以对象为基址的目的操作数”计）：

| 偏移 | 对象写站点 | 栈相对 | 比较/读取 | 宽度构成 |
|---|---|---|---|---|
| +0x1ec | 13 | 4 | 69 | 6 个 byte + 7 个 dword |
| +0x1ed | 5 | 0 | 3 | 5 个 byte |
| +0x1ee | 8 | 0 | 2 | 8 个 byte |

+0x1ec 的 13 个写站点：0x4f56e5(byte)、0x50a5f4(byte)、0x5f7134(dword)、0x5f8bea(dword)、0x5f92b5(dword)、0x6112ec(dword)、0x64c9f4(byte)、0x665916(dword)、0x669805(dword)、0x6880ad(byte)、0x6881b1(byte)、0x68ad0c(byte)、0x6f2cd5(dword)。
+0x1ed 的 5 个：0x4f56eb、0x500bdd、0x50a5fb、0x68810f、0x68ad18，全 byte。
+0x1ee 的 8 个：0x4f56f1、0x4f85b0、0x50a7ef、0x6deac0、0x6e1e86、0x6e99cc、0x6edf95、0x7398ff，全 byte。

判定：PARTIAL。计数与宽度全部 CONFIRMED；“+0x1ec 是多类复用”的结论我 CONFIRMED，但主会话用来支撑它的“所属函数的第一条 RTTI 立即数写”判据 REFUTED（确有误判），需换判据。

判据检验（按要求专门复核）：

1. 该判据会误判，实例可指认。以 0x4f56e5 为例，主会话判为 DynamicVectorClass@PAVTagClass；实测 0x4f54a0 是 HouseClass::HouseClass：0x4f54a7 mov ebp,ecx（this 进 ebp），0x4f54cf 的 mov dword ptr [esi], 0x7ea5a4（esi=ebp+0x38）才是 Tag 向量成员的 vptr，而 this 本体的 vptr 是 0x4f5dcc 的 mov dword ptr [ebp], 0x7ea8a0（HouseClass）。写 [ebp+0x1ec] 的基址是 ebp=this，故正确类名是 HouseClass，不是 Tag 动态向量。这正是“函数内第一条 RTTI”把成员子对象的 vptr 算成了宿主类。
2. 该判据还会把基址寄存器对不上的 vptr 算进来。0x665916 的目标基址是 esi，而同函数内 0x6656e4 的 mov dword ptr [ebp], 0x7f0d3c（TypeList@PBVVoxelAnimTypeClass）基址是 ebp（该函数 0x665650 用 push ebp / mov ebp,esp 建帧，ebp 是帧指针而非 this），两者不是同一对象，类名归属不成立。0x669805、0x6f2cd5、0x68ad0c 同样存在“函数内首条 vptr 写指向成员或栈临时”的情况。
3. 主会话的函数入口判据本身不自洽：0x6112ec 报 fn=0x610950，但 0x610950 与 0x6112ec 之间存在 ret 0x61117e（ret 0x10）；0x4f85b0 报 fn=0x4f7870，中间存在 ret 0x4f842e。也就是说“所属函数”跨越了 ret 边界，从该区间采集的 RTTI 天然不可信。
4. 我改用两条更硬的判据替代，结论不变：
   - 宽度冲突：+0x1ec 同时有 6 个 byte 写与 7 个 dword 写。HouseClass 的 +0x1ec 在 0x6880ad/0x6881b1/0x68ad0c 是 byte 标志，而 0x5f7134/0x5f8bea/0x5f92b5/0x6112ec/0x665916/0x669805/0x6f2cd5 按 dword 写，单个类字段不可能同时是 byte 标志与 dword 指针，复用成立且与 RTTI 无关。
   - 语义冲突：全语料有 60 处 call/jmp dword ptr [reg+0x1ec]（例如 0x415058、0x417b63、0x419262），即在部分类里 +0x1ec 是函数指针/vtable 槽；同一偏移不可能既是 HouseClass 的布尔标志又是别的类的间接调用目标，复用成立。
   
   （附：我以 TSV 的 call 目标集合作函数入口、以 ret 定界重算了一遍“同基址寄存器 + 同 ret 区间内”的 vptr 归因，只有 0x4f56e5/0x4f56eb/0x4f56f1 可稳定归到 HouseClass，0x5f7134 可归到 ObjectTypeClass，其余基址与 vptr 写不匹配或函数内无同基址 vptr 写，得不出类名。）

口径风险：+0x1ec 的 13 个站点里我刻意剔除 4 个 [esp+0x1ec] 栈槽与 69 个 cmp/test 读取；若换口径（例如把 dword 宽度按 4 个字节窗口计，或把 [esp+..] 也算对象），计数会变。建议卡面把“对象写站点”的定义写成固定判据（基址寄存器非 esp/ebp 帧指针、目的操作数为内存、助记符属于写类），否则 13/5/8 这三个数字换人复算会对不上。

## 8 P7 · 0xa8b238 模式全局

复算值：

| 项 | 我算出 | 明细 |
|---|---|---|
| mov 写站点 | 30 | 与主会话一致 |
| 写入值构成 | 立即数 0/3/4/5，寄存器 eax/ebp/ebx/edi/esi | 立即数站点：0x52dd61=4、0x52dd7f=3、0x52e10f=5、0x52e3c6=3、0x5efdc3=0 |
| 其它写形态 | 0 | 无 inc/dec/xchg/or/and/xor 内存形态；无 byte/word 存储 |
| cmp ...,4 | 117 | 其中 116 处为 cmp dword ptr [0xa8b238], 4 反形式 |
| cmp ...,0（字面 0） | 0 | 成立 |
| 引用总数 | 790 解码（mov 609 + cmp 181）；原始字节 791（+1 为 0x5098f1 指令内巧合子串） | 自检项 |

判定：CONFIRMED（三个数字都复现）。

口径风险（重要）：“0 处 cmp ...,0”只在“字面立即数 0”这个口径下成立。语义上存在 2 处与必然为 0 的寄存器比较，用来实现同样的“模式 == 0”判定：

    48c8bc  33ed              xor ebp, ebp
    48c8be  3bc5              cmp eax, ebp
    48c8c6  392d38b2a800      cmp dword ptr [0xa8b238], ebp   ; == 与 0 比较
    668b8c  33f6              xor esi, esi
    668b8e  393538b2a800      cmp dword ptr [0xa8b238], esi   ; == 与 0 比较

所以“游戏里没有按 ==0 分支的地方”这个推论不成立；正确表述是“没有字面 0 立即数的 cmp 形态，但有 2 处与置零寄存器比较的等价形态”。

另一个口径风险：0xa8b238 同时被当对象基址使用——219 处 mov ecx, 0xa8b238 后跟 call，27 个不同 callee，其中 8 个 callee 会经该 this 写成员（0x69b760 写 [esi+0x184]、0x69b7e0 写 [ebx+0x17c]、0x69bab0 与 0x69bb40 写 [ecx+0x30d8]=1/0、0x6980c0 写 [ebp+0x2ff0]、0x6970a0 写 [ebp+4]、0x697ad0 写 [ebp+0x144]、0x69b170 写 [ecx+0x688] 等）。即 0xa8b238 是某个大对象/全局结构的首地址，模式只是其 +0 字段。把 0xa8b238 直接叫“游戏模式全局变量”会误导后续把整个 0xa8b238..0xa8bxxx 区当标量区看待。

## 9 与主会话不一致处汇总

| 位置 | 主会话 | 我算出 | 影响 |
|---|---|---|---|
| P4 完整性 | 0xa83d4c 只有 4 个 mov 写站点，无其它形态 | 4 个直接 mov 之外，存在 0x67fa04 push 0xa83d4c 后 call 0x6cf240、由 0x6cf2a8 mov dword ptr [edi],0 间接写 0；另有 3 处地址外传给虚调用 | 需在执行卡/台账里补“间接写 0 路径”，否则“谁把当前 house 清空”的因果链不完整 |
| P4 “8 条内” | 两个非零写点附近 8 条内分别有 0x68810f 与 0x68ad0c / 0x68ad18 | 0x68810f 距 0x688109 为 1 条；0x68ad0c 距 0x68ace9 恰为 8 条；0x68ad18 距 0x68ace9 为 10 条，超出 8 条 | 措辞需改成“8 条内到 0x68ad0c、10 条内到 0x68ad18”，或直接写指令位移 |
| P6 类归属 | +0x1ec 跨 DynamicVectorClass@PAVTagClass / ObjectTypeClass / XSurface / TypeList@PBVVoxelAnimTypeClass | 至少 0x4f56e5 应为 HouseClass（Tag 向量是 this+0x38 的成员）；XSurface 归属源自我与主会话都判定入口越界的 0x6112ec；0x665916 的 vptr 与写基址不是同一寄存器 | 结论（多类复用）成立，证据需替换为宽度冲突 + [reg+0x1ec] 间接调用 60 处 |
| P6 函数入口 | 0x6112ec 属 0x610950，0x4f85b0 属 0x4f7870 | 两者区间内各有一条 ret（0x61117e ret 0x10、0x4f842e），入口应分别为 0x611181、0x4f8440 | 入口判据需修，否则任何“函数级 RTTI 归因”都不可信 |
| P7 ==0 | 0 处 cmp ...,0 | 字面 0 确为 0 处，但有 2 处与 xor 置零寄存器的等价 ==0 比较 | 不要据此断言“没有模式==0 的分支” |

## 10 可复算的最小命令

全部在 /home/t628/projects/ra2-campaign-forge 下执行。单条命令即出全部证据，不逐条试探。

P1（两 ret / 步长 / 名字偏移）：

    python3 -c "import sys;sys.path.insert(0,'_r287b');import lib;print([(hex(a),hex(s),mn,op) for a,s,mn,op in lib.dis(0x50c170,0xa0) if mn.startswith('ret') or '0xa8022c' in op or '0x15ff4' in op or mn in ('inc','jl','jle')])"

P2（8 个调用点及其后 6 条）：

    rg -n 'call\t0x50c170' _r281_lead/insn.tsv

配一条上下文打印：

    python3 -c "import sys;sys.path.insert(0,'_r287b');import lib
for s in (0x41b17d,0x44f8a8,0x4752ad,0x51fb6d,0x6877e9,0x68789b,0x68acd4,0x74330f):
    print('---',hex(s))
    [print('  %08x %-7s %s'%(a,m,o)) for a,z,m,o in lib.dis(s,0x1a)]"

P3（两 vtable 的 RTTI 名与 ctor/dtor 六偏移）：

    python3 -c "import sys,struct;sys.path.insert(0,'_r287b');import lib
d=lambda a:struct.unpack('<I',lib.rd(a,4))[0]
cs=lambda a:(lambda o:lib.DATA[o:lib.DATA.index(b'\x00',o)].decode())(lib.r2o(a))
for vt in (0x7e9ee4,0x7e9f04):
    td=d(d(vt-4)+0xc); print(hex(vt),hex(td),cs(td+8))
[print('%08x %-40s %s'%(a,' '.join('%02x'%b for b in lib.rd(a,z)),o)) for a,z,m,o in lib.dis(0x4e6ce0,0x30)]"

P4（4 个直接写站点 + 3 处地址外传 + 间接写路径）：

    rg -n '0xa83d4c' _r281_lead/insn.tsv | rg 'mov\tdword ptr \[0xa83d4c\]|push\t0xa83d4c'

    python3 -c "import sys;sys.path.insert(0,'_r287b');import lib
[print('%08x %-7s %s'%(a,m,o)) for a,z,m,o in lib.dis(0x6cf2a0,0x14)]"

P5（三 ret / 217 / 0 立即数引用）：

    rg -c 'call\t0x50b6f0$' _r281_lead/insn.tsv

    python3 -c "import sys,struct;sys.path.insert(0,'_r287b');import lib
print([hex(a) for a,z,m,o in lib.dis(0x50b6f0,0x40) if m.startswith('ret')])
print('raw-ptr hits:',lib.DATA.count(struct.pack('<I',0x50b6f0)))"

P6（13/5/8 计数 + 宽度 + HouseClass ctor 归属）：

    python3 -c "import sys,re;sys.path.insert(0,'_r287b');import lib
pat=re.compile(r'^(byte ptr |word ptr |dword ptr )?\[\s*(\w+)\s*\+\s*0x1e([cde])\](,|$)')
w={0x1ec:[],0x1ed:[],0x1ee:[]}
for ln in open('_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    m=pat.match(p[3])
    if not m or m.group(2)=='esp' or p[2] not in ('mov','movzx','movsx') or not m.group(4): continue
    w[int('0x1e'+m.group(3),16)].append((p[0],(m.group(1) or '').strip()))
for k in (0x1ec,0x1ed,0x1ee): print(hex(k),len(w[k]),sorted(set(x[1] for x in w[k])))
print('indirect-branch-through-0x1ec:',sum(1 for ln in open('_r281_lead/insn.tsv') if re.search(r'^(call|jmp)\tdword ptr \[\w+ \+ 0x1ec\]',ln)))"

配 HouseClass ctor 归属：

    python3 -c "import sys;sys.path.insert(0,'_r287b');import lib
[print('%08x %-7s %s'%(a,m,o)) for a,z,m,o in lib.dis(0x4f54a0,0x20)]
[print('%08x %-7s %s'%(a,m,o)) for a,z,m,o in lib.dis(0x4f5dc0,0x30)]"

P7（30 / 117 / 0 / 值集合）：

    python3 -c "import sys,re,collections;sys.path.insert(0,'_r287b')
wr=[];c4=0;c0=0;tot=0
for ln in open('_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4 or '0xa8b238' not in p[3]: continue
    tot+=1
    if p[2]=='mov' and p[3].startswith('dword ptr [0xa8b238], '): wr.append(p[3].split(', ')[1])
    if p[2]=='cmp' and p[3].endswith(', 4'): c4+=1
    if p[2]=='cmp' and p[3].endswith(', 0'): c0+=1
print('refs',tot,'stores',len(wr),collections.Counter(wr),'cmp4',c4,'cmp0',c0)"

## 11 结论摘要

- P1 CONFIRMED；P2 CONFIRMED（附 2 处 jg 上界 off-by-one 风险，实际不可触发）；P3 CONFIRMED（布局无误，语义标签依赖 YRpp 约定）；P5 CONFIRMED；P7 CONFIRMED（数字对，==0 的口径需修正）。
- P4 PARTIAL：4 个直接 mov 写站点无误，但漏了一条经 0x6cf240 的间接写 0 路径与 3 处地址外传点，“无其它形态”不成立。
- P6 PARTIAL：13/5/8 计数与 byte 宽度全部复现，多类复用结论成立；但支撑它的“函数内第一条 RTTI 立即数写”判据可证伪地误判类名（0x4f56e5 实为 HouseClass），且主会话的函数入口判据跨越 ret 边界，建议改用宽度冲突与 [reg+0x1ec] 间接调用证据。
