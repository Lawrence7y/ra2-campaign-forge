# R292-B · 0x85 场景房描述符完整字段表

## 结论摘要

0x5b70ac 的 push 0x85 分配出 133 字节对象，esi 来自 0x5b70bb 的 call 0x7c8e17，随后 lea ecx,[esi+0x28] + call 0x53ecb0 初始化 +0x28 处的 10 字节子对象，并把字符串副本/数值字段写入 esi，最后 mov [ecx+eax*4],esi 存入向量 0xa8da78。完整字段表如下。

| 偏移 | 宽度 | 语义 | 关键站点（地址 字节 反汇编） |
|---|---|---|---|
| +0x00 | 最大 0x84 字节（word 序列，NUL 结尾） | 场景/房间显示名（宽字符） | 005b70de 8bce mov ecx, esi；005b70e0 e87bdf1700 call 0x735060；0x735060 逐 byte→word，0x735086 写 0x0000 |
| +0x28 | 10 字节 | POD 10 字节键，非虚函数对象；构造为 10×0xff，后续以 0x53ee70 逐字节比较 | 005b70d0 8d4e28 lea ecx,[esi+0x28]；005b70d3 e8d87bf8ff call 0x53ecb0；53ecb0 b1ff mov cl,0xff；53ee7a 83f902 cmp ecx,2 |
| +0x34 | NUL 结尾字节串 | 第二字符串/描述文本 | 005e130f 894130 mov [eax+0x30],edi 由 0x34 指针拷贝；005c4d7b 8d5634 lea edx,[esi+0x34] + rep movsd/movsb |
| +0x38 | 1 字节 | 布尔/标志位 | 005e139f c6463800 mov byte [esi+0x38],0 |
| +0x39 | dword | 数值属性 | 005e13a9 894839 mov [ecx+0x39],edx |
| +0x4b | dword | HouseType/颜色类索引，配合 -2 掩码；-3 为无效 | 005b70ea 89464b mov [esi+0x4b],eax；00687f2d 83794bfd cmp [ecx+0x4b],-3；00696f99 c7414b00000000 mov [ecx+0x4b],0；00696fa6 89414b mov [ecx+0x4b],eax |
| +0x4f | dword | +0x4b 的伴随 -2 有效位；arg=-2 时置 -2/0 | 00696fa0 89414f mov [ecx+0x4f],eax；00696fa9 c7414fffffffff mov [ecx+0x4f],0xffffffff |
| +0x53 | dword | 顺序号/优先级，建屋循环取最小者；非数组索引 | 005b70f3 894e53 mov [esi+0x53],ecx；00687f81 395353 cmp [ebx+0x53],edx；006880c9 8b4353 mov eax,[ebx+0x53] |
| +0x57 | dword | +0x53 的伴随字段 | 00696fd0 894157 mov [ecx+0x57],eax；00696fd9 c74157ffffffff mov [ecx+0x57],0xffffffff |
| +0x5b | dword | 数值属性（getter 0x696f50） | 00697006 89415b mov [ecx+0x5b],eax；00696ff9 c7415bffffffff mov [ecx+0x5b],0xffffffff |
| +0x5f | dword | +0x5b 的伴随字段 | 00697000 89415f mov [ecx+0x5f],eax；00697009 c7415fffffffff mov [ecx+0x5f],0xffffffff |
| +0x63 | dword | 数值属性（getter 0x696f70） | 006880fc 8b4b63 mov ecx,[ebx+0x63]；00697036 894163 mov [ecx+0x63],eax |
| +0x67 | dword | +0x63 的伴随字段 | 00697030 894167 mov [ecx+0x67],eax；00697039 c74167ffffffff mov [ecx+0x67],0xffffffff |
| +0x6b | dword | 玩家/归属槽位索引，-1 为无 | 00688116 837b6bff cmp [ebx+0x6b],-1；0068813a 89436f mov [ebx+0x6f],eax（写回 HouseClass 的 +0x30） |
| +0x6f | dword | HouseClass 指针/索引，与 +0x6b 配套 | 0068813a 89436f mov [ebx+0x6f],eax；00697cfd 8b048a mov eax,[edx+ecx*4] 通过 +0x6f 索引表 |
| +0x73 | dword | 重置/移除标记，插入置 -1；0x697d2d 复位 -1 | 005b70f6 895e73 mov [esi+0x73],ebx（ebx=-1）；00697d2d c74273ffffffff mov [edx+0x73],0xffffffff |
| +0x77 | dword | 数值属性（拷贝自同类对象） | 005c4dd3 8b4277 mov eax,[edx+0x77]；005c4dd6 894677 mov [esi+0x77],eax |
| +0x7b | dword | 数值属性（同类对象间拷贝） | 005c4d52 8b487b mov ecx,[eax+0x7b]；005c4d55 894e7b mov [esi+0x7b],ecx |

字段表覆盖 +0x00 到 +0x7b；133 字节中 0x7f..0x84 未见明确对象字段写站点，可能仅为分配尺寸余量。

## 1. 插入路径（0x5b7090 分支）

0x5b7090 入口首条 ret 在 0x5b70a2，是 cmp al,1 的快速退出；实际插入路径跨过该 ret，0x5b70a5 起进入。需求要求打印到第一条 ret，第一条 ret 前无对象写；对象写均在其后的插入分支。


005b7090  8a442404  mov al, byte ptr [esp + 4]
005b7097  3c01      cmp al, 1
005b709b  7508      jne 0x5b70a5
005b70a2  c20400    ret 4


插入分支关键三件套（地址 字节 反汇编）：


005b70ac  6885000000  push 0x85
005b70bb  e8571d2100  call 0x7c8e17
005b70c0  8bf0        mov esi, eax
005b70d0  8d4e28      lea ecx, [esi + 0x28]
005b70d3  e8d87bf8ff  call 0x53ecb0
005b70d8  53          push ebx
005b70d9  ba80b3a800  mov edx, 0xa8b380
005b70de  8bce        mov ecx, esi
005b70e0  e87bdf1700  call 0x735060
005b70e5  a1acb3a800  mov eax, dword ptr [0xa8b3ac]
005b70ea  89464b      mov dword ptr [esi + 0x4b], eax
005b70ed  8b0d94b3a800  mov ecx, dword ptr [0xa8b394]
005b70f3  894e53      mov dword ptr [esi + 0x53], ecx
005b70f6  895e73      mov dword ptr [esi + 0x73], ebx
005b714c  893481      mov dword ptr [ecx + eax*4], esi
005b71fa  c20400      ret 4


0x5b7155 是同一函数第二条插入路径，把 +0x28 子对象后调用 0x7ca489 做宽串拷贝，+0x4b/+0x53 来源改为 edi+0x4c / edi+0x48：


005b7155  6885000000  push 0x85
005b715a  e8b81c2100  call 0x7c8e17
005b716c  8d4e28      lea ecx, [esi + 0x28]
005b716f  e83c7bf8ff  call 0x53ecb0
005b7174  8d5720      lea edx, [edi + 0x20]
005b7179  e80b332100  call 0x7ca489
005b7184  89464b      mov dword ptr [esi + 0x4b], eax
005b718a  894e53      mov dword ptr [esi + 0x53], ecx
005b718d  895e73      mov dword ptr [esi + 0x73], ebx
005b71e3  893481      mov dword ptr [ecx + eax*4], esi


宽度结论：esi 指向对象基址；+0x28 用 lea 取地址；+0x4b / +0x53 / +0x73 均为 dword 写（mov dword ptr）。

## 2. 析构函数 0x5c6120

0x5c6120 实际是向量容器析构，不是 133 字节描述符析构。第一条 ret 为 0x5c614d：


005c6120  56        push esi
005c6121  8bf1      mov esi, ecx
005c6124  33ff      xor edi, edi
005c6126  8b4610    mov eax, dword ptr [esi + 0x10]
005c612d  8b4604    mov eax, dword ptr [esi + 4]
005c6130  8b0cb8    mov ecx, dword ptr [eax + edi*4]
005c6134  e8042a2000  call 0x7c8b3d
005c6144  8b16      mov edx, dword ptr [esi]
005c6148  ff520c    call dword ptr [edx + 0xc]
005c614d  c3        ret


esi 读取 +0x10（Count）与 +4（Items），逐元素 free，再调用虚槽 +0xc；这正是 0xa8da74 向量布局的 general vector。描述符逐元素释放发生在调用方 0x5dcb6a e8b195feff call 0x5c6120 之前的 0x5c4d09 分配/复制路径中。

## 3. 偏移直方图与全语料访问口径

按同一函数内先取 0xa8da78 元素再做偏移访问的口径，关键字段命中站点如下（来自 _r292/b_fields.py 输出，完整清单见该脚本输出）。

| 偏移 | 操作 | 命中数 | 代表站点 |
|---|---|---|---|
| +0x4b | dword | 25 | 005b70ea, 005b7184, 005bad5b, 005badf6, 005c4d61, 00696f99, 00696fa6, 0069b8fc, 0069b91c, 0069b935, 0069b977, 006ad67f, 00796e26, 00796f16, 00796ffe |
| +0x4f | dword | 19 | 00696fa0, 00696fa9, 0069b90d, 0069b97a |
| +0x53 | dword | 36 | 005b70f3, 005b718a, 005bad64, 005badfc, 005c4d6f, 00687f81, 00696fc9, 00696fd6, 0069b946, 0069b96f, 0069b97d, 006ad688, 00796e29, 00796f19, 00797005 |
| +0x57 | dword | 17 | 00696fd0, 00696fd9, 0069b994, 0069b9a5 |
| +0x6b | dword | 93 | 00688116, 005c4dbb, 005c4dbe, 005dcdab, 00688116 等 |
| +0x6f | dword | 54 | 0068813a, 00697cfd, 00697d1b 等 |
| +0x73 | dword | 15 | 005b70f6, 005b718d, 005bad67, 005badff, 005c4dca, 00697d2d, 006ad69c |

写入全部来自分配返回的 esi/ebp/edi（对象基址），或从同类对象复制（如 005c4d5e/005c4d61）。整语料中还有大量 byte ptr [eax+0x4b] / [esp+0x4b] 等，但宽度与基址寄存器不匹配，属反例排除（见第 6 节）。

## 4. 语义锚点

### +0x28 子对象

构造子 0x53ecb0 不写 vtable，只把 10 字节全填 0xff：


0053ecb0  8bc1  mov eax, ecx
0053ecb2  b1ff  mov cl, 0xff
0053ecb4  8808  mov byte ptr [eax], cl
...
0053eccb  884808  mov byte ptr [eax + 8], cl
0053ecce  884809  mov byte ptr [eax + 9], cl
0053ecd1  c3    ret


因此 0x53ecb0 不构造 C++ 字符串容器/数组/链表，而是把 10 字节 POD 键置为全 1。0x53ee70 用 0x828140==2 时比较 +4 起的 dword 与首 word，否则逐字节比较；返回 byte：


0053ee70  8bc1  mov eax, ecx
0053ee7a  83f902  cmp ecx, 2
0053eea6  8a08  mov cl, byte ptr [eax]
0053eef4  c20400  ret 4


结论：子对象像固定长度 10 字节键或 GUID 片段，不是字符串容器/数组/链表，且无 vtable（前 16 dword 不存在合法函数指针；构造子不含 mov [eax],imm）。

### +0x4b


00687f2d  83794bfd  cmp dword ptr [ecx + 0x4b], -3
00687f3a  46        inc esi
00687f35  e856f00000  call 0x696f90


0x687f2d 筛掉 -3 项并调用 0x696f90 修复，0x696f90 对 arg=-2 写 +0x4b=0、+0x4f=-2，否则写 +0x4b=arg、+0x4f=-1。+0x4b 取值来自全局 0xa8b3ac 或源对象 +0x50/+0x4c。建屋循环用 +0x4b 索引 HouseType 表 0xa83c9c：


00687fb4  8b4b4b  mov ecx, dword ptr [ebx + 0x4b]
00687fbd  8b0c8a  mov ecx, dword ptr [edx + ecx*4]
00687fc3  e8d8d4e6ff  call 0x4f54a0


语义：HouseType/阵营索引，-3 为无效哨兵，配合 +0x4f 的 -2 掩码。

### +0x53


00687f63  83caff  or edx, 0xffffffff
00687f81  395353  cmp dword ptr [ebx + 0x53], edx
00687f8c  8b5253  mov edx, dword ptr [edx + 0x53]
00687fa0  8b1c86  mov ebx, dword ptr [esi + eax*4]


循环按 +0x53 取最小值，命中索引存回 stack，再取该描述符。随后 +0x53 传给 0x4fce00 与 0x69a310：


006880bc  8b5353  mov edx, dword ptr [ebx + 0x53]
006880c9  8b4353  mov eax, dword ptr [ebx + 0x53]
006880d2  e839220100  call 0x69a310


语义：优先级/顺序号，不是索引（索引不会在全球向量里按最小值选主项，也不会在构造 HouseClass 后再登记）。设值函数 0x696fc0 对 arg=-2 写 +0x53=-1、+0x57=-2，否则写 +0x53=arg、+0x57=-1，表明 +0x53 是主序号，+0x57 是伴随掩码。

### +0x73

插入时置 -1：


005b70c5  83cbff  or ebx, 0xffffffff
005b70f6  895e73  mov dword ptr [esi + 0x73], ebx


0x697d2d 删除/重置时同样写 -1：


00697d2d  c74273ffffffff  mov dword ptr [edx + 0x73], 0xffffffff


0x5c4dca 在复制同类对象时透传 +0x73：


005c4dc7  8b4273  mov eax, dword ptr [edx + 0x73]
005c4dca  894673  mov dword ptr [esi + 0x73], eax


用途：重置/移除标记，-1 表示未设置；插入和移除都归 -1，复制时继承。

## 5. 三全局写入侧与相邻字符串

0xa8b380 是 char 缓冲区（对象名），通过 mov ecx,0xa8b380 后调用 0x735120 或 0x735090 写入，共 33 个 setter 站点。0x735120 为 NUL 结尾 byte→word 转换，0x735090 为反向。0x735060 在插入时把 0xa8b380 的窄串转宽串写入 +0x00：


00735060  8a02  mov al, byte ptr [edx]
0073506f  660fb6c0  movzx ax, al
00735073  668901  mov word ptr [ecx], ax
00735086  66c7010000  mov word ptr [ecx], 0


0xa8b394 / 0xa8b3ac 写入侧（全部 dword 写）：

| 全局 | 写站点与来源 |
|---|---|
| 0xa8b394 | 005b50a4 eax, 005b576a eax, 005b5a01 esi, 005b7b0f eax, 005b854e eax, 005b8dfe eax, 005b9482 eax, 005dc150 esi, 005de131 edx, 0069b98e edx, 0077ef5f esi |
| 0xa8b3ac | 005b4ddf eax, 005b57a9 eax, 005b599b eax, 005b7e48 eax, 005b8e3d eax, 005b9430 eax, 005c4782 eax, 00794f69 esi, 00797271 eax, 007abfbd ebp, 007aff9a ecx |

写入侧关键三件套示例：


005b50a4  a394b3a800  mov dword ptr [0xa8b394], eax
005b4ddf  a3acb3a800  mov dword ptr [0xa8b3ac], eax
005de131  891594b3a800  mov dword ptr [0xa8b394], edx
0069b98e  891594b3a800  mov dword ptr [0xa8b394], edx   （edx = 描述符 +0x53）


附近字符串字面量（原始字节）：


0082c59c  4e 61 6d 65 3a 20 25 73 0a 00  ->  Name: %s\n
0082c5a8  4d 6f 64 65 6d 47 75 65 73 74 2e 52 65 61 64 44 69 61 6c 6f 67 28 65 6e 74 65 72 29 0a 00
          ->  ModemGuest.ReadDialog(enter)\n
0083dc8c  3c 68 75 6d 61 6e 20 70 6c 61 79 65 72 3e 00  ->  <human player>
0084c590  43 6c 6f 73 65 64 20 56 65 72 69 66 79 20 43 6f 6e 6e 65 63 74 69 6f 6e 00
          ->  Closed Verify Connections Dialog
0084cc1c  50 6f 74 61 74 6f 54 6f 6f 00  ->  PotatoToo
0082c57c  4d 6f 64 65 6d 47 75 65 73 74 2e 52 65 61 64 44 69 61 6c 6f 67 28 65 78 69 74 29 00
          ->  ModemGuest.ReadDialog(exit)
00831288  44 3a 5c 72 61 32 6d 64 70 6f 73 74 5c 6e 65 74 64 6c 67 32 2e 63 70 70 00
          ->  D:\ra2mdpost\netdlg2.cpp


## 6. 反控

### 反控 1：0x85 分配点

全语料 push 0x85 共 30 处，其中 29 处在 7 条指令内紧跟 call 0x7c8e17，且 29 处全部在分配后 0x40 内调用 call 0x53ecb0 初始化 +0x28。唯一未配对站点 0x5bacc0 是别的函数中的栈 push，邻近无 0x7c8e17：


005bacc0  6885000000  push 0x85
005bacc5  898154120000  mov dword ptr [ecx + 0x1254], eax


29 个配对（push → call）完整列表：005b70ac→005b70bb, 005b7155→005b715a, 005badc3→005badc8, 005c4d09→005c4d14, 005dcb6f→005dcb74, 005dcdb2→005dcdc1, 005de155→005de15a, 005de1eb→005de1f0, 005e01b6→005e01bb, 005e0571→005e0576, 005e0846→005e084b, 005e12a2→005e12a7, 005e18e9→005e18ee, 005e8874→005e8879, 005e88b1→005e88b6, 005e88ef→005e88f4, 005e892d→005e8932, 005e896a→005e896f, 005e89a8→005e89ad, 005e89e6→005e89eb, 006ad647→006ad64c, 00789ea7→00789eac, 00796de5→00796dea, 00796ed5→00796eda, 00796fc5→00796fca, 007a60c0→007a60c5, 007a6c12→007a6c17, 007a6f7f→007a6f84, 007a7645→007a764a。

结论：0x85 不只在 0x5b70ac 一处，但全部 29 处均为同一对象类型（同一分配器 + 同一 +0x28 ctor）。0x5b70bb 是其中主场景房插入点，不是唯一分配点。

### 反控 2：基址与跨类排除

正控制：字段写站点基址寄存器来自 0x5b70c0 mov esi,eax（eax=分配返回），而 0x5b714c mov [ecx+eax*4],esi 把 esi 存入向量 0xa8da78；同一 esi 上写 +0x4b/+0x53/+0x73。

反例排除：
- 0x536427 8a404b mov al, byte ptr [eax+0x4b] 是单字节访问且 eax 不是分配返回；不是同一字段。
- 0x430dfa 894c244b mov dword ptr [esp+0x4b],ecx 基址是 esp，栈槽，不是对象字段。
- 0x696fa6 89414b mov dword ptr [ecx+0x4b],eax 中 ecx 是对象基址（该函数私有 setter），合法。
- 0x5c4d61 894e4b mov dword ptr [esi+0x4b],ecx 中 esi 来自同类对象的 0x85 分配，合法。

## 7. 脚本与自测

| 脚本 | 自测结果 |
|---|---|
| _r292/b_core.py | 全量语料证据抽取（输出 /tmp/b_core_out.txt，含完整 push85 配对上下文） |
| _r292/b_fields.py | 31 项字段/全局断言，SELFTEST PASS rows=1392706 pairs=29 |
| _r292/b_verify.py | 31/31 PASS；含正反控、字符串字面量、sha256 校验 |

b_verify.py 输出 sha256 4c9be74e517dfcf9167fc3c3dc4c266d08eaa570e25080701e592373705065ba，31/31 PASS。

基座：gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、insn.tsv 1392706 行、sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e。全程只读 insn.tsv 与 lib.py，未重扫 .text、未开 detail、无孤儿进程。
