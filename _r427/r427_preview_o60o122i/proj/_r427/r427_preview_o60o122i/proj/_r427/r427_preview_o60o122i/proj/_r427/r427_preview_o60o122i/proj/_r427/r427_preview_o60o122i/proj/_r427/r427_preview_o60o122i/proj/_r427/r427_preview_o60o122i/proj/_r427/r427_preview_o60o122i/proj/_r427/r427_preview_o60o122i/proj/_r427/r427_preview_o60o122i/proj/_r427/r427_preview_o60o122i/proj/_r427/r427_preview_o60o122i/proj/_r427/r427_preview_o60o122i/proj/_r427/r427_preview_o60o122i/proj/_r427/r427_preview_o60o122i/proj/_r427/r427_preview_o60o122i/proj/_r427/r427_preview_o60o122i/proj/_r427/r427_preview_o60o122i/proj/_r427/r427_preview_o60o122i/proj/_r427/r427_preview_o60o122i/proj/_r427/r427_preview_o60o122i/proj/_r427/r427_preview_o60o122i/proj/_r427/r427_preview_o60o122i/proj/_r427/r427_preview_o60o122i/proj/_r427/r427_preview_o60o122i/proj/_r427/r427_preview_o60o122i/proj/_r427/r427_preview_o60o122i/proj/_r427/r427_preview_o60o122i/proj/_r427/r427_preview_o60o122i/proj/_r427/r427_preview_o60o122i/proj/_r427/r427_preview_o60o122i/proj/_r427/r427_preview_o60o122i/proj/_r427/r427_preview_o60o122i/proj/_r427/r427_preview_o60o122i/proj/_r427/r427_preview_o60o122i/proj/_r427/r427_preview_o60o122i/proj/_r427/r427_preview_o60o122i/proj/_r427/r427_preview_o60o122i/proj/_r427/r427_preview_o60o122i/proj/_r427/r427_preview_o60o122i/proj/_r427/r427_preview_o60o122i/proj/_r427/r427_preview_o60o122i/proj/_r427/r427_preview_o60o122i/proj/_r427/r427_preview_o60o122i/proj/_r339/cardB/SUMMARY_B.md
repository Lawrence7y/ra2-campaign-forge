# R339 card B 静态取证报告

## 1 语料与 PE 基线

语料 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
物理行数 1392706，解析失败数 0，解析成功行数 1392706
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
.text VA 0x401000，section VA 0x1000，raw 0x1000，raw size 0x3e0000，virtual size 0x3df38d

## 2 ret 有界函数与写者定位

函数 0x7cf79c..0x7cf7bc：首行 1368081 地址 0x7cf79c，末行 1368087 地址 0x7cf7bc，共 7 行
写者 0x7cf7a3：行 1368082，字节 8325948bb70000，解码 and	dword ptr [0xb78b94], 0，相对入口偏移 0x7，序号 2/7
前驱 0x7cf79b：ret（行 1368080），是前一函数 ret 的字节证据
函数 0x7d02be..0x7d038e：首行 1369038 地址 0x7d02be，末行 1369090 地址 0x7d038e，共 53 行
写者 0x7d0381：行 1369088，字节 ff0d948bb700，解码 dec	dword ptr [0xb78b94]，相对入口偏移 0xc3，序号 51/53
前驱 0x7d02bd：ret（行 1369037），是前一函数 ret 的字节证据

函数体逐行解码（reset）：
1368081 0x7cf79c 8325908bb70000 and	dword ptr [0xb78b90], 0
1368082 0x7cf7a3 8325948bb70000 and	dword ptr [0xb78b94], 0
1368083 0x7cf7aa 6a01 push	1
1368084 0x7cf7ac a38c8bb700 mov	dword ptr [0xb78b8c], eax
1368085 0x7cf7b1 c705848bb70010000000 mov	dword ptr [0xb78b84], 0x10
1368086 0x7cf7bb 58 pop	eax
1368087 0x7cf7bc c3 ret

函数体逐行解码（dec2）：
1369038 0x7d02be a1908bb700 mov	eax, dword ptr [0xb78b90]
1369039 0x7d02c3 85c0 test	eax, eax
1369040 0x7d02c5 0f84c3000000 je	0x7d038e
1369041 0x7d02cb 8b0d888bb700 mov	ecx, dword ptr [0xb78b88]
1369042 0x7d02d1 6800400000 push	0x4000
1369043 0x7d02d6 c1e10f shl	ecx, 0xf
1369044 0x7d02d9 03480c add	ecx, dword ptr [eax + 0xc]
1369045 0x7d02dc 6800800000 push	0x8000
1369046 0x7d02e1 51 push	ecx
1369047 0x7d02e2 ff1590127e00 call	dword ptr [0x7e1290]
1369048 0x7d02e8 8b0d888bb700 mov	ecx, dword ptr [0xb78b88]
1369049 0x7d02ee a1908bb700 mov	eax, dword ptr [0xb78b90]
1369050 0x7d02f3 ba00000080 mov	edx, 0x80000000
1369051 0x7d02f8 d3ea shr	edx, cl
1369052 0x7d02fa 095008 or	dword ptr [eax + 8], edx
1369053 0x7d02fd a1908bb700 mov	eax, dword ptr [0xb78b90]
1369054 0x7d0302 8b0d888bb700 mov	ecx, dword ptr [0xb78b88]
1369055 0x7d0308 8b4010 mov	eax, dword ptr [eax + 0x10]
1369056 0x7d030b 83a488c400000000 and	dword ptr [eax + ecx*4 + 0xc4], 0
1369057 0x7d0313 a1908bb700 mov	eax, dword ptr [0xb78b90]
1369058 0x7d0318 8b4010 mov	eax, dword ptr [eax + 0x10]
1369059 0x7d031b fe4843 dec	byte ptr [eax + 0x43]
1369060 0x7d031e a1908bb700 mov	eax, dword ptr [0xb78b90]
1369061 0x7d0323 8b4810 mov	ecx, dword ptr [eax + 0x10]
1369062 0x7d0326 80794300 cmp	byte ptr [ecx + 0x43], 0
1369063 0x7d032a 7509 jne	0x7d0335
1369064 0x7d032c 836004fe and	dword ptr [eax + 4], 0xfffffffe
1369065 0x7d0330 a1908bb700 mov	eax, dword ptr [0xb78b90]
1369066 0x7d0335 837808ff cmp	dword ptr [eax + 8], -1
1369067 0x7d0339 754c jne	0x7d0387
1369068 0x7d033b 833d948bb70001 cmp	dword ptr [0xb78b94], 1
1369069 0x7d0342 7e43 jle	0x7d0387
1369070 0x7d0344 ff7010 push	dword ptr [eax + 0x10]
1369071 0x7d0347 6a00 push	0
1369072 0x7d0349 ff359c8bb700 push	dword ptr [0xb78b9c]
1369073 0x7d034f ff157c127e00 call	dword ptr [0x7e127c]
1369074 0x7d0355 a1948bb700 mov	eax, dword ptr [0xb78b94]
1369075 0x7d035a 8b15988bb700 mov	edx, dword ptr [0xb78b98]
1369076 0x7d0360 8d0480 lea	eax, [eax + eax*4]
1369077 0x7d0363 c1e002 shl	eax, 2
1369078 0x7d0366 8bc8 mov	ecx, eax
1369079 0x7d0368 a1908bb700 mov	eax, dword ptr [0xb78b90]
1369080 0x7d036d 2bc8 sub	ecx, eax
1369081 0x7d036f 8d4c11ec lea	ecx, [ecx + edx - 0x14]
1369082 0x7d0373 51 push	ecx
1369083 0x7d0374 8d4814 lea	ecx, [eax + 0x14]
1369084 0x7d0377 51 push	ecx
1369085 0x7d0378 50 push	eax
1369086 0x7d0379 e8129dffff call	0x7ca090
1369087 0x7d037e 83c40c add	esp, 0xc
1369088 0x7d0381 ff0d948bb700 dec	dword ptr [0xb78b94]
1369089 0x7d0387 8325908bb70000 and	dword ptr [0xb78b90], 0
1369090 0x7d038e c3 ret

## 3 直接调用者与间接派发线索

目标 0x7cf79c：rel32 direct call 命中数 0
 文本引用数 1：0x7cf799 行 1368079 字节 7501 jne	0x7cf79c
 LE32 立即数编码 9cf77c00 出现数 0：无
目标 0x7d02be：rel32 direct call 命中数 0
 文本引用数 0：无
 LE32 立即数编码 be027d00 出现数 0：无
边界排除：0x7cf79b 与 0x7d02bd 均为 c3 ret，不是 call；0x7cf799 的 7501 是条件跳转 jne 0x7cf79c，不计直接调用。
零直接 call 结论：语料内两入口均无 e8 rel32 直接调用者；未发现函数地址写入虚表或作为立即数出现的位置。仅凭零直接 call 不推断运行期派发，也不认定共用派发表项。

## 4 0xc4 位图指令与索引同源性

窗口 0x7cf7e7..7cfb12：0x7cf881 行 1368158 字节 21bcb0c4000000 解码 and	dword ptr [eax + esi*4 + 0xc4], edi 基址 eax 索引 esi 位移 0xc4
 相邻比较（前后各 24 行内）：0x7cf844 cmp	dword ptr [ebx + edx + 4], dword ptr [ebx + edx + 8]; 0x7cf84d cmp	ecx, 0x20
 上一行 0x7cf87f not	edi；下一行 0x7cf888 dec	byte ptr [ecx]
窗口 0x7cf7e7..7cfb12：0x7cf93f 行 1368227 字节 2194b0c4000000 解码 and	dword ptr [eax + esi*4 + 0xc4], edx 基址 eax 索引 esi 位移 0xc4
 相邻比较（前后各 24 行内）：0x7cf903 cmp	edx, dword ptr [ecx + 8]; 0x7cf90b cmp	ecx, 0x20
 上一行 0x7cf93d not	edx；下一行 0x7cf946 dec	byte ptr [ecx]
窗口 0x7cf7e7..7cfb12：0x7cf9f7 行 1368287 字节 8d84b0c4000000 解码 lea	eax, [eax + esi*4 + 0xc4] 基址 eax 索引 esi 位移 0xc4（lea 的第二操作数由反汇编文本解析，capstone detail 对 lea 报寄存器操作数）
 相邻比较（前后各 24 行内）：0x7cf9b2 cmp	byte ptr [ebp + 0xf], 0; 0x7cf9d7 cmp	byte ptr [ebp + 0xf], 0
 上一行 0x7cf9f5 shr	edi, cl；下一行 0x7cf9fe or	dword ptr [eax], edi
窗口 0x7cf7e7..7cfb12：0x7cfa64 行 1368315 字节 83a488c400000000 解码 and	dword ptr [eax + ecx*4 + 0xc4], 0 基址 eax 索引 ecx 位移 0xc4
 相邻比较（前后各 24 行内）：0x7cfa7f cmp	byte ptr [ecx + 0x43], 0; 0x7cfa8e cmp	dword ptr [eax + 8], -1
 上一行 0x7cfa61 mov	eax, dword ptr [eax + 0x10]；下一行 0x7cfa6c mov	eax, dword ptr [0xb78b90]
窗口 0x7d02be..7d038e：0x7d030b 行 1369056 字节 83a488c400000000 解码 and	dword ptr [eax + ecx*4 + 0xc4], 0 基址 eax 索引 ecx 位移 0xc4
 相邻比较（前后各 24 行内）：0x7d0326 cmp	byte ptr [ecx + 0x43], 0; 0x7d0335 cmp	dword ptr [eax + 8], -1; 0x7d033b cmp	dword ptr [0xb78b94], 1
 上一行 0x7d0308 mov	eax, dword ptr [eax + 0x10]；下一行 0x7d0313 mov	eax, dword ptr [0xb78b90]
索引上界统计：0x7cf7e7..0x7cfb12 内 cmp 0x20 计 3 处（0x7cf84d、0x7cf90b、0x7cf9a4），位号先以 0x3f 夹逼；0x7d02be..0x7d038e 内无 cmp 0x20，唯一计数比较为 0x7d033b cmp dword ptr [0xb78b94], 1。
同源性：0x7cf7e7..0x7cfb12 中 b78b94 引用 2 处、b78b98 引用 2 处；0x7d02be..0x7d038e 中 b78b94 引用 3 处、b78b98 引用 1 处，均只出现在 0x14 步长移除循环（0x7cfab2..0x7cfad6 与 0x7d0355..0x7d0379），不出现在 0xc4 指令处。
0xc4 指令基址为当前记录 +0x10 处取值（0x7cf7f6 或 0x7cfd0308/0x7cfa61/0x7d0308），索引为页号 esi（由参数二减记录 +0xc 右移 0xf 得到）或全局页字段 0xb78b88（在 0x7d02cb/0x7d02d6 左移 0xf 用于页偏移），与 0xb78b94 计数及 0xb78b98 数组基址不同源。

## 5 正负控与字节对账

RESET_WRITER：编码出现数 1，解码引用数 1，位置 0x7cf7a3 行 1368082 and	dword ptr [0xb78b94], 0
DEC_WRITER：编码出现数 2，解码引用数 2，位置 0x7cfae1 行 1368351 dec	dword ptr [0xb78b94]; 0x7d0381 行 1369088 dec	dword ptr [0xb78b94]
CARD_STATED_RESET_PATTERN：编码出现数 1，解码引用数 1，位置 0x7cfebc 行 1368687 inc	dword ptr [0xb78b94]
正控纠偏：卡片书写的 0x7cf7a3 原始字节 ff0594 8bb700 在语料中对应 0x7cfebc 的 inc dword ptr [0xb78b94]；0x7cf7a3 实际字节为 8325948bb70000，解码 and dword ptr [0xb78b94], 0。以语料实际字节为准。
0x7d0381 原始字节 ff0d948bb700 解码 dec dword ptr [0xb78b94]，与卡片一致。
负控：PE .text raw 0x1000 起始 16 字节 5356578bf1ba00400000e8f16000008d；语料 0x401000 起前 7 行解码 0x401000 53 push	ebx; 0x401001 56 push	esi; 0x401002 57 push	edi; 0x401003 8bf1 mov	esi, ecx; 0x401005 ba00400000 mov	edx, 0x4000; 0x40100a e8f1600000 call	0x407100; 0x40100f 8d7e28 lea	edi, [esi + 0x28]，不含 8325948bb70000 或 ff0d948bb700。

## 6 结论

H1（二级索引解释）：0xc4 位图部分成立。0xc4 位操作位于当前记录 +0x10 的基址，索引为页号 esi 或 0xb78b88 页字段，位号上界由 0x20/0x3f 夹逼；与 0xb78b94 计数及 0xb78b98 的 0x14 步长记录数组不同源。但 H1 所需的多直接调用者前提在本语料内不成立（两入口均零直接 call）。
H2（否定解释）：未成立。既无证据表明 0xc4 位图以 0xb78b98 为基址并以 0xb78b94 为上界，也无证据表明 reset 与 dec2 共用同一间接派发表项；语料内无函数地址的立即数或虚表写入。
H3（未决）：调用途径未定。零直接 call 只说明语料中没有 e8 rel32 直接调用者，不排除间接调用或跨模块调用；本轮禁止动态推断，故调用者身份与是否共用派发项保留。
仍未排除解释：0x7cf799 的 jne 0x7cf79c 表明 reset 入口可能由分配失败分支落入；0xc4 位图与 0x44 位图构成同一记录内每页 64 位的两半（+0xc4 为高位半字），但页级步长 0x204 与 0x14 步长记录数组的关系仍需 R340 取证。

## 7 可复算命令摘要

单次命令 python3 读取 insn.tsv 与 gamemd.exe：逐行 split tab 统计物理行数与解析失败数；hashlib.sha256 分块计算两个文件摘要；pefile 取 .text VA 与 raw 并读 raw 起始 16 字节；按地址区间切出 0x7cf79c..0x7cf7bc 与 0x7d02be..0x7d038e 并定位写者行；遍历全部 call 指令用 a+5+rel32 计算目标扫描直接调用；以小写十六进制全语料检索文本引用与 LE32 立即数编码；对 0x7cf7e7..0x7cfb12 与 0x7d02be..0x7d038e 内 0xc4 指令逐条用 capstone detail 单点解码（lea 的第二操作数由反汇编文本解析基址索引位移）并打印前后各 24 行内全部 cmp；对三组原始字节模式做出现次数与解码引用数对账；最后写本文件。
命中数：直接 call 0+0=0；文本引用 1+0=1；LE32 立即数 0+0=0；0xc4 位图指令 4+1=5；写者字节模式 8325948bb70000 为 1、ff0d948bb700 为 2、ff05948bb700 为 1。
语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
结论：H1 部分成立（0xc4 结构支持二级索引，多直接调用者前提不成立）；H2 未成立；H3 调用途径未决。
