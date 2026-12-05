R341 静态取证卡 A：CRT 启动全局读者闭包与语义分类

一、输入与完整性
语料路径: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
语料 sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE路径: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
insn.tsv 物理行数: 1392706
insn.tsv 解析失败数: 0
PE ImageBase: 0x00400000
PE节表:
节名 RVA VA raw偏移 raw大小 虚拟大小 标志
.text 00001000 00401000 00001000 003e0000 003df38d 60000020
.rdata 003e1000 007e1000 003e1000 00031000 00030074 40000040
.data 00412000 00812000 00412000 0006c000 00367be4 c0000040
.rsrc 0077a000 00b7a000 0047e000 00019000 00018128 40000040
.detour 00793000 00b93000 00497000 00003000 00002718 c0000040

二、语料全量检索：地址列、解码文本操作数列、原始字节列
目标 0x00b781c8
地址列命中数=0 解码文本操作数命中数=1 原始字节列命中数=1 并集行数=1
分类 read 数=0
分类 write 数=1
分类 readwrite 数=0
分类 address 数=0
分类 address_immediate 数=0
分类 mem_unknown 数=0
分类 unknown 数=0
行号=1365181 指令地址=007cd861 原始字节=a3c881b700 解码文本=mov dword ptr [0xb781c8], eax 分类=write 源=eax 引擎=capstone_detail
目标 0x00b781cc
地址列命中数=0 解码文本操作数命中数=1 原始字节列命中数=1 并集行数=1
分类 read 数=0
分类 write 数=1
分类 readwrite 数=0
分类 address 数=0
分类 address_immediate 数=0
分类 mem_unknown 数=0
分类 unknown 数=0
行号=1365179 指令地址=007cd858 原始字节=890dcc81b700 解码文本=mov dword ptr [0xb781cc], ecx 分类=write 源=ecx 引擎=capstone_detail
目标 0x00b781d0
地址列命中数=0 解码文本操作数命中数=1 原始字节列命中数=1 并集行数=1
分类 read 数=0
分类 write 数=1
分类 readwrite 数=0
分类 address 数=0
分类 address_immediate 数=0
分类 mem_unknown 数=0
分类 unknown 数=0
行号=1365176 指令地址=007cd84d 原始字节=890dd081b700 解码文本=mov dword ptr [0xb781d0], ecx 分类=write 源=ecx 引擎=capstone_detail
目标 0x00b781d4
地址列命中数=0 解码文本操作数命中数=1 原始字节列命中数=1 并集行数=1
分类 read 数=0
分类 write 数=1
分类 readwrite 数=0
分类 address 数=0
分类 address_immediate 数=0
分类 mem_unknown 数=0
分类 unknown 数=0
行号=1365173 指令地址=007cd83f 原始字节=8915d481b700 解码文本=mov dword ptr [0xb781d4], edx 分类=write 源=edx 引擎=capstone_detail

三、PE全文件小端32位字节序列扫描
目标 0x00b781c8 全文件命中数=1 代码节真实引用数=0 指针对表项候选数=0
文件偏移=003cd862 节=.text 映射VA=0x007cd862 附近32字节=00c1e10803ca890dcc81b700c1e810a3c881b7006a01e8441e00005985c07508 判定=偶发字节或他值组成部分 验证=007cd862 c881b700 enter -0x487f, 0
目标 0x00b781cc 全文件命中数=1 代码节真实引用数=0 指针对表项候选数=0
文件偏移=003cd85a 节=.text 映射VA=0x007cd85a 附近32字节=000000890dd081b700c1e10803ca890dcc81b700c1e810a3c881b7006a01e844 判定=偶发字节或他值组成部分 验证=007cd859 0dcc81b700 or eax, 0xb781cc
目标 0x00b781d0 全文件命中数=1 代码节真实引用数=0 指针对表项候选数=0
文件偏移=003cd84f 节=.text 映射VA=0x007cd84f 附近32字节=8915d481b7008bc881e1ff000000890dd081b700c1e10803ca890dcc81b700c1 判定=偶发字节或他值组成部分 验证=007cd84f d081b700c1e1 rol byte ptr [ecx - 0x1e3eff49], 1
目标 0x00b781d4 全文件命中数=1 代码节真实引用数=0 指针对表项候选数=0
文件偏移=003cd841 节=.text 映射VA=0x007cd841 附近32字节=578965e8ff1588127e0033d28ad48915d481b7008bc881e1ff000000890dd081 判定=偶发字节或他值组成部分 验证=007cd840 15d481b700 adc eax, 0xb781d4

四、CRT区间每16字节原始字节与capstone解码
区间 007cd80f..007cd8c0，块边界可能拆开指令，随后线性解码为最终指令边界依据
块 007cd80f-007cd81f raw=558bec6aff6898977f0068d4c17c0064
单点 007cd80f 55 push ebp
块内指令 007cd80f 55 push ebp
块内指令 007cd810 8bec mov ebp, esp
块内指令 007cd812 6aff push -1
块内指令 007cd814 6898977f00 push 0x7f9798
块内指令 007cd819 68d4c17c00 push 0x7cc1d4
块 007cd81f-007cd82f raw=a100000000506489250000000083ec58
单点 007cd81f a100000000 mov eax, dword ptr [0]
块内指令 007cd81f a100000000 mov eax, dword ptr [0]
块内指令 007cd824 50 push eax
块内指令 007cd825 64892500000000 mov dword ptr fs:[0], esp
块内指令 007cd82c 83ec58 sub esp, 0x58
块 007cd82f-007cd83f raw=5356578965e8ff1588127e0033d28ad4
单点 007cd82f 53 push ebx
块内指令 007cd82f 53 push ebx
块内指令 007cd830 56 push esi
块内指令 007cd831 57 push edi
块内指令 007cd832 8965e8 mov dword ptr [ebp - 0x18], esp
块内指令 007cd835 ff1588127e00 call dword ptr [0x7e1288]
块内指令 007cd83b 33d2 xor edx, edx
块内指令 007cd83d 8ad4 mov dl, ah
块 007cd83f-007cd84f raw=8915d481b7008bc881e1ff000000890d
单点 007cd83f 8915d481b700 mov dword ptr [0xb781d4], edx
块内指令 007cd83f 8915d481b700 mov dword ptr [0xb781d4], edx
块内指令 007cd845 8bc8 mov ecx, eax
块内指令 007cd847 81e1ff000000 and ecx, 0xff
块 007cd84f-007cd85f raw=d081b700c1e10803ca890dcc81b700c1
单点 007cd84f d081b700c1e1 rol byte ptr [ecx - 0x1e3eff49], 1
块内指令 007cd84f d081b700c1e1 rol byte ptr [ecx - 0x1e3eff49], 1
块内指令 007cd855 0803 or byte ptr [ebx], al
块内指令 007cd857 ca890d retf 0xd89
块内指令 007cd85a cc int3
块 007cd85f-007cd86f raw=e810a3c881b7006a01e8441e00005985
单点 007cd85f e810a3c881 call 0x82457b74
块内指令 007cd85f e810a3c881 call 0x82457b74
块内指令 007cd864 b700 mov bh, 0
块内指令 007cd866 6a01 push 1
块内指令 007cd868 e8441e0000 call 0x7cf6b1
块内指令 007cd86d 59 pop ecx
块 007cd86f-007cd87f raw=c075086a1ce8c300000059e8073b0000
单点 007cd86f c075086a sal byte ptr [ebp + 8], 0x6a
块内指令 007cd86f c075086a sal byte ptr [ebp + 8], 0x6a
块内指令 007cd873 1ce8 sbb al, 0xe8
块内指令 007cd875 c3 ret
块内指令 007cd876 0000 add byte ptr [eax], al
块内指令 007cd878 0059e8 add byte ptr [ecx - 0x18], bl
块内指令 007cd87b 07 pop es
块内指令 007cd87c 3b00 cmp eax, dword ptr [eax]
块 007cd87f-007cd88f raw=85c075086a10e8b20000005933f68975
单点 007cd87f 85c0 test eax, eax
块内指令 007cd87f 85c0 test eax, eax
块内指令 007cd881 7508 jne 0x7cd88b
块内指令 007cd883 6a10 push 0x10
块内指令 007cd885 e8b2000000 call 0x7cd93c
块内指令 007cd88a 59 pop ecx
块内指令 007cd88b 33f6 xor esi, esi
块 007cd88f-007cd89f raw=fce8cf580000ff1580127e00a3a88bb7
单点 007cd88f fc cld
块内指令 007cd88f fc cld
块内指令 007cd890 e8cf580000 call 0x7d3164
块内指令 007cd895 ff1580127e00 call dword ptr [0x7e1280]
块 007cd89f-007cd8af raw=00e821850000a32882b700e8ca820000
单点 007cd89f 00e8 add al, ch
块内指令 007cd89f 00e8 add al, ch
块内指令 007cd8a1 21850000a328 and dword ptr [ebp + 0x28a30000], eax
块内指令 007cd8a7 82b700e8ca8200 xor byte ptr [edi - 0x7d351800], 0
块 007cd8af-007cd8bf raw=e80c820000e8f6e4ffff8975d08d45a4
单点 007cd8af e80c820000 call 0x7d5ac0
块内指令 007cd8af e80c820000 call 0x7d5ac0
块内指令 007cd8b4 e8f6e4ffff call 0x7cbdaf
块内指令 007cd8b9 8975d0 mov dword ptr [ebp - 0x30], esi
块内指令 007cd8bc 8d45a4 lea eax, [ebp - 0x5c]
块 007cd8bf-007cd8c0 raw=50
单点 007cd8bf 50 push eax
块内指令 007cd8bf 50 push eax

五、CRT区间线性解码、IAT解析与四条写全局来源
相关导入IAT槽:
0x007e1184 KERNEL32.dll!GetVersionExA
0x007e1264 KERNEL32.dll!GetStartupInfoA
0x007e1280 KERNEL32.dll!GetCommandLineA
0x007e1288 KERNEL32.dll!GetVersion
线性解码:
007cd80f 55 push ebp
007cd810 8bec mov ebp, esp
007cd812 6aff push -1
007cd814 6898977f00 push 0x7f9798
007cd819 68d4c17c00 push 0x7cc1d4
007cd81e 64a100000000 mov eax, dword ptr fs:[0]
007cd824 50 push eax
007cd825 64892500000000 mov dword ptr fs:[0], esp
007cd82c 83ec58 sub esp, 0x58
007cd82f 53 push ebx
007cd830 56 push esi
007cd831 57 push edi
007cd832 8965e8 mov dword ptr [ebp - 0x18], esp
007cd835 ff1588127e00 call dword ptr [0x7e1288]  ; CALL KERNEL32.dll!GetVersion
007cd83b 33d2 xor edx, edx
007cd83d 8ad4 mov dl, ah
007cd83f 8915d481b700 mov dword ptr [0xb781d4], edx  ; WRITE 0x00b781d4 src=edx 语义=由ah零扩展的派生量
007cd845 8bc8 mov ecx, eax
007cd847 81e1ff000000 and ecx, 0xff
007cd84d 890dd081b700 mov dword ptr [0xb781d0], ecx  ; WRITE 0x00b781d0 src=ecx 语义=GetVersion返回值位0..7
007cd853 c1e108 shl ecx, 8
007cd856 03ca add ecx, edx
007cd858 890dcc81b700 mov dword ptr [0xb781cc], ecx  ; WRITE 0x00b781cc src=ecx 语义=组合值(GetVersion低字节左移8位,由ah零扩展的派生量)
007cd85e c1e810 shr eax, 0x10
007cd861 a3c881b700 mov dword ptr [0xb781c8], eax  ; WRITE 0x00b781c8 src=eax 语义=GetVersion返回值位16..31
007cd866 6a01 push 1
007cd868 e8441e0000 call 0x7cf6b1  ; CALL 直接调用0x007cf6b1
007cd86d 59 pop ecx
007cd86e 85c0 test eax, eax
007cd870 7508 jne 0x7cd87a
007cd872 6a1c push 0x1c
007cd874 e8c3000000 call 0x7cd93c  ; CALL 直接调用0x007cd93c
007cd879 59 pop ecx
007cd87a e8073b0000 call 0x7d1386  ; CALL 直接调用0x007d1386
007cd87f 85c0 test eax, eax
007cd881 7508 jne 0x7cd88b
007cd883 6a10 push 0x10
007cd885 e8b2000000 call 0x7cd93c  ; CALL 直接调用0x007cd93c
007cd88a 59 pop ecx
007cd88b 33f6 xor esi, esi
007cd88d 8975fc mov dword ptr [ebp - 4], esi
007cd890 e8cf580000 call 0x7d3164  ; CALL 直接调用0x007d3164
007cd895 ff1580127e00 call dword ptr [0x7e1280]  ; CALL KERNEL32.dll!GetCommandLineA
007cd89b a3a88bb700 mov dword ptr [0xb78ba8], eax
007cd8a0 e821850000 call 0x7d5dc6  ; CALL 直接调用0x007d5dc6
007cd8a5 a32882b700 mov dword ptr [0xb78228], eax
007cd8aa e8ca820000 call 0x7d5b79  ; CALL 直接调用0x007d5b79
007cd8af e80c820000 call 0x7d5ac0  ; CALL 直接调用0x007d5ac0
007cd8b4 e8f6e4ffff call 0x7cbdaf  ; CALL 直接调用0x007cbdaf
007cd8b9 8975d0 mov dword ptr [ebp - 0x30], esi
007cd8bc 8d45a4 lea eax, [ebp - 0x5c]
007cd8bf 50 push eax

六、目标全局所在节、指针与字符串引用
目标 0x00b781c8 所在节=.data
目标 0x00b781c8 全文件LE指针命中=1 ASCII规范文本命中=0 UTF16LE规范文本命中=0
目标 0x00b781cc 所在节=.data
目标 0x00b781cc 全文件LE指针命中=1 ASCII规范文本命中=0 UTF16LE规范文本命中=0
目标 0x00b781d0 所在节=.data
目标 0x00b781d0 全文件LE指针命中=1 ASCII规范文本命中=0 UTF16LE规范文本命中=0
目标 0x00b781d4 所在节=.data
目标 0x00b781d4 全文件LE指针命中=1 ASCII规范文本命中=0 UTF16LE规范文本命中=0
按节指针计数:
节 .text 0x00b781c8=1 0x00b781cc=1 0x00b781d0=1 0x00b781d4=1
节 .rdata 0x00b781c8=0 0x00b781cc=0 0x00b781d0=0 0x00b781d4=0
节 .data 0x00b781c8=0 0x00b781cc=0 0x00b781d0=0 0x00b781d4=0
节 .rsrc 0x00b781c8=0 0x00b781cc=0 0x00b781d0=0 0x00b781d4=0
节 .detour 0x00b781c8=0 0x00b781cc=0 0x00b781d0=0 0x00b781d4=0
HEADER_OR_OVERLAY 0x00b781c8=0 0x00b781cc=0 0x00b781d0=0 0x00b781d4=0

七、正负控
正控 0x007cd83f: 007cd83f 8915d481b700 mov dword ptr [0xb781d4], edx target=0x00b781d4
正控 insn.tsv 行号=1365173 原始字节=8915d481b700 解码文本=mov dword ptr [0xb781d4], edx
负控 0xdeadbeef 同格式扫描: insn.tsv命中数=0 PE全文件LE命中数=0
对照 0x00b78b94: 语料并集行数=16 写者数=4 读者数=12 取址数=0
对照写者 行号=1368082 指令地址=007cf7a3 原始字节=8325948bb70000 解码文本=and dword ptr [0xb78b94], 0 源=imm:0 引擎=capstone_detail
对照写者 行号=1368351 指令地址=007cfae1 原始字节=ff0d948bb700 解码文本=dec dword ptr [0xb78b94] 源= 引擎=capstone_detail
对照写者 行号=1368687 指令地址=007cfebc 原始字节=ff05948bb700 解码文本=inc dword ptr [0xb78b94] 源= 引擎=capstone_detail
对照写者 行号=1369088 指令地址=007d0381 原始字节=ff0d948bb700 解码文本=dec dword ptr [0xb78b94] 源= 引擎=capstone_detail

八、汇总结论
判定口径: H1=存在解码读取或以该地址为立即数取址，或存在四条写之外的真实引用；H2=全语料与PE仅见四条写、零读取、零取址、零指针；H3=编码歧义或未解析指针导致不可判定。
语料并集总行数=4 写=4 读=0 读写=0 取址=0 未知=0
PE代码节真实引用数=0 PE指针对表项候选数=0
结论: H2
语义归类: 四个全局是MSVC CRT版本字段的只写簿记，源于GetVersion结果字节拆分或派生量，不应作为游戏状态。
仍未排除解释: 本轮未发现读取或取址；不排除运行期由未落入insn.tsv的代码、外部模块或未解析指针表间接消费这些全局，但该可能在本轮静态证据中为零命中。
可复算命令摘要: python3 /home/t628/projects/ra2-campaign-forge/_r341/cardA/collect_r341_cardA.py
语料sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PEsha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
四个全局命中数: 0x00b781c8=1 0x00b781cc=1 0x00b781d0=1 0x00b781d4=1
