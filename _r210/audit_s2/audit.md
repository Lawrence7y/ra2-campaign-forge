# R210S2 跨家族只读审计（deepseek / 非主力只读复核）

- 目标 ra2bench/gamemd.exe，4825360 B，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 公共 PE 助手 _r185/pe185.py，sha256 45b7ee9bfdf4055ebd55825262939a8daab41eac2fe5c2c7d7f64be850316f09
- 段表（IB=0x400000）：.text 0x401000..0x7e1000(file) / .rdata 0x7e1000..0x812000 / .data 0x812000..0x87e000(file)、hi_virt 0xb79be4 / .rsrc 0xb7a000 / .detour 0xb93000
- 全部判定均为本人独立实测；脚本与原始输出留在同目录 s2_audit.py / s2_exact*.py 与 s2_audit.out

## 判定汇总

| 条 | 判定 | 一句话依据 |
|---|---|---|
| C1 | TRUE | 连续 .text 槽数=5，第 6 dword 0x802400 属 .rdata，且它是下一张虚表 0x7ea57c 的 COL |
| C2 | TRUE | dw(0x7ea560)=0x8023b8，COL pTD=0x823ef8 名字 .?AVTiberianSunClassFactory@@，nBase=3 |
| C3 | TRUE | 全镜像 0xa8e8c8 命中恰 2 处（0x4e7ce2 的 mov 目标立即数位、0x6bc436 的 push 立即数位），r2o=None |
| C4 | PARTIAL | 5 个写 vtable 指针（.rdata imm）的站点地址全对；但同类函数体全镜像 113 个，且 0x753a3a/0x753aba 不是函数入口 |
| C5 | TRUE | 3944 项、越界项 0；idx372@0x8125d4=0x429200，idx1197@0x8132b8=0x4e7ce0；另三个不在此表 |
| C6 | TRUE | 0x812000..3 = 0；0x815da8 首 dword=0、连续 .text 计数 0；且 0x815da8 确实是被 _initterm 使用的表 |
| C7 | TRUE | 0x429200 唯一写 0x89a29c<-0x7e36d4；槽数 11；COL=.?AVApplicationClass@@；GUID 0x7e36c0 值相符 |
| C8 | FALSE | 0x4f4233/0x4f4c0b 是写 [eax]/[esi]（即 this），不是写绝对 0x87f7e8；对 0x87f7e8 的静态直接写只有 0x40d1b2 一处 |
| C9 | TRUE | 三 GUID 比较点、三个 HRESULT 返回点、0x7c8b3d 释放调用均逐条对齐 |
| C10 | TRUE | 只比较 0x7f7ca0 与 0x7f7c90；成功 mov [edx],eax + call [ecx+4]；0x80004002 / 0x80004003 相符 |

## 逐条实测

### C1 TRUE
实测数字：0x7ea564 起连续 .text 槽 = 5，槽值依次
0x429210 / 0x4e8240 / 0x4e8250 / 0x429270 / 0x4e8260；
第 6 个 dword 0x7ea578 = 0x00802400，sec_of = .rdata，故不是槽 —— 与结论一致。

额外实证边界含义（我自己加的核验）：0x802400 正是下一张虚表的 COL
（sig=0, off=0, cd=0, pTD=0x823f20 -> .?AVVersionClass@@, pCHD=0x8023f0, nBase=1），
其对应虚表 0x7ea57c 的槽数 = 1（0x4e8270），第 2 dword 即 0x802448 又回到 .rdata。
所以 0x7ea578 恰好是"0x7ea57c 的 RTTI 指针"，切分位置精确。

最小可复算：
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *
    print([hex(dw(0x7ea564+4*i)) for i in range(7)]);print([sec_of(dw(0x7ea564+4*i)) for i in range(6)])"

### C2 TRUE
实测数字：
- dw(0x7ea564-4)=dw(0x7ea560)=0x8023b8，sec_of=.rdata，全镜像引用它的位置只有 0x7ea560 一处（count=1）。
- 0x8023b8 解释为 COL：sig=0，off=0x0，cd=0x0，pTD=0x00823ef8，pCHD=0x008023a8，next=0。
- TD 0x823ef8 = {vfptr=0x007f9594, spare=0, name=".?AVTiberianSunClassFactory@@"}，名字字节已逐字节核对。
- CHD 0x8023a8：sig=0，attr=0，nBase=3，arr=0x802398；三个 BCD：
  [0] BCD=0x802380 nContained=2 TD=0x823ef8 .?AVTiberianSunClassFactory@@
  [1] BCD=0x802368 nContained=1 TD=0x823ed8 .?AUIClassFactory@@
  [2] BCD=0x7fa9e8 nContained=0 TD=0x816b70 .?AUIUnknown@@
判定说明：继承链确实 3 项、语义一致；只提醒精确写法——基类 RTTI 描述符是 0xAU（struct）
而非 0xAV，即 .?AUIClassFactory@@ / .?AUIUnknown@@，不是字面上的 "IClassFactory / IUnknown" 字符串。

最小可复算：
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *
    print(hex(dw(0x7ea560)),[hex(dw(0x8023b8+4*i)) for i in range(5)],cstr(0x823f00),cstr(0x823ee0),cstr(0x816b78))"

### C3 TRUE
实测数字：全镜像（逐段 raw 扫描，含 .rsrc/.detour）按小端搜 0xa8e8c8 共 2 处：
- 文件偏移 0xe7ce2 -> VA 0x4e7ce2（位于指令 0x4e7ce0 的 mov 目标立即数位；该指令为
  0x4e7ce0 c705 c8e8a800 64a57e00 c3，即 mov dword ptr [0xa8e8c8], 0x7ea564; ret）。
- 文件偏移 0x2bc436 -> VA 0x6bc436（位于指令 0x6bc435 的 push 立即数位：
  0x6bc42a lea eax,[ebp-0xa34]; push eax; push 1; push 1; push 0xa8e8c8; push 0x7e9520; ...）。
- 0xa8e8c8 的 r2o = None（落在 .data 虚拟尾/BSS，0x87e000 < 0xa8e8c8 < 0xb79be4）。
补充（不影响判定）：我也穷举了其它写入形式 a3 / 89 05 / 89 0d / 89 15 / 89 1d / 89 35 / 89 3d，
对 0xa8e8c8 命中均为 0，故"只有 2 处引用"这一说法在字节层面是完整的。

最小可复算：
    python3 -c "import sys,struct;sys.path.insert(0,'_r185');from pe185 import *
    i=RAW.find(struct.pack('<I',0xa8e8c8));print(hex(i),hex(i-0x3e000+0x401000) if i<0x47e000 else '')
    print(r2o(0xa8e8c8))"

### C4 PARTIAL
实测数字（字节 pattern == c7 05 <imm32> <imm32> c3，全 .text）：
- 命中总数 113（不是 5）。
- 按写入值分类：0 值 93 个、BSS 地址 12 个、.rdata 地址 5 个、.data 1 个、.text 2 个。
- 写 .rdata（即 vtable 指针）的恰好就是被点名的 5 个：
  0x429200 [0x89a29c]<-0x7e36d4、0x4e7ce0 [0xa8e8c8]<-0x7ea564、0x4e7de0 [0xa8ece0]<-0x7ea57c、
  0x753a3a [0xb2d928]<-0x7e2198、0x753aba [0xb2d7f0]<-0x7e2198。地址全对。
- 但这 5 个里 0x753a3a / 0x753aba 不是函数入口：0x753a30 = mov ecx,0xb2d93c; call 0x43ae50;
  然后 0x753a3a 才是 mov [0xb2d928],0x7e2198; ret；0x753ab0/0x753aba 同形。
  且 0x753a3a、0x753aba 的立即数引用数 = 0，只能由 0x753a30 / 0x753ab0 进入。
- 反向：0x4e7de0 的父函数 0x4e7dc0（mov ecx,0xa8ece0; call 0x74f730; push 0x4e7de0; call 0x7c978a）
  在静态构造表 idx=1201；0x429200 idx=372；0x4e7ce0 idx=1197 —— 这三个是真表项。
故：5 个地址与 5 个 .rdata 写入站点 = TRUE；"极简初始化器共 5 个"作为镜像级计数 = FALSE；
"函数体恰为 mov+ret（独立函数）"对 0x753a3a/0x753aba = FALSE。综合 PARTIAL。

最小可复算：
    python3 -c "import sys,struct;sys.path.insert(0,'_r185');from pe185 import *
    b=RAW[B['.text']['rawptr']:B['.text']['rawptr']+B['.text']['rawsize']];i=b.find(b'\xc7\x05');n=0;r=[]
    while i>=0:
     if i+11<=len(b) and b[i+10]==0xc3: n+=1; r.append(hex(0x401000+i))
     i=b.find(b'\xc7\x05',i+1)
    print(n,len(r))"

### C5 TRUE
实测数字：表 [0x812004,0x815da4) = 15776 B / 4 = 3944 项；越出 .text 的项 = 0（3944/3944 全部落 .text）。
- idx 372 表址 0x8125d4 -> 0x429200（相符）
- idx 1197 表址 0x8132b8 -> 0x4e7ce0（相符）
- 0x4e7de0、0x753a3a、0x753aba 全表检索：均不存在（NOT PRESENT）。
补强证据（我自己加的）：调用方 0x7cbdbd 处 initterm 调用形态给出边界
  push 0x815dbc / push 0x815da8 / call 0x7cbed3 且 push 0x815da4 / push 0x812000 / call 0x7cbed3；
0x7cbed3 即 _initterm（mov esi,[esp+8]; cmp esi,[esp+0xc]; jae end; mov eax,[esi]; test eax,eax; je skip; call eax; add esi,4; jmp）。
故 3944 项表的上界确为 0x815da4、下界 0x812000（首项为 0，被 _initterm 跳过，与"C4 起 3944 项"等价）。
另：0x40d190 在 idx=90。

最小可复算：
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *
    T=B['.text'];v=[dw(0x812004+4*i) for i in range(3944)]
    print(sum(1 for x in v if T['lo']<=x<T['hi_file']),hex(v[372]),hex(v[1197]),v.count(0x4e7de0),v.count(0x753a3a))"

### C6 TRUE（并给出我自己的独立结论）
实测数字：
- 0x812000 起 4 字节 = 00 00 00 00（dw(0x812000)=0），下一 dword 0x812004=0x403ce0 起为 .text。
- 0x815da8 首 dword = 0x00000000（不是 .text 地址），从它起连续 .text 计数 = 0；与你的测量一致。
- 独立判断"0x815da8 处是否为一张表"：**是一张表**。证据：0x7cbdba push 0x815dbc; 0x7cbdbf push 0x815da8;
  0x7cbdc4 call 0x7cbed3（_initterm），即 range = [0x815da8, 0x815dbc)，5 个 dword：
  [0]=0x00000000（空项/终止）、[1]=0x007c979c、[2]=0x007cb33d、[3]=0x007d386a、[4]=0x007d9fac（后 4 项均在 .text）。
- 0x815da8 的立即数引用 n=1（仅 0x7cbdc0）；0x815dac 引用 n=0；0x81632c 引用 n=0。
- 密度对比：table1 区间 3944/3944 是 .text；[0x815da8,0x816400) 只有 36/406 是 .text，故 0x815da8 之后绝大多数是别的数据
  （0x816310 起可见 ASCII："Read"/"Write"，0x81630c=0x0000000a，属另一类只读数据，不是 ctor 表）。
- 0xffffffff 终止符在 [0x815da0,0x816400) 内不存在（n=0），说明该表不以 -1 结尾，而是用空项+端点。

最小可复算：
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *
    print(RAW[r2o(0x812000):r2o(0x812000)+8].hex())
    print([hex(dw(0x815da8+4*i)) for i in range(5)], dw(0x815da8)==0)"

### C7 TRUE
实测数字：
- 0x89a29c 的 r2o=None（.data 虚拟尾/BSS），对它的 c7-05 绝对写全镜像仅 1 处：0x429200
  （mov dword ptr [0x89a29c], 0x7e36d4; ret），其它写形式 a3/89 05/89 0d/89 15/89 1d/89 35/89 3d 命中均为 0。
- 虚表 0x7e36d4 槽数 = 11：0x429360,0x4293e0,0x4293f0,0x429420,0x429450,0x4294a0,0x4294b0,0x429500,0x429550,0x429400,0x429480；
  第 12 dword = 0x00000000（非 .text），边界干净。
- dw(0x7e36d4-4)=dw(0x7e36d0)=0x007fbc18(.rdata) = COL；COL pTD=0x8186c8 -> TD 名字 .?AVApplicationClass@@；
  CHD 0x7fbc08 nBase=3：.?AVApplicationClass@@(2) / .?AUIApplication@@(1) / .?AUIUnknown@@(0)。
- 0x7e36c0 起 16 字节 c32ef096 e86fd111 b6fd00a0 24ddafd1 = {96F02EC3-6FE8-11D1-B6FD-00A024DDAFD1}，相符；
  该 GUID 紧贴 COL 指针与虚表（0x7e36c0 + 0x10 = 0x7e36d0 COL，0x7e36d4 vtable）。

最小可复算：
    python3 -c "import sys,struct;sys.path.insert(0,'_r185');from pe185 import *
    g=RAW[r2o(0x7e36c0):r2o(0x7e36c0)+16];print(g.hex())
    n=0
    while dw(0x7e36d4+4*n) and B['.text']['lo']<=dw(0x7e36d4+4*n)<B['.text']['hi_file']: n+=1
    print(n,hex(dw(0x7e36d0)))"

### C8 FALSE
被复核的原始断言：0x87f7e8 的 vptr 被 0x40d1b2 写 0x7e1964、被 0x4f4233 与 0x4f4c0b 写 0x7ea6fc，"两处写入不同 vptr"。
实测不予支持的部分：
- 0x40d1b2 部分为真：指令 0x40d1b0 push esi / 0x40d1b1 push edi / 0x40d1b2 mov dword ptr [0x87f7e8], 0x7e1964。
  （该 thunk 仅被 0x40d19b 引用，其宿主 0x40d190 在静态构造表 idx=90：mov ecx,0x87f7e8; call 0x5bda40; push 0x40d1b0; call 0x7c978a(=_onexit 家族)；且 0x5bda40 自身也执行
  mov dword ptr [esi], 0x7e1964，即初始化与运行期 ctor 都指向 MouseClass。）
- 0x4f4233 部分为假：该地址落在指令 0x4f4231 = mov dword ptr [eax], 0x7ea6fc 内部（0x4f4231+2）。
  函数 0x4f4220 为 mov eax,ecx; xor ecx,ecx; mov [eax+4],ecx; mov [eax+8],ecx; mov [eax+0xc],2;
  mov dword ptr [eax],0x7ea6fc; ret —— 这是**通用构造函数写 this->vptr**，不是对绝对地址 0x87f7e8 的存储。
- 0x4f4c0b 部分为假：指令 0x4f4c09 = mov dword ptr [esi], 0x7ea6fc，esi=ecx（0x4f4c05 mov esi,ecx），同样是 this->vptr；
  函数 0x4f4c00 本身还是虚表 0x7ea6fc 的 slot 4（0x4f4c00 在 vt 内）。
- 对 0x87f7e8 的静态直接写：c7-05 形式计数 = 1（仅 0x40d1b2）；a3/89 xx 形式全为 0。
  全镜像出现 0x87f7e8 立即数 3700 处，其中 mov 3489、call 141，绝大多数是把它当 this 传给成员函数
  （如 mov ecx,0x87f7e8 共 3693 处；紧跟调用目标直方图 top: 0x5657a0 x1258、0x565730 x319、0x578290 x172 …）。
- 结论层面："live vptr 静态不可定" 不能由上述两处支撑；静态可证的写入只有 0x7e1964（MouseClass，55 槽 —— 55 这个数字我实测相符；
  0x7ea6fc 的 22 槽我也实测相符）。至于 0x4f4220 是否会以 this=0x87f7e8 被调用，静态未找到直接证据（见"我无法确定"）。
旁证：0x40d190 的 thunk 还把 0x884d00 <- 0x7e195c，与 0x5bda40 内 [esi+0x5518] <- 0x7e195c 同源，属同一对象族。

最小可复算：
    python3 -c "import sys,struct;sys.path.insert(0,'_r185');from pe185 import *
    b=RAW[B['.text']['rawptr']:B['.text']['rawptr']+B['.text']['rawsize']]
    print(b.count(b'\xc7\x05'+struct.pack('<I',0x87f7e8)), b.count(b'\xa3'+struct.pack('<I',0x87f7e8)))"
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *;import capstone
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    print([(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(RAW[r2o(0x4f4220):r2o(0x4f4220)+0x18],0x4f4220)])"

### C9 TRUE
逐点对齐（0x429270 CreateInstance，反汇编实录）：
- 0x4292ab mov edi,0x7e36c0 后 repe cmpsd（4 双字）= {96F02EC3-6FE8-11D1-B6FD-00A024DDAFD1} 相符；
- 0x4292c2 mov edi,0x7f7c90 = {00000000-0000-0000-C000-000000000046} 相符；
- 0x42930f mov edi,0x7ea6e8 = {96F02EC7-6FE8-11D1-B6FD-00A024DDAFD1} 相符（第三个比较在第二个分支内）。
- 失败返回：0x42927f mov eax,0x80070057；0x429299 mov eax,0x80040110；0x4292b4 mov ebx,0x80004002（初值，失败时经 0x429355 mov eax,ebx 返回）。
- 释放调用：0x4292fe call 0x7c8b3d（push 0x89a29c 后）与 0x42934b call 0x7c8b3d（push 0x87f7e8 后）两处。
- 额外（不影响判定）：还有 0x8007000e 分支（0x4292db、0x429328），原始结论未列但与此条不冲突。
- 两个 GUID 引用站点计数：0x7e36c0 n=5（0x4292ac,0x429380,0x42940a,0x42948a,0x4f6937）；0x7ea6e8 n=3（0x429310,0x4293a6,0x4f4274）。

最小可复算：
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *;import capstone
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    print([(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(RAW[r2o(0x429270):r2o(0x429270)+0x100],0x429270)])"

### C10 TRUE
逐点对齐（0x429210 slot0 QueryInterface）：
- 0x42921a mov eax,0x80004003（第一参数为空的失败分支，分支入口 0x429215 test edx,edx / jne）相符；
- 0x42922e mov edi,0x7f7ca0 = {00000001-0000-0000-C000-000000000046}；0x429243 mov edi,0x7f7c90 = {00000000-0000-0000-C000-000000000046}；
  全函数只出现这两个 GUID 比较（无第三处），相符；
- 成功路径 0x429258 mov eax,[esp+0xc]；0x42925c mov dword ptr [edx],eax（写 *ppv）；0x42925f mov ecx,[eax]；
  0x429261 call dword ptr [ecx+4]（AddRef 等价）；随后 xor eax,eax 返回 S_OK —— 相符；
- 失败 0x42924f mov eax,0x80004002，相符。

最小可复算：
    python3 -c "import sys;sys.path.insert(0,'_r185');from pe185 import *;import capstone
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    print([(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(RAW[r2o(0x429210):r2o(0x429210)+0x60],0x429210)])"

## 我无法确定的条目

1. 0x87f7e8 的**运行期** live vptr 是否仍只可能是 0x7e1964。静态上对它有据的写入只有 0x40d1b2 与 ctor 0x5bda40（均为 0x7e1964）；
   但 0x4f4220 的调用者 0x565090 的 ecx 来自其自身调用者（0x565090 内 mov esi,ecx; call 0x4f4220；对该函数的直接立即数引用为 0），
   我无法静态排除它以 this=0x87f7e8 被调用。需要动态采样或更上层调用链分析。
2. 0x753a3a / 0x753aba 是否会被单独调用。只能确认它们是 0x753a30 / 0x753ab0 的后半段（前段为 mov ecx,imm; call 0x43ae50），
   且二者立即数引用均为 0；静态无法排除通过 0x753a30/0x753ab0 之外的方式进入。
3. 0x815da8 那张 5 项表的语义（atexit 还是 onexit 注册表）。已证它经 _initterm 被遍历，但无法静态判定其注册语义与执行时机。
4. 0x89a29c 是否为运行期唯一单例实例。静态只见 1 处 c7-05 写 vptr，但 CreateInstance 内还有 push 路径（0x4292ec push 0x89a29c），
   以及 0x4f6930 一带的 push 0x7e36c0 / push 0x89a29c 组合（疑似注册调用），无法静态定论是否存在其它实例。
5. 113 个 c7-05-c3 序列里，除被点名的 5 个外，其余 108 个（93 个写 0）是否都在静态构造表 / onexit 注册路径上。我没有逐项追踪其可达性。
6. C1 中 0x7ea564 的"槽数 5"依赖"槽值必须落在 .text"这一判据；若某槽真为 .rdata/跳板地址，该判据会低估。本例第 6 dword 已证实是下一张表的 COL，
   故本表判断成立；但我无法给出"该判据对所有虚表都成立"的一般性保证。

## 纪律声明
- 本次仅写入 _r210/audit_s2/（audit.md 与 s2_audit*.py/.out）；未触碰 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE 及任何既有文件。
- 未使用 kill/pkill；未对整段 .text 做 detail=True 的 md.disasm()，全段扫描只用字节 pattern，反汇编均为点定位且窗口 <= 0x180 字节。
- 未派发子代理（本轮为只读复核，主会话自做），harness-mem-budget 读数 MAX_SUBAGENTS=4。
