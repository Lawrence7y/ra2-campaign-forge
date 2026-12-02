# R209 跨家族只读复核卡（deepseek，只读，禁写任何文件，禁改代码）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe（sha256 前 8 位 73201cc0）
公共映射 _r185/pe185.py 提供 RAW / SECS / r2o / dw / cstr / where / sec_of；节表 .text [0x401000,0x7e1000) raw 0x3e0000、.rdata [0x7e1000,0x812000)、.data [0x812000,0x87e000)、.data vsize 0x367be4（末尾 0x366000 B 无文件 raw）。
反汇编 capstone Cs(CS_ARCH_X86,CS_MODE_32)。

## 红线
1. 只读，只允许写 /tmp 下临时脚本。禁止对整段 .text 开 detail=True 或一次性 md.disasm() 全段。
2. 每条判定必须给地址+字节。禁止预估数字。最多 50 轮，一次命令输出全部证据，禁止逐条磨。
3. 卡内不得出现反引号（本卡已遵守）。

## 待复核断言（A 组：主会话本轮实测）
A1. 0x5113f0 是 HouseTypeClass 构造器：count=1 递归可达（遇 ret 停、jcc/jmp 目标落在 [0x5113f0,0x5117f0) 内入队）得 147 条指令，跨度 [0x5113f0,0x511648)，两个 ret 均为 c20400（0x511637 / 0x511645）。
A2. 0x5113f0 体内前三条 vtable 安装（写 [esi+0] 到 [esi+0xc]）为 0x7eab58 / 0x7eab3c / 0x7eab34 / 0x7eab2c，对应指令地址 0x511572（c70658ab7e00）、0x511578（c7003cab7e00）、0x51157f（c7460834ab7e00）、0x511586（c7460c2cab7e00）。
A3. 0x5113f0 在收尾处对 [esi+0xb4] 与 [esi+0xb8] 各写一次全局数组下标：0x511608 写 [esi+0xb8]=ecx（ecx 为在 [0xa83c9c] 指针数组中扫描 esi 得到的下标，未命中为 -1），0x51163a / 0x51162d 写 [esi+0xb4]=ebx 或 -1。构造早期的 0x51140a / 0x511410 / 0x511416 三处先把 +0xb4 / +0xb8 / +0xbc 置 -1。
A4. 0x5113f0 体内写到的最大结构位移是 +0x1a8（0x51156c mov byte ptr [esi + 0x1a8], bl），因此 House 对象大小 0x1b0（与 0x475540 的 push 0x1b0 / call 0x7c8e17 一致）；0x5113f0 体内对 +0x1180 零引用（House 里不存在 +0x1180 表）。
A5. 0x5113f0 初始化 7 个连续的 double 1.0（0x3ff00000 作高位、0 作低位）：写点 0x51141c(+0xc0? 不，见下) 需自行复核 —— 主会话口径是「0 与 0x3ff00000 交替写 +0xc8..+0xff，形成 7 个 8 字节 1.0：起始 +0xc8/+0xd0/+0xd8/+0xe0/+0xe8/+0xf0/+0xf8」。另写 19 个连续 float 1.0（0x3f800000）到 +0x100..+0x148（步长 4）。
A6. 0x5113f0 体内三个容器子对象分别位于 +0x14c / +0x168 / +0x184，各由 call 0x5138f0 / 0x513940 / 0x513990 构造，且各自随后写 vtable 0x7eac08 / 0x7eabe8 / 0x7eabc8 与 [edi+0x14]=0xa、[edi+0x10]=0。
A7. 三个容器构造器 0x5138f0 / 0x513940 / 0x513990 结构同形（各 27 条、两个 c20800 ret），分别安装 vtable 0x7eac28 / 0x7eac48 / 0x7eac68，RTTI 基类名分别为 VectorClass<PBVInfantryTypeClass> / VectorClass<PBVUnitTypeClass> / VectorClass<PBVAircraftTypeClass>（PBV 表示 pointer-to-const）。
A8. vtable 0x7eab58 的 RTTI：[-4]=COL 0x8030d8，COL+0xc=TD 0x825268（TD+8 起 C 串 .?AVHouseTypeClass@@），COL+0x10=CHD 0x8030c8，CHD+8=10 个基类，基类 0..9 依次为 HouseTypeClass(9) / AbstractTypeClass(8) / AbstractClass(7) / IPersistStream(2) / IPersist(1) / IUnknown(0) / IRTTITypeInfo(1) / IUnknown(0) / INoticeSink(0) / INoticeSource(0) —— 与 TeamTypeClass vtable 0x7f47d0 的十条基类完全同序同名。且 0x7eab58 连续 .text 槽恰 27 个，slot[26]=0x410b90（Name/UIName 读取器，与 0x7f47d0 的 slot[26] 同一函数）。
A9. 全局 House 数组本体是 DynamicVectorClass<PAVHouseTypeClass> 对象，基址 0xa83c98：字段 [0xa83c98]=vtable（构造期 0x7ea064、析构期 0x7ea084）、[0xa83c9c]=元素指针、[0xa83ca0]=容量、[0xa83ca4]=IsAllocated 字节（=1）、[0xa83ca5]=另一字节标志（=0）、[0xa83ca8]=元素个数 Count、[0xa83cac]=增长步长（=0xa）。因此 0xa83ca0 存在独立容量字段（此前「无独立容量常量」的说法需订正为：容量字段在 0xa83ca0，只是全程序仅 3 处引用）。
A10. 0xa8b230 指向的全局单例由 0x52ba60 构造：先 0x7ca650(0x2f30) 申请栈/缓冲、push 0x826180（C 串 Init Game）调 0x4068e0 打日志、再 call 0x7c8e17 申请 0x3740 字节、call 0x6832c0 构造，结果存 [0xa8b230]；构造失败时 push 0x82615c（Failed to instantiate Scenario!）。因此 0x68c030 里的 ecx=[0xa8b230] 读的 [ecx+idx*4+0x1180] 是「场景/游戏单例里的 16 槽 dword 表」，与 House 对象无关。全 .text 写 [0xa8b230] 仅 3 处（0x52ba94 / 0x52bab6 / 0x6beb7d），全 .text call 0x52ba60 仅 1 处（0x48cccf）。
A11. 0x68c030 体 9 条、跨度 [0x68c030,0x68c04d)、两个 c20400；判定 0<=idx<0x10 后 mov eax,[ecx+eax*4+0x1180]，越界返 -1。
A12. 0x510ed0 体 42 条、跨度 [0x510ed0,0x510f52)、两个 c3；八段 cmp ecx,0x117b..0x1182 各 push 0..7，然后 mov ecx,[0xa8b230] + call 0x68c030 + 结果与 [0xa80238] 比较（jge 返 0）+ 从 [0xa8022c] 取 dword。
A13. 全 .text 逐字节重同步扫描的指令总数 1,394,134、重同步 97 处；在此口径下 imm32 引用计数：0xa83c98=8、0xa83c9c=56、0xa83ca0=3、0xa83ca4=1、0xa83ca5=4、0xa83ca8=54、0xa83cac=2。call 直接调用站点：0x5113f0=3（0x4755b8 / 0x5126ea / 0x6c3d51）、0x5117d0=33、0x510ed0=21、0x68c030=1（0x510f34）、0x5138f0=8、0x513940=5、0x513990=3。

## 任务
逐条判定 A1..A13 为 TRUE / FALSE / PARTIAL，每条给：判定 + 你独立测到的关键数字 + 与你不同的地方（若有）。请用你自己的口径（可用 count=1 单条交叉验证、直接读原始字节、或按 PE 头重算节边界），不要照抄主会话脚本。
最后一行输出 VERDICT: TRUE=<n> FALSE=<n> PARTIAL=<n>。
