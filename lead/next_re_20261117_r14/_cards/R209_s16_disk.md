# R209 第 16 段 执行卡：完整磁盘镜像静态取证（hy4 执行员）

角色：executor（work/cn:hy4flash-free）。允许新建脚本与产物，但**只准写 _r209/ 目录**，禁止改动任何既有文件。
预算：20 分钟。**一次到位纪律**：每张脚本一条命令跑完输出全部证据（统计+正控+反控同一次完成），
禁止把一个事实拆成多次单点命令试探。轮次预算 84% 都曾被逐条命令吃光。

## 环境
- 项目根：/home/t628/projects/ra2-campaign-forge
- 二进制：ra2bench/gamemd.exe（sha256 前缀 73201cc0…3476，4825360 B，PE32 i386）
- PE 映射助手：_r185/pe185.py，提供 RAW(整个文件 bytes)、r2o(va->file off)、dw(va->dword)、where(va)、
  cstr(va)、B[段名] 其中每个段有 lo/hi_file/rawptr/rawsize 字段。直接 import 用即可：
  sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
- **段表（务必注意，这是本轮最关键的纠正点）**：磁盘上 .data 段**只有 0x6c000 原始字节**
  （VA 0x812000..0x87e000），另有 .rsrc 0x77a000..0x7b8128、.detour 0x793000..0x795718。
  历史上多轮把 0x86f064 / 0x86e0d8 这类地址当 .data 内容读取，那是**内存镜像**口径。
- 可用：python3 + capstone + pefile + i686-w64-mingw32-objdump

## 防 OOM 硬红线（违反即作废）
严禁对整段 .text（约 3.9 MB）开 capstone detail=True 一次性 md.disasm()。
全段扫描只用 disasm_lite() 或 <=64 KB 分块流式迭代；只对命中地址单独 count=1 开 detail。
后台命令必须带 timeout；收口前确认无孤儿进程（ps 检查）。

## 任务（按顺序做，全部要有实测数字，禁止预估/直接抄本文档的数字）

### T1. 磁盘镜像 vs 内存镜像的 .data 复盖面（首要）
用 pe185 打印 5 个段的 name/lo/hi_file/hi_virt/rawptr/rawsize，并把 .data、.rsrc、.detour 三段
在**磁盘上实际可读**的取值各抽样 8 个点（打印 VA + 段名 + dword 值）。
断言 2 条：
  a) 0x86f064、0x86f86c、0x86e0d8、0x86f900 这四个 VA 用 P.where 得到什么、用 P.r2o 得到 None 还是数字；
  b) 若某个 VA 落在 .data 声明的虚拟范围之外（> 0x87e000），明确写出「磁盘镜像不可读」的判断。

### T2. 0x4caf20 起的四个“重建器”在磁盘镜像中的真实归属
本机 objdump 与 capstone 都把 0x4caf20 解出 92 条指令收尾于 0x4cb059。请独立复核：
  a) 用 64 KB 分块 disasm_lite 扫 .text，统计 0x4ca000..0x4cb400 区间内每个函数的起点
     （判据：ret/jmp 收尾后的下一条若非已有边界即视为新函数起点，或直接列出该区间内全部 ret 指令地址）；
  b) 0x4caf20 到 0x4cb059 之间到底有几条 ret（列地址），0x4cb05a 处字节是什么；
  c) 0x4cb059 之后、0x4cb0e0 之前的指令地址值是什么（即 objdump 认不认 0x4cb060 是独立函数）。
  注意：不要假设我给的 92 条/314 B 正确，你自己算，并对你的口径给出明确声明。

### T3. 0x414290 全函数体判定
0x414290 是 .?AVAircraftClass@@ 的 QueryInterface 候选（114 字节量级）。用 64 KB 分块 lite 扫描起，
限定有界切片解到第一条 ret 为止（自测：切片起点必须等于 0x414290，条数 <= 400）：
  a) 报告条数、末条地址、末条助记符、函数体字节长度；
  b) 在体内搜全部 imm32 立即数（capstone 操作数类型 IMM），列出其中 >= 0x80000000 的无符号立即数；
  c) 同时统计体内 mov 到 [reg] 的 vtable 地址型立即数（值落在 .rdata 0x7e1000..0x812000）；
  d) 判据（你只需报数，结论我复核）：体内出现 0x80004002 / 0x80004003 的次数；
     体内是否出现每个函数都有的 riid 比较（repe cmpsd 或 cmp dword ptr [..], imm）。
  反控：把同一脚本套到已定稿的 Q 族代表函数 0x4142b0（若有）或 0x414290 前后 0x100 字节处，
  确认你的立即数提取器对同一地址稳定给出同数。

### T4. .text 段内 call/jmp 落点中“指到磁盘不可读 .data”的比例
用 64 KB 分块 lite 扫全 .text，收集全部 E8/E9 相对边（capstone 操作数 IMM 且助记符 call/jmp）：
  a) 总条数、总边数（对你自己的口径声明清楚）；
  b) 落点分段直方图：.text / .rdata / .data(可读) / .data(虚拟范围外) / .rsrc / .detour / 其他；
  c) 落点在「.data 声明虚拟范围内但磁盘不可读」的边数（注意 .data 原始大小 0x6c000 但虚拟大小可能更大，
     请从 PE 头读 Misc_VirtualSize 与 SizeOfRawData 两个值并明确对比，别抄本文档）。

### T5. 自测与落盘
把 T1..T4 写进 _r209/m160_disk.py（单文件，一条命令跑完，末尾打印 PASS/FAIL 计数）：
产物交 _r209/m160.json 与 _r209/m160.out。要求每个断言都有正控（同样的代码对已知地址必须给出已知答案）。
最后在 stdout 打印一行：DONE m160 PASS=x FAIL=y。

## 输出格式（你的最终回复）
1. 你实际跑的命令行（一条）。
2. m160.out 的关键段落原文（不要摘要）。
3. 你认为最脆弱的 1 条结论 + 需要什么额外证据。
诚实要求：算不出来的写 not_determined，禁止把本文档里的历史数字直接回填成“实测值”。
