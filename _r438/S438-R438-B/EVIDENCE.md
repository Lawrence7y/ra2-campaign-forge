=== S438-R438-B static forensics (one-shot) ===
SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
EXPECTED=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA_MATCH=True
IMAGEBASE=0x400000  FILESIZE=4825360
TARGET=0x7e127c SECTION=.rdata RAW_OFF=0x3e127c NAIVE_VA_MINUS_BASE=0x3e127c
  SEC VA=0x3e1000 RawPtr=0x3e1000 VSize=0x30074 RSize=0x31000 Char=0x40000040 R=True W=False X=False
STATIC_DWORD=0x00410c64 DEC=4263012 IN_TEXT_RANGE=True (.text=0x401000..0x7e1000)
--- DWORD_TABLE target-0x20..target+0x20 (step4) ---
  0x7e125c: 0x0040f9f0
  0x7e1260: 0x0040fe8e
  0x7e1264: 0x0040fdb2
  0x7e1268: 0x00410ca6
  0x7e126c: 0x0041100c
  0x7e1270: 0x0041101e
  0x7e1274: 0x00410c7c
  0x7e1278: 0x00410c70
  0x7e127c: 0x00410c64 <== TARGET
  0x7e1280: 0x00410cb2
  0x7e1284: 0x00410c96
  0x7e1288: 0x00410cc4
  0x7e128c: 0x00410ff8
  0x7e1290: 0x00410cf0
  0x7e1294: 0x00410cfe
  0x7e1298: 0x00410ce2
  0x7e129c: 0x00410d1c
POSCTRL VA=0x7e3ebc SEC=.rdata RAW=0x3e3ebc DWORD=0x00410260 IN_TEXT=True
XREF_TARGET_COUNT=6
XREF_TARGET_ALL_VA=0x7c9428,0x7cf6f7,0x7cfaac,0x7cfea9,0x7d034f,0x7dce62
NEGCTRL_VA=0x7e127d COUNT=0 ALL_VA=
--- XREF_DETAIL (detail=True, 24 bytes each) ---
VA=0x7c9428 RAW=0x3c9428 PAT=A5_FF15_call
   INSNS: call dword ptr [0x7e127c] | pop esi | ret  | push dword ptr [0xb782c4] | push dword ptr [esp + 8] | call 0x7c9442 | pop ecx
   BACK80: prolog=[] ret_c3=1 int3_cc=0 (rough byte scan, not linear disasm)
VA=0x7cf6f7 RAW=0x3cf6f7 PAT=A1_8B_mod0_rm5_r5
   INSNS: mov ebp, dword ptr [0x7e127c] | jle 0x7cf743 | mov eax, dword ptr [0xb78b98] | push esi | push edi | mov edi, dword ptr [0x7e1290] | lea esi, [eax + 0xc]
   BACK80: prolog=[] ret_c3=4 int3_cc=0 (rough byte scan, not linear disasm)
VA=0x7cfaac RAW=0x3cfaac PAT=A5_FF15_call
   INSNS: call dword ptr [0x7e127c] | mov eax, dword ptr [0xb78b94] | mov edx, dword ptr [0xb78b98] | lea eax, [eax + eax*4] | shl eax, 2
   BACK80: prolog=[] ret_c3=0 int3_cc=0 (rough byte scan, not linear disasm)
VA=0x7cfea9 RAW=0x3cfea9 PAT=A5_FF15_call
   INSNS: call dword ptr [0x7e127c] | xor eax, eax | jmp 0x7cfeca | or dword ptr [esi + 8], 0xffffffff | mov dword ptr [esi], edi | mov dword ptr [esi + 4], edi
   BACK80: prolog=[] ret_c3=0 int3_cc=0 (rough byte scan, not linear disasm)
VA=0x7d034f RAW=0x3d034f PAT=A5_FF15_call
   INSNS: call dword ptr [0x7e127c] | mov eax, dword ptr [0xb78b94] | mov edx, dword ptr [0xb78b98] | lea eax, [eax + eax*4] | shl eax, 2
   BACK80: prolog=[] ret_c3=0 int3_cc=0 (rough byte scan, not linear disasm)
VA=0x7dce62 RAW=0x3dce62 PAT=A5_FF25_jmp
   INSNS: jmp dword ptr [0x7e127c] | jmp dword ptr [0x7e1278] | jmp dword ptr [0x7e1274] | jmp dword ptr [0x7e1284]
   BACK80: prolog=[] ret_c3=1 int3_cc=1 (rough byte scan, not linear disasm)
--- XREF_DETAIL_END ---

--- EVIDENCE-BASED OBSERVATION (不直接下结论，供主会话裁定) ---
1) 段属性纠偏：调度卡前提称 0x7E127C 在 .data，但 pefile 实测落在 .rdata
   (Char=0x40000040 = CNT_INITIALIZED_DATA|MEM_READ，W=false，X=false)。
   VA-0x400000 映射(=0x3e127c)与 pefile 段内偏移一致。段本身只读，与"可写状态槽"预期相反。
2) 静态初值 dword = 0x00410c64，数值落在 .text 范围(0x401000..0x7e1000)内；
   相邻 0x7e125c..0x7e129c 共 17 个 dword 数值全部为 0x0040xxxx/0x0041xxxx 形态，
   即一片"数值等价指向代码区"的常量表。注意：数值落在 .text 只是数据等价，
   本身不等于语义上的函数指针；语义来自下方 xref 的间接 call/jmp 用法。
3) 6 个命中按编码分类：
   - A1 读取: 0x7cf6f7 (mov ebp,[0x7e127c])，共 1 条；
   - A5 间接 call: 0x7c9428 / 0x7cfaac / 0x7cfea9 / 0x7d034f，共 4 条；
   - A5 间接 jmp: 0x7dce62，共 1 条；
   - A2 写入 / A3 lea / A4 cmp 命中数 = 0。
   在卡片列举的 A1-A5 编码覆盖内，未发现任何写指令，且 4 次间接 call + 1 次间接 jmp
   把该槽当调用目标使用，语义上更像只读函数指针槽，而非状态变量。
4) 0x7dce62 处连续 `jmp [0x7e127c]; jmp [0x7e1278]; jmp [0x7e1274]; jmp [0x7e1284]`
   是相邻槽连跳的 thunk/jump-table 形态，与"常量表中每项为代码入口"一致。
5) 正反控：正控 0x7e3ebc 可读、dword=0x00410260(在 .text 数值范围)；
   反控 0x7e127d 在全部 A1-A5 模式下命中数 0，说明扫描未把邻近地址误报为该槽 xref。
6) 边界声明（H3 残留）：本扫描仅覆盖卡片要求的 mod=00,rm=101 disp32 绝对编码
   (8B/89/8D /r、A1/A3、81/83 3D、FF 15/FF 25)。若存在带基址/索引的 mod=01/10
   编码、或经寄存器中转取址，则本清单不穷举；当前证据支持 H1，但 H3 无法被静态
   字节模式完全排除，需主会话据此裁定。

--- placeholders for lead ---
ACTUAL_ROUNDS: 5（harness num_turns=5，请 80；卡内自报 3 轮，以 harness 为准）
OVERTIME: none（overtime_note 空）
