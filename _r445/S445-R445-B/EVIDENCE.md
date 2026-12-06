# S445-R445-B 静态取证证据（自动生成；静态只读；结论见 SUMMARY_B.md）

## 0. 环境 / 输入校验 / PE 段表
python=3.13.5  capstone=5.0.7 (installed)  pefile=2024.8.26
EXE=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
EXE_SIZE=4825360  (0x49a110)
SHA256_ACTUAL=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_EXPECT=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_MATCH=True
ImageBase=0x400000  SectionCount=5  VA_TO_RAW_TEXT=(VA-0x400000): True
SECTION .text    VA=0x00401000 RVA=0x001000 RAW=0x001000 VSIZE=0x3df38d RAWSIZE=0x3e0000
SECTION .rdata   VA=0x007e1000 RVA=0x3e1000 RAW=0x3e1000 VSIZE=0x30074 RAWSIZE=0x31000
SECTION .data    VA=0x00812000 RVA=0x412000 RAW=0x412000 VSIZE=0x367be4 RAWSIZE=0x6c000
SECTION .rsrc    VA=0x00b7a000 RVA=0x77a000 RAW=0x47e000 VSIZE=0x18128 RAWSIZE=0x19000
SECTION .detour  VA=0x00b93000 RVA=0x793000 RAW=0x497000 VSIZE=0x2718 RAWSIZE=0x3000
TEXT VA=0x401000 RAW=0x1000 SIZE=0x3e0000

## 1. 正控：R444 已知四处字节 + SHA
POS_R444 VA=0x007cfb03 section=.text expect=a3908bb700 actual=a3908bb700 MATCH=True desc=mov [0xB78B90],eax
POS_R444 VA=0x007cfb08 section=.text expect=8935888bb700 actual=8935888bb700 MATCH=True desc=mov [0xB78B88],esi
POS_R444 VA=0x007d02be section=.text expect=a1908bb700 actual=a1908bb700 MATCH=True desc=mov eax,[0xB78B90]
POS_R444 VA=0x007d02cb section=.text expect=8b0d888bb700 actual=8b0d888bb700 MATCH=True desc=mov ecx,[0xB78B88]
POS_SHA MATCH=True

## 2. 全文件字面原始字节扫描（4 槽同口径）
| SLOT | VA | LITERAL | ALL_FILE_HITS | .text_HITS | NON_TEXT_HITS |
|---|---|---|---|---|---|
| B78B90 | 0x00b78b90 | 908bb700 | 21 | 21 | 0 |
| B78B88 | 0x00b78b88 | 888bb700 | 8 | 8 | 0 |
| B78B8C | 0x00b78b8c | 8c8bb700 | 4 | 4 | 0 |
| B78B8E | 0x00b78b8e | 8e8bb700 | 0 | 0 | 0 |

ALL_VA B78B90: 0x7cf79e@.text, 0x7cfa15@.text, 0x7cfa48@.text, 0x7cfa57@.text, 0x7cfa6d@.text, 0x7cfa78@.text, 0x7cfa8a@.text, 0x7cfa9d@.text, 0x7cfac6@.text, 0x7cfae9@.text, 0x7cfb04@.text, 0x7cfdf7@.text, 0x7cfe0a@.text, 0x7d02bf@.text, 0x7d02ef@.text, 0x7d02fe@.text, 0x7d0314@.text, 0x7d031f@.text, 0x7d0331@.text, 0x7d0369@.text, 0x7d0389@.text
ALL_VA B78B88: 0x7cfa23@.text, 0x7cfa43@.text, 0x7cfa5d@.text, 0x7cfb0a@.text, 0x7cfe02@.text, 0x7d02cd@.text, 0x7d02ea@.text, 0x7d0304@.text
ALL_VA B78B8C: 0x7cf7ad@.text, 0x7cfafa@.text, 0x7cfb64@.text, 0x7cfc0a@.text
ALL_VA B78B8E: (none)

## 3. .text 命中逐处 Capstone 回退解码（detail=True，仅窗口，最多回退 10 字节）
### 3.B78B90  .text_HITS=21
  HIT#0 VA=0x007cf79e RAW=0x3cf79e CTX8=8bb7007501c38325908bb700008325948bb70000
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cf79c 8325908bb70000 and dword ptr [0xb78b90], 0 role=ABS_MEM acc=R+W
      CAND back=1 0x007cf79d 25908bb700 and eax, 0xb78b90 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cf79c 8325908bb70000 and dword ptr [0xb78b90], 0 role=ABS_MEM acc=R+W
  HIT#1 VA=0x007cfa15 RAW=0x3cfa15 CTX8=080f85fa000000a1908bb70085c00f84df000000
    DECODE=UNIQUE back=1 0x007cfa14 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#2 VA=0x007cfa48 RAW=0x3cfa48 CTX8=d78b0d888bb700a1908bb700ba00000080d3ea09
    DECODE=UNIQUE back=1 0x007cfa47 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#3 VA=0x007cfa57 RAW=0x3cfa57 CTX8=0080d3ea095008a1908bb7008b0d888bb7008b40
    DECODE=UNIQUE back=1 0x007cfa56 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#4 VA=0x007cfa6d RAW=0x3cfa6d CTX8=a488c400000000a1908bb7008b4010fe4843a190
    DECODE=UNIQUE back=1 0x007cfa6c a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#5 VA=0x007cfa78 RAW=0x3cfa78 CTX8=008b4010fe4843a1908bb7008b48108079430075
    DECODE=UNIQUE back=1 0x007cfa77 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#6 VA=0x007cfa8a RAW=0x3cfa8a CTX8=007509836004fea1908bb700837808ff756c536a
    DECODE=UNIQUE back=1 0x007cfa89 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#7 VA=0x007cfa9d RAW=0x3cfa9d CTX8=6a00ff700cffd7a1908bb700ff70106a00ff359c
    DECODE=UNIQUE back=1 0x007cfa9c a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#8 VA=0x007cfac6 RAW=0x3cfac6 CTX8=0480c1e0028bc8a1908bb7002bc88d4c11ec518d
    DECODE=UNIQUE back=1 0x007cfac5 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#9 VA=0x007cfae9 RAW=0x3cfae9 CTX8=ff0d948bb7003b05908bb700760383e8148b0d98
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfae7 3b05908bb700 cmp eax, dword ptr [0xb78b90] role=ABS_MEM acc=R
      CAND back=1 0x007cfae8 05908bb700 add eax, 0xb78b90 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfae7 3b05908bb700 cmp eax, dword ptr [0xb78b90] role=ABS_MEM acc=R
  HIT#10 VA=0x007cfb04 RAW=0x3cfb04 CTX8=b700eb038b4508a3908bb7008935888bb7005f5e
    DECODE=UNIQUE back=1 0x007cfb03 a3908bb700 mov dword ptr [0xb78b90], eax role=ABS_MEM acc=W val=0xb78b90
  HIT#11 VA=0x007cfdf7 RAW=0x3cfdf7 CTX8=7901893e751a3b1d908bb70075128b4dfc3b0d88
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfdf5 3b1d908bb700 cmp ebx, dword ptr [0xb78b90] role=ABS_MEM acc=R
      CAND back=1 0x007cfdf6 1d908bb700 sbb eax, 0xb78b90 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfdf5 3b1d908bb700 cmp ebx, dword ptr [0xb78b90] role=ABS_MEM acc=R
  HIT#12 VA=0x007cfe0a RAW=0x3cfe0a CTX8=888bb70075078325908bb700008b4dfc89088d42
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfe08 8325908bb70000 and dword ptr [0xb78b90], 0 role=ABS_MEM acc=R+W
      CAND back=1 0x007cfe09 25908bb700 and eax, 0xb78b90 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfe08 8325908bb70000 and dword ptr [0xb78b90], 0 role=ABS_MEM acc=R+W
  HIT#13 VA=0x007d02bf RAW=0x3d02bf CTX8=01585f5e5bc9c3a1908bb70085c00f84c3000000
    DECODE=UNIQUE back=1 0x007d02be a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#14 VA=0x007d02ef RAW=0x3d02ef CTX8=008b0d888bb700a1908bb700ba00000080d3ea09
    DECODE=UNIQUE back=1 0x007d02ee a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#15 VA=0x007d02fe RAW=0x3d02fe CTX8=0080d3ea095008a1908bb7008b0d888bb7008b40
    DECODE=UNIQUE back=1 0x007d02fd a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#16 VA=0x007d0314 RAW=0x3d0314 CTX8=a488c400000000a1908bb7008b4010fe4843a190
    DECODE=UNIQUE back=1 0x007d0313 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#17 VA=0x007d031f RAW=0x3d031f CTX8=008b4010fe4843a1908bb7008b48108079430075
    DECODE=UNIQUE back=1 0x007d031e a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#18 VA=0x007d0331 RAW=0x3d0331 CTX8=007509836004fea1908bb700837808ff754c833d
    DECODE=UNIQUE back=1 0x007d0330 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#19 VA=0x007d0369 RAW=0x3d0369 CTX8=0480c1e0028bc8a1908bb7002bc88d4c11ec518d
    DECODE=UNIQUE back=1 0x007d0368 a1908bb700 mov eax, dword ptr [0xb78b90] role=ABS_MEM acc=R val=0xb78b90
  HIT#20 VA=0x007d0389 RAW=0x3d0389 CTX8=ff0d948bb7008325908bb70000c3558bec81ec3c
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007d0387 8325908bb70000 and dword ptr [0xb78b90], 0 role=ABS_MEM acc=R+W
      CAND back=1 0x007d0388 25908bb700 and eax, 0xb78b90 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7d0387 8325908bb70000 and dword ptr [0xb78b90], 0 role=ABS_MEM acc=R+W
### 3.B78B88  .text_HITS=8
  HIT#0 VA=0x007cfa23 RAW=0x3cfa23 CTX8=0f84df0000008b0d888bb7008b3d90127e00c1e1
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfa21 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007cfa22 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfa21 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
  HIT#1 VA=0x007cfa43 RAW=0x3cfa43 CTX8=00005351ffd78b0d888bb700a1908bb700ba0000
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfa41 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007cfa42 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfa41 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
  HIT#2 VA=0x007cfa5d RAW=0x3cfa5d CTX8=08a1908bb7008b0d888bb7008b401083a488c400
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfa5b 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007cfa5c 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfa5b 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
  HIT#3 VA=0x007cfb0a RAW=0x3cfb0a CTX8=08a3908bb7008935888bb7005f5e5bc9c3558bec
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfb08 8935888bb700 mov dword ptr [0xb78b88], esi role=ABS_MEM acc=W
      CAND back=1 0x007cfb09 35888bb700 xor eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfb08 8935888bb700 mov dword ptr [0xb78b88], esi role=ABS_MEM acc=W
  HIT#4 VA=0x007cfe02 RAW=0x3cfe02 CTX8=0075128b4dfc3b0d888bb70075078325908bb700
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007cfe00 3b0d888bb700 cmp ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007cfe01 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7cfe00 3b0d888bb700 cmp ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
  HIT#5 VA=0x007d02cd RAW=0x3d02cd CTX8=0f84c30000008b0d888bb7006800400000c1e10f
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007d02cb 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007d02cc 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7d02cb 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
  HIT#6 VA=0x007d02ea RAW=0x3d02ea CTX8=ff1590127e008b0d888bb700a1908bb700ba0000
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007d02e8 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007d02e9 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7d02e8 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
  HIT#7 VA=0x007d0304 RAW=0x3d0304 CTX8=08a1908bb7008b0d888bb7008b401083a488c400
    DECODE=AMBIGUOUS distinct_candidates=2
      CAND back=2 0x007d0302 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R
      CAND back=1 0x007d0303 0d888bb700 or eax, 0xb78b88 role=IMM32_DATA acc=-
    SEQ_COVER count=1 0x7d0302 8b0d888bb700 mov ecx, dword ptr [0xb78b88] role=ABS_MEM acc=R

## 4. FF 15 / FF 25 / LEA 绝对取址扫描（.text）
SLOT B78B90 (0x00b78b90): FF15=0  FF25=0  LEA_ABS=0
SLOT B78B88 (0x00b78b88): FF15=0  FF25=0  LEA_ABS=0
SLOT B78B8C (0x00b78b8c): FF15=0  FF25=0  LEA_ABS=0
SLOT B78B8E (0x00b78b8e): FF15=0  FF25=0  LEA_ABS=0

## 5. 正控 / 反控
POS_CONTROL B78B8C .text literal hits=4 (expect 4)
  POS 0x007cf7ad 0xa38c8bb700 mov dword ptr [0xb78b8c], eax role=ABS_MEM acc=W
  POS 0x007cfafa 0x890d8c8bb700 mov dword ptr [0xb78b8c], ecx role=ABS_MEM acc=W
  POS 0x007cfb64 0xa18c8bb700 mov eax, dword ptr [0xb78b8c] role=ABS_MEM acc=R
  POS 0x007cfc0a 0x891d8c8bb700 mov dword ptr [0xb78b8c], ebx role=ABS_MEM acc=W
NEG_CONTROL B78B8E (fictitious) .text literal hits=0 (expect 0) PASS=True

## 6. 汇总统计与解释边界
B78B90: text_hits=21 unique_decode=16 ambiguous=5 unique_fail=0
  fail_VA=[]
  ambiguous_VA=['0x7cf79e', '0x7cfae9', '0x7cfdf7', '0x7cfe0a', '0x7d0389']
  role=ABS_MEM acc=R insn@=0x7cfa14 count=1
  role=ABS_MEM acc=R insn@=0x7cfa47 count=1
  role=ABS_MEM acc=R insn@=0x7cfa56 count=1
  role=ABS_MEM acc=R insn@=0x7cfa6c count=1
  role=ABS_MEM acc=R insn@=0x7cfa77 count=1
  role=ABS_MEM acc=R insn@=0x7cfa89 count=1
  role=ABS_MEM acc=R insn@=0x7cfa9c count=1
  role=ABS_MEM acc=R insn@=0x7cfac5 count=1
  role=ABS_MEM acc=R insn@=0x7d02be count=1
  role=ABS_MEM acc=R insn@=0x7d02ee count=1
  role=ABS_MEM acc=R insn@=0x7d02fd count=1
  role=ABS_MEM acc=R insn@=0x7d0313 count=1
  role=ABS_MEM acc=R insn@=0x7d031e count=1
  role=ABS_MEM acc=R insn@=0x7d0330 count=1
  role=ABS_MEM acc=R insn@=0x7d0368 count=1
  role=ABS_MEM acc=W insn@=0x7cfb03 count=1
  SEQ_COVER writer_VA=['0x7cf79c', '0x7cfb03', '0x7cfe08', '0x7d0387']
  SEQ_COVER reader_VA=['0x7cf79c', '0x7cfa47', '0x7cfa6c', '0x7cfa77', '0x7cfa89', '0x7cfa9c', '0x7cfac5', '0x7cfae7', '0x7cfdf5', '0x7cfe08', '0x7d02be', '0x7d0313', '0x7d031e', '0x7d0330', '0x7d0368', '0x7d0387']
  indirect_sum FF15=0 FF25=0 LEA_ABS=0
B78B88: text_hits=8 unique_decode=0 ambiguous=8 unique_fail=0
  fail_VA=[]
  ambiguous_VA=['0x7cfa23', '0x7cfa43', '0x7cfa5d', '0x7cfb0a', '0x7cfe02', '0x7d02cd', '0x7d02ea', '0x7d0304']
  SEQ_COVER writer_VA=['0x7cfb08']
  SEQ_COVER reader_VA=['0x7cfa21', '0x7cfa41', '0x7cfa5b', '0x7cfe00', '0x7d02cb', '0x7d02e8', '0x7d0302']
  indirect_sum FF15=0 FF25=0 LEA_ABS=0

