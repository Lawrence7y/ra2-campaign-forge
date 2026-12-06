# S429-R429-B 0x89e410 全 .text 读写站点与静态 vptr 替换链判据

## 0. 取证设置（实测）

| 项 | 值 |
|---|---|
| 脚本 | `_r429/S429-R429-B/forensic.py`（一次性运行，无逐条单点命令） |
| EXE | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` |
| 文件大小 | 4825360 bytes |
| sha256 实测 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| sha256 校验 | PASS |
| ImageBase / Machine | 0x400000 / 0x14c |
| Capstone | 5.0.7 / CS_API (5, 0, 1280) |
| 运行时开销 | 0.06 s（脚本内计时） |
| 实际轮次 | 待主会话从调度结果回填 |
| OVERTIME | 待主会话回填 |

### 段表（pefile 实测）

| Name | RVA | VirtualSize | PtrRaw | SizeRaw | Characteristics |
|---|---|---|---|---|---|
| .text | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x60000020 |
| .rdata | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x40000040 |
| .data | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 | 0xc0000040 |
| .rsrc | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 | 0x40000040 |
| .detour | 0x793000 | 0x2718 | 0x497000 | 0x3000 | 0xc0000040 |

### 0x89e410 所在段 / 文件映像判定

- 所在段 `.data`，RVA=0x412000，段内偏移=0x8c410，SizeRaw=0x6c000，文件内偏移=None。
- 是否落在无 raw 数据（BSS-like）区域：**YES**

### 字节序列 10e48900 全文件 / 分段计数

- .text: 15
- .rdata: 0
- .data: 0
- .rsrc: 0
- .detour: 0
- 全文件：15

## 1. 0x89e410 在 .text 的全部命中、上下文与候选指令解码

- .text raw 范围 [0x1000,0x3e1000)，命中总数 **15**

| # | 命中 VA | 命中文件偏移 | 前 8 字节 | 命中 4 字节 | 后 8 字节 |
|---|---|---|---|---|---|
| 1 | 0x47aac3 | 0x7aac3 | 0400909090568b35 | 10e48900 | 85f67423578b4604 |
| 2 | 0x47aaf0 | 0x7aaf0 | f785ff75df5fc705 | 10e48900 | 00000000b91ce489 |
| 3 | 0x47ac8d | 0x7ac8d | c706000000008b0d | 10e48900 | 83c40885c9750889 |
| 4 | 0x47ac9a | 0x7ac9a | c40885c975088935 | 10e48900 | eb6e8b0185c07466 |
| 5 | 0x47aceb | 0x7aceb | c706000000008b0d | 10e48900 | 83c40885c9750889 |
| 6 | 0x47acf8 | 0x7acf8 | c40885c975088935 | 10e48900 | eb108b0185c07408 |
| 7 | 0x47ad6e | 0x7ad6e | c706000000008b0d | 10e48900 | 83c40885c9750989 |
| 8 | 0x47ad7b | 0x7ad7b | c40885c975098935 | 10e48900 | 5f5ec38b0185c074 |
| 9 | 0x47adc3 | 0x7adc3 | 9090909090568b35 | 10e48900 | 85f6742b578b4604 |
| 10 | 0x47adef | 0x7adef | 8bf785ff75df893d | 10e48900 | 5f5ec3c70510e489 |
| 11 | 0x47adf8 | 0x7adf8 | e489005f5ec3c705 | 10e48900 | 000000005ec39090 |
| 12 | 0x47ae32 | 0x7ae32 | c00f85bf000000a1 | 10e48900 | 85c00f84b2000000 |
| 13 | 0x47ae51 | 0x7ae51 | 0f85a10000008b2d | 10e48900 | 85ed74748b7d0483 |
| 14 | 0x47b022 | 0x7b022 | c444020000c38b1d | 10e48900 | 85db0f8480000000 |
| 15 | 0x52c3a9 | 0x12c3a9 | 8200e838a5edffa1 | 10e48900 | 83c40483cdff3bc3 |

### 候选单指令起点解码（减1..减6，附减0；按 VA 去重）

| 候选起点 VA | 相对命中 | 指令字节 | 文本 | 分类 |
|---|---|---|---|---|
| 0x47aabd | -6 | 90 | `nop` | ambiguous |
| 0x47aabe | -5 | 90 | `nop` | ambiguous |
| 0x47aabf | -4 | 90 | `nop` | ambiguous |
| 0x47aac0 | -3 | 56 | `push esi` | ambiguous |
| 0x47aac1 | -2 | 8b3510e48900 | `mov esi, dword ptr [0x89e410]` | read |
| 0x47aac2 | -1 | 3510e48900 | `xor eax, 0x89e410` | addr_immed |
| 0x47aac3 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47aaea | -6 | ff75df | `push dword ptr [ebp - 0x21]` | ambiguous |
| 0x47aaeb | -5 | 75df | `jne 0x47aacc` | ambiguous |
| 0x47aaec | -4 | df5fc7 | `fistp word ptr [edi - 0x39]` | ambiguous |
| 0x47aaed | -3 | 5f | `pop edi` | ambiguous |
| 0x47aaee | -2 | c70510e4890000000000 | `mov dword ptr [0x89e410], 0` | write |
| 0x47aaef | -1 | 0510e48900 | `add eax, 0x89e410` | addr_immed |
| 0x47aaf0 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ac87 | -6 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ac88 | -5 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ac89 | -4 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ac8a | -3 | 008b0d10e489 | `add byte ptr [ebx - 0x761beff3], cl` | ambiguous |
| 0x47ac8b | -2 | 8b0d10e48900 | `mov ecx, dword ptr [0x89e410]` | read |
| 0x47ac8c | -1 | 0d10e48900 | `or eax, 0x89e410` | addr_immed |
| 0x47ac8d | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ac94 | -6 | 85c9 | `test ecx, ecx` | ambiguous |
| 0x47ac95 | -5 | c9 | `leave` | ambiguous |
| 0x47ac96 | -4 | 7508 | `jne 0x47aca0` | ambiguous |
| 0x47ac97 | -3 | 08893510e489 | `or byte ptr [ecx - 0x761befcb], cl` | ambiguous |
| 0x47ac98 | -2 | 893510e48900 | `mov dword ptr [0x89e410], esi` | write |
| 0x47ac99 | -1 | 3510e48900 | `xor eax, 0x89e410` | addr_immed |
| 0x47ac9a | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ace5 | -6 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ace6 | -5 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ace7 | -4 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ace8 | -3 | 008b0d10e489 | `add byte ptr [ebx - 0x761beff3], cl` | ambiguous |
| 0x47ace9 | -2 | 8b0d10e48900 | `mov ecx, dword ptr [0x89e410]` | read |
| 0x47acea | -1 | 0d10e48900 | `or eax, 0x89e410` | addr_immed |
| 0x47aceb | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47acf2 | -6 | 85c9 | `test ecx, ecx` | ambiguous |
| 0x47acf3 | -5 | c9 | `leave` | ambiguous |
| 0x47acf4 | -4 | 7508 | `jne 0x47acfe` | ambiguous |
| 0x47acf5 | -3 | 08893510e489 | `or byte ptr [ecx - 0x761befcb], cl` | ambiguous |
| 0x47acf6 | -2 | 893510e48900 | `mov dword ptr [0x89e410], esi` | write |
| 0x47acf7 | -1 | 3510e48900 | `xor eax, 0x89e410` | addr_immed |
| 0x47acf8 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ad68 | -6 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ad69 | -5 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ad6a | -4 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ad6b | -3 | 008b0d10e489 | `add byte ptr [ebx - 0x761beff3], cl` | ambiguous |
| 0x47ad6c | -2 | 8b0d10e48900 | `mov ecx, dword ptr [0x89e410]` | read |
| 0x47ad6d | -1 | 0d10e48900 | `or eax, 0x89e410` | addr_immed |
| 0x47ad6e | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ad75 | -6 | 85c9 | `test ecx, ecx` | ambiguous |
| 0x47ad76 | -5 | c9 | `leave` | ambiguous |
| 0x47ad77 | -4 | 7509 | `jne 0x47ad82` | ambiguous |
| 0x47ad78 | -3 | 09893510e489 | `or dword ptr [ecx - 0x761befcb], ecx` | ambiguous |
| 0x47ad79 | -2 | 893510e48900 | `mov dword ptr [0x89e410], esi` | write |
| 0x47ad7a | -1 | 3510e48900 | `xor eax, 0x89e410` | addr_immed |
| 0x47ad7b | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47adbd | -6 | 90 | `nop` | ambiguous |
| 0x47adbe | -5 | 90 | `nop` | ambiguous |
| 0x47adbf | -4 | 90 | `nop` | ambiguous |
| 0x47adc0 | -3 | 56 | `push esi` | ambiguous |
| 0x47adc1 | -2 | 8b3510e48900 | `mov esi, dword ptr [0x89e410]` | read |
| 0x47adc2 | -1 | 3510e48900 | `xor eax, 0x89e410` | addr_immed |
| 0x47adc3 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ade9 | -6 | 85ff | `test edi, edi` | ambiguous |
| 0x47adea | -5 | ff75df | `push dword ptr [ebp - 0x21]` | ambiguous |
| 0x47adeb | -4 | 75df | `jne 0x47adcc` | ambiguous |
| 0x47adec | -3 | df893d10e489 | `fisttp word ptr [ecx - 0x761befc3]` | ambiguous |
| 0x47aded | -2 | 893d10e48900 | `mov dword ptr [0x89e410], edi` | write |
| 0x47adee | -1 | 3d10e48900 | `cmp eax, 0x89e410` | addr_immed |
| 0x47adef | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47adf2 | -6 | 005f5e | `add byte ptr [edi + 0x5e], bl` | ambiguous |
| 0x47adf3 | -5 | 5f | `pop edi` | ambiguous |
| 0x47adf4 | -4 | 5e | `pop esi` | ambiguous |
| 0x47adf5 | -3 | c3 | `ret` | ambiguous |
| 0x47adf6 | -2 | c70510e4890000000000 | `mov dword ptr [0x89e410], 0` | write |
| 0x47adf7 | -1 | 0510e48900 | `add eax, 0x89e410` | addr_immed |
| 0x47adf8 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ae2c | -6 | 85bf000000a1 | `test dword ptr [edi - 0x5f000000], edi` | ambiguous |
| 0x47ae2d | -5 | bf000000a1 | `mov edi, 0xa1000000` | ambiguous |
| 0x47ae2e | -4 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ae2f | -3 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ae30 | -2 | 00a110e48900 | `add byte ptr [ecx + 0x89e410], ah` | ambiguous |
| 0x47ae31 | -1 | a110e48900 | `mov eax, dword ptr [0x89e410]` | read |
| 0x47ae32 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47ae4b | -6 | a10000008b | `mov eax, dword ptr [0x8b000000]` | ambiguous |
| 0x47ae4c | -5 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ae4d | -4 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47ae4e | -3 | 008b2d10e489 | `add byte ptr [ebx - 0x761befd3], cl` | ambiguous |
| 0x47ae4f | -2 | 8b2d10e48900 | `mov ebp, dword ptr [0x89e410]` | read |
| 0x47ae50 | -1 | 2d10e48900 | `sub eax, 0x89e410` | addr_immed |
| 0x47ae51 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x47b01c | -6 | 0200 | `add al, byte ptr [eax]` | ambiguous |
| 0x47b01d | -5 | 0000 | `add byte ptr [eax], al` | ambiguous |
| 0x47b01e | -4 | 00c3 | `add bl, al` | ambiguous |
| 0x47b01f | -3 | c3 | `ret` | ambiguous |
| 0x47b020 | -2 | 8b1d10e48900 | `mov ebx, dword ptr [0x89e410]` | read |
| 0x47b021 | -1 | 1d10e48900 | `sbb eax, 0x89e410` | addr_immed |
| 0x47b022 | -0 | 10e4 | `adc ah, ah` | ambiguous |
| 0x52c3a3 | -6 | e838a5edff | `call 0x4068e0` | ambiguous |
| 0x52c3a4 | -5 | 38a5edffa110 | `cmp byte ptr [ebp + 0x10a1ffed], ah` | ambiguous |
| 0x52c3a5 | -4 | a5 | `movsd dword ptr es:[edi], dword ptr [esi]` | ambiguous |
| 0x52c3a6 | -3 | ed | `in eax, dx` | ambiguous |
| 0x52c3a7 | -2 | ffa110e48900 | `jmp dword ptr [ecx + 0x89e410]` | ambiguous |
| 0x52c3a8 | -1 | a110e48900 | `mov eax, dword ptr [0x89e410]` | read |
| 0x52c3a9 | -0 | 10e4 | `adc ah, ah` | ambiguous |

分类计数（候选指令去重口径）：addr_immed=13, ambiguous=77, read=9, write=6

### 每个命中的归类（以覆盖该字节且操作数绝对地址为 0x89e410 的指令为准）

| 命中 VA | 指令起点 | 指令字节 | 文本 | 归类 |
|---|---|---|---|---|
| 0x47aac3 | 0x47aac1 | 8b3510e48900 | `mov esi, dword ptr [0x89e410]` | read |
| 0x47aaf0 | 0x47aaee | c70510e4890000000000 | `mov dword ptr [0x89e410], 0` | write |
| 0x47ac8d | 0x47ac8b | 8b0d10e48900 | `mov ecx, dword ptr [0x89e410]` | read |
| 0x47ac9a | 0x47ac98 | 893510e48900 | `mov dword ptr [0x89e410], esi` | write |
| 0x47aceb | 0x47ace9 | 8b0d10e48900 | `mov ecx, dword ptr [0x89e410]` | read |
| 0x47acf8 | 0x47acf6 | 893510e48900 | `mov dword ptr [0x89e410], esi` | write |
| 0x47ad6e | 0x47ad6c | 8b0d10e48900 | `mov ecx, dword ptr [0x89e410]` | read |
| 0x47ad7b | 0x47ad79 | 893510e48900 | `mov dword ptr [0x89e410], esi` | write |
| 0x47adc3 | 0x47adc1 | 8b3510e48900 | `mov esi, dword ptr [0x89e410]` | read |
| 0x47adef | 0x47aded | 893d10e48900 | `mov dword ptr [0x89e410], edi` | write |
| 0x47adf8 | 0x47adf6 | c70510e4890000000000 | `mov dword ptr [0x89e410], 0` | write |
| 0x47ae32 | 0x47ae31 | a110e48900 | `mov eax, dword ptr [0x89e410]` | read |
| 0x47ae51 | 0x47ae4f | 8b2d10e48900 | `mov ebp, dword ptr [0x89e410]` | read |
| 0x47b022 | 0x47b020 | 8b1d10e48900 | `mov ebx, dword ptr [0x89e410]` | read |
| 0x52c3a9 | 0x52c3a8 | a110e48900 | `mov eax, dword ptr [0x89e410]` | read |

站点口径计数：read=9, write=6

## 2. 读点指令、目标寄存器与随后 0x40 字节 first use

- **读点 0x47aac1**：字节 `8b3510e48900`，`mov esi, dword ptr [0x89e410]`，目标寄存器 `esi`
  - use#1 0x47aac7 字节 `85f6` `test esi, esi`
  - use#2 0x47aacc 字节 `8b4604` `mov eax, dword ptr [esi + 4]`
  - use#3 0x47aacf 字节 `8b3e` `mov edi, dword ptr [esi]`
- **读点 0x47ac8b**：字节 `8b0d10e48900`，`mov ecx, dword ptr [0x89e410]`，目标寄存器 `ecx`
  - use#1 0x47ac94 字节 `85c9` `test ecx, ecx`
  - use#2 0x47aca0 字节 `8b01` `mov eax, dword ptr [ecx]`
  - use#3 0x47aca6 字节 `8bc8` `mov ecx, eax`
- **读点 0x47ace9**：字节 `8b0d10e48900`，`mov ecx, dword ptr [0x89e410]`，目标寄存器 `ecx`
  - use#1 0x47acf2 字节 `85c9` `test ecx, ecx`
  - use#2 0x47acfe 字节 `8b01` `mov eax, dword ptr [ecx]`
  - use#3 0x47ad04 字节 `8bc8` `mov ecx, eax`
- **读点 0x47ad6c**：字节 `8b0d10e48900`，`mov ecx, dword ptr [0x89e410]`，目标寄存器 `ecx`
  - use#1 0x47ad75 字节 `85c9` `test ecx, ecx`
  - use#2 0x47ad82 字节 `8b01` `mov eax, dword ptr [ecx]`
  - use#3 0x47ad88 字节 `8bc8` `mov ecx, eax`
- **读点 0x47adc1**：字节 `8b3510e48900`，`mov esi, dword ptr [0x89e410]`，目标寄存器 `esi`
  - use#1 0x47adc7 字节 `85f6` `test esi, esi`
  - use#2 0x47adcc 字节 `8b4604` `mov eax, dword ptr [esi + 4]`
  - use#3 0x47adcf 字节 `8b3e` `mov edi, dword ptr [esi]`
- **读点 0x47ae31**：字节 `a110e48900`，`mov eax, dword ptr [0x89e410]`，目标寄存器 `eax`
  - use#1 0x47ae36 字节 `85c0` `test eax, eax`
  - use#2 0x47ae5f 字节 `33c0` `xor eax, eax`
  - use#3 0x47ae6b 字节 `8bc1` `mov eax, ecx`
- **读点 0x47ae4f**：字节 `8b2d10e48900`，`mov ebp, dword ptr [0x89e410]`，目标寄存器 `ebp`
  - use#1 0x47ae55 字节 `85ed` `test ebp, ebp`
  - use#2 0x47ae59 字节 `8b7d04` `mov edi, dword ptr [ebp + 4]`
- **读点 0x47b020**：字节 `8b1d10e48900`，`mov ebx, dword ptr [0x89e410]`，目标寄存器 `ebx`
  - use#1 0x47b026 字节 `85db` `test ebx, ebx`
  - use#2 0x47b02e 字节 `8b7b04` `mov edi, dword ptr [ebx + 4]`
- **读点 0x52c3a8**：字节 `a110e48900`，`mov eax, dword ptr [0x89e410]`，目标寄存器 `eax`
  - use#1 0x52c3b3 字节 `3bc3` `cmp eax, ebx`

### 历史三读点显式复核

- 0x47ae31: `a110e48900` | `mov eax, dword ptr [0x89e410]` | 分类 read
- 0x47ae4f: `8b2d10e48900` | `mov ebp, dword ptr [0x89e410]` | 分类 read
- 0x47b020: `8b1d10e48900` | `mov ebx, dword ptr [0x89e410]` | 分类 read

## 3. 写点向前 0x100 字节源寄存器回溯

### 写点 0x47aaee: `c70510e4890000000000` | `mov dword ptr [0x89e410], 0`
- 写源：reg=`None`，imm=`0x0`
- 窗口内出现表地址 0x7e1668/0x7e3a2c 的指令：2 条
  - 0x47aa10 `mov dword ptr [esi], 0x7e1668` [表=0x7e1668]
  - 0x47aa3c `mov dword ptr [esi], 0x7e1668` [表=0x7e1668]
- H1 判据（`mov reg,0x7e1668/0x7e3a2c`）：**NOT_SATISFIED**
- 注意：窗口内表地址仅以 `mov [mem],imm` 存储形式出现，不构成写点源寄存器追踪：
  - 0x47aa10 `mov dword ptr [esi], 0x7e1668` [表=0x7e1668]
  - 0x47aa3c `mov dword ptr [esi], 0x7e1668` [表=0x7e1668]
### 写点 0x47ac98: `893510e48900` | `mov dword ptr [0x89e410], esi`
- 写源：reg=`esi`，imm=`None`
- 窗口内写 `esi` 的全部 mov/lea/pop 等指令（按 VA 降序，最多 20 条）：
  - 0x47ac7a `8bf0` `mov esi, eax`
  - 0x47ac0d `8bf7` `mov esi, edi`
  - 0x47abfd `5e` `pop esi`
  - 0x47abcf `8bf7` `mov esi, edi`
  - 0x47abc3 `8d742414` `lea esi, [esp + 0x14]`
- 贪心反向链（最多深度 5）：
  - 0x47ac83 写 `esi`: `inc esi`
- 窗口内出现表地址 0x7e1668/0x7e3a2c 的指令：NOT_FOUND
- H1 判据（`mov reg,0x7e1668/0x7e3a2c`）：**NOT_SATISFIED**
### 写点 0x47acf6: `893510e48900` | `mov dword ptr [0x89e410], esi`
- 写源：reg=`esi`，imm=`None`
- 窗口内写 `esi` 的全部 mov/lea/pop 等指令（按 VA 降序，最多 20 条）：
  - 0x47acd4 `8bf0` `mov esi, eax`
  - 0x47acb1 `be4c241483` `mov esi, 0x8314244c`
  - 0x47ac7a `8bf0` `mov esi, eax`
  - 0x47ac0d `8bf7` `mov esi, edi`
  - 0x47abfd `5e` `pop esi`
- 贪心反向链（最多深度 5）：
  - 0x47ace1 写 `esi`: `inc esi`
- 窗口内出现表地址 0x7e1668/0x7e3a2c 的指令：NOT_FOUND
- H1 判据（`mov reg,0x7e1668/0x7e3a2c`）：**NOT_SATISFIED**
### 写点 0x47ad79: `893510e48900` | `mov dword ptr [0x89e410], esi`
- 写源：reg=`esi`，imm=`None`
- 窗口内写 `esi` 的全部 mov/lea/pop 等指令（按 VA 降序，最多 20 条）：
  - 0x47ad5c `8bf0` `mov esi, eax`
  - 0x47ad35 `5e` `pop esi`
  - 0x47acd4 `8bf0` `mov esi, eax`
  - 0x47acb1 `be4c241483` `mov esi, 0x8314244c`
  - 0x47ac7a `8bf0` `mov esi, eax`
- 贪心反向链（最多深度 5）：
  - 0x47ad64 写 `esi`: `inc esi`
- 窗口内出现表地址 0x7e1668/0x7e3a2c 的指令：NOT_FOUND
- H1 判据（`mov reg,0x7e1668/0x7e3a2c`）：**NOT_SATISFIED**
### 写点 0x47aded: `893d10e48900` | `mov dword ptr [0x89e410], edi`
- 写源：reg=`edi`，imm=`None`
- 窗口内写 `edi` 的全部 mov/lea/pop 等指令（按 VA 降序，最多 20 条）：
  - 0x47adcf `8b3e` `mov edi, dword ptr [esi]`
  - 0x47ad92 `5f` `pop edi`
  - 0x47ad7f `5f` `pop edi`
  - 0x47ad52 `8bf9` `mov edi, ecx`
  - 0x47ad34 `5f` `pop edi`
- 贪心反向链（最多深度 5）：
  - 0x47adcf 写 `edi`: `mov edi, dword ptr [esi]`
- 窗口内出现表地址 0x7e1668/0x7e3a2c 的指令：NOT_FOUND
- H1 判据（`mov reg,0x7e1668/0x7e3a2c`）：**NOT_SATISFIED**
### 写点 0x47adf6: `c70510e4890000000000` | `mov dword ptr [0x89e410], 0`
- 写源：reg=`None`，imm=`0x0`
- 窗口内出现表地址 0x7e1668/0x7e3a2c 的指令：NOT_FOUND
- H1 判据（`mov reg,0x7e1668/0x7e3a2c`）：**NOT_SATISFIED**

### 写点逐条 H1 闭合判定

| 写点 VA | 指令 | 写源 | 窗口内 `mov reg,表imm` | 结论 |
|---|---|---|---|---|
| 0x47aaee | `mov dword ptr [0x89e410], 0` | imm=0x0 | NOT_FOUND | 不闭合：写源不可静态追踪到表地址 |
| 0x47ac98 | `mov dword ptr [0x89e410], esi` | esi | NOT_FOUND | 不闭合：写源不可静态追踪到表地址 |
| 0x47acf6 | `mov dword ptr [0x89e410], esi` | esi | NOT_FOUND | 不闭合：写源不可静态追踪到表地址 |
| 0x47ad79 | `mov dword ptr [0x89e410], esi` | esi | NOT_FOUND | 不闭合：写源不可静态追踪到表地址 |
| 0x47aded | `mov dword ptr [0x89e410], edi` | edi | NOT_FOUND | 不闭合：写源不可静态追踪到表地址 |
| 0x47adf6 | `mov dword ptr [0x89e410], 0` | imm=0x0 | NOT_FOUND | 不闭合：写源不可静态追踪到表地址 |

- 首次不可判 VA 语义说明：地址序首个写点 0x47aaee 为立即数 0 写入（**可判定不是表地址**，但静态 vptr 链在此失败）；首个寄存器源写点为 0x47ac98（`mov [0x89e410],esi`），其源在 0x100 窗口内仅能回溯到 `inc esi`/`mov esi,eax`/栈 `pop esi`，无 `mov esi,0x7e1668` 或 `mov esi,0x7e3a2c`，因此为真正的首次"源寄存器不可判"点。

## 4. 正反控（同脚本同命令输出）

- 正控 0x47ae31（文件偏移 0x7ae31）：`a110e48900` | `mov eax, dword ptr [0x89e410]` → PASS
- 反控错锚 0x47ae32（文件偏移 0x7ae32）：`10e4` | `adc ah, ah` → PASS（未解码为该读）
- NOP 控制区：最长连续 0x90 串 VA=0x5601e5，长度=0x17，其中 `10e48900` 计数=0 → PASS

## 5. 结论表

| 项 | 实测 |
|---|---|
| .text 命中总数 | 15 |
| 读点 / 写点 / lea / 歧义或无效 | 9 / 6 / 0 / 0 |
| 首次不可判 VA（源寄存器） | 0x47ac98（首个 imm 写点为 0x47aaee，值=0，明确不是表地址；首个寄存器源写点为 0x47ac98，源在 0x100 窗口内不可判） |
| 0x89e410 段内 raw | BSS-like（无文件映像） |

**判定：H3（保留）**。存在写点（6 处），但逐条 H1 判据均为 NOT_SATISFIED：窗口内无 `mov reg,0x7e1668/0x7e3a2c` 且源寄存器仅回溯到 `inc esi`/`mov esi,eax`/栈 `pop esi`/`mov edi,[esi]` 或立即数 0。静态 vptr 替换链不可闭合，不得升格 H1。首次不可判 VA（源寄存器）=0x47ac98。

仍缺证据：
- 未启动 gamemd.exe（按调度卡禁止），无运行期写入观测。
- 0x89e410 的初始值/外部写入者不在 .text 静态命中范围内，不能据此断言运行期值。
- 若 H3 成立，需人工逐条复核第 3 节反向链的跨函数边界；本脚本仅做文本级、窗口级推断，不做符号猜测。

## 6. 轮次 / 耗时 / OVERTIME（供主会话回填）

- 脚本内实测耗时：2.02 s
- 实际轮次：待主会话从调度结果回填
- 是否 OVERTIME：待主会话回填
