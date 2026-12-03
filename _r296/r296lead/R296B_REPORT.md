# R296B · 0x5d7590 共享注册体静态取证

- round: null（卡面要求不编造实际轮次）
- exe_sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- tsv_sha256: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`（1392706 行）
- 工具链：lib293.Corpus/Strings/fbody + pefile VA→文件偏移逐字节核对；未启动 gamemd.exe，未用 capstone 整段 detail。

## 1 · 函数体
- 指令数 472；入口 0x5d7590 / `81ec14010000`；ret 地址 ['0x5d7cc8']。
- 直接 call 目标（去重）27 个：['0x431b80', '0x43ae50', '0x4739f0', '0x473c50', '0x5256f0', '0x525a10', '0x526a30', '0x526d90', '0x528c00', '0x52ace0', '0x5d89f0', '0x734e60', '0x7b4620', '0x7b4630', '0x7b46f0', '0x7b51d0', '0x7b5230', '0x7b5400', '0x7b54b0', '0x7b5f10', '0x7b6280', '0x7b66d0', '0x7b6760', '0x7b71b0', '0x7c8d20', '0x7c978a', '0x7ca090']。
- 间接 call 3 条：
  - 0x5d79d0 `ff5204` call `dword ptr [edx + 4]`
  - 0x5d7b16 `ff5008` call `dword ptr [eax + 8]`
  - 0x5d7bcc `ff5208` call `dword ptr [edx + 8]`

## 2 · ecx 别名链与虚调用
- 入口 mov esi,ecx 存在：True；别名寄存器：['eax', 'ecx', 'edx', 'esi']。
- esi 读取 4 条：['0x5d75aa/89742468/mov/dword ptr [esp + 0x68], esi', '0x5d7a7b/8b14b1/mov/edx, dword ptr [ecx + esi*4]', '0x5d7be0/8d4601/lea/eax, [esi + 1]', '0x5d7bf9/8d4cb108/lea/ecx, [ecx + esi*4 + 8]']。
- 间接调用目标寄存器上的内存加载共 15 条：
  - 0x5d79b0 `8b442454` `eax, dword ptr [esp + 0x54]` → eax（base=esp，ecx别名=False，PE一致=True）
  - 0x5d79be `8b11` `edx, dword ptr [ecx]` → edx（base=ecx，ecx别名=True，PE一致=True）
  - 0x5d7a7b `8b14b1` `edx, dword ptr [ecx + esi*4]` → edx（base=ecx，ecx别名=True，PE一致=True）
  - 0x5d7a81 `8b542434` `edx, dword ptr [esp + 0x34]` → edx（base=esp，ecx别名=False，PE一致=True）
  - 0x5d7adb `a1a8fdab00` `eax, dword ptr [0xabfda8]` → eax（base=0xabfda8，ecx别名=False，PE一致=True）
  - 0x5d7b0a `a1a0fdab00` `eax, dword ptr [0xabfda0]` → eax（base=0xabfda0，ecx别名=False，PE一致=True）
  - 0x5d7b21 `a1b0fdab00` `eax, dword ptr [0xabfdb0]` → eax（base=0xabfdb0，ecx别名=False，PE一致=True）
  - 0x5d7b31 `a1a4fdab00` `eax, dword ptr [0xabfda4]` → eax（base=0xabfda4，ecx别名=False，PE一致=True）
  - 0x5d7b44 `a1a4fdab00` `eax, dword ptr [0xabfda4]` → eax（base=0xabfda4，ecx别名=False，PE一致=True）
  - 0x5d7b49 `8b542434` `edx, dword ptr [esp + 0x34]` → edx（base=esp，ecx别名=False，PE一致=True）
  - 0x5d7b97 `a1a8fdab00` `eax, dword ptr [0xabfda8]` → eax（base=0xabfda8，ecx别名=False，PE一致=True）
  - 0x5d7bbd `8b15a0fdab00` `edx, dword ptr [0xabfda0]` → edx（base=0xabfda0，ecx别名=False，PE一致=True）
  - 0x5d7c07 `a1a4fdab00` `eax, dword ptr [0xabfda4]` → eax（base=0xabfda4，ecx别名=False，PE一致=True）
  - 0x5d7c0c `8b542434` `edx, dword ptr [esp + 0x34]` → edx（base=esp，ecx别名=False，PE一致=True）
  - 0x5d7c6b `8b442438` `eax, dword ptr [esp + 0x38]` → eax（base=esp，ecx别名=False，PE一致=True）
- 间接 call 之前最近加载 / 最近同寄存器加载（含 PE 裸字节核对）：
  - call 0x5d79d0 `ff5204`（base=edx，PE一致=True）
    - 最近加载：{"addr": "0x5d79be", "bytes": "8b11", "mn": "mov", "op": "edx, dword ptr [ecx]", "dest": "edx", "base": "ecx", "mem": "ecx", "base_is_ecx_alias": true, "pe_bytes": "8b11", "pe_ok": true}
    - 同寄存器最近加载：{"addr": "0x5d79be", "bytes": "8b11", "mn": "mov", "op": "edx, dword ptr [ecx]", "dest": "edx", "base": "ecx", "mem": "ecx", "base_is_ecx_alias": true, "pe_bytes": "8b11", "pe_ok": true}
  - call 0x5d7b16 `ff5008`（base=eax，PE一致=True）
    - 最近加载：{"addr": "0x5d7b0a", "bytes": "a1a0fdab00", "mn": "mov", "op": "eax, dword ptr [0xabfda0]", "dest": "eax", "base": "0xabfda0", "mem": "0xabfda0", "base_is_ecx_alias": false, "pe_bytes": "a1a0fdab00", "pe_ok": true}
    - 同寄存器最近加载：{"addr": "0x5d7b0a", "bytes": "a1a0fdab00", "mn": "mov", "op": "eax, dword ptr [0xabfda0]", "dest": "eax", "base": "0xabfda0", "mem": "0xabfda0", "base_is_ecx_alias": false, "pe_bytes": "a1a0fdab00", "pe_ok": true}
  - call 0x5d7bcc `ff5208`（base=edx，PE一致=True）
    - 最近加载：{"addr": "0x5d7bbd", "bytes": "8b15a0fdab00", "mn": "mov", "op": "edx, dword ptr [0xabfda0]", "dest": "edx", "base": "0xabfda0", "mem": "0xabfda0", "base_is_ecx_alias": false, "pe_bytes": "8b15a0fdab00", "pe_ok": true}
    - 同寄存器最近加载：{"addr": "0x5d7bbd", "bytes": "8b15a0fdab00", "mn": "mov", "op": "edx, dword ptr [0xabfda0]", "dest": "edx", "base": "0xabfda0", "mem": "0xabfda0", "base_is_ecx_alias": false, "pe_bytes": "8b15a0fdab00", "pe_ok": true}

## 3 · 全局注册表地址（W=写 / R=读 / IMM=仅取地址作立即数 / RMW=读改写）
- 0xabfda0：9 条 ['0x5d79e6/b9a0fdab00/mov/ecx, 0xabfda0>IMM', '0x5d7a05/893da0fdab00/mov/dword ptr [0xabfda0], edi>W', '0x5d7a56/893da0fdab00/mov/dword ptr [0xabfda0], edi>W', '0x5d7ac1/893da0fdab00/mov/dword ptr [0xabfda0], edi>W', '0x5d7b0a/a1a0fdab00/mov/eax, dword ptr [0xabfda0]>R', '0x5d7b11/b9a0fdab00/mov/ecx, 0xabfda0>IMM', '0x5d7b7d/893da0fdab00/mov/dword ptr [0xabfda0], edi>W', '0x5d7bbd/8b15a0fdab00/mov/edx, dword ptr [0xabfda0]>R', '0x5d7bc7/b9a0fdab00/mov/ecx, 0xabfda0>IMM']
- 0xabfda4：8 条 ['0x5d7a3d/891da4fdab00/mov/dword ptr [0xabfda4], ebx>W', '0x5d7a75/8b0da4fdab00/mov/ecx, dword ptr [0xabfda4]>R', '0x5d7aa8/891da4fdab00/mov/dword ptr [0xabfda4], ebx>W', '0x5d7b31/a1a4fdab00/mov/eax, dword ptr [0xabfda4]>R', '0x5d7b44/a1a4fdab00/mov/eax, dword ptr [0xabfda4]>R', '0x5d7b64/891da4fdab00/mov/dword ptr [0xabfda4], ebx>W', '0x5d7bec/8b0da4fdab00/mov/ecx, dword ptr [0xabfda4]>R', '0x5d7c07/a1a4fdab00/mov/eax, dword ptr [0xabfda4]>R']
- 0xabfda8：5 条 ['0x5d7a43/891da8fdab00/mov/dword ptr [0xabfda8], ebx>W', '0x5d7aae/891da8fdab00/mov/dword ptr [0xabfda8], ebx>W', '0x5d7adb/a1a8fdab00/mov/eax, dword ptr [0xabfda8]>R', '0x5d7b6a/891da8fdab00/mov/dword ptr [0xabfda8], ebx>W', '0x5d7b97/a1a8fdab00/mov/eax, dword ptr [0xabfda8]>R']
- 0xabfdac：3 条 ['0x5d7a49/c605acfdab0001/mov/byte ptr [0xabfdac], 1>W', '0x5d7ab4/c605acfdab0001/mov/byte ptr [0xabfdac], 1>W', '0x5d7b70/c605acfdab0001/mov/byte ptr [0xabfdac], 1>W']
- 0xabfdad：5 条 ['0x5d7a50/881dadfdab00/mov/byte ptr [0xabfdad], bl>W', '0x5d7abb/881dadfdab00/mov/byte ptr [0xabfdad], bl>W', '0x5d7aea/381dadfdab00/cmp/byte ptr [0xabfdad], bl>R', '0x5d7b77/881dadfdab00/mov/byte ptr [0xabfdad], bl>W', '0x5d7ba7/381dadfdab00/cmp/byte ptr [0xabfdad], bl>R']
- 0xabfdb0：10 条 ['0x5d7a0b/891db0fdab00/mov/dword ptr [0xabfdb0], ebx>W', '0x5d7a25/3b35b0fdab00/cmp/esi, dword ptr [0xabfdb0]>R', '0x5d7a62/891db0fdab00/mov/dword ptr [0xabfdb0], ebx>W', '0x5d7acd/891db0fdab00/mov/dword ptr [0xabfdb0], ebx>W', '0x5d7ae0/8b0db0fdab00/mov/ecx, dword ptr [0xabfdb0]>R', '0x5d7b21/a1b0fdab00/mov/eax, dword ptr [0xabfdb0]>R', '0x5d7b89/891db0fdab00/mov/dword ptr [0xabfdb0], ebx>W', '0x5d7b9c/8b0db0fdab00/mov/ecx, dword ptr [0xabfdb0]>R', '0x5d7bd3/8b0db0fdab00/mov/ecx, dword ptr [0xabfdb0]>R', '0x5d7c14/ff05b0fdab00/inc/dword ptr [0xabfdb0]>R']
- 0xabfdb4：6 条 ['0x5d79fa/892db4fdab00/mov/dword ptr [0xabfdb4], ebp>W', '0x5d7a5c/892db4fdab00/mov/dword ptr [0xabfdb4], ebp>W', '0x5d7ac7/892db4fdab00/mov/dword ptr [0xabfdb4], ebp>W', '0x5d7afa/8b0db4fdab00/mov/ecx, dword ptr [0xabfdb4]>R', '0x5d7b83/892db4fdab00/mov/dword ptr [0xabfdb4], ebp>W', '0x5d7bb3/8b0db4fdab00/mov/ecx, dword ptr [0xabfdb4]>R']
- 0xabfd70：7 条 ['0x5d79d9/a070fdab00/mov/al, byte ptr [0xabfd70]>R', '0x5d79eb/a270fdab00/mov/byte ptr [0xabfd70], al>W', '0x5d7a16/a070fdab00/mov/al, byte ptr [0xabfd70]>R', '0x5d7a38/a270fdab00/mov/byte ptr [0xabfd70], al>W', '0x5d7a6d/a070fdab00/mov/al, byte ptr [0xabfd70]>R', '0x5d7aa3/a270fdab00/mov/byte ptr [0xabfd70], al>W', '0x5d7b5f/a270fdab00/mov/byte ptr [0xabfd70], al>W']
- 写操作（含 RMW）合计 28 条，只读 22 条，纯地址立即数引用 3 条；写地址：['0x5d79eb', '0x5d79fa', '0x5d7a05', '0x5d7a0b', '0x5d7a38', '0x5d7a3d', '0x5d7a43', '0x5d7a49', '0x5d7a50', '0x5d7a56', '0x5d7a5c', '0x5d7a62', '0x5d7aa3', '0x5d7aa8', '0x5d7aae', '0x5d7ab4', '0x5d7abb', '0x5d7ac1', '0x5d7ac7', '0x5d7acd', '0x5d7b5f', '0x5d7b64', '0x5d7b6a', '0x5d7b70', '0x5d7b77', '0x5d7b7d', '0x5d7b83', '0x5d7b89']；0xabfda4/0xabfdb0 专项写 7 条。
- 以 0xabfda0 置 ecx 后紧接 call：[["0x5d79e6/b9a0fdab00/mov/ecx, 0xabfda0", "0x5d79f0/e8fb0f0000/call/0x5d89f0"], ["0x5d7b11/b9a0fdab00/mov/ecx, 0xabfda0", "0x5d7b16/ff5008/call/dword ptr [eax + 8]"], ["0x5d7bc7/b9a0fdab00/mov/ecx, 0xabfda0", "0x5d7bcc/ff5208/call/dword ptr [edx + 8]"]]

## 4 · 入边
- 全语料直接 call/jmp 入边 6（call 6 / jmp 0）：['0x5d7d5a', '0x5d7d86', '0x5d7db2', '0x5d7dde', '0x5d7e0a', '0x5d7e36']。
- 0x5d7ce0 内 call 0x5d7590 六点：['0x5d7d5a', '0x5d7d86', '0x5d7db2', '0x5d7dde', '0x5d7e0a', '0x5d7e36']；集合相等=True；额外来源=[]。

## 5 · 裁决
- has_vcall=True（ecx 别名强配对 1 条）；has_global_write=True（28 条）；H1 专址写=True。
- **裁决：H1**
- 排除 H2：存在 1 条 ecx 别名 vptr 加载→间接 call 对（0x5d79be/8b11 → 0x5d79d0/ff5204），且全局注册表写 28 条（0xabfda4/0xabfdb0 命中 7 条）
- 排除 六调用者以外来源：全语料 call/jmp 入边 6，六点集合相等=True，额外来源=[]
- 注：仅静态结构取证，不推断运行期对象身份

## 6 · 正/负控
- 正控 0x5d6d80（函数体 212 条，直接调用者 1）：加载 0x5d6e1c `8b8134060000` → call 0x5d6e47 `ff90ac000000`（PE一致=True）
- 正控 0x5d6620（函数体 47 条，直接调用者 2）：加载 0x5d664a `8b4608` → call 0x5d6652 `ff500c`（PE一致=True）
- 负控 0x7b4630：函数体 41 条，间接 call 0 条
- 负控 0x7b46f0：函数体 11 条，间接 call 0 条

## 7 · 裸字节核对
- 核对 53 项，全部一致=True；不一致项：[]。
- 运行耗时 13.571 s。

DONE
