## 1. 文件与节区基线
- EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- EXE size: 4825360 bytes
- EXE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256 == 期望值: True  (期望 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- ImageBase: 0x400000
- .text VA=0x401000 RVA=0x1000 raw=0x1000 SizeOfRawData=0x3e0000 VirtualSize=0x3df38d sha256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
- .text 字节区间 [0x401000, 0x7e1000)
- 目标 reg 0x7c970c 落在 .text 内: True
- 目标 wrap 0x7c978a 落在 .text 内: True
- 目标 loop 0x7cbe56 落在 .text 内: True

## 2. 流式线性扫描（disasm_lite + skipdata，单遍，无 detail 对象常驻）
- 起点 0x401000（.text 首字节，编译节区起点作为指令边界）
- 对齐策略：从节区起点线性解码，skipdata 跨越数据洞；所有统计只采信 capstone 解码出的指令起点；定点 detail 反汇编一律从“能解码出目标地址指令”的对齐起点重开，不采信未对齐窗口的解码结果。
- 全节 E8 rel32 直接调用总数: 68253
- 关注窗口内保存的轻量指令记录数（(addr,size,mn,op) 元组）: 1115

## 3. 字节级独立 E8 扫描交叉验证（不依赖解码对齐）
- reg 0x7c970c: 字节级 E8 命中 1 处 -> ['0x7c978e']
- wrap 0x7c978a: 字节级 E8 命中 336 处 -> ['0x40ad6f', '0x40afaf', '0x40b5ab', '0x40bd90', '0x40be06', '0x40c1e6', '0x40c7d6', '0x40cbb6', '0x40d19f', '0x40d20f', '0x40d31f', '0x40d376', '0x40d3f6', '0x40d476', '0x40d4f6', '0x40e03b', '0x40e0eb', '0x40e19b', '0x40e24b', '0x40e2fb', '0x40e7a6', '0x40eb6e', '0x40ebb8', '0x40ebee', '0x40ee76', '0x40f284', '0x40f4c6', '0x40fb66', '0x40ff1f', '0x4128d6', '0x41cbba', '0x41d2b6', '0x4200b6', '0x420916', '0x423904', '0x42aaac', '0x4301ae', '0x438586', '0x4567cb', '0x45ec57', '0x466316', '0x466694', '0x471786', '0x4796f4', '0x48d228', '0x48e6d6', '0x49b415', '0x4a6ca6', '0x4a8672', '0x4a8705', '0x4a8c6e', '0x4a8dce', '0x4c1dc6', '0x4c3c46', '0x4c5246', '0x4c6120', '0x4d0786', '0x4d0810', '0x4d3196', '0x4e6516', '0x4e6596', '0x4e6616', '0x4e6696', '0x4e6716', '0x4e6796', '0x4e6816', '0x4e6896', '0x4e6916', '0x4e6996', '0x4e6a16', '0x4e6a96', '0x4e6b16', '0x4e6b96', '0x4e6c16', '0x4e6c96', '0x4e6d16', '0x4e6d96', '0x4e6e16', '0x4e6e96', '0x4e6f16', '0x4e6f96', '0x4e7016', '0x4e7096', '0x4e7116', '0x4e7196', '0x4e7216', '0x4e7296', '0x4e7316', '0x4e7396', '0x4e7416', '0x4e7496', '0x4e7516', '0x4e7596', '0x4e7616', '0x4e7696', '0x4e7716', '0x4e7796', '0x4e7816', '0x4e7896', '0x4e7916', '0x4e7996', '0x4e7a16', '0x4e7a96', '0x4e7b16', '0x4e7b96', '0x4e7c16', '0x4e7c96', '0x4e7d1f', '0x4e7d76', '0x4e7dcf', '0x4e7e01', '0x4e7e3f', '0x4e7f66', '0x4e7fe6', '0x4e803f', '0x4e807d', '0x4e80ca', '0x4e80ff', '0x4f12e9', '0x4f1312', '0x4f5126', '0x506802', '0x5068ec', '0x523c6a', '0x5395b6', '0x539656', '0x5396f6', '0x53caa6', '0x543ea6', '0x544d52', '0x547c8a', '0x54e2c7', '0x54fdf6', '0x5503a6', '0x550b1f', '0x554676', '0x5546f6', '0x5569d6', '0x55e36a', '0x56506f', '0x56c32b', '0x58b74f', '0x58bc66', '0x5a9c2a', '0x5b3b00', '0x5bda0e', '0x5bf806', '0x5cd2c9', '0x5d4c86', '0x5d4d06', '0x5d5b0a', '0x5d5e5f', '0x5d5ebf', '0x5d5f1a', '0x5d5f7e', '0x5d5fd2', '0x5d606c', '0x5d60bf', '0x5d61a0', '0x5d61f3', '0x5d7a11', '0x5d7a68', '0x5d7ad3', '0x5d7b8f', '0x5d7d12', '0x5d7ea6', '0x5d7efa', '0x5daefe', '0x5dfa21', '0x5dfa57', '0x5dfa8d', '0x5f5bc7', '0x5f7026', '0x5f768a', '0x5fc814', '0x5fc8b8', '0x5fcc45', '0x5fcce6', '0x5fe50a', '0x5ff206', '0x60053f', '0x60073a', '0x60090a', '0x600ada', '0x610e59', '0x610ee5', '0x6291c6', '0x62d744', '0x633616', '0x6336b6', '0x633756', '0x6337f6', '0x633896', '0x633936', '0x64298f', '0x646da4', '0x646e53', '0x647635', '0x652898', '0x6528df', '0x65292f', '0x6590c6', '0x65b196', '0x65f9e6', '0x663840', '0x6642cd', '0x68329e', '0x68c366', '0x69001a', '0x69225e', '0x692bf5', '0x6a4c35', '0x6a4c6f', '0x6a4caf', '0x6a4cfe', '0x6a4d4f', '0x6a4d8f', '0x6a4df7', '0x6af156', '0x6b23e6', '0x6b6c46', '0x6ba174', '0x6bb296', '0x6bd841', '0x6c6ae4', '0x6c6b56', '0x6cf0dc', '0x6cfbbe', '0x6cfc0f', '0x6cfc4f', '0x6d0a54', '0x6d1a96', '0x6d1b46', '0x6d85cc', '0x6da2cc', '0x6dbf0d', '0x6dc252', '0x6dcfb6', '0x6e4d96', '0x6e5b16', '0x6e6a70', '0x6f2ac9', '0x6f2b0e', '0x6fe08d', '0x71a406', '0x71de7e', '0x71e656', '0x721676', '0x725306', '0x725386', '0x725406', '0x725486', '0x725506', '0x725586', '0x725606', '0x725686', '0x725706', '0x725786', '0x725806', '0x725886', '0x7392c2', '0x74c3b6', '0x750336', '0x752246', '0x753a20', '0x753aa0', '0x7591b6', '0x7619c0', '0x7623f0', '0x7635c6', '0x7660a6', '0x775d86', '0x7786f4', '0x77b8ad', '0x77b8df', '0x77b916', '0x77b956', '0x77b996', '0x77b9d6', '0x77ba16', '0x77baca', '0x77bc9a', '0x77be6a', '0x77c03a', '0x77c20a', '0x77c366', '0x77c43a', '0x77c596', '0x77c5f6', '0x77c656', '0x77c6b6', '0x77c716', '0x77c776', '0x77c7d6', '0x77c836', '0x77c896', '0x77c8f6', '0x77c956', '0x77c9b6', '0x77ca0f', '0x77ca3f', '0x77caea', '0x77ccba', '0x77ce66', '0x77cec6', '0x77cf1f', '0x77cf7f', '0x77cfaf', '0x77cfdf', '0x77d00f', '0x77d03f', '0x77d06f', '0x77d09f', '0x77d0cf', '0x77d0ff', '0x77d139', '0x77d17e', '0x77d1af', '0x77d9ff', '0x77da2f', '0x797c5e', '0x7a7ece', '0x7af2cb', '0x7af2fb', '0x7af32b', '0x7af367', '0x7af3fb', '0x7af42b', '0x7af45b', '0x7af497', '0x7b009f', '0x7b00df', '0x7b0129', '0x7b0169', '0x7b01a9', '0x7b01e9']
- loop 0x7cbe56: 字节级 E8 命中 0 处 -> []

## 4. 三目标直接 E8 调用者（rel32 实测）
- reg 0x7c970c: 调用者 1 个 -> ['0x7c978e']
    capstone 解码集合 == 字节级集合: True
- wrap 0x7c978a: 调用者 336 个 -> ['0x40ad6f', '0x40afaf', '0x40b5ab', '0x40bd90', '0x40be06', '0x40c1e6', '0x40c7d6', '0x40cbb6', '0x40d19f', '0x40d20f', '0x40d31f', '0x40d376', '0x40d3f6', '0x40d476', '0x40d4f6', '0x40e03b', '0x40e0eb', '0x40e19b', '0x40e24b', '0x40e2fb', '0x40e7a6', '0x40eb6e', '0x40ebb8', '0x40ebee', '0x40ee76', '0x40f284', '0x40f4c6', '0x40fb66', '0x40ff1f', '0x4128d6', '0x41cbba', '0x41d2b6', '0x4200b6', '0x420916', '0x423904', '0x42aaac', '0x4301ae', '0x438586', '0x4567cb', '0x45ec57', '0x466316', '0x466694', '0x471786', '0x4796f4', '0x48d228', '0x48e6d6', '0x49b415', '0x4a6ca6', '0x4a8672', '0x4a8705', '0x4a8c6e', '0x4a8dce', '0x4c1dc6', '0x4c3c46', '0x4c5246', '0x4c6120', '0x4d0786', '0x4d0810', '0x4d3196', '0x4e6516', '0x4e6596', '0x4e6616', '0x4e6696', '0x4e6716', '0x4e6796', '0x4e6816', '0x4e6896', '0x4e6916', '0x4e6996', '0x4e6a16', '0x4e6a96', '0x4e6b16', '0x4e6b96', '0x4e6c16', '0x4e6c96', '0x4e6d16', '0x4e6d96', '0x4e6e16', '0x4e6e96', '0x4e6f16', '0x4e6f96', '0x4e7016', '0x4e7096', '0x4e7116', '0x4e7196', '0x4e7216', '0x4e7296', '0x4e7316', '0x4e7396', '0x4e7416', '0x4e7496', '0x4e7516', '0x4e7596', '0x4e7616', '0x4e7696', '0x4e7716', '0x4e7796', '0x4e7816', '0x4e7896', '0x4e7916', '0x4e7996', '0x4e7a16', '0x4e7a96', '0x4e7b16', '0x4e7b96', '0x4e7c16', '0x4e7c96', '0x4e7d1f', '0x4e7d76', '0x4e7dcf', '0x4e7e01', '0x4e7e3f', '0x4e7f66', '0x4e7fe6', '0x4e803f', '0x4e807d', '0x4e80ca', '0x4e80ff', '0x4f12e9', '0x4f1312', '0x4f5126', '0x506802', '0x5068ec', '0x523c6a', '0x5395b6', '0x539656', '0x5396f6', '0x53caa6', '0x543ea6', '0x544d52', '0x547c8a', '0x54e2c7', '0x54fdf6', '0x5503a6', '0x550b1f', '0x554676', '0x5546f6', '0x5569d6', '0x55e36a', '0x56506f', '0x56c32b', '0x58b74f', '0x58bc66', '0x5a9c2a', '0x5b3b00', '0x5bda0e', '0x5bf806', '0x5cd2c9', '0x5d4c86', '0x5d4d06', '0x5d5b0a', '0x5d5e5f', '0x5d5ebf', '0x5d5f1a', '0x5d5f7e', '0x5d5fd2', '0x5d606c', '0x5d60bf', '0x5d61a0', '0x5d61f3', '0x5d7a11', '0x5d7a68', '0x5d7ad3', '0x5d7b8f', '0x5d7d12', '0x5d7ea6', '0x5d7efa', '0x5daefe', '0x5dfa21', '0x5dfa57', '0x5dfa8d', '0x5f5bc7', '0x5f7026', '0x5f768a', '0x5fc814', '0x5fc8b8', '0x5fcc45', '0x5fcce6', '0x5fe50a', '0x5ff206', '0x60053f', '0x60073a', '0x60090a', '0x600ada', '0x610e59', '0x610ee5', '0x6291c6', '0x62d744', '0x633616', '0x6336b6', '0x633756', '0x6337f6', '0x633896', '0x633936', '0x64298f', '0x646da4', '0x646e53', '0x647635', '0x652898', '0x6528df', '0x65292f', '0x6590c6', '0x65b196', '0x65f9e6', '0x663840', '0x6642cd', '0x68329e', '0x68c366', '0x69001a', '0x69225e', '0x692bf5', '0x6a4c35', '0x6a4c6f', '0x6a4caf', '0x6a4cfe', '0x6a4d4f', '0x6a4d8f', '0x6a4df7', '0x6af156', '0x6b23e6', '0x6b6c46', '0x6ba174', '0x6bb296', '0x6bd841', '0x6c6ae4', '0x6c6b56', '0x6cf0dc', '0x6cfbbe', '0x6cfc0f', '0x6cfc4f', '0x6d0a54', '0x6d1a96', '0x6d1b46', '0x6d85cc', '0x6da2cc', '0x6dbf0d', '0x6dc252', '0x6dcfb6', '0x6e4d96', '0x6e5b16', '0x6e6a70', '0x6f2ac9', '0x6f2b0e', '0x6fe08d', '0x71a406', '0x71de7e', '0x71e656', '0x721676', '0x725306', '0x725386', '0x725406', '0x725486', '0x725506', '0x725586', '0x725606', '0x725686', '0x725706', '0x725786', '0x725806', '0x725886', '0x7392c2', '0x74c3b6', '0x750336', '0x752246', '0x753a20', '0x753aa0', '0x7591b6', '0x7619c0', '0x7623f0', '0x7635c6', '0x7660a6', '0x775d86', '0x7786f4', '0x77b8ad', '0x77b8df', '0x77b916', '0x77b956', '0x77b996', '0x77b9d6', '0x77ba16', '0x77baca', '0x77bc9a', '0x77be6a', '0x77c03a', '0x77c20a', '0x77c366', '0x77c43a', '0x77c596', '0x77c5f6', '0x77c656', '0x77c6b6', '0x77c716', '0x77c776', '0x77c7d6', '0x77c836', '0x77c896', '0x77c8f6', '0x77c956', '0x77c9b6', '0x77ca0f', '0x77ca3f', '0x77caea', '0x77ccba', '0x77ce66', '0x77cec6', '0x77cf1f', '0x77cf7f', '0x77cfaf', '0x77cfdf', '0x77d00f', '0x77d03f', '0x77d06f', '0x77d09f', '0x77d0cf', '0x77d0ff', '0x77d139', '0x77d17e', '0x77d1af', '0x77d9ff', '0x77da2f', '0x797c5e', '0x7a7ece', '0x7af2cb', '0x7af2fb', '0x7af32b', '0x7af367', '0x7af3fb', '0x7af42b', '0x7af45b', '0x7af497', '0x7b009f', '0x7b00df', '0x7b0129', '0x7b0169', '0x7b01a9', '0x7b01e9']
    capstone 解码集合 == 字节级集合: True
- loop 0x7cbe56: 调用者 0 个 -> []
    capstone 解码集合 == 字节级集合: True
- 交集 callers(reg) ∩ callers(loop): 0 个 -> []
- 交集 callers(reg) ∩ callers(wrap): 0 个 -> []
- 交集 callers(wrap) ∩ callers(loop): 0 个 -> []

## 5. 循环所在函数入口候选（prologue / ret 边界）
- 循环前最近 ret: 0x7cbe1b
- 循环后最近 ret: 0x7cbeae
- 最近 ret 之后、循环之前的 prologue 候选:
    0x7cbe1c: push edi
    0x7cbe43: push ebx
- 入口候选: 0x7cbe1c
- 入口候选的直接 E8 调用者: 4 个 -> ['0x7cbde4', '0x7cbdf5', '0x7cbe04', '0x7cbe13']

## 6. detail=True 定点反汇编（仅小窗口）
### 6.1 循环区 0x7cbe40-0x7cbe98
    007cbe56: a1c08bb700         mov eax, dword ptr [0xb78bc0]
    007cbe5b: 85c0               test eax, eax
    007cbe5d: 7422               je 0x7cbe81
    007cbe5f: 8b0dbc8bb700       mov ecx, dword ptr [0xb78bbc]
    007cbe65: 56                 push esi
    007cbe66: 8d71fc             lea esi, [ecx - 4]
    007cbe69: 3bf0               cmp esi, eax
    007cbe6b: 7213               jb 0x7cbe80
    007cbe6d: 8b06               mov eax, dword ptr [esi]
    007cbe6f: 85c0               test eax, eax
    007cbe71: 7402               je 0x7cbe75
    007cbe73: ffd0               call eax
    007cbe75: 83ee04             sub esi, 4
    007cbe78: 3b35c08bb700       cmp esi, dword ptr [0xb78bc0]
    007cbe7e: 73ed               jae 0x7cbe6d
    007cbe80: 5e                 pop esi
    007cbe81: 68d05d8100         push 0x815dd0
    007cbe86: 68c05d8100         push 0x815dc0
    007cbe8b: e843000000         call 0x7cbed3
    007cbe90: 59                 pop ecx
    007cbe91: 59                 pop ecx
    007cbe92: 68dc5d8100         push 0x815ddc
    007cbe97: 68d45d8100         push 0x815dd4

### 6.2 正控
- 0x7cbe56: 007cbe56: a1c08bb700         mov eax, dword ptr [0xb78bc0]  期望 mov eax,[0xb78bc0]
- 0x7cbe73: 007cbe73: ffd0               call eax  期望 call eax
- 0x7cbe7e: 007cbe7e: 73ed               jae 0x7cbe6d  期望 jae 回跳
    jae 目标 0x7cbe6d，回跳(jt<当前): True
- 循环三正控全部命中: True

### 6.3 0x7c970c 函数体与末 ret
- 0x7c970c 之后最近的 ret（线性扫描窗口内）: 0x7c9789
    007c970c: 56                 push esi
    007c970d: e8af270000         call 0x7cbec1
    007c9712: ff35c08bb700       push dword ptr [0xb78bc0]
    007c9718: e860790000         call 0x7d107d
    007c971d: 8b15c08bb700       mov edx, dword ptr [0xb78bc0]
    007c9723: 59                 pop ecx
    007c9724: 8b0dbc8bb700       mov ecx, dword ptr [0xb78bbc]
    007c972a: 8bf1               mov esi, ecx
    007c972c: 2bf2               sub esi, edx
    007c972e: 83c604             add esi, 4
    007c9731: 3bc6               cmp eax, esi
    007c9733: 733d               jae 0x7c9772
    007c9735: 52                 push edx
    007c9736: e842790000         call 0x7d107d
    007c973b: 83c010             add eax, 0x10
    007c973e: 50                 push eax
    007c973f: ff35c08bb700       push dword ptr [0xb78bc0]
    007c9745: e8fb770000         call 0x7d0f45
    007c974a: 83c40c             add esp, 0xc
    007c974d: 85c0               test eax, eax
    007c974f: 7504               jne 0x7c9755
    007c9751: 33f6               xor esi, esi
    007c9753: eb2c               jmp 0x7c9781
    007c9755: 8b0dbc8bb700       mov ecx, dword ptr [0xb78bbc]
    007c975b: 2b0dc08bb700       sub ecx, dword ptr [0xb78bc0]
    007c9761: a3c08bb700         mov dword ptr [0xb78bc0], eax
    007c9766: c1f902             sar ecx, 2
    007c9769: 8d0c88             lea ecx, [eax + ecx*4]
    007c976c: 890dbc8bb700       mov dword ptr [0xb78bbc], ecx
    007c9772: 8b442408           mov eax, dword ptr [esp + 8]
    007c9776: 8901               mov dword ptr [ecx], eax
    007c9778: 8305bc8bb70004     add dword ptr [0xb78bbc], 4
    007c977f: 8bf0               mov esi, eax
    007c9781: e844270000         call 0x7cbeca
    007c9786: 8bc6               mov eax, esi
    007c9788: 5e                 pop esi
    007c9789: c3                 ret 
- 0x7c970c 窗口内全部 call: [('0x7c970d', '0x7cbec1'), ('0x7c9718', '0x7d107d'), ('0x7c9736', '0x7d107d'), ('0x7c9745', '0x7d0f45'), ('0x7c9781', '0x7cbeca')]
- 正控 call 0x7d107d: 命中 2 处 -> ['0x7c9718', '0x7c9736']
- 正控 call 0x7d0f45: 命中 1 处 -> ['0x7c9745']
- 0x7c970c 内直接 call/jmp 转入循环入口或候选入口: []
- 0x7c970c 末 ret 与候选入口地址相邻(仅差 1 字节 fallthrough): False
- 0x7c970c 末 ret 与循环入口相邻: False

### 6.4 各直接调用者前后 8 条指令上下文
- [reg] caller 0x7c978e: rel32 目标=0x7c970c
    >> 007c978e: call 0x7c970c
       007c9793: neg eax
       007c9795: sbb eax, eax
       007c9797: pop ecx
       007c9798: neg eax
       007c979a: dec eax
       007c979b: ret 
       007c979c: push 0x80
       007c97a1: call 0x7c9430
- [wrap] caller 0x40ad6f: rel32 目标=0x7c978a
    >> 0040ad6f: call 0x7c978a
       0040ad74: pop ecx
       0040ad75: ret 
       0040ad76: nop 
       0040ad77: nop 
       0040ad78: nop 
       0040ad79: nop 
       0040ad7a: nop 
       0040ad7b: nop 
- [wrap] caller 0x40afaf: rel32 目标=0x7c978a
    >> 0040afaf: call 0x7c978a
       0040afb4: pop ecx
       0040afb5: ret 
       0040afb6: nop 
       0040afb7: nop 
       0040afb8: nop 
       0040afb9: nop 
       0040afba: nop 
       0040afbb: nop 
- [wrap] caller 0x40b5ab: rel32 目标=0x7c978a
    >> 0040b5ab: call 0x7c978a
       0040b5b0: add esp, 4
       0040b5b3: pop ebx
       0040b5b4: ret 
       0040b5b5: nop 
       0040b5b6: nop 
       0040b5b7: nop 
       0040b5b8: nop 
       0040b5b9: nop 
- [wrap] caller 0x40bd90: rel32 目标=0x7c978a
    >> 0040bd90: call 0x7c978a
       0040bd95: pop ecx
       0040bd96: ret 
       0040bd97: nop 
       0040bd98: nop 
       0040bd99: nop 
       0040bd9a: nop 
       0040bd9b: nop 
       0040bd9c: nop 
- [wrap] caller 0x40be06: rel32 目标=0x7c978a
    >> 0040be06: call 0x7c978a
       0040be0b: pop ecx
       0040be0c: ret 
       0040be0d: nop 
       0040be0e: nop 
       0040be0f: nop 
       0040be10: mov eax, dword ptr [0x87f65c]
       0040be15: push ebx
       0040be16: xor ebx, ebx
- [wrap] caller 0x40c1e6: rel32 目标=0x7c978a
    >> 0040c1e6: call 0x7c978a
       0040c1eb: pop ecx
       0040c1ec: ret 
       0040c1ed: nop 
       0040c1ee: nop 
       0040c1ef: nop 
       0040c1f0: mov eax, dword ptr [0x87f69c]
       0040c1f5: push ebx
       0040c1f6: xor ebx, ebx
- [wrap] caller 0x40c7d6: rel32 目标=0x7c978a
    >> 0040c7d6: call 0x7c978a
       0040c7db: pop ecx
       0040c7dc: ret 
       0040c7dd: nop 
       0040c7de: nop 
       0040c7df: nop 
       0040c7e0: mov eax, dword ptr [0x87f754]
       0040c7e5: push ebx
       0040c7e6: xor ebx, ebx
- [wrap] caller 0x40cbb6: rel32 目标=0x7c978a
    >> 0040cbb6: call 0x7c978a
       0040cbbb: pop ecx
       0040cbbc: ret 
       0040cbbd: nop 
       0040cbbe: nop 
       0040cbbf: nop 
       0040cbc0: mov eax, dword ptr [0x87f77c]
       0040cbc5: push ebx
       0040cbc6: xor ebx, ebx
- [wrap] caller 0x40d19f: rel32 目标=0x7c978a
    >> 0040d19f: call 0x7c978a
       0040d1a4: pop ecx
       0040d1a5: ret 
       0040d1a6: nop 
       0040d1a7: nop 
       0040d1a8: nop 
       0040d1a9: nop 
       0040d1aa: nop 
       0040d1ab: nop 
- [wrap] caller 0x40d20f: rel32 目标=0x7c978a
    >> 0040d20f: call 0x7c978a
       0040d214: pop ecx
       0040d215: ret 
       0040d216: nop 
       0040d217: nop 
       0040d218: nop 
       0040d219: nop 
       0040d21a: nop 
       0040d21b: nop 
- [wrap] caller 0x40d31f: rel32 目标=0x7c978a
    >> 0040d31f: call 0x7c978a
       0040d324: pop ecx
       0040d325: ret 
       0040d326: nop 
       0040d327: nop 
       0040d328: nop 
       0040d329: nop 
       0040d32a: nop 
       0040d32b: nop 
- [wrap] caller 0x40d376: rel32 目标=0x7c978a
    >> 0040d376: call 0x7c978a
       0040d37b: pop ecx
       0040d37c: ret 
       0040d37d: nop 
       0040d37e: nop 
       0040d37f: nop 
       0040d380: mov eax, dword ptr [0x884d94]
       0040d385: push ebx
       0040d386: xor ebx, ebx
- [wrap] caller 0x40d3f6: rel32 目标=0x7c978a
    >> 0040d3f6: call 0x7c978a
       0040d3fb: pop ecx
       0040d3fc: ret 
       0040d3fd: nop 
       0040d3fe: nop 
       0040d3ff: nop 
       0040d400: mov eax, dword ptr [0x884dc4]
       0040d405: push ebx
       0040d406: xor ebx, ebx
- [wrap] caller 0x40d476: rel32 目标=0x7c978a
    >> 0040d476: call 0x7c978a
       0040d47b: pop ecx
       0040d47c: ret 
       0040d47d: nop 
       0040d47e: nop 
       0040d47f: nop 
       0040d480: mov eax, dword ptr [0x884dac]
       0040d485: push ebx
       0040d486: xor ebx, ebx
- [wrap] caller 0x40d4f6: rel32 目标=0x7c978a
    >> 0040d4f6: call 0x7c978a
       0040d4fb: pop ecx
       0040d4fc: ret 
       0040d4fd: nop 
       0040d4fe: nop 
       0040d4ff: nop 
       0040d500: mov eax, dword ptr [0x884de4]
       0040d505: push ebx
       0040d506: xor ebx, ebx
- [wrap] caller 0x40e03b: rel32 目标=0x7c978a
    >> 0040e03b: call 0x7c978a
       0040e040: add esp, 4
       0040e043: pop ebx
       0040e044: ret 
       0040e045: nop 
       0040e046: nop 
       0040e047: nop 
       0040e048: nop 
       0040e049: nop 
- [wrap] caller 0x40e0eb: rel32 目标=0x7c978a
    >> 0040e0eb: call 0x7c978a
       0040e0f0: add esp, 4
       0040e0f3: pop ebx
       0040e0f4: ret 
       0040e0f5: nop 
       0040e0f6: nop 
       0040e0f7: nop 
       0040e0f8: nop 
       0040e0f9: nop 
- [wrap] caller 0x40e19b: rel32 目标=0x7c978a
    >> 0040e19b: call 0x7c978a
       0040e1a0: add esp, 4
       0040e1a3: pop ebx
       0040e1a4: ret 
       0040e1a5: nop 
       0040e1a6: nop 
       0040e1a7: nop 
       0040e1a8: nop 
       0040e1a9: nop 
- [wrap] caller 0x40e24b: rel32 目标=0x7c978a
    >> 0040e24b: call 0x7c978a
       0040e250: add esp, 4
       0040e253: pop ebx
       0040e254: ret 
       0040e255: nop 
       0040e256: nop 
       0040e257: nop 
       0040e258: nop 
       0040e259: nop 
- [wrap] caller 0x40e2fb: rel32 目标=0x7c978a
    >> 0040e2fb: call 0x7c978a
       0040e300: add esp, 4
       0040e303: pop ebx
       0040e304: ret 
       0040e305: nop 
       0040e306: nop 
       0040e307: nop 
       0040e308: nop 
       0040e309: nop 
- [wrap] caller 0x40e7a6: rel32 目标=0x7c978a
    >> 0040e7a6: call 0x7c978a
       0040e7ab: pop ecx
       0040e7ac: ret 
       0040e7ad: nop 
       0040e7ae: nop 
       0040e7af: nop 
       0040e7b0: mov eax, dword ptr [0x8872b4]
       0040e7b5: push ebx
       0040e7b6: xor ebx, ebx
- [wrap] caller 0x40eb6e: rel32 目标=0x7c978a
    >> 0040eb6e: call 0x7c978a
       0040eb73: pop ecx
       0040eb74: ret 
       0040eb75: nop 
       0040eb76: nop 
       0040eb77: nop 
       0040eb78: nop 
       0040eb79: nop 
       0040eb7a: nop 
- [wrap] caller 0x40ebb8: rel32 目标=0x7c978a
    >> 0040ebb8: call 0x7c978a
       0040ebbd: pop ecx
       0040ebbe: ret 
       0040ebbf: nop 
       0040ebc0: mov ecx, 0x88732c
       0040ebc5: jmp 0x5d5880
       0040ebca: nop 
       0040ebcb: nop 
       0040ebcc: nop 
- [wrap] caller 0x40ebee: rel32 目标=0x7c978a
    >> 0040ebee: call 0x7c978a
       0040ebf3: pop ecx
       0040ebf4: ret 
       0040ebf5: nop 
       0040ebf6: nop 
       0040ebf7: nop 
       0040ebf8: nop 
       0040ebf9: nop 
       0040ebfa: nop 
- [wrap] caller 0x40ee76: rel32 目标=0x7c978a
    >> 0040ee76: call 0x7c978a
       0040ee7b: pop ecx
       0040ee7c: ret 
       0040ee7d: nop 
       0040ee7e: nop 
       0040ee7f: nop 
       0040ee80: mov eax, dword ptr [0x88738c]
       0040ee85: push ebx
       0040ee86: xor ebx, ebx
- [wrap] caller 0x40f284: rel32 目标=0x7c978a
    >> 0040f284: call 0x7c978a
       0040f289: pop ecx
       0040f28a: ret 
       0040f28b: nop 
       0040f28c: nop 
       0040f28d: nop 
       0040f28e: nop 
       0040f28f: nop 
       0040f290: mov ecx, 0x887460
- [wrap] caller 0x40f4c6: rel32 目标=0x7c978a
    >> 0040f4c6: call 0x7c978a
       0040f4cb: pop ecx
       0040f4cc: ret 
       0040f4cd: nop 
       0040f4ce: nop 
       0040f4cf: nop 
       0040f4d0: mov eax, dword ptr [0x8874c4]
       0040f4d5: push ebx
       0040f4d6: xor ebx, ebx
- [wrap] caller 0x40fb66: rel32 目标=0x7c978a
    >> 0040fb66: call 0x7c978a
       0040fb6b: pop ecx
       0040fb6c: ret 
       0040fb6d: nop 
       0040fb6e: nop 
       0040fb6f: nop 
       0040fb70: mov eax, dword ptr [0x88756c]
       0040fb75: push ebx
       0040fb76: xor ebx, ebx
- [wrap] caller 0x40ff1f: rel32 目标=0x7c978a
    >> 0040ff1f: call 0x7c978a
       0040ff24: pop ecx
       0040ff25: ret 
       0040ff26: nop 
       0040ff27: nop 
       0040ff28: nop 
       0040ff29: nop 
       0040ff2a: nop 
       0040ff2b: nop 
- [wrap] caller 0x4128d6: rel32 目标=0x7c978a
    >> 004128d6: call 0x7c978a
       004128db: add esp, 4
       004128de: pop edi
       004128df: pop esi
       004128e0: pop ebx
       004128e1: ret 
       004128e2: nop 
       004128e3: nop 
       004128e4: nop 
- [wrap] caller 0x41cbba: rel32 目标=0x7c978a
    >> 0041cbba: call 0x7c978a
       0041cbbf: add esp, 4
       0041cbc2: mov eax, 0x889f20
       0041cbc7: pop ecx
       0041cbc8: ret 4
       0041cbcb: nop 
       0041cbcc: nop 
       0041cbcd: nop 
       0041cbce: nop 
- [wrap] caller 0x41d2b6: rel32 目标=0x7c978a
    >> 0041d2b6: call 0x7c978a
       0041d2bb: pop ecx
       0041d2bc: ret 
       0041d2bd: nop 
       0041d2be: nop 
       0041d2bf: nop 
       0041d2c0: mov eax, dword ptr [0x889fbc]
       0041d2c5: push ebx
       0041d2c6: xor ebx, ebx
- [wrap] caller 0x4200b6: rel32 目标=0x7c978a
    >> 004200b6: call 0x7c978a
       004200bb: pop ecx
       004200bc: ret 
       004200bd: nop 
       004200be: nop 
       004200bf: nop 
       004200c0: mov cl, byte ptr [0x88a098]
       004200c6: mov al, 1
       004200c8: test al, cl
- [wrap] caller 0x420916: rel32 目标=0x7c978a
    >> 00420916: call 0x7c978a
       0042091b: pop ecx
       0042091c: ret 
       0042091d: nop 
       0042091e: nop 
       0042091f: nop 
       00420920: mov eax, dword ptr [0x88a0f4]
       00420925: push ebx
       00420926: xor ebx, ebx
- [wrap] caller 0x423904: rel32 目标=0x7c978a
    >> 00423904: call 0x7c978a
       00423909: add esp, 4
       0042390c: mov eax, 0x89a160
       00423911: pop ecx
       00423912: ret 4
       00423915: nop 
       00423916: nop 
       00423917: nop 
       00423918: nop 
- [wrap] caller 0x42aaac: rel32 目标=0x7c978a
    >> 0042aaac: call 0x7c978a
       0042aab1: add esp, 4
       0042aab4: push ebx
       0042aab5: push ebp
       0042aab6: push esi
       0042aab7: mov esi, dword ptr [esp + 0x1c]
       0042aabb: push edi
       0042aabc: fld dword ptr [esi + 8]
       0042aabf: call 0x7c5f00
- [wrap] caller 0x4301ae: rel32 目标=0x7c978a
    >> 004301ae: call 0x7c978a
       004301b3: add esp, 4
       004301b6: pop edi
       004301b7: ret 
       004301b8: nop 
       004301b9: nop 
       004301ba: nop 
       004301bb: nop 
       004301bc: nop 
- [wrap] caller 0x438586: rel32 目标=0x7c978a
    >> 00438586: call 0x7c978a
       0043858b: pop ecx
       0043858c: ret 
       0043858d: nop 
       0043858e: nop 
       0043858f: nop 
       00438590: mov eax, dword ptr [0x89c66c]
       00438595: push ebx
       00438596: xor ebx, ebx
- [wrap] caller 0x4567cb: rel32 目标=0x7c978a
    >> 004567cb: call 0x7c978a
       004567d0: add esp, 4
       004567d3: mov ecx, dword ptr [esi + 0x21c]
       004567d9: add ecx, 0x56f9
       004567df: mov dx, word ptr [ecx]
       004567e2: mov word ptr [esp + 0x20], dx
       004567e7: mov al, byte ptr [ecx + 2]
       004567ea: mov byte ptr [esp + 0x22], al
       004567ee: call dword ptr [0x7e1530]
- [wrap] caller 0x45ec57: rel32 目标=0x7c978a
    >> 0045ec57: call 0x7c978a
       0045ec5c: add esp, 4
       0045ec5f: mov eax, dword ptr [esi + 0xdfc]
       0045ec65: pop esi
       0045ec66: test eax, eax
       0045ec68: jne 0x45ec6f
       0045ec6a: mov eax, 0x89c8e8
       0045ec6f: pop ecx
       0045ec70: ret 4
- [wrap] caller 0x466316: rel32 目标=0x7c978a
    >> 00466316: call 0x7c978a
       0046631b: pop ecx
       0046631c: ret 
       0046631d: nop 
       0046631e: nop 
       0046631f: nop 
       00466320: mov cl, byte ptr [0x89ddd0]
       00466326: mov al, 1
       00466328: test al, cl
- [wrap] caller 0x466694: rel32 目标=0x7c978a
    >> 00466694: call 0x7c978a
       00466699: add esp, 4
       0046669c: mov eax, 0x89ddf4
       004666a1: pop ecx
       004666a2: ret 4
       004666a5: nop 
       004666a6: nop 
       004666a7: nop 
       004666a8: nop 
- [wrap] caller 0x471786: rel32 目标=0x7c978a
    >> 00471786: call 0x7c978a
       0047178b: pop ecx
       0047178c: ret 
       0047178d: nop 
       0047178e: nop 
       0047178f: nop 
       00471790: mov eax, dword ptr [0x89e0f4]
       00471795: push ebx
       00471796: xor ebx, ebx
- [wrap] caller 0x4796f4: rel32 目标=0x7c978a
    >> 004796f4: call 0x7c978a
       004796f9: add esp, 4
       004796fc: pop edi
       004796fd: ret 
       004796fe: nop 
       004796ff: nop 
       00479700: ret 
       00479701: nop 
       00479702: nop 
- [wrap] caller 0x48d228: rel32 目标=0x7c978a
    >> 0048d228: call 0x7c978a
       0048d22d: add esp, 4
       0048d230: call 0x5d4d50
       0048d235: mov ecx, 0xa8e9c0
       0048d23a: call 0x541820
       0048d23f: mov eax, dword ptr [0xa8b238]
       0048d244: mov ebp, 4
       0048d249: cmp eax, ebp
       0048d24b: jne 0x48d527
- [wrap] caller 0x48e6d6: rel32 目标=0x7c978a
    >> 0048e6d6: call 0x7c978a
       0048e6db: pop ecx
       0048e6dc: ret 
       0048e6dd: nop 
       0048e6de: nop 
       0048e6df: nop 
       0048e6e0: mov cl, byte ptr [0x89ed10]
       0048e6e6: mov al, 1
       0048e6e8: test al, cl
- [wrap] caller 0x49b415: rel32 目标=0x7c978a
    >> 0049b415: call 0x7c978a
       0049b41a: add esp, 4
       0049b41d: pop ebx
       0049b41e: ret 
       0049b41f: nop 
       0049b420: mov ecx, 0x89f518
       0049b425: jmp 0x49e510
       0049b42a: nop 
       0049b42b: nop 
- [wrap] caller 0x4a6ca6: rel32 目标=0x7c978a
    >> 004a6ca6: call 0x7c978a
       004a6cab: pop ecx
       004a6cac: ret 
       004a6cad: nop 
       004a6cae: nop 
       004a6caf: nop 
       004a6cb0: mov eax, dword ptr [0x8a020c]
       004a6cb5: push ebx
       004a6cb6: xor ebx, ebx
- [wrap] caller 0x4a8672: rel32 目标=0x7c978a
    >> 004a8672: call 0x7c978a
       004a8677: pop ecx
       004a8678: ret 
       004a8679: nop 
       004a867a: nop 
       004a867b: nop 
       004a867c: nop 
       004a867d: nop 
       004a867e: nop 
- [wrap] caller 0x4a8705: rel32 目标=0x7c978a
    >> 004a8705: call 0x7c978a
       004a870a: pop ecx
       004a870b: ret 
       004a870c: nop 
       004a870d: nop 
       004a870e: nop 
       004a870f: nop 
       004a8710: mov cl, byte ptr [0x8a03e0]
       004a8716: mov al, 1
- [wrap] caller 0x4a8c6e: rel32 目标=0x7c978a
    >> 004a8c6e: call 0x7c978a
       004a8c73: add esp, 4
       004a8c76: push edi
       004a8c77: mov ecx, 0x78
       004a8c7c: mov edi, 0x8a041c
       004a8c81: lea edx, [esp + 0x18]
       004a8c85: rep movsd dword ptr es:[edi], dword ptr [esi]
       004a8c87: push 0x8a041c
       004a8c8c: push edx
- [wrap] caller 0x4a8dce: rel32 目标=0x7c978a
    >> 004a8dce: call 0x7c978a
       004a8dd3: add esp, 4
       004a8dd6: push edi
       004a8dd7: mov ecx, 0x32
       004a8ddc: mov edi, 0x8a0298
       004a8de1: lea edx, [esp + 0x18]
       004a8de5: rep movsd dword ptr es:[edi], dword ptr [esi]
       004a8de7: push 0x8a0298
       004a8dec: push edx
- [wrap] caller 0x4c1dc6: rel32 目标=0x7c978a
    >> 004c1dc6: call 0x7c978a
       004c1dcb: pop ecx
       004c1dcc: ret 
       004c1dcd: nop 
       004c1dce: nop 
       004c1dcf: nop 
       004c1dd0: mov eax, dword ptr [0x8a0e8c]
       004c1dd5: push ebx
       004c1dd6: xor ebx, ebx
- [wrap] caller 0x4c3c46: rel32 目标=0x7c978a
    >> 004c3c46: call 0x7c978a
       004c3c4b: pop ecx
       004c3c4c: ret 
       004c3c4d: nop 
       004c3c4e: nop 
       004c3c4f: nop 
       004c3c50: mov eax, dword ptr [0x8a3774]
       004c3c55: push ebx
       004c3c56: xor ebx, ebx
- [wrap] caller 0x4c5246: rel32 目标=0x7c978a
    >> 004c5246: call 0x7c978a
       004c524b: pop ecx
       004c524c: ret 
       004c524d: nop 
       004c524e: nop 
       004c524f: nop 
       004c5250: mov cl, byte ptr [0x8a3818]
       004c5256: mov al, 1
       004c5258: test al, cl
- [wrap] caller 0x4c6120: rel32 目标=0x7c978a
    >> 004c6120: call 0x7c978a
       004c6125: add esp, 4
       004c6128: pop edi
       004c6129: ret 
       004c612a: nop 
       004c612b: nop 
       004c612c: nop 
       004c612d: nop 
       004c612e: nop 
- [wrap] caller 0x4d0786: rel32 目标=0x7c978a
    >> 004d0786: call 0x7c978a
       004d078b: pop ecx
       004d078c: ret 
       004d078d: nop 
       004d078e: nop 
       004d078f: nop 
       004d0790: mov cl, byte ptr [0x8b3cd5]
       004d0796: mov al, 1
       004d0798: test al, cl
- [wrap] caller 0x4d0810: rel32 目标=0x7c978a
    >> 004d0810: call 0x7c978a
       004d0815: pop ecx
       004d0816: ret 
       004d0817: nop 
       004d0818: nop 
       004d0819: nop 
       004d081a: nop 
       004d081b: nop 
       004d081c: nop 
- [wrap] caller 0x4d3196: rel32 目标=0x7c978a
    >> 004d3196: call 0x7c978a
       004d319b: pop ecx
       004d319c: ret 
       004d319d: nop 
       004d319e: nop 
       004d319f: nop 
       004d31a0: mov eax, dword ptr [0x8b3dc4]
       004d31a5: push ebx
       004d31a6: xor ebx, ebx
- [wrap] caller 0x4e6516: rel32 目标=0x7c978a
    >> 004e6516: call 0x7c978a
       004e651b: pop ecx
       004e651c: ret 
       004e651d: nop 
       004e651e: nop 
       004e651f: nop 
       004e6520: mov eax, dword ptr [0xa8b204]
       004e6525: push ebx
       004e6526: xor ebx, ebx
- [wrap] caller 0x4e6596: rel32 目标=0x7c978a
    >> 004e6596: call 0x7c978a
       004e659b: pop ecx
       004e659c: ret 
       004e659d: nop 
       004e659e: nop 
       004e659f: nop 
       004e65a0: mov eax, dword ptr [0x8b417c]
       004e65a5: push ebx
       004e65a6: xor ebx, ebx
- [wrap] caller 0x4e6616: rel32 目标=0x7c978a
    >> 004e6616: call 0x7c978a
       004e661b: pop ecx
       004e661c: ret 
       004e661d: nop 
       004e661e: nop 
       004e661f: nop 
       004e6620: mov eax, dword ptr [0xa8eaec]
       004e6625: push ebx
       004e6626: xor ebx, ebx
- [wrap] caller 0x4e6696: rel32 目标=0x7c978a
    >> 004e6696: call 0x7c978a
       004e669b: pop ecx
       004e669c: ret 
       004e669d: nop 
       004e669e: nop 
       004e669f: nop 
       004e66a0: mov eax, dword ptr [0x8b4194]
       004e66a5: push ebx
       004e66a6: xor ebx, ebx
- [wrap] caller 0x4e6716: rel32 目标=0x7c978a
    >> 004e6716: call 0x7c978a
       004e671b: pop ecx
       004e671c: ret 
       004e671d: nop 
       004e671e: nop 
       004e671f: nop 
       004e6720: mov eax, dword ptr [0xa8020c]
       004e6725: push ebx
       004e6726: xor ebx, ebx
- [wrap] caller 0x4e6796: rel32 目标=0x7c978a
    >> 004e6796: call 0x7c978a
       004e679b: pop ecx
       004e679c: ret 
       004e679d: nop 
       004e679e: nop 
       004e679f: nop 
       004e67a0: mov eax, dword ptr [0x8b413c]
       004e67a5: push ebx
       004e67a6: xor ebx, ebx
- [wrap] caller 0x4e6816: rel32 目标=0x7c978a
    >> 004e6816: call 0x7c978a
       004e681b: pop ecx
       004e681c: ret 
       004e681d: nop 
       004e681e: nop 
       004e681f: nop 
       004e6820: mov eax, dword ptr [0xa8ec3c]
       004e6825: push ebx
       004e6826: xor ebx, ebx
- [wrap] caller 0x4e6896: rel32 目标=0x7c978a
    >> 004e6896: call 0x7c978a
       004e689b: pop ecx
       004e689c: ret 
       004e689d: nop 
       004e689e: nop 
       004e689f: nop 
       004e68a0: mov eax, dword ptr [0xa8ed44]
       004e68a5: push ebx
       004e68a6: xor ebx, ebx
- [wrap] caller 0x4e6916: rel32 目标=0x7c978a
    >> 004e6916: call 0x7c978a
       004e691b: pop ecx
       004e691c: ret 
       004e691d: nop 
       004e691e: nop 
       004e691f: nop 
       004e6920: mov eax, dword ptr [0xa8ec54]
       004e6925: push ebx
       004e6926: xor ebx, ebx
- [wrap] caller 0x4e6996: rel32 目标=0x7c978a
    >> 004e6996: call 0x7c978a
       004e699b: pop ecx
       004e699c: ret 
       004e699d: nop 
       004e699e: nop 
       004e699f: nop 
       004e69a0: mov eax, dword ptr [0xa83dcc]
       004e69a5: push ebx
       004e69a6: xor ebx, ebx
- [wrap] caller 0x4e6a16: rel32 目标=0x7c978a
    >> 004e6a16: call 0x7c978a
       004e6a1b: pop ecx
       004e6a1c: ret 
       004e6a1d: nop 
       004e6a1e: nop 
       004e6a1f: nop 
       004e6a20: mov eax, dword ptr [0xa8b1e4]
       004e6a25: push ebx
       004e6a26: xor ebx, ebx
- [wrap] caller 0x4e6a96: rel32 目标=0x7c978a
    >> 004e6a96: call 0x7c978a
       004e6a9b: pop ecx
       004e6a9c: ret 
       004e6a9d: nop 
       004e6a9e: nop 
       004e6a9f: nop 
       004e6aa0: mov eax, dword ptr [0xa8e98c]
       004e6aa5: push ebx
       004e6aa6: xor ebx, ebx
- [wrap] caller 0x4e6b16: rel32 目标=0x7c978a
    >> 004e6b16: call 0x7c978a
       004e6b1b: pop ecx
       004e6b1c: ret 
       004e6b1d: nop 
       004e6b1e: nop 
       004e6b1f: nop 
       004e6b20: mov eax, dword ptr [0xa83dec]
       004e6b25: push ebx
       004e6b26: xor ebx, ebx
- [wrap] caller 0x4e6b96: rel32 目标=0x7c978a
    >> 004e6b96: call 0x7c978a
       004e6b9b: pop ecx
       004e6b9c: ret 
       004e6b9d: nop 
       004e6b9e: nop 
       004e6b9f: nop 
       004e6ba0: mov eax, dword ptr [0xa8eb44]
       004e6ba5: push ebx
       004e6ba6: xor ebx, ebx
- [wrap] caller 0x4e6c16: rel32 目标=0x7c978a
    >> 004e6c16: call 0x7c978a
       004e6c1b: pop ecx
       004e6c1c: ret 
       004e6c1d: nop 
       004e6c1e: nop 
       004e6c1f: nop 
       004e6c20: mov eax, dword ptr [0xa8e394]
       004e6c25: push ebx
       004e6c26: xor ebx, ebx
- [wrap] caller 0x4e6c96: rel32 目标=0x7c978a
    >> 004e6c96: call 0x7c978a
       004e6c9b: pop ecx
       004e6c9c: ret 
       004e6c9d: nop 
       004e6c9e: nop 
       004e6c9f: nop 
       004e6ca0: mov eax, dword ptr [0x8b410c]
       004e6ca5: push ebx
       004e6ca6: xor ebx, ebx
- [wrap] caller 0x4e6d16: rel32 目标=0x7c978a
    >> 004e6d16: call 0x7c978a
       004e6d1b: pop ecx
       004e6d1c: ret 
       004e6d1d: nop 
       004e6d1e: nop 
       004e6d1f: nop 
       004e6d20: mov eax, dword ptr [0xa8022c]
       004e6d25: push ebx
       004e6d26: xor ebx, ebx
- [wrap] caller 0x4e6d96: rel32 目标=0x7c978a
    >> 004e6d96: call 0x7c978a
       004e6d9b: pop ecx
       004e6d9c: ret 
       004e6d9d: nop 
       004e6d9e: nop 
       004e6d9f: nop 
       004e6da0: mov eax, dword ptr [0xa8e9ac]
       004e6da5: push ebx
       004e6da6: xor ebx, ebx
- [wrap] caller 0x4e6e16: rel32 目标=0x7c978a
    >> 004e6e16: call 0x7c978a
       004e6e1b: pop ecx
       004e6e1c: ret 
       004e6e1d: nop 
       004e6e1e: nop 
       004e6e1f: nop 
       004e6e20: mov eax, dword ptr [0x8b40ec]
       004e6e25: push ebx
       004e6e26: xor ebx, ebx
- [wrap] caller 0x4e6e96: rel32 目标=0x7c978a
    >> 004e6e96: call 0x7c978a
       004e6e9b: pop ecx
       004e6e9c: ret 
       004e6e9d: nop 
       004e6e9e: nop 
       004e6e9f: nop 
       004e6ea0: mov eax, dword ptr [0xa83e34]
       004e6ea5: push ebx
       004e6ea6: xor ebx, ebx
- [wrap] caller 0x4e6f16: rel32 目标=0x7c978a
    >> 004e6f16: call 0x7c978a
       004e6f1b: pop ecx
       004e6f1c: ret 
       004e6f1d: nop 
       004e6f1e: nop 
       004e6f1f: nop 
       004e6f20: mov eax, dword ptr [0xa83cfc]
       004e6f25: push ebx
       004e6f26: xor ebx, ebx
- [wrap] caller 0x4e6f96: rel32 目标=0x7c978a
    >> 004e6f96: call 0x7c978a
       004e6f9b: pop ecx
       004e6f9c: ret 
       004e6f9d: nop 
       004e6f9e: nop 
       004e6f9f: nop 
       004e6fa0: mov eax, dword ptr [0x8b4124]
       004e6fa5: push ebx
       004e6fa6: xor ebx, ebx
- [wrap] caller 0x4e7016: rel32 目标=0x7c978a
    >> 004e7016: call 0x7c978a
       004e701b: pop ecx
       004e701c: ret 
       004e701d: nop 
       004e701e: nop 
       004e701f: nop 
       004e7020: mov eax, dword ptr [0xa83c9c]
       004e7025: push ebx
       004e7026: xor ebx, ebx
- [wrap] caller 0x4e7096: rel32 目标=0x7c978a
    >> 004e7096: call 0x7c978a
       004e709b: pop ecx
       004e709c: ret 
       004e709d: nop 
       004e709e: nop 
       004e709f: nop 
       004e70a0: mov eax, dword ptr [0xa8e8d4]
       004e70a5: push ebx
       004e70a6: xor ebx, ebx
- [wrap] caller 0x4e7116: rel32 目标=0x7c978a
    >> 004e7116: call 0x7c978a
       004e711b: pop ecx
       004e711c: ret 
       004e711d: nop 
       004e711e: nop 
       004e711f: nop 
       004e7120: mov eax, dword ptr [0xa8eca4]
       004e7125: push ebx
       004e7126: xor ebx, ebx
- [wrap] caller 0x4e7196: rel32 目标=0x7c978a
    >> 004e7196: call 0x7c978a
       004e719b: pop ecx
       004e719c: ret 
       004e719d: nop 
       004e719e: nop 
       004e719f: nop 
       004e71a0: mov eax, dword ptr [0x8b41cc]
       004e71a5: push ebx
       004e71a6: xor ebx, ebx
- [wrap] caller 0x4e7216: rel32 目标=0x7c978a
    >> 004e7216: call 0x7c978a
       004e721b: pop ecx
       004e721c: ret 
       004e721d: nop 
       004e721e: nop 
       004e721f: nop 
       004e7220: mov eax, dword ptr [0xa83d84]
       004e7225: push ebx
       004e7226: xor ebx, ebx
- [wrap] caller 0x4e7296: rel32 目标=0x7c978a
    >> 004e7296: call 0x7c978a
       004e729b: pop ecx
       004e729c: ret 
       004e729d: nop 
       004e729e: nop 
       004e729f: nop 
       004e72a0: mov eax, dword ptr [0xa8ec1c]
       004e72a5: push ebx
       004e72a6: xor ebx, ebx
- [wrap] caller 0x4e7316: rel32 目标=0x7c978a
    >> 004e7316: call 0x7c978a
       004e731b: pop ecx
       004e731c: ret 
       004e731d: nop 
       004e731e: nop 
       004e731f: nop 
       004e7320: mov eax, dword ptr [0xa8e31c]
       004e7325: push ebx
       004e7326: xor ebx, ebx
- [wrap] caller 0x4e7396: rel32 目标=0x7c978a
    >> 004e7396: call 0x7c978a
       004e739b: pop ecx
       004e739c: ret 
       004e739d: nop 
       004e739e: nop 
       004e739f: nop 
       004e73a0: mov eax, dword ptr [0xa83c6c]
       004e73a5: push ebx
       004e73a6: xor ebx, ebx
- [wrap] caller 0x4e7416: rel32 目标=0x7c978a
    >> 004e7416: call 0x7c978a
       004e741b: pop ecx
       004e741c: ret 
       004e741d: nop 
       004e741e: nop 
       004e741f: nop 
       004e7420: mov eax, dword ptr [0xa8b21c]
       004e7425: push ebx
       004e7426: xor ebx, ebx
- [wrap] caller 0x4e7496: rel32 目标=0x7c978a
    >> 004e7496: call 0x7c978a
       004e749b: pop ecx
       004e749c: ret 
       004e749d: nop 
       004e749e: nop 
       004e749f: nop 
       004e74a0: mov eax, dword ptr [0xa83ce4]
       004e74a5: push ebx
       004e74a6: xor ebx, ebx
- [wrap] caller 0x4e7516: rel32 目标=0x7c978a
    >> 004e7516: call 0x7c978a
       004e751b: pop ecx
       004e751c: ret 
       004e751d: nop 
       004e751e: nop 
       004e751f: nop 
       004e7520: mov eax, dword ptr [0x8b4154]
       004e7525: push ebx
       004e7526: xor ebx, ebx
- [wrap] caller 0x4e7596: rel32 目标=0x7c978a
    >> 004e7596: call 0x7c978a
       004e759b: pop ecx
       004e759c: ret 
       004e759d: nop 
       004e759e: nop 
       004e759f: nop 
       004e75a0: mov eax, dword ptr [0xa8e34c]
       004e75a5: push ebx
       004e75a6: xor ebx, ebx
- [wrap] caller 0x4e7616: rel32 目标=0x7c978a
    >> 004e7616: call 0x7c978a
       004e761b: pop ecx
       004e761c: ret 
       004e761d: nop 
       004e761e: nop 
       004e761f: nop 
       004e7620: mov eax, dword ptr [0xa83c84]
       004e7625: push ebx
       004e7626: xor ebx, ebx
- [wrap] caller 0x4e7696: rel32 目标=0x7c978a
    >> 004e7696: call 0x7c978a
       004e769b: pop ecx
       004e769c: ret 
       004e769d: nop 
       004e769e: nop 
       004e769f: nop 
       004e76a0: mov eax, dword ptr [0xa8eb2c]
       004e76a5: push ebx
       004e76a6: xor ebx, ebx
- [wrap] caller 0x4e7716: rel32 目标=0x7c978a
    >> 004e7716: call 0x7c978a
       004e771b: pop ecx
       004e771c: ret 
       004e771d: nop 
       004e771e: nop 
       004e771f: nop 
       004e7720: mov eax, dword ptr [0xa8ed2c]
       004e7725: push ebx
       004e7726: xor ebx, ebx
- [wrap] caller 0x4e7796: rel32 目标=0x7c978a
    >> 004e7796: call 0x7c978a
       004e779b: pop ecx
       004e779c: ret 
       004e779d: nop 
       004e779e: nop 
       004e779f: nop 
       004e77a0: mov eax, dword ptr [0xa83d9c]
       004e77a5: push ebx
       004e77a6: xor ebx, ebx
- [wrap] caller 0x4e7816: rel32 目标=0x7c978a
    >> 004e7816: call 0x7c978a
       004e781b: pop ecx
       004e781c: ret 
       004e781d: nop 
       004e781e: nop 
       004e781f: nop 
       004e7820: mov eax, dword ptr [0xa83d6c]
       004e7825: push ebx
       004e7826: xor ebx, ebx
- [wrap] caller 0x4e7896: rel32 目标=0x7c978a
    >> 004e7896: call 0x7c978a
       004e789b: pop ecx
       004e789c: ret 
       004e789d: nop 
       004e789e: nop 
       004e789f: nop 
       004e78a0: mov eax, dword ptr [0xa8e334]
       004e78a5: push ebx
       004e78a6: xor ebx, ebx
- [wrap] caller 0x4e7916: rel32 目标=0x7c978a
    >> 004e7916: call 0x7c978a
       004e791b: pop ecx
       004e791c: ret 
       004e791d: nop 
       004e791e: nop 
       004e791f: nop 
       004e7920: mov eax, dword ptr [0xa83cbc]
       004e7925: push ebx
       004e7926: xor ebx, ebx
- [wrap] caller 0x4e7996: rel32 目标=0x7c978a
    >> 004e7996: call 0x7c978a
       004e799b: pop ecx
       004e799c: ret 
       004e799d: nop 
       004e799e: nop 
       004e799f: nop 
       004e79a0: mov eax, dword ptr [0xa83d54]
       004e79a5: push ebx
       004e79a6: xor ebx, ebx
- [wrap] caller 0x4e7a16: rel32 目标=0x7c978a
    >> 004e7a16: call 0x7c978a
       004e7a1b: pop ecx
       004e7a1c: ret 
       004e7a1d: nop 
       004e7a1e: nop 
       004e7a1f: nop 
       004e7a20: mov eax, dword ptr [0xa8ec7c]
       004e7a25: push ebx
       004e7a26: xor ebx, ebx
- [wrap] caller 0x4e7a96: rel32 目标=0x7c978a
    >> 004e7a96: call 0x7c978a
       004e7a9b: pop ecx
       004e7a9c: ret 
       004e7a9d: nop 
       004e7a9e: nop 
       004e7a9f: nop 
       004e7aa0: mov eax, dword ptr [0xa8eb04]
       004e7aa5: push ebx
       004e7aa6: xor ebx, ebx
- [wrap] caller 0x4e7b16: rel32 目标=0x7c978a
    >> 004e7b16: call 0x7c978a
       004e7b1b: pop ecx
       004e7b1c: ret 
       004e7b1d: nop 
       004e7b1e: nop 
       004e7b1f: nop 
       004e7b20: mov eax, dword ptr [0xa8e364]
       004e7b25: push ebx
       004e7b26: xor ebx, ebx
- [wrap] caller 0x4e7b96: rel32 目标=0x7c978a
    >> 004e7b96: call 0x7c978a
       004e7b9b: pop ecx
       004e7b9c: ret 
       004e7b9d: nop 
       004e7b9e: nop 
       004e7b9f: nop 
       004e7ba0: mov eax, dword ptr [0xa8e96c]
       004e7ba5: push ebx
       004e7ba6: xor ebx, ebx
- [wrap] caller 0x4e7c16: rel32 目标=0x7c978a
    >> 004e7c16: call 0x7c978a
       004e7c1b: pop ecx
       004e7c1c: ret 
       004e7c1d: nop 
       004e7c1e: nop 
       004e7c1f: nop 
       004e7c20: mov eax, dword ptr [0x8b41e4]
       004e7c25: push ebx
       004e7c26: xor ebx, ebx
- [wrap] caller 0x4e7c96: rel32 目标=0x7c978a
    >> 004e7c96: call 0x7c978a
       004e7c9b: pop ecx
       004e7c9c: ret 
       004e7c9d: nop 
       004e7c9e: nop 
       004e7c9f: nop 
       004e7ca0: mov eax, dword ptr [0xa83e04]
       004e7ca5: push ebx
       004e7ca6: xor ebx, ebx
- [wrap] caller 0x4e7d1f: rel32 目标=0x7c978a
    >> 004e7d1f: call 0x7c978a
       004e7d24: pop ecx
       004e7d25: ret 
       004e7d26: nop 
       004e7d27: nop 
       004e7d28: nop 
       004e7d29: nop 
       004e7d2a: nop 
       004e7d2b: nop 
- [wrap] caller 0x4e7d76: rel32 目标=0x7c978a
    >> 004e7d76: call 0x7c978a
       004e7d7b: pop ecx
       004e7d7c: ret 
       004e7d7d: nop 
       004e7d7e: nop 
       004e7d7f: nop 
       004e7d80: mov eax, dword ptr [0xa8ecbc]
       004e7d85: push ebx
       004e7d86: xor ebx, ebx
- [wrap] caller 0x4e7dcf: rel32 目标=0x7c978a
    >> 004e7dcf: call 0x7c978a
       004e7dd4: pop ecx
       004e7dd5: ret 
       004e7dd6: nop 
       004e7dd7: nop 
       004e7dd8: nop 
       004e7dd9: nop 
       004e7dda: nop 
       004e7ddb: nop 
- [wrap] caller 0x4e7e01: rel32 目标=0x7c978a
    >> 004e7e01: call 0x7c978a
       004e7e06: pop ecx
       004e7e07: ret 
       004e7e08: nop 
       004e7e09: nop 
       004e7e0a: nop 
       004e7e0b: nop 
       004e7e0c: nop 
       004e7e0d: nop 
- [wrap] caller 0x4e7e3f: rel32 目标=0x7c978a
    >> 004e7e3f: call 0x7c978a
       004e7e44: pop ecx
       004e7e45: ret 
       004e7e46: nop 
       004e7e47: nop 
       004e7e48: nop 
       004e7e49: nop 
       004e7e4a: nop 
       004e7e4b: nop 
- [wrap] caller 0x4e7f66: rel32 目标=0x7c978a
    >> 004e7f66: call 0x7c978a
       004e7f6b: pop ecx
       004e7f6c: ret 
       004e7f6d: nop 
       004e7f6e: nop 
       004e7f6f: nop 
       004e7f70: mov eax, dword ptr [0x8b41ac]
       004e7f75: push ebx
       004e7f76: xor ebx, ebx
- [wrap] caller 0x4e7fe6: rel32 目标=0x7c978a
    >> 004e7fe6: call 0x7c978a
       004e7feb: pop ecx
       004e7fec: ret 
       004e7fed: nop 
       004e7fee: nop 
       004e7fef: nop 
       004e7ff0: mov eax, dword ptr [0x8b40cc]
       004e7ff5: push ebx
       004e7ff6: xor ebx, ebx
- [wrap] caller 0x4e803f: rel32 目标=0x7c978a
    >> 004e803f: call 0x7c978a
       004e8044: pop ecx
       004e8045: ret 
       004e8046: nop 
       004e8047: nop 
       004e8048: nop 
       004e8049: nop 
       004e804a: nop 
       004e804b: nop 
- [wrap] caller 0x4e807d: rel32 目标=0x7c978a
    >> 004e807d: call 0x7c978a
       004e8082: pop ecx
       004e8083: ret 
       004e8084: nop 
       004e8085: nop 
       004e8086: nop 
       004e8087: nop 
       004e8088: nop 
       004e8089: nop 
- [wrap] caller 0x4e80ca: rel32 目标=0x7c978a
    >> 004e80ca: call 0x7c978a
       004e80cf: pop ecx
       004e80d0: ret 
       004e80d1: nop 
       004e80d2: nop 
       004e80d3: nop 
       004e80d4: nop 
       004e80d5: nop 
       004e80d6: nop 
- [wrap] caller 0x4e80ff: rel32 目标=0x7c978a
    >> 004e80ff: call 0x7c978a
       004e8104: pop ecx
       004e8105: ret 
       004e8106: nop 
       004e8107: nop 
       004e8108: nop 
       004e8109: nop 
       004e810a: nop 
       004e810b: nop 
- [wrap] caller 0x4f12e9: rel32 目标=0x7c978a
    >> 004f12e9: call 0x7c978a
       004f12ee: add esp, 4
       004f12f1: mov al, byte ptr [0xa8edf8]
       004f12f6: test al, 2
       004f12f8: jne 0x4f131a
       004f12fa: or al, 2
       004f12fc: push 0
       004f12fe: mov ecx, 0xa8ee40
       004f1303: mov byte ptr [0xa8edf8], al
- [wrap] caller 0x4f1312: rel32 目标=0x7c978a
    >> 004f1312: call 0x7c978a
       004f1317: add esp, 4
       004f131a: and edi, 0xffff
       004f1320: cmp edi, 0x521
       004f1326: jg 0x4f1502
       004f132c: je 0x4f14da
       004f1332: cmp edi, 0x51f
       004f1338: jg 0x4f147b
       004f133e: je 0x4f13bd
- [wrap] caller 0x4f5126: rel32 目标=0x7c978a
    >> 004f5126: call 0x7c978a
       004f512b: pop ecx
       004f512c: ret 
       004f512d: nop 
       004f512e: nop 
       004f512f: nop 
       004f5130: mov cl, byte ptr [0xa8ef60]
       004f5136: mov al, 1
       004f5138: test al, cl
- [wrap] caller 0x506802: rel32 目标=0x7c978a
    >> 00506802: call 0x7c978a
       00506807: add esp, 4
       0050680a: jmp 0x506811
       0050680c: mov ebx, 1
       00506811: mov al, byte ptr [0xa8f004]
       00506816: test al, 2
       00506818: jne 0x5068f4
       0050681e: xor ecx, ecx
       00506820: mov dl, al
- [wrap] caller 0x5068ec: rel32 目标=0x7c978a
    >> 005068ec: call 0x7c978a
       005068f1: add esp, 4
       005068f4: mov eax, dword ptr [esp + 0xbc]
       005068fb: mov ecx, dword ptr [esp + 0x94]
       00506902: mov edx, dword ptr [esp + 0xbe]
       00506909: add ecx, eax
       0050690b: mov eax, dword ptr [esp + 0x96]
       00506912: add edx, eax
       00506914: mov ax, word ptr [esi*4 + 0xa8ef78]
- [wrap] caller 0x523c6a: rel32 目标=0x7c978a
    >> 00523c6a: call 0x7c978a
       00523c6f: add esp, 4
       00523c72: mov eax, 0xa8f28c
       00523c77: pop ecx
       00523c78: ret 4
       00523c7b: nop 
       00523c7c: nop 
       00523c7d: nop 
       00523c7e: nop 
- [wrap] caller 0x5395b6: rel32 目标=0x7c978a
    >> 005395b6: call 0x7c978a
       005395bb: pop ecx
       005395bc: ret 
       005395bd: nop 
       005395be: nop 
       005395bf: nop 
       005395c0: mov cl, byte ptr [0xa9f9a9]
       005395c6: mov al, 1
       005395c8: test al, cl
- [wrap] caller 0x539656: rel32 目标=0x7c978a
    >> 00539656: call 0x7c978a
       0053965b: pop ecx
       0053965c: ret 
       0053965d: nop 
       0053965e: nop 
       0053965f: nop 
       00539660: mov cl, byte ptr [0xa9f9a8]
       00539666: mov al, 1
       00539668: test al, cl
- [wrap] caller 0x5396f6: rel32 目标=0x7c978a
    >> 005396f6: call 0x7c978a
       005396fb: pop ecx
       005396fc: ret 
       005396fd: nop 
       005396fe: nop 
       005396ff: nop 
       00539700: mov cl, byte ptr [0xa9f9a8]
       00539706: mov al, 2
       00539708: test al, cl
- [wrap] caller 0x53caa6: rel32 目标=0x7c978a
    >> 0053caa6: call 0x7c978a
       0053caab: pop ecx
       0053caac: ret 
       0053caad: nop 
       0053caae: nop 
       0053caaf: nop 
       0053cab0: mov cl, byte ptr [0xa9fad8]
       0053cab6: mov al, 1
       0053cab8: test al, cl
- [wrap] caller 0x543ea6: rel32 目标=0x7c978a
    >> 00543ea6: call 0x7c978a
       00543eab: pop ecx
       00543eac: ret 
       00543ead: nop 
       00543eae: nop 
       00543eaf: nop 
       00543eb0: mov cl, byte ptr [0xaa0e2c]
       00543eb6: mov al, 1
       00543eb8: test al, cl
- [wrap] caller 0x544d52: rel32 目标=0x7c978a
    >> 00544d52: call 0x7c978a
       00544d57: add esp, 4
       00544d5a: mov eax, dword ptr [edi]
       00544d5c: mov ecx, edi
       00544d5e: call dword ptr [eax + 0x9c]
       00544d64: mov ecx, dword ptr [edi + 0x2e4]
       00544d6a: mov edx, dword ptr [edi + 0x2e8]
       00544d70: imul edx, ecx
       00544d73: mov ebp, eax
- [wrap] caller 0x547c8a: rel32 目标=0x7c978a
    >> 00547c8a: call 0x7c978a
       00547c8f: mov ecx, dword ptr [esp + 0x18]
       00547c93: add esp, 4
       00547c96: pop edi
       00547c97: pop ebp
       00547c98: mov edx, dword ptr [ecx + 0x294]
       00547c9e: mov ecx, 0xaa102c
       00547ca3: mov esi, dword ptr [ecx]
       00547ca5: mov eax, edx
- [wrap] caller 0x54e2c7: rel32 目标=0x7c978a
    >> 0054e2c7: call 0x7c978a
       0054e2cc: add esp, 0x10
       0054e2cf: ret 
       0054e2d0: mov eax, dword ptr [0xabc614]
       0054e2d5: push ebx
       0054e2d6: push esi
       0054e2d7: xor ebx, ebx
       0054e2d9: lea esi, [eax - 1]
       0054e2dc: cmp esi, ebx
- [wrap] caller 0x54fdf6: rel32 目标=0x7c978a
    >> 0054fdf6: call 0x7c978a
       0054fdfb: pop ecx
       0054fdfc: ret 
       0054fdfd: nop 
       0054fdfe: nop 
       0054fdff: nop 
       0054fe00: mov cl, byte ptr [0xabc718]
       0054fe06: mov al, 1
       0054fe08: test al, cl
- [wrap] caller 0x5503a6: rel32 目标=0x7c978a
    >> 005503a6: call 0x7c978a
       005503ab: add esp, 4
       005503ae: mov al, byte ptr [ebx + 0x51]
       005503b1: test al, al
       005503b3: jne 0x5509ca
       005503b9: mov ecx, dword ptr [ebx + 0x30]
       005503bc: mov eax, dword ptr [ebx + 0x24]
       005503bf: lea edi, [ebx + 0x30]
       005503c2: lea ebp, [ebx + 0x24]
- [wrap] caller 0x550b1f: rel32 目标=0x7c978a
    >> 00550b1f: call 0x7c978a
       00550b24: add esp, 4
       00550b27: mov ecx, dword ptr [ebx + 0x30]
       00550b2a: mov eax, dword ptr [ebx + 0x24]
       00550b2d: lea esi, [ebx + 0x30]
       00550b30: lea edi, [ebx + 0x24]
       00550b33: mov dword ptr [esp + 0x28], ecx
       00550b37: mov dword ptr [esp + 0x24], eax
       00550b3b: fild dword ptr [esp + 0x28]
- [wrap] caller 0x554676: rel32 目标=0x7c978a
    >> 00554676: call 0x7c978a
       0055467b: pop ecx
       0055467c: ret 
       0055467d: nop 
       0055467e: nop 
       0055467f: nop 
       00554680: mov eax, dword ptr [0xabca14]
       00554685: push ebx
       00554686: xor ebx, ebx
- [wrap] caller 0x5546f6: rel32 目标=0x7c978a
    >> 005546f6: call 0x7c978a
       005546fb: pop ecx
       005546fc: ret 
       005546fd: nop 
       005546fe: nop 
       005546ff: nop 
       00554700: mov cl, byte ptr [0xabc9c0]
       00554706: mov al, 1
       00554708: test al, cl
- [wrap] caller 0x5569d6: rel32 目标=0x7c978a
    >> 005569d6: call 0x7c978a
       005569db: pop ecx
       005569dc: ret 
       005569dd: nop 
       005569de: nop 
       005569df: nop 
       005569e0: mov eax, dword ptr [0xabcb7c]
       005569e5: push ebx
       005569e6: xor ebx, ebx
- [wrap] caller 0x55e36a: rel32 目标=0x7c978a
    >> 0055e36a: call 0x7c978a
       0055e36f: add esp, 4
       0055e372: mov eax, dword ptr [0xabcd88]
       0055e377: mov esi, dword ptr [0xabcd90]
       0055e37d: cmp eax, ebx
       0055e37f: je 0x55e397
       0055e381: mov ecx, 0xabcd8c
       0055e386: call 0x6c8c40
       0055e38b: sub eax, dword ptr [0xabcd88]
- [wrap] caller 0x56506f: rel32 目标=0x7c978a
    >> 0056506f: call 0x7c978a
       00565074: pop ecx
       00565075: ret 
       00565076: nop 
       00565077: nop 
       00565078: nop 
       00565079: nop 
       0056507a: nop 
       0056507b: nop 
- [wrap] caller 0x56c32b: rel32 目标=0x7c978a
    >> 0056c32b: call 0x7c978a
       0056c330: add esp, 4
       0056c333: mov ecx, 0xabd434
       0056c338: mov dword ptr [esp + 0x20], ecx
       0056c33c: jmp 0x56c343
       0056c33e: mov di, word ptr [esp + 0x66]
       0056c343: mov ax, word ptr [ecx]
       0056c346: mov cx, word ptr [ecx + 2]
       0056c34a: mov edx, dword ptr [esp + 0x10]
- [wrap] caller 0x58b74f: rel32 目标=0x7c978a
    >> 0058b74f: call 0x7c978a
       0058b754: pop ecx
       0058b755: ret 
       0058b756: nop 
       0058b757: nop 
       0058b758: nop 
       0058b759: nop 
       0058b75a: nop 
       0058b75b: nop 
- [wrap] caller 0x58bc66: rel32 目标=0x7c978a
    >> 0058bc66: call 0x7c978a
       0058bc6b: pop ecx
       0058bc6c: ret 
       0058bc6d: nop 
       0058bc6e: nop 
       0058bc6f: nop 
       0058bc70: mov cl, byte ptr [0xabdfb0]
       0058bc76: mov al, 1
       0058bc78: test al, cl
- [wrap] caller 0x5a9c2a: rel32 目标=0x7c978a
    >> 005a9c2a: call 0x7c978a
       005a9c2f: pop ecx
       005a9c30: ret 
       005a9c31: nop 
       005a9c32: nop 
       005a9c33: nop 
       005a9c34: nop 
       005a9c35: nop 
       005a9c36: nop 
- [wrap] caller 0x5b3b00: rel32 目标=0x7c978a
    >> 005b3b00: call 0x7c978a
       005b3b05: pop ecx
       005b3b06: ret 
       005b3b07: nop 
       005b3b08: nop 
       005b3b09: nop 
       005b3b0a: nop 
       005b3b0b: nop 
       005b3b0c: nop 
- [wrap] caller 0x5bda0e: rel32 目标=0x7c978a
    >> 005bda0e: call 0x7c978a
       005bda13: pop ecx
       005bda14: ret 
       005bda15: nop 
       005bda16: nop 
       005bda17: nop 
       005bda18: nop 
       005bda19: nop 
       005bda1a: nop 
- [wrap] caller 0x5bf806: rel32 目标=0x7c978a
    >> 005bf806: call 0x7c978a
       005bf80b: pop ecx
       005bf80c: ret 
       005bf80d: nop 
       005bf80e: nop 
       005bf80f: nop 
       005bf810: mov eax, dword ptr [0xabf394]
       005bf815: push ebx
       005bf816: xor ebx, ebx
- [wrap] caller 0x5cd2c9: rel32 目标=0x7c978a
    >> 005cd2c9: call 0x7c978a
       005cd2ce: add esp, 4
       005cd2d1: mov eax, dword ptr [edi + 0x1c]
       005cd2d4: cmp eax, esi
       005cd2d6: lea ecx, [eax + 0x34]
       005cd2d9: jne 0x5cd2e0
       005cd2db: mov ecx, 0xabfba0
       005cd2e0: mov eax, dword ptr [esp + 0xc]
       005cd2e4: mov esi, dword ptr [ecx]
- [wrap] caller 0x5d4c86: rel32 目标=0x7c978a
    >> 005d4c86: call 0x7c978a
       005d4c8b: pop ecx
       005d4c8c: ret 
       005d4c8d: nop 
       005d4c8e: nop 
       005d4c8f: nop 
       005d4c90: mov eax, dword ptr [0xabfc94]
       005d4c95: push ebx
       005d4c96: xor ebx, ebx
- [wrap] caller 0x5d4d06: rel32 目标=0x7c978a
    >> 005d4d06: call 0x7c978a
       005d4d0b: pop ecx
       005d4d0c: ret 
       005d4d0d: nop 
       005d4d0e: nop 
       005d4d0f: nop 
       005d4d10: mov eax, dword ptr [0xabfcbc]
       005d4d15: push ebx
       005d4d16: xor ebx, ebx
- [wrap] caller 0x5d5b0a: rel32 目标=0x7c978a
    >> 005d5b0a: call 0x7c978a
       005d5b0f: add esp, 4
       005d5b12: mov eax, 0xabfda0
       005d5b17: ret 
       005d5b18: nop 
       005d5b19: nop 
       005d5b1a: nop 
       005d5b1b: nop 
       005d5b1c: nop 
- [wrap] caller 0x5d5e5f: rel32 目标=0x7c978a
    >> 005d5e5f: call 0x7c978a
       005d5e64: add esp, 4
       005d5e67: cmp dword ptr [0xabfdb0], ebx
       005d5e6d: jne 0x5d5e73
       005d5e6f: xor eax, eax
       005d5e71: pop ebx
       005d5e72: ret 
       005d5e73: mov al, byte ptr [0xabfd70]
       005d5e78: test al, 1
- [wrap] caller 0x5d5ebf: rel32 目标=0x7c978a
    >> 005d5ebf: call 0x7c978a
       005d5ec4: add esp, 4
       005d5ec7: mov eax, dword ptr [0xabfda4]
       005d5ecc: pop ebx
       005d5ecd: mov eax, dword ptr [eax]
       005d5ecf: ret 
       005d5ed0: mov al, byte ptr [0xabfd70]
       005d5ed5: mov cl, 1
       005d5ed7: test cl, al
- [wrap] caller 0x5d5f1a: rel32 目标=0x7c978a
    >> 005d5f1a: call 0x7c978a
       005d5f1f: add esp, 4
       005d5f22: mov eax, dword ptr [0xabfdb0]
       005d5f27: ret 
       005d5f28: nop 
       005d5f29: nop 
       005d5f2a: nop 
       005d5f2b: nop 
       005d5f2c: nop 
- [wrap] caller 0x5d5f7e: rel32 目标=0x7c978a
    >> 005d5f7e: call 0x7c978a
       005d5f83: add esp, 4
       005d5f86: cmp ebp, dword ptr [0xabfdb0]
       005d5f8c: jge 0x5d5ff1
       005d5f8e: mov al, byte ptr [0xabfd70]
       005d5f93: test al, 1
       005d5f95: jne 0x5d5fda
       005d5f97: mov dl, al
       005d5f99: push 0x5d5b20
- [wrap] caller 0x5d5fd2: rel32 目标=0x7c978a
    >> 005d5fd2: call 0x7c978a
       005d5fd7: add esp, 4
       005d5fda: mov eax, dword ptr [0xabfda4]
       005d5fdf: mov ecx, dword ptr [esp + 0x10]
       005d5fe3: mov eax, dword ptr [eax + ebp*4]
       005d5fe6: cmp dword ptr [eax + 0x28], ecx
       005d5fe9: je 0x5d5ff3
       005d5feb: inc ebp
       005d5fec: jmp 0x5d5f47
- [wrap] caller 0x5d606c: rel32 目标=0x7c978a
    >> 005d606c: call 0x7c978a
       005d6071: add esp, 4
       005d6074: cmp esi, dword ptr [0xabfdb0]
       005d607a: jge 0x5d6128
       005d6080: mov al, byte ptr [0xabfd70]
       005d6085: test al, 1
       005d6087: jne 0x5d60c7
       005d6089: mov cl, al
       005d608b: push edi
- [wrap] caller 0x5d60bf: rel32 目标=0x7c978a
    >> 005d60bf: call 0x7c978a
       005d60c4: add esp, 4
       005d60c7: mov eax, dword ptr [0xabfda4]
       005d60cc: mov esi, dword ptr [eax + esi*4]
       005d60cf: mov al, byte ptr [esp + 0x13]
       005d60d3: test al, al
       005d60d5: je 0x5d60e2
       005d60d7: mov edx, dword ptr [esi]
       005d60d9: mov ecx, esi
- [wrap] caller 0x5d61a0: rel32 目标=0x7c978a
    >> 005d61a0: call 0x7c978a
       005d61a5: add esp, 4
       005d61a8: cmp esi, dword ptr [0xabfdb0]
       005d61ae: jge 0x5d62b4
       005d61b4: mov al, byte ptr [0xabfd70]
       005d61b9: test al, 1
       005d61bb: jne 0x5d61fb
       005d61bd: mov cl, al
       005d61bf: push edi
- [wrap] caller 0x5d61f3: rel32 目标=0x7c978a
    >> 005d61f3: call 0x7c978a
       005d61f8: add esp, 4
       005d61fb: mov eax, dword ptr [0xabfda4]
       005d6200: mov esi, dword ptr [eax + esi*4]
       005d6203: mov al, byte ptr [esi + 0x3d]
       005d6206: test al, al
       005d6208: jne 0x5d6220
       005d620a: cmp dword ptr [0xa8b238], 4
       005d6211: jne 0x5d6220
- [wrap] caller 0x5d7a11: rel32 目标=0x7c978a
    >> 005d7a11: call 0x7c978a
       005d7a16: mov al, byte ptr [0xabfd70]
       005d7a1b: add esp, 4
       005d7a1e: jmp 0x5d7a25
       005d7a20: mov edi, 0x7eed20
       005d7a25: cmp esi, dword ptr [0xabfdb0]
       005d7a2b: jge 0x5d7a90
       005d7a2d: test al, 1
       005d7a2f: jne 0x5d7a75
- [wrap] caller 0x5d7a68: rel32 目标=0x7c978a
    >> 005d7a68: call 0x7c978a
       005d7a6d: mov al, byte ptr [0xabfd70]
       005d7a72: add esp, 4
       005d7a75: mov ecx, dword ptr [0xabfda4]
       005d7a7b: mov edx, dword ptr [ecx + esi*4]
       005d7a7e: mov ecx, dword ptr [edx + 0x28]
       005d7a81: mov edx, dword ptr [esp + 0x34]
       005d7a85: cmp ecx, dword ptr [edx + 0x28]
       005d7a88: jg 0x5d7a90
- [wrap] caller 0x5d7ad3: rel32 目标=0x7c978a
    >> 005d7ad3: call 0x7c978a
       005d7ad8: add esp, 4
       005d7adb: mov eax, dword ptr [0xabfda8]
       005d7ae0: mov ecx, dword ptr [0xabfdb0]
       005d7ae6: cmp ecx, eax
       005d7ae8: jl 0x5d7b21
       005d7aea: cmp byte ptr [0xabfdad], bl
       005d7af0: jne 0x5d7afa
       005d7af2: cmp eax, ebx
- [wrap] caller 0x5d7b8f: rel32 目标=0x7c978a
    >> 005d7b8f: call 0x7c978a
       005d7b94: add esp, 4
       005d7b97: mov eax, dword ptr [0xabfda8]
       005d7b9c: mov ecx, dword ptr [0xabfdb0]
       005d7ba2: dec esi
       005d7ba3: cmp ecx, eax
       005d7ba5: jl 0x5d7bd3
       005d7ba7: cmp byte ptr [0xabfdad], bl
       005d7bad: jne 0x5d7bb3
- [wrap] caller 0x5d7d12: rel32 目标=0x7c978a
    >> 005d7d12: call 0x7c978a
       005d7d17: add esp, 4
       005d7d1a: cmp esi, dword ptr [0xabfdb0]
       005d7d20: jge 0x5d7d3c
       005d7d22: call 0x5d5ac0
       005d7d27: mov eax, dword ptr [eax + 4]
       005d7d2a: mov ecx, dword ptr [eax + esi*4]
       005d7d2d: lea eax, [eax + esi*4]
       005d7d30: test ecx, ecx
- [wrap] caller 0x5d7ea6: rel32 目标=0x7c978a
    >> 005d7ea6: call 0x7c978a
       005d7eab: add esp, 4
       005d7eae: cmp ebp, dword ptr [0xabfdb0]
       005d7eb4: jge 0x5d7f1a
       005d7eb6: mov al, byte ptr [0xabfd70]
       005d7ebb: test al, 1
       005d7ebd: jne 0x5d7f02
       005d7ebf: mov dl, al
       005d7ec1: push 0x5d5b20
- [wrap] caller 0x5d7efa: rel32 目标=0x7c978a
    >> 005d7efa: call 0x7c978a
       005d7eff: add esp, 4
       005d7f02: mov eax, dword ptr [0xabfda4]
       005d7f07: mov ecx, dword ptr [eax + ebp*4]
       005d7f0a: cmp ecx, ebx
       005d7f0c: je 0x5d7f14
       005d7f0e: mov edx, dword ptr [ecx]
       005d7f10: push 1
       005d7f12: call dword ptr [edx]
- [wrap] caller 0x5daefe: rel32 目标=0x7c978a
    >> 005daefe: call 0x7c978a
       005daf03: pop ecx
       005daf04: ret 
       005daf05: nop 
       005daf06: nop 
       005daf07: nop 
       005daf08: nop 
       005daf09: nop 
       005daf0a: nop 
- [wrap] caller 0x5dfa21: rel32 目标=0x7c978a
    >> 005dfa21: call 0x7c978a
       005dfa26: add esp, 4
       005dfa29: mov al, byte ptr [0xac01bc]
       005dfa2e: test al, 2
       005dfa30: jne 0x5dfa5f
       005dfa32: mov dl, al
       005dfa34: mov ecx, 0xac0204
       005dfa39: or dl, 2
       005dfa3c: mov byte ptr [0xac01bc], dl
- [wrap] caller 0x5dfa57: rel32 目标=0x7c978a
    >> 005dfa57: call 0x7c978a
       005dfa5c: add esp, 4
       005dfa5f: mov al, byte ptr [0xac01bc]
       005dfa64: test al, 4
       005dfa66: jne 0x5dfa95
       005dfa68: mov dl, al
       005dfa6a: mov ecx, 0xabff74
       005dfa6f: or dl, 4
       005dfa72: mov byte ptr [0xac01bc], dl
- [wrap] caller 0x5dfa8d: rel32 目标=0x7c978a
    >> 005dfa8d: call 0x7c978a
       005dfa92: add esp, 4
       005dfa95: cmp dword ptr [esp + 0x1ec], ebx
       005dfa9c: je 0x5dfb05
       005dfa9e: lea ecx, [esp + 0x10]
       005dfaa2: call 0x6c8c40
       005dfaa7: mov ecx, 0x78
       005dfaac: mov dword ptr [0xac0220], eax
       005dfab1: mov eax, dword ptr [esp + 0x10]
- [wrap] caller 0x5f5bc7: rel32 目标=0x7c978a
    >> 005f5bc7: call 0x7c978a
       005f5bcc: add esp, 4
       005f5bcf: mov edx, dword ptr [esi]
       005f5bd1: mov ecx, esi
       005f5bd3: call dword ptr [edx + 0x88]
       005f5bd9: test eax, eax
       005f5bdb: jne 0x5f5be7
       005f5bdd: mov eax, 0xac139c
       005f5be2: pop esi
- [wrap] caller 0x5f7026: rel32 目标=0x7c978a
    >> 005f7026: call 0x7c978a
       005f702b: pop ecx
       005f702c: ret 
       005f702d: nop 
       005f702e: nop 
       005f702f: nop 
       005f7030: mov cl, byte ptr [0xac1470]
       005f7036: mov al, 1
       005f7038: test al, cl
- [wrap] caller 0x5f768a: rel32 目标=0x7c978a
    >> 005f768a: call 0x7c978a
       005f768f: add esp, 4
       005f7692: mov eax, 0xac1438
       005f7697: pop ecx
       005f7698: ret 4
       005f769b: nop 
       005f769c: nop 
       005f769d: nop 
       005f769e: nop 
- [wrap] caller 0x5fc814: rel32 目标=0x7c978a
    >> 005fc814: call 0x7c978a
       005fc819: add esp, 4
       005fc81c: mov cl, byte ptr [0xac1548]
       005fc822: mov al, 2
       005fc824: test al, cl
       005fc826: jne 0x5fc8c0
       005fc82c: mov dl, cl
       005fc82e: mov word ptr [esp + 0x18], bx
       005fc833: or dl, al
- [wrap] caller 0x5fc8b8: rel32 目标=0x7c978a
    >> 005fc8b8: call 0x7c978a
       005fc8bd: add esp, 4
       005fc8c0: mov bp, word ptr [esp + 0x10]
       005fc8c5: mov ax, word ptr [esi*4 + 0xac154e]
       005fc8cd: add bp, word ptr [esi*4 + 0xac154c]
       005fc8d5: add ax, word ptr [esp + 0x12]
       005fc8da: mov bl, 1
       005fc8dc: mov dword ptr [esp + 0x20], 3
       005fc8e4: mov word ptr [esp + 0x18], bp
- [wrap] caller 0x5fcc45: rel32 目标=0x7c978a
    >> 005fcc45: call 0x7c978a
       005fcc4a: add esp, 4
       005fcc4d: mov al, byte ptr [0xac1548]
       005fcc52: test al, 8
       005fcc54: jne 0x5fccee
       005fcc5a: mov dl, al
       005fcc5c: mov word ptr [esp + 0x20], bx
       005fcc61: or dl, 8
       005fcc64: mov word ptr [esp + 0x22], di
- [wrap] caller 0x5fcce6: rel32 目标=0x7c978a
    >> 005fcce6: call 0x7c978a
       005fcceb: add esp, 4
       005fccee: mov bp, word ptr [esi*4 + 0xac155c]
       005fccf6: mov ax, word ptr [esi*4 + 0xac155e]
       005fccfe: add bp, word ptr [esp + 0x10]
       005fcd03: add ax, word ptr [esp + 0x12]
       005fcd08: mov bl, 1
       005fcd0a: mov dword ptr [esp + 0x1c], 3
       005fcd12: mov word ptr [esp + 0x18], bp
- [wrap] caller 0x5fe50a: rel32 目标=0x7c978a
    >> 005fe50a: call 0x7c978a
       005fe50f: add esp, 4
       005fe512: mov eax, 0xac1640
       005fe517: pop ecx
       005fe518: ret 4
       005fe51b: nop 
       005fe51c: nop 
       005fe51d: nop 
       005fe51e: nop 
- [wrap] caller 0x5ff206: rel32 目标=0x7c978a
    >> 005ff206: call 0x7c978a
       005ff20b: pop ecx
       005ff20c: ret 
       005ff20d: nop 
       005ff20e: nop 
       005ff20f: nop 
       005ff210: mov eax, dword ptr [0xac167c]
       005ff215: push ebx
       005ff216: xor ebx, ebx
- [wrap] caller 0x60053f: rel32 目标=0x7c978a
    >> 0060053f: call 0x7c978a
       00600544: pop ecx
       00600545: ret 
       00600546: nop 
       00600547: nop 
       00600548: nop 
       00600549: nop 
       0060054a: nop 
       0060054b: nop 
- [wrap] caller 0x60073a: rel32 目标=0x7c978a
    >> 0060073a: call 0x7c978a
       0060073f: add esp, 8
       00600742: pop edi
       00600743: ret 
       00600744: nop 
       00600745: nop 
       00600746: nop 
       00600747: nop 
       00600748: nop 
- [wrap] caller 0x60090a: rel32 目标=0x7c978a
    >> 0060090a: call 0x7c978a
       0060090f: add esp, 8
       00600912: pop edi
       00600913: ret 
       00600914: nop 
       00600915: nop 
       00600916: nop 
       00600917: nop 
       00600918: nop 
- [wrap] caller 0x600ada: rel32 目标=0x7c978a
    >> 00600ada: call 0x7c978a
       00600adf: add esp, 8
       00600ae2: pop edi
       00600ae3: ret 
       00600ae4: nop 
       00600ae5: nop 
       00600ae6: nop 
       00600ae7: nop 
       00600ae8: nop 
- [wrap] caller 0x610e59: rel32 目标=0x7c978a
    >> 00610e59: call 0x7c978a
       00610e5e: add esp, 8
       00610e61: mov ecx, dword ptr [esp + 0x380]
       00610e68: lea edx, [esp + 0xbc]
       00610e6f: mov dword ptr [esp + 0x54], ecx
       00610e73: mov dword ptr [esp + 0x50], ebp
       00610e77: call 0x775690
       00610e7c: mov edx, dword ptr [esp + 0x380]
       00610e83: lea ecx, [esp + 0xac]
- [wrap] caller 0x610ee5: rel32 目标=0x7c978a
    >> 00610ee5: call 0x7c978a
       00610eea: add esp, 4
       00610eed: mov eax, dword ptr [0xac1de0]
       00610ef2: mov ebp, dword ptr [0x7e14ec]
       00610ef8: cmp eax, esi
       00610efa: je 0x610fe9
       00610f00: lea ecx, [eax - 1]
       00610f03: cmp ecx, esi
       00610f05: jl 0x610f13
- [wrap] caller 0x6291c6: rel32 目标=0x7c978a
    >> 006291c6: call 0x7c978a
       006291cb: pop ecx
       006291cc: ret 
       006291cd: nop 
       006291ce: nop 
       006291cf: nop 
       006291d0: mov eax, dword ptr [0xac4914]
       006291d5: push ebx
       006291d6: xor ebx, ebx
- [wrap] caller 0x62d744: rel32 目标=0x7c978a
    >> 0062d744: call 0x7c978a
       0062d749: add esp, 4
       0062d74c: mov eax, 0xac49d0
       0062d751: pop ecx
       0062d752: ret 4
       0062d755: nop 
       0062d756: nop 
       0062d757: nop 
       0062d758: nop 
- [wrap] caller 0x633616: rel32 目标=0x7c978a
    >> 00633616: call 0x7c978a
       0063361b: pop ecx
       0063361c: ret 
       0063361d: nop 
       0063361e: nop 
       0063361f: nop 
       00633620: mov cl, byte ptr [0xac4b61]
       00633626: mov al, 1
       00633628: test al, cl
- [wrap] caller 0x6336b6: rel32 目标=0x7c978a
    >> 006336b6: call 0x7c978a
       006336bb: pop ecx
       006336bc: ret 
       006336bd: nop 
       006336be: nop 
       006336bf: nop 
       006336c0: mov cl, byte ptr [0xac4b60]
       006336c6: mov al, 1
       006336c8: test al, cl
- [wrap] caller 0x633756: rel32 目标=0x7c978a
    >> 00633756: call 0x7c978a
       0063375b: pop ecx
       0063375c: ret 
       0063375d: nop 
       0063375e: nop 
       0063375f: nop 
       00633760: mov cl, byte ptr [0xac4b63]
       00633766: mov al, 1
       00633768: test al, cl
- [wrap] caller 0x6337f6: rel32 目标=0x7c978a
    >> 006337f6: call 0x7c978a
       006337fb: pop ecx
       006337fc: ret 
       006337fd: nop 
       006337fe: nop 
       006337ff: nop 
       00633800: mov cl, byte ptr [0xac4b62]
       00633806: mov al, 1
       00633808: test al, cl
- [wrap] caller 0x633896: rel32 目标=0x7c978a
    >> 00633896: call 0x7c978a
       0063389b: pop ecx
       0063389c: ret 
       0063389d: nop 
       0063389e: nop 
       0063389f: nop 
       006338a0: mov cl, byte ptr [0xac4b62]
       006338a6: mov al, 2
       006338a8: test al, cl
- [wrap] caller 0x633936: rel32 目标=0x7c978a
    >> 00633936: call 0x7c978a
       0063393b: pop ecx
       0063393c: ret 
       0063393d: nop 
       0063393e: nop 
       0063393f: nop 
       00633940: mov cl, byte ptr [0xac4b62]
       00633946: mov al, 4
       00633948: test al, cl
- [wrap] caller 0x64298f: rel32 目标=0x7c978a
    >> 0064298f: call 0x7c978a
       00642994: pop ecx
       00642995: ret 
       00642996: nop 
       00642997: nop 
       00642998: nop 
       00642999: nop 
       0064299a: nop 
       0064299b: nop 
- [wrap] caller 0x646da4: rel32 目标=0x7c978a
    >> 00646da4: call 0x7c978a
       00646da9: pop ecx
       00646daa: ret 
       00646dab: nop 
       00646dac: nop 
       00646dad: nop 
       00646dae: nop 
       00646daf: nop 
       00646db0: ret 
- [wrap] caller 0x646e53: rel32 目标=0x7c978a
    >> 00646e53: call 0x7c978a
       00646e58: add esp, 4
       00646e5b: pop edi
       00646e5c: pop esi
       00646e5d: ret 
       00646e5e: nop 
       00646e5f: nop 
       00646e60: push esi
       00646e61: push edi
- [wrap] caller 0x647635: rel32 目标=0x7c978a
    >> 00647635: call 0x7c978a
       0064763a: mov eax, dword ptr [0xa8b238]
       0064763f: add esp, 4
       00647642: cmp eax, 3
       00647645: jl 0x647665
       00647647: cmp eax, 4
       0064764a: jg 0x647665
       0064764c: mov ecx, dword ptr [0xa8da40]
       00647652: mov dword ptr [esp + 0x1c], 0xa8d812
- [wrap] caller 0x652898: rel32 目标=0x7c978a
    >> 00652898: call 0x7c978a
       0065289d: pop ecx
       0065289e: ret 
       0065289f: nop 
       006528a0: mov cl, byte ptr [0xb048a8]
       006528a6: mov al, 1
       006528a8: test al, cl
       006528aa: jne 0x6528be
       006528ac: or cl, al
- [wrap] caller 0x6528df: rel32 目标=0x7c978a
    >> 006528df: call 0x7c978a
       006528e4: pop ecx
       006528e5: ret 
       006528e6: nop 
       006528e7: nop 
       006528e8: nop 
       006528e9: nop 
       006528ea: nop 
       006528eb: nop 
- [wrap] caller 0x65292f: rel32 目标=0x7c978a
    >> 0065292f: call 0x7c978a
       00652934: pop ecx
       00652935: ret 
       00652936: nop 
       00652937: nop 
       00652938: nop 
       00652939: nop 
       0065293a: nop 
       0065293b: nop 
- [wrap] caller 0x6590c6: rel32 目标=0x7c978a
    >> 006590c6: call 0x7c978a
       006590cb: pop ecx
       006590cc: ret 
       006590cd: nop 
       006590ce: nop 
       006590cf: nop 
       006590d0: mov eax, dword ptr [0xb04a64]
       006590d5: push ebx
       006590d6: xor ebx, ebx
- [wrap] caller 0x65b196: rel32 目标=0x7c978a
    >> 0065b196: call 0x7c978a
       0065b19b: pop ecx
       0065b19c: ret 
       0065b19d: nop 
       0065b19e: nop 
       0065b19f: nop 
       0065b1a0: mov eax, dword ptr [0xb04bd4]
       0065b1a5: push ebx
       0065b1a6: xor ebx, ebx
- [wrap] caller 0x65f9e6: rel32 目标=0x7c978a
    >> 0065f9e6: call 0x7c978a
       0065f9eb: pop ecx
       0065f9ec: ret 
       0065f9ed: nop 
       0065f9ee: nop 
       0065f9ef: nop 
       0065f9f0: mov cl, byte ptr [0xb04d28]
       0065f9f6: mov al, 1
       0065f9f8: test al, cl
- [wrap] caller 0x663840: rel32 目标=0x7c978a
    >> 00663840: call 0x7c978a
       00663845: pop ecx
       00663846: ret 
       00663847: nop 
       00663848: nop 
       00663849: nop 
       0066384a: nop 
       0066384b: nop 
       0066384c: nop 
- [wrap] caller 0x6642cd: rel32 目标=0x7c978a
    >> 006642cd: call 0x7c978a
       006642d2: add esp, 4
       006642d5: xor eax, eax
       006642d7: lea ecx, [esp + 0xc]
       006642db: mov dword ptr [esp + 0xc], eax
       006642df: push ecx
       006642e0: mov ecx, 0xb052c0
       006642e5: mov word ptr [esp + 0x14], ax
       006642ea: call 0x53ede0
- [wrap] caller 0x68329e: rel32 目标=0x7c978a
    >> 0068329e: call 0x7c978a
       006832a3: pop ecx
       006832a4: ret 
       006832a5: nop 
       006832a6: nop 
       006832a7: nop 
       006832a8: nop 
       006832a9: nop 
       006832aa: nop 
- [wrap] caller 0x68c366: rel32 目标=0x7c978a
    >> 0068c366: call 0x7c978a
       0068c36b: pop ecx
       0068c36c: ret 
       0068c36d: nop 
       0068c36e: nop 
       0068c36f: nop 
       0068c370: mov eax, dword ptr [0xb054d4]
       0068c375: push ebx
       0068c376: xor ebx, ebx
- [wrap] caller 0x69001a: rel32 目标=0x7c978a
    >> 0069001a: call 0x7c978a
       0069001f: add esp, 4
       00690022: mov esi, dword ptr [esp + 0x38]
       00690026: mov edi, dword ptr [esp + 0x34]
       0069002a: mov eax, dword ptr [0xb05588]
       0069002f: add esi, 0xe
       00690032: cmp edi, eax
       00690034: je 0x690074
       00690036: mov ecx, dword ptr [0x88730c]
- [wrap] caller 0x69225e: rel32 目标=0x7c978a
    >> 0069225e: call 0x7c978a
       00692263: pop ecx
       00692264: ret 
       00692265: nop 
       00692266: nop 
       00692267: nop 
       00692268: nop 
       00692269: nop 
       0069226a: nop 
- [wrap] caller 0x692bf5: rel32 目标=0x7c978a
    >> 00692bf5: call 0x7c978a
       00692bfa: add esp, 4
       00692bfd: mov eax, dword ptr [edi + 0x5548]
       00692c03: test eax, eax
       00692c05: jne 0x692c11
       00692c07: test bl, bl
       00692c09: je 0x692eaa
       00692c0f: jmp 0x692c19
       00692c11: test bl, bl
- [wrap] caller 0x6a4c35: rel32 目标=0x7c978a
    >> 006a4c35: call 0x7c978a
       006a4c3a: pop ecx
       006a4c3b: ret 
       006a4c3c: nop 
       006a4c3d: nop 
       006a4c3e: nop 
       006a4c3f: nop 
       006a4c40: mov cl, byte ptr [0xb07bb0]
       006a4c46: mov al, 1
- [wrap] caller 0x6a4c6f: rel32 目标=0x7c978a
    >> 006a4c6f: call 0x7c978a
       006a4c74: pop ecx
       006a4c75: ret 
       006a4c76: nop 
       006a4c77: nop 
       006a4c78: nop 
       006a4c79: nop 
       006a4c7a: nop 
       006a4c7b: nop 
- [wrap] caller 0x6a4caf: rel32 目标=0x7c978a
    >> 006a4caf: call 0x7c978a
       006a4cb4: pop ecx
       006a4cb5: ret 
       006a4cb6: nop 
       006a4cb7: nop 
       006a4cb8: nop 
       006a4cb9: nop 
       006a4cba: nop 
       006a4cbb: nop 
- [wrap] caller 0x6a4cfe: rel32 目标=0x7c978a
    >> 006a4cfe: call 0x7c978a
       006a4d03: add esp, 4
       006a4d06: pop edi
       006a4d07: pop esi
       006a4d08: ret 
       006a4d09: nop 
       006a4d0a: nop 
       006a4d0b: nop 
       006a4d0c: nop 
- [wrap] caller 0x6a4d4f: rel32 目标=0x7c978a
    >> 006a4d4f: call 0x7c978a
       006a4d54: pop ecx
       006a4d55: ret 
       006a4d56: nop 
       006a4d57: nop 
       006a4d58: nop 
       006a4d59: nop 
       006a4d5a: nop 
       006a4d5b: nop 
- [wrap] caller 0x6a4d8f: rel32 目标=0x7c978a
    >> 006a4d8f: call 0x7c978a
       006a4d94: pop ecx
       006a4d95: ret 
       006a4d96: nop 
       006a4d97: nop 
       006a4d98: nop 
       006a4d99: nop 
       006a4d9a: nop 
       006a4d9b: nop 
- [wrap] caller 0x6a4df7: rel32 目标=0x7c978a
    >> 006a4df7: call 0x7c978a
       006a4dfc: add esp, 4
       006a4dff: pop edi
       006a4e00: pop esi
       006a4e01: pop ebx
       006a4e02: ret 
       006a4e03: nop 
       006a4e04: nop 
       006a4e05: nop 
- [wrap] caller 0x6af156: rel32 目标=0x7c978a
    >> 006af156: call 0x7c978a
       006af15b: pop ecx
       006af15c: ret 
       006af15d: nop 
       006af15e: nop 
       006af15f: nop 
       006af160: mov eax, dword ptr [0xb0b5f4]
       006af165: push ebx
       006af166: xor ebx, ebx
- [wrap] caller 0x6b23e6: rel32 目标=0x7c978a
    >> 006b23e6: call 0x7c978a
       006b23eb: pop ecx
       006b23ec: ret 
       006b23ed: nop 
       006b23ee: nop 
       006b23ef: nop 
       006b23f0: mov eax, dword ptr [0xb0b654]
       006b23f5: push ebx
       006b23f6: xor ebx, ebx
- [wrap] caller 0x6b6c46: rel32 目标=0x7c978a
    >> 006b6c46: call 0x7c978a
       006b6c4b: pop ecx
       006b6c4c: ret 
       006b6c4d: nop 
       006b6c4e: nop 
       006b6c4f: nop 
       006b6c50: mov eax, dword ptr [0xb0b884]
       006b6c55: push ebx
       006b6c56: xor ebx, ebx
- [wrap] caller 0x6ba174: rel32 目标=0x7c978a
    >> 006ba174: call 0x7c978a
       006ba179: add esp, 4
       006ba17c: mov dword ptr [0xb0b948], 0
       006ba186: mov eax, dword ptr [esi + 4]
       006ba189: test eax, eax
       006ba18b: je 0x6ba1c4
       006ba18d: lea ecx, [esp + 8]
       006ba191: call dword ptr [esi + 0x18]
       006ba194: mov ecx, dword ptr [esi + 0xc]
- [wrap] caller 0x6bb296: rel32 目标=0x7c978a
    >> 006bb296: call 0x7c978a
       006bb29b: pop ecx
       006bb29c: ret 
       006bb29d: nop 
       006bb29e: nop 
       006bb29f: nop 
       006bb2a0: mov eax, dword ptr [0xb0bc8c]
       006bb2a5: push ebx
       006bb2a6: xor ebx, ebx
- [wrap] caller 0x6bd841: rel32 目标=0x7c978a
    >> 006bd841: call 0x7c978a
       006bd846: add esp, 4
       006bd849: call 0x7b84f0
       006bd84e: mov ecx, 0x840d40
       006bd853: call 0x7346a0
       006bd858: test eax, eax
       006bd85a: jne 0x6bd884
       006bd85c: push 0x10
       006bd85e: push 0x840d34
- [wrap] caller 0x6c6ae4: rel32 目标=0x7c978a
    >> 006c6ae4: call 0x7c978a
       006c6ae9: pop ecx
       006c6aea: ret 
       006c6aeb: nop 
       006c6aec: nop 
       006c6aed: nop 
       006c6aee: nop 
       006c6aef: nop 
       006c6af0: ret 
- [wrap] caller 0x6c6b56: rel32 目标=0x7c978a
    >> 006c6b56: call 0x7c978a
       006c6b5b: pop ecx
       006c6b5c: ret 
       006c6b5d: nop 
       006c6b5e: nop 
       006c6b5f: nop 
       006c6b60: mov eax, dword ptr [0xb0bd58]
       006c6b65: mov dword ptr [0xb0bd50], 0
       006c6b6f: push eax
- [wrap] caller 0x6cf0dc: rel32 目标=0x7c978a
    >> 006cf0dc: call 0x7c978a
       006cf0e1: pop ecx
       006cf0e2: ret 
       006cf0e3: nop 
       006cf0e4: nop 
       006cf0e5: nop 
       006cf0e6: nop 
       006cf0e7: nop 
       006cf0e8: nop 
- [wrap] caller 0x6cfbbe: rel32 目标=0x7c978a
    >> 006cfbbe: call 0x7c978a
       006cfbc3: add esp, 4
       006cfbc6: pop edi
       006cfbc7: pop esi
       006cfbc8: ret 
       006cfbc9: nop 
       006cfbca: nop 
       006cfbcb: nop 
       006cfbcc: nop 
- [wrap] caller 0x6cfc0f: rel32 目标=0x7c978a
    >> 006cfc0f: call 0x7c978a
       006cfc14: pop ecx
       006cfc15: ret 
       006cfc16: nop 
       006cfc17: nop 
       006cfc18: nop 
       006cfc19: nop 
       006cfc1a: nop 
       006cfc1b: nop 
- [wrap] caller 0x6cfc4f: rel32 目标=0x7c978a
    >> 006cfc4f: call 0x7c978a
       006cfc54: pop ecx
       006cfc55: ret 
       006cfc56: nop 
       006cfc57: nop 
       006cfc58: nop 
       006cfc59: nop 
       006cfc5a: nop 
       006cfc5b: nop 
- [wrap] caller 0x6d0a54: rel32 目标=0x7c978a
    >> 006d0a54: call 0x7c978a
       006d0a59: add esp, 4
       006d0a5c: jmp 0x6d0a60
       006d0a5e: xor ebp, ebp
       006d0a60: mov al, byte ptr [esp + 0x50]
       006d0a64: test al, al
       006d0a66: jne 0x6d0b02
       006d0a6c: mov al, byte ptr [esi + 0x5545]
       006d0a72: test al, al
- [wrap] caller 0x6d1a96: rel32 目标=0x7c978a
    >> 006d1a96: call 0x7c978a
       006d1a9b: pop ecx
       006d1a9c: ret 
       006d1a9d: nop 
       006d1a9e: nop 
       006d1a9f: nop 
       006d1aa0: mov cl, byte ptr [0xb0cd58]
       006d1aa6: mov al, 1
       006d1aa8: test al, cl
- [wrap] caller 0x6d1b46: rel32 目标=0x7c978a
    >> 006d1b46: call 0x7c978a
       006d1b4b: pop ecx
       006d1b4c: ret 
       006d1b4d: nop 
       006d1b4e: nop 
       006d1b4f: nop 
       006d1b50: mov cl, byte ptr [0xb0cd59]
       006d1b56: mov al, 1
       006d1b58: test al, cl
- [wrap] caller 0x6d85cc: rel32 目标=0x7c978a
    >> 006d85cc: call 0x7c978a
       006d85d1: add esp, 4
       006d85d4: mov ecx, dword ptr [esp + 0x10]
       006d85d8: mov ebx, dword ptr [esp + 0x14]
       006d85dc: mov edx, dword ptr [esi + 0xd64]
       006d85e2: mov edi, dword ptr [esi + 0xd68]
       006d85e8: mov eax, dword ptr [ecx*8 + 0xb0ce38]
       006d85ef: mov ecx, dword ptr [ecx*8 + 0xb0ce3c]
       006d85f6: imul eax, ebx
- [wrap] caller 0x6da2cc: rel32 目标=0x7c978a
    >> 006da2cc: call 0x7c978a
       006da2d1: add esp, 4
       006da2d4: mov eax, dword ptr [esp + 0x18]
       006da2d8: mov ecx, dword ptr [ebx + 0xd64]
       006da2de: mov edx, dword ptr [ebx + 0xd68]
       006da2e4: mov esi, dword ptr [eax*8 + 0xb0cd98]
       006da2eb: mov edi, dword ptr [eax*8 + 0xb0cd9c]
       006da2f2: add esi, ecx
       006da2f4: add edi, edx
- [wrap] caller 0x6dbf0d: rel32 目标=0x7c978a
    >> 006dbf0d: call 0x7c978a
       006dbf12: add esp, 4
       006dbf15: mov eax, dword ptr [0x842950]
       006dbf1a: mov edx, dword ptr [0xb0e648]
       006dbf20: lea ecx, [eax + eax*4]
       006dbf23: lea eax, [edx + ecx*2]
       006dbf26: cmp eax, 0x64
       006dbf29: mov dword ptr [0xb0e648], eax
       006dbf2e: jl 0x6dbf3c
- [wrap] caller 0x6dc252: rel32 目标=0x7c978a
    >> 006dc252: call 0x7c978a
       006dc257: add esp, 4
       006dc25a: mov ebp, dword ptr [0x842954]
       006dc260: mov ecx, dword ptr [0xb0e64c]
       006dc266: lea eax, [ebp + ebp*4]
       006dc26a: lea esi, [ecx + eax*2]
       006dc26d: cmp esi, 0x64
       006dc270: mov dword ptr [0xb0e64c], esi
       006dc276: jl 0x6dc27d
- [wrap] caller 0x6dcfb6: rel32 目标=0x7c978a
    >> 006dcfb6: call 0x7c978a
       006dcfbb: pop ecx
       006dcfbc: ret 
       006dcfbd: nop 
       006dcfbe: nop 
       006dcfbf: nop 
       006dcfc0: mov eax, dword ptr [0xb0e65c]
       006dcfc5: push ebx
       006dcfc6: xor ebx, ebx
- [wrap] caller 0x6e4d96: rel32 目标=0x7c978a
    >> 006e4d96: call 0x7c978a
       006e4d9b: pop ecx
       006e4d9c: ret 
       006e4d9d: nop 
       006e4d9e: nop 
       006e4d9f: nop 
       006e4da0: mov eax, dword ptr [0xb0e724]
       006e4da5: push ebx
       006e4da6: xor ebx, ebx
- [wrap] caller 0x6e5b16: rel32 目标=0x7c978a
    >> 006e5b16: call 0x7c978a
       006e5b1b: pop ecx
       006e5b1c: ret 
       006e5b1d: nop 
       006e5b1e: nop 
       006e5b1f: nop 
       006e5b20: mov eax, dword ptr [0xb0e784]
       006e5b25: push ebx
       006e5b26: xor ebx, ebx
- [wrap] caller 0x6e6a70: rel32 目标=0x7c978a
    >> 006e6a70: call 0x7c978a
       006e6a75: pop ecx
       006e6a76: ret 
       006e6a77: nop 
       006e6a78: nop 
       006e6a79: nop 
       006e6a7a: nop 
       006e6a7b: nop 
       006e6a7c: nop 
- [wrap] caller 0x6f2ac9: rel32 目标=0x7c978a
    >> 006f2ac9: call 0x7c978a
       006f2ace: pop ecx
       006f2acf: ret 
       006f2ad0: mov cl, byte ptr [0xb0ea38]
       006f2ad6: mov al, 1
       006f2ad8: test al, cl
       006f2ada: jne 0x6f2ae4
       006f2adc: or cl, al
       006f2ade: mov byte ptr [0xb0ea38], cl
- [wrap] caller 0x6f2b0e: rel32 目标=0x7c978a
    >> 006f2b0e: call 0x7c978a
       006f2b13: pop ecx
       006f2b14: ret 
       006f2b15: nop 
       006f2b16: nop 
       006f2b17: nop 
       006f2b18: nop 
       006f2b19: nop 
       006f2b1a: nop 
- [wrap] caller 0x6fe08d: rel32 目标=0x7c978a
    >> 006fe08d: call 0x7c978a
       006fe092: add esp, 4
       006fe095: mov edx, dword ptr [esi]
       006fe097: mov ecx, esi
       006fe099: call dword ptr [edx + 0x84]
       006fe09f: mov cl, byte ptr [eax + 0x691]
       006fe0a5: test cl, cl
       006fe0a7: je 0x6fe140
       006fe0ad: mov ecx, dword ptr [esi + 0x3b8]
- [wrap] caller 0x71a406: rel32 目标=0x7c978a
    >> 0071a406: call 0x7c978a
       0071a40b: pop ecx
       0071a40c: ret 
       0071a40d: nop 
       0071a40e: nop 
       0071a40f: nop 
       0071a410: mov eax, dword ptr [0xb0ec64]
       0071a415: push ebx
       0071a416: xor ebx, ebx
- [wrap] caller 0x71de7e: rel32 目标=0x7c978a
    >> 0071de7e: call 0x7c978a
       0071de83: add esp, 4
       0071de86: mov eax, 0xb0ed78
       0071de8b: pop ecx
       0071de8c: ret 4
       0071de8f: nop 
       0071de90: ret 
       0071de91: nop 
       0071de92: nop 
- [wrap] caller 0x71e656: rel32 目标=0x7c978a
    >> 0071e656: call 0x7c978a
       0071e65b: pop ecx
       0071e65c: ret 
       0071e65d: nop 
       0071e65e: nop 
       0071e65f: nop 
       0071e660: mov eax, dword ptr [0xb0f1a4]
       0071e665: push ebx
       0071e666: xor ebx, ebx
- [wrap] caller 0x721676: rel32 目标=0x7c978a
    >> 00721676: call 0x7c978a
       0072167b: pop ecx
       0072167c: ret 
       0072167d: nop 
       0072167e: nop 
       0072167f: nop 
       00721680: mov eax, dword ptr [0xb0f4ec]
       00721685: push ebx
       00721686: xor ebx, ebx
- [wrap] caller 0x725306: rel32 目标=0x7c978a
    >> 00725306: call 0x7c978a
       0072530b: pop ecx
       0072530c: ret 
       0072530d: nop 
       0072530e: nop 
       0072530f: nop 
       00725310: mov eax, dword ptr [0xb0f724]
       00725315: push ebx
       00725316: xor ebx, ebx
- [wrap] caller 0x725386: rel32 目标=0x7c978a
    >> 00725386: call 0x7c978a
       0072538b: pop ecx
       0072538c: ret 
       0072538d: nop 
       0072538e: nop 
       0072538f: nop 
       00725390: mov eax, dword ptr [0xb0f674]
       00725395: push ebx
       00725396: xor ebx, ebx
- [wrap] caller 0x725406: rel32 目标=0x7c978a
    >> 00725406: call 0x7c978a
       0072540b: pop ecx
       0072540c: ret 
       0072540d: nop 
       0072540e: nop 
       0072540f: nop 
       00725410: mov eax, dword ptr [0xb0f61c]
       00725415: push ebx
       00725416: xor ebx, ebx
- [wrap] caller 0x725486: rel32 目标=0x7c978a
    >> 00725486: call 0x7c978a
       0072548b: pop ecx
       0072548c: ret 
       0072548d: nop 
       0072548e: nop 
       0072548f: nop 
       00725490: mov eax, dword ptr [0xb0f70c]
       00725495: push ebx
       00725496: xor ebx, ebx
- [wrap] caller 0x725506: rel32 目标=0x7c978a
    >> 00725506: call 0x7c978a
       0072550b: pop ecx
       0072550c: ret 
       0072550d: nop 
       0072550e: nop 
       0072550f: nop 
       00725510: mov eax, dword ptr [0xb0f5bc]
       00725515: push ebx
       00725516: xor ebx, ebx
- [wrap] caller 0x725586: rel32 目标=0x7c978a
    >> 00725586: call 0x7c978a
       0072558b: pop ecx
       0072558c: ret 
       0072558d: nop 
       0072558e: nop 
       0072558f: nop 
       00725590: mov eax, dword ptr [0xb0f644]
       00725595: push ebx
       00725596: xor ebx, ebx
- [wrap] caller 0x725606: rel32 目标=0x7c978a
    >> 00725606: call 0x7c978a
       0072560b: pop ecx
       0072560c: ret 
       0072560d: nop 
       0072560e: nop 
       0072560f: nop 
       00725610: mov eax, dword ptr [0xb0f65c]
       00725615: push ebx
       00725616: xor ebx, ebx
- [wrap] caller 0x725686: rel32 目标=0x7c978a
    >> 00725686: call 0x7c978a
       0072568b: pop ecx
       0072568c: ret 
       0072568d: nop 
       0072568e: nop 
       0072568f: nop 
       00725690: mov eax, dword ptr [0xb0f5f4]
       00725695: push ebx
       00725696: xor ebx, ebx
- [wrap] caller 0x725706: rel32 目标=0x7c978a
    >> 00725706: call 0x7c978a
       0072570b: pop ecx
       0072570c: ret 
       0072570d: nop 
       0072570e: nop 
       0072570f: nop 
       00725710: mov eax, dword ptr [0xb0f5dc]
       00725715: push ebx
       00725716: xor ebx, ebx
- [wrap] caller 0x725786: rel32 目标=0x7c978a
    >> 00725786: call 0x7c978a
       0072578b: pop ecx
       0072578c: ret 
       0072578d: nop 
       0072578e: nop 
       0072578f: nop 
       00725790: mov eax, dword ptr [0xb0f6cc]
       00725795: push ebx
       00725796: xor ebx, ebx
- [wrap] caller 0x725806: rel32 目标=0x7c978a
    >> 00725806: call 0x7c978a
       0072580b: pop ecx
       0072580c: ret 
       0072580d: nop 
       0072580e: nop 
       0072580f: nop 
       00725810: mov eax, dword ptr [0xb0f6f4]
       00725815: push ebx
       00725816: xor ebx, ebx
- [wrap] caller 0x725886: rel32 目标=0x7c978a
    >> 00725886: call 0x7c978a
       0072588b: pop ecx
       0072588c: ret 
       0072588d: nop 
       0072588e: nop 
       0072588f: nop 
       00725890: mov eax, dword ptr [0xb0f69c]
       00725895: push ebx
       00725896: xor ebx, ebx
- [wrap] caller 0x7392c2: rel32 目标=0x7c978a
    >> 007392c2: call 0x7c978a
       007392c7: add esp, 4
       007392ca: mov edi, 0xb1d010
       007392cf: mov eax, dword ptr [esi]
       007392d1: lea ecx, [esp + 0x20]
       007392d5: push ecx
       007392d6: mov ecx, esi
       007392d8: call dword ptr [eax + 0x1b8]
       007392de: mov dx, word ptr [edi]
- [wrap] caller 0x74c3b6: rel32 目标=0x7c978a
    >> 0074c3b6: call 0x7c978a
       0074c3bb: pop ecx
       0074c3bc: ret 
       0074c3bd: nop 
       0074c3be: nop 
       0074c3bf: nop 
       0074c3c0: mov cl, byte ptr [0xb1d250]
       0074c3c6: mov al, 1
       0074c3c8: test al, cl
- [wrap] caller 0x750336: rel32 目标=0x7c978a
    >> 00750336: call 0x7c978a
       0075033b: pop ecx
       0075033c: ret 
       0075033d: nop 
       0075033e: nop 
       0075033f: nop 
       00750340: mov eax, dword ptr [0xb1d37c]
       00750345: push ebx
       00750346: xor ebx, ebx
- [wrap] caller 0x752246: rel32 目标=0x7c978a
    >> 00752246: call 0x7c978a
       0075224b: pop ecx
       0075224c: ret 
       0075224d: nop 
       0075224e: nop 
       0075224f: nop 
       00752250: mov eax, dword ptr [0xb1d4a4]
       00752255: push ebx
       00752256: xor ebx, ebx
- [wrap] caller 0x753a20: rel32 目标=0x7c978a
    >> 00753a20: call 0x7c978a
       00753a25: pop ecx
       00753a26: ret 
       00753a27: nop 
       00753a28: nop 
       00753a29: nop 
       00753a2a: nop 
       00753a2b: nop 
       00753a2c: nop 
- [wrap] caller 0x753aa0: rel32 目标=0x7c978a
    >> 00753aa0: call 0x7c978a
       00753aa5: pop ecx
       00753aa6: ret 
       00753aa7: nop 
       00753aa8: nop 
       00753aa9: nop 
       00753aaa: nop 
       00753aab: nop 
       00753aac: nop 
- [wrap] caller 0x7591b6: rel32 目标=0x7c978a
    >> 007591b6: call 0x7c978a
       007591bb: pop ecx
       007591bc: ret 
       007591bd: nop 
       007591be: nop 
       007591bf: nop 
       007591c0: mov eax, dword ptr [0xb45b5c]
       007591c5: push ebx
       007591c6: xor ebx, ebx
- [wrap] caller 0x7619c0: rel32 目标=0x7c978a
    >> 007619c0: call 0x7c978a
       007619c5: add esp, 4
       007619c8: mov eax, dword ptr [ebp + 8]
       007619cb: mov esi, dword ptr [edi + 0xb0]
       007619d1: mov ebx, dword ptr [ebp + 0xc]
       007619d4: mov ecx, dword ptr [eax]
       007619d6: fld dword ptr [esi*4 + 0x7f6bb4]
       007619dd: mov dword ptr [esp + 0x28], ecx
       007619e1: mov ecx, dword ptr [ebx]
- [wrap] caller 0x7623f0: rel32 目标=0x7c978a
    >> 007623f0: call 0x7c978a
       007623f5: add esp, 4
       007623f8: mov eax, dword ptr [ebp + 8]
       007623fb: mov esi, dword ptr [edi + 0xb0]
       00762401: mov ebx, dword ptr [ebp + 0xc]
       00762404: mov ecx, dword ptr [eax]
       00762406: fld dword ptr [esi*4 + 0x7f6bb4]
       0076240d: mov dword ptr [esp + 0x28], ecx
       00762411: mov ecx, dword ptr [ebx]
- [wrap] caller 0x7635c6: rel32 目标=0x7c978a
    >> 007635c6: call 0x7c978a
       007635cb: pop ecx
       007635cc: ret 
       007635cd: nop 
       007635ce: nop 
       007635cf: nop 
       007635d0: mov eax, dword ptr [0xb7260c]
       007635d5: push ebx
       007635d6: xor ebx, ebx
- [wrap] caller 0x7660a6: rel32 目标=0x7c978a
    >> 007660a6: call 0x7c978a
       007660ab: pop ecx
       007660ac: ret 
       007660ad: nop 
       007660ae: nop 
       007660af: nop 
       007660b0: mov ecx, dword ptr [0xb72764]
       007660b6: push ebx
       007660b7: xor ebx, ebx
- [wrap] caller 0x775d86: rel32 目标=0x7c978a
    >> 00775d86: call 0x7c978a
       00775d8b: pop ecx
       00775d8c: ret 
       00775d8d: nop 
       00775d8e: nop 
       00775d8f: nop 
       00775d90: mov eax, dword ptr [0xb72f40]
       00775d95: mov dword ptr [0xb72f38], 0
       00775d9f: push eax
- [wrap] caller 0x7786f4: rel32 目标=0x7c978a
    >> 007786f4: call 0x7c978a
       007786f9: pop ecx
       007786fa: ret 
       007786fb: nop 
       007786fc: nop 
       007786fd: nop 
       007786fe: nop 
       007786ff: nop 
       00778700: mov ecx, 0xb73590
- [wrap] caller 0x77b8ad: rel32 目标=0x7c978a
    >> 0077b8ad: call 0x7c978a
       0077b8b2: pop ecx
       0077b8b3: ret 
       0077b8b4: nop 
       0077b8b5: nop 
       0077b8b6: nop 
       0077b8b7: nop 
       0077b8b8: nop 
       0077b8b9: nop 
- [wrap] caller 0x77b8df: rel32 目标=0x7c978a
    >> 0077b8df: call 0x7c978a
       0077b8e4: pop ecx
       0077b8e5: ret 
       0077b8e6: nop 
       0077b8e7: nop 
       0077b8e8: nop 
       0077b8e9: nop 
       0077b8ea: nop 
       0077b8eb: nop 
- [wrap] caller 0x77b916: rel32 目标=0x7c978a
    >> 0077b916: call 0x7c978a
       0077b91b: pop ecx
       0077b91c: ret 
       0077b91d: nop 
       0077b91e: nop 
       0077b91f: nop 
       0077b920: mov eax, dword ptr [0xb778e0]
       0077b925: mov dword ptr [0xb778d8], 0
       0077b92f: push eax
- [wrap] caller 0x77b956: rel32 目标=0x7c978a
    >> 0077b956: call 0x7c978a
       0077b95b: pop ecx
       0077b95c: ret 
       0077b95d: nop 
       0077b95e: nop 
       0077b95f: nop 
       0077b960: mov eax, dword ptr [0xb73e18]
       0077b965: mov dword ptr [0xb73e10], 0
       0077b96f: push eax
- [wrap] caller 0x77b996: rel32 目标=0x7c978a
    >> 0077b996: call 0x7c978a
       0077b99b: pop ecx
       0077b99c: ret 
       0077b99d: nop 
       0077b99e: nop 
       0077b99f: nop 
       0077b9a0: mov eax, dword ptr [0xb76ae8]
       0077b9a5: mov dword ptr [0xb76ae0], 0
       0077b9af: push eax
- [wrap] caller 0x77b9d6: rel32 目标=0x7c978a
    >> 0077b9d6: call 0x7c978a
       0077b9db: pop ecx
       0077b9dc: ret 
       0077b9dd: nop 
       0077b9de: nop 
       0077b9df: nop 
       0077b9e0: mov eax, dword ptr [0xb77908]
       0077b9e5: mov dword ptr [0xb77900], 0
       0077b9ef: push eax
- [wrap] caller 0x77ba16: rel32 目标=0x7c978a
    >> 0077ba16: call 0x7c978a
       0077ba1b: pop ecx
       0077ba1c: ret 
       0077ba1d: nop 
       0077ba1e: nop 
       0077ba1f: nop 
       0077ba20: mov eax, dword ptr [0xb76528]
       0077ba25: mov dword ptr [0xb76520], 0
       0077ba2f: push eax
- [wrap] caller 0x77baca: rel32 目标=0x7c978a
    >> 0077baca: call 0x7c978a
       0077bacf: add esp, 8
       0077bad2: pop edi
       0077bad3: ret 
       0077bad4: nop 
       0077bad5: nop 
       0077bad6: nop 
       0077bad7: nop 
       0077bad8: nop 
- [wrap] caller 0x77bc9a: rel32 目标=0x7c978a
    >> 0077bc9a: call 0x7c978a
       0077bc9f: add esp, 8
       0077bca2: pop edi
       0077bca3: ret 
       0077bca4: nop 
       0077bca5: nop 
       0077bca6: nop 
       0077bca7: nop 
       0077bca8: nop 
- [wrap] caller 0x77be6a: rel32 目标=0x7c978a
    >> 0077be6a: call 0x7c978a
       0077be6f: add esp, 8
       0077be72: pop edi
       0077be73: ret 
       0077be74: nop 
       0077be75: nop 
       0077be76: nop 
       0077be77: nop 
       0077be78: nop 
- [wrap] caller 0x77c03a: rel32 目标=0x7c978a
    >> 0077c03a: call 0x7c978a
       0077c03f: add esp, 8
       0077c042: pop edi
       0077c043: ret 
       0077c044: nop 
       0077c045: nop 
       0077c046: nop 
       0077c047: nop 
       0077c048: nop 
- [wrap] caller 0x77c20a: rel32 目标=0x7c978a
    >> 0077c20a: call 0x7c978a
       0077c20f: add esp, 8
       0077c212: pop edi
       0077c213: ret 
       0077c214: nop 
       0077c215: nop 
       0077c216: nop 
       0077c217: nop 
       0077c218: nop 
- [wrap] caller 0x77c366: rel32 目标=0x7c978a
    >> 0077c366: call 0x7c978a
       0077c36b: pop ecx
       0077c36c: ret 
       0077c36d: nop 
       0077c36e: nop 
       0077c36f: nop 
       0077c370: mov eax, dword ptr [0xb777a0]
       0077c375: push esi
       0077c376: xor esi, esi
- [wrap] caller 0x77c43a: rel32 目标=0x7c978a
    >> 0077c43a: call 0x7c978a
       0077c43f: add esp, 8
       0077c442: pop edi
       0077c443: ret 
       0077c444: nop 
       0077c445: nop 
       0077c446: nop 
       0077c447: nop 
       0077c448: nop 
- [wrap] caller 0x77c596: rel32 目标=0x7c978a
    >> 0077c596: call 0x7c978a
       0077c59b: pop ecx
       0077c59c: ret 
       0077c59d: nop 
       0077c59e: nop 
       0077c59f: nop 
       0077c5a0: mov eax, dword ptr [0xb765f8]
       0077c5a5: push esi
       0077c5a6: xor esi, esi
- [wrap] caller 0x77c5f6: rel32 目标=0x7c978a
    >> 0077c5f6: call 0x7c978a
       0077c5fb: pop ecx
       0077c5fc: ret 
       0077c5fd: nop 
       0077c5fe: nop 
       0077c5ff: nop 
       0077c600: mov eax, dword ptr [0xb73bd8]
       0077c605: push esi
       0077c606: xor esi, esi
- [wrap] caller 0x77c656: rel32 目标=0x7c978a
    >> 0077c656: call 0x7c978a
       0077c65b: pop ecx
       0077c65c: ret 
       0077c65d: nop 
       0077c65e: nop 
       0077c65f: nop 
       0077c660: mov eax, dword ptr [0xb736f8]
       0077c665: push esi
       0077c666: xor esi, esi
- [wrap] caller 0x77c6b6: rel32 目标=0x7c978a
    >> 0077c6b6: call 0x7c978a
       0077c6bb: pop ecx
       0077c6bc: ret 
       0077c6bd: nop 
       0077c6be: nop 
       0077c6bf: nop 
       0077c6c0: mov eax, dword ptr [0xb76b00]
       0077c6c5: push esi
       0077c6c6: xor esi, esi
- [wrap] caller 0x77c716: rel32 目标=0x7c978a
    >> 0077c716: call 0x7c978a
       0077c71b: pop ecx
       0077c71c: ret 
       0077c71d: nop 
       0077c71e: nop 
       0077c71f: nop 
       0077c720: mov eax, dword ptr [0xb76510]
       0077c725: push esi
       0077c726: xor esi, esi
- [wrap] caller 0x77c776: rel32 目标=0x7c978a
    >> 0077c776: call 0x7c978a
       0077c77b: pop ecx
       0077c77c: ret 
       0077c77d: nop 
       0077c77e: nop 
       0077c77f: nop 
       0077c780: mov eax, dword ptr [0xb73ae8]
       0077c785: push esi
       0077c786: xor esi, esi
- [wrap] caller 0x77c7d6: rel32 目标=0x7c978a
    >> 0077c7d6: call 0x7c978a
       0077c7db: pop ecx
       0077c7dc: ret 
       0077c7dd: nop 
       0077c7de: nop 
       0077c7df: nop 
       0077c7e0: mov eax, dword ptr [0xb77820]
       0077c7e5: push esi
       0077c7e6: xor esi, esi
- [wrap] caller 0x77c836: rel32 目标=0x7c978a
    >> 0077c836: call 0x7c978a
       0077c83b: pop ecx
       0077c83c: ret 
       0077c83d: nop 
       0077c83e: nop 
       0077c83f: nop 
       0077c840: mov eax, dword ptr [0xb73708]
       0077c845: push esi
       0077c846: xor esi, esi
- [wrap] caller 0x77c896: rel32 目标=0x7c978a
    >> 0077c896: call 0x7c978a
       0077c89b: pop ecx
       0077c89c: ret 
       0077c89d: nop 
       0077c89e: nop 
       0077c89f: nop 
       0077c8a0: mov eax, dword ptr [0xb76188]
       0077c8a5: push esi
       0077c8a6: xor esi, esi
- [wrap] caller 0x77c8f6: rel32 目标=0x7c978a
    >> 0077c8f6: call 0x7c978a
       0077c8fb: pop ecx
       0077c8fc: ret 
       0077c8fd: nop 
       0077c8fe: nop 
       0077c8ff: nop 
       0077c900: mov eax, dword ptr [0xb73aa8]
       0077c905: push esi
       0077c906: xor esi, esi
- [wrap] caller 0x77c956: rel32 目标=0x7c978a
    >> 0077c956: call 0x7c978a
       0077c95b: pop ecx
       0077c95c: ret 
       0077c95d: nop 
       0077c95e: nop 
       0077c95f: nop 
       0077c960: mov eax, dword ptr [0xb76980]
       0077c965: push esi
       0077c966: xor esi, esi
- [wrap] caller 0x77c9b6: rel32 目标=0x7c978a
    >> 0077c9b6: call 0x7c978a
       0077c9bb: pop ecx
       0077c9bc: ret 
       0077c9bd: nop 
       0077c9be: nop 
       0077c9bf: nop 
       0077c9c0: mov eax, dword ptr [0xb779b0]
       0077c9c5: push esi
       0077c9c6: xor esi, esi
- [wrap] caller 0x77ca0f: rel32 目标=0x7c978a
    >> 0077ca0f: call 0x7c978a
       0077ca14: pop ecx
       0077ca15: ret 
       0077ca16: nop 
       0077ca17: nop 
       0077ca18: nop 
       0077ca19: nop 
       0077ca1a: nop 
       0077ca1b: nop 
- [wrap] caller 0x77ca3f: rel32 目标=0x7c978a
    >> 0077ca3f: call 0x7c978a
       0077ca44: pop ecx
       0077ca45: ret 
       0077ca46: nop 
       0077ca47: nop 
       0077ca48: nop 
       0077ca49: nop 
       0077ca4a: nop 
       0077ca4b: nop 
- [wrap] caller 0x77caea: rel32 目标=0x7c978a
    >> 0077caea: call 0x7c978a
       0077caef: add esp, 8
       0077caf2: pop edi
       0077caf3: ret 
       0077caf4: nop 
       0077caf5: nop 
       0077caf6: nop 
       0077caf7: nop 
       0077caf8: nop 
- [wrap] caller 0x77ccba: rel32 目标=0x7c978a
    >> 0077ccba: call 0x7c978a
       0077ccbf: add esp, 8
       0077ccc2: pop edi
       0077ccc3: ret 
       0077ccc4: nop 
       0077ccc5: nop 
       0077ccc6: nop 
       0077ccc7: nop 
       0077ccc8: nop 
- [wrap] caller 0x77ce66: rel32 目标=0x7c978a
    >> 0077ce66: call 0x7c978a
       0077ce6b: pop ecx
       0077ce6c: ret 
       0077ce6d: nop 
       0077ce6e: nop 
       0077ce6f: nop 
       0077ce70: mov eax, dword ptr [0xb76ad0]
       0077ce75: push esi
       0077ce76: xor esi, esi
- [wrap] caller 0x77cec6: rel32 目标=0x7c978a
    >> 0077cec6: call 0x7c978a
       0077cecb: pop ecx
       0077cecc: ret 
       0077cecd: nop 
       0077cece: nop 
       0077cecf: nop 
       0077ced0: mov eax, dword ptr [0xb76970]
       0077ced5: push esi
       0077ced6: xor esi, esi
- [wrap] caller 0x77cf1f: rel32 目标=0x7c978a
    >> 0077cf1f: call 0x7c978a
       0077cf24: pop ecx
       0077cf25: ret 
       0077cf26: nop 
       0077cf27: nop 
       0077cf28: nop 
       0077cf29: nop 
       0077cf2a: nop 
       0077cf2b: nop 
- [wrap] caller 0x77cf7f: rel32 目标=0x7c978a
    >> 0077cf7f: call 0x7c978a
       0077cf84: pop ecx
       0077cf85: ret 
       0077cf86: nop 
       0077cf87: nop 
       0077cf88: nop 
       0077cf89: nop 
       0077cf8a: nop 
       0077cf8b: nop 
- [wrap] caller 0x77cfaf: rel32 目标=0x7c978a
    >> 0077cfaf: call 0x7c978a
       0077cfb4: pop ecx
       0077cfb5: ret 
       0077cfb6: nop 
       0077cfb7: nop 
       0077cfb8: nop 
       0077cfb9: nop 
       0077cfba: nop 
       0077cfbb: nop 
- [wrap] caller 0x77cfdf: rel32 目标=0x7c978a
    >> 0077cfdf: call 0x7c978a
       0077cfe4: pop ecx
       0077cfe5: ret 
       0077cfe6: nop 
       0077cfe7: nop 
       0077cfe8: nop 
       0077cfe9: nop 
       0077cfea: nop 
       0077cfeb: nop 
- [wrap] caller 0x77d00f: rel32 目标=0x7c978a
    >> 0077d00f: call 0x7c978a
       0077d014: pop ecx
       0077d015: ret 
       0077d016: nop 
       0077d017: nop 
       0077d018: nop 
       0077d019: nop 
       0077d01a: nop 
       0077d01b: nop 
- [wrap] caller 0x77d03f: rel32 目标=0x7c978a
    >> 0077d03f: call 0x7c978a
       0077d044: pop ecx
       0077d045: ret 
       0077d046: nop 
       0077d047: nop 
       0077d048: nop 
       0077d049: nop 
       0077d04a: nop 
       0077d04b: nop 
- [wrap] caller 0x77d06f: rel32 目标=0x7c978a
    >> 0077d06f: call 0x7c978a
       0077d074: pop ecx
       0077d075: ret 
       0077d076: nop 
       0077d077: nop 
       0077d078: nop 
       0077d079: nop 
       0077d07a: nop 
       0077d07b: nop 
- [wrap] caller 0x77d09f: rel32 目标=0x7c978a
    >> 0077d09f: call 0x7c978a
       0077d0a4: pop ecx
       0077d0a5: ret 
       0077d0a6: nop 
       0077d0a7: nop 
       0077d0a8: nop 
       0077d0a9: nop 
       0077d0aa: nop 
       0077d0ab: nop 
- [wrap] caller 0x77d0cf: rel32 目标=0x7c978a
    >> 0077d0cf: call 0x7c978a
       0077d0d4: pop ecx
       0077d0d5: ret 
       0077d0d6: nop 
       0077d0d7: nop 
       0077d0d8: nop 
       0077d0d9: nop 
       0077d0da: nop 
       0077d0db: nop 
- [wrap] caller 0x77d0ff: rel32 目标=0x7c978a
    >> 0077d0ff: call 0x7c978a
       0077d104: pop ecx
       0077d105: ret 
       0077d106: nop 
       0077d107: nop 
       0077d108: nop 
       0077d109: nop 
       0077d10a: nop 
       0077d10b: nop 
- [wrap] caller 0x77d139: rel32 目标=0x7c978a
    >> 0077d139: call 0x7c978a
       0077d13e: pop ecx
       0077d13f: ret 
       0077d140: mov dword ptr [0xb75e48], 0x7f3f44
       0077d14a: mov ecx, 0xb75e48
       0077d14f: jmp 0x65d460
       0077d154: nop 
       0077d155: nop 
       0077d156: nop 
- [wrap] caller 0x77d17e: rel32 目标=0x7c978a
    >> 0077d17e: call 0x7c978a
       0077d183: pop ecx
       0077d184: ret 
       0077d185: nop 
       0077d186: nop 
       0077d187: nop 
       0077d188: nop 
       0077d189: nop 
       0077d18a: nop 
- [wrap] caller 0x77d1af: rel32 目标=0x7c978a
    >> 0077d1af: call 0x7c978a
       0077d1b4: pop ecx
       0077d1b5: ret 
       0077d1b6: nop 
       0077d1b7: nop 
       0077d1b8: nop 
       0077d1b9: nop 
       0077d1ba: nop 
       0077d1bb: nop 
- [wrap] caller 0x77d9ff: rel32 目标=0x7c978a
    >> 0077d9ff: call 0x7c978a
       0077da04: pop ecx
       0077da05: ret 
       0077da06: nop 
       0077da07: nop 
       0077da08: nop 
       0077da09: nop 
       0077da0a: nop 
       0077da0b: nop 
- [wrap] caller 0x77da2f: rel32 目标=0x7c978a
    >> 0077da2f: call 0x7c978a
       0077da34: pop ecx
       0077da35: ret 
       0077da36: nop 
       0077da37: nop 
       0077da38: nop 
       0077da39: nop 
       0077da3a: nop 
       0077da3b: nop 
- [wrap] caller 0x797c5e: rel32 目标=0x7c978a
    >> 00797c5e: call 0x7c978a
       00797c63: add esp, 4
       00797c66: pop edi
       00797c67: push 0x84cd60
       00797c6c: mov ecx, 0xb76914
       00797c71: call 0x7b5a40
       00797c76: mov ecx, 0xb76918
       00797c7b: push 0x84cd54
       00797c80: call 0x7b5a40
- [wrap] caller 0x7a7ece: rel32 目标=0x7c978a
    >> 007a7ece: call 0x7c978a
       007a7ed3: add esp, 4
       007a7ed6: mov eax, dword ptr [esp + 0xc4]
       007a7edd: push ebx
       007a7ede: push ebp
       007a7edf: push esi
       007a7ee0: test eax, eax
       007a7ee2: push edi
       007a7ee3: jl 0x7a8218
- [wrap] caller 0x7af2cb: rel32 目标=0x7c978a
    >> 007af2cb: call 0x7c978a
       007af2d0: add esp, 4
       007af2d3: mov cl, byte ptr [0xb77f0c]
       007af2d9: mov al, 2
       007af2db: test al, cl
       007af2dd: jne 0x7af303
       007af2df: or cl, al
       007af2e1: push 0x816148
       007af2e6: mov byte ptr [0xb77f0c], cl
- [wrap] caller 0x7af2fb: rel32 目标=0x7c978a
    >> 007af2fb: call 0x7c978a
       007af300: add esp, 4
       007af303: mov cl, byte ptr [0xb77f0c]
       007af309: mov al, 4
       007af30b: test al, cl
       007af30d: jne 0x7af333
       007af30f: or cl, al
       007af311: push 0x84d780
       007af316: mov byte ptr [0xb77f0c], cl
- [wrap] caller 0x7af32b: rel32 目标=0x7c978a
    >> 007af32b: call 0x7c978a
       007af330: add esp, 4
       007af333: mov eax, esi
       007af335: pop esi
       007af336: dec eax
       007af337: je 0x7af381
       007af339: dec eax
       007af33a: je 0x7af37b
       007af33c: dec eax
- [wrap] caller 0x7af367: rel32 目标=0x7c978a
    >> 007af367: call 0x7c978a
       007af36c: add esp, 4
       007af36f: mov eax, 0xb77ef0
       007af374: ret 
       007af375: mov eax, 0xb77f30
       007af37a: ret 
       007af37b: mov eax, 0xb77f08
       007af380: ret 
       007af381: mov eax, 0xb77f20
- [wrap] caller 0x7af3fb: rel32 目标=0x7c978a
    >> 007af3fb: call 0x7c978a
       007af400: add esp, 4
       007af403: mov cl, byte ptr [0xb77ec4]
       007af409: mov al, 2
       007af40b: test al, cl
       007af40d: jne 0x7af433
       007af40f: or cl, al
       007af411: push 0x84d790
       007af416: mov byte ptr [0xb77ec4], cl
- [wrap] caller 0x7af42b: rel32 目标=0x7c978a
    >> 007af42b: call 0x7c978a
       007af430: add esp, 4
       007af433: mov cl, byte ptr [0xb77ec4]
       007af439: mov al, 4
       007af43b: test al, cl
       007af43d: jne 0x7af463
       007af43f: or cl, al
       007af441: push 0x84d78c
       007af446: mov byte ptr [0xb77ec4], cl
- [wrap] caller 0x7af45b: rel32 目标=0x7c978a
    >> 007af45b: call 0x7c978a
       007af460: add esp, 4
       007af463: mov eax, esi
       007af465: pop esi
       007af466: dec eax
       007af467: je 0x7af4b1
       007af469: dec eax
       007af46a: je 0x7af4ab
       007af46c: dec eax
- [wrap] caller 0x7af497: rel32 目标=0x7c978a
    >> 007af497: call 0x7c978a
       007af49c: add esp, 4
       007af49f: mov eax, 0xb77eb0
       007af4a4: ret 
       007af4a5: mov eax, 0xb77f1c
       007af4aa: ret 
       007af4ab: mov eax, 0xb77ec8
       007af4b0: ret 
       007af4b1: mov eax, 0xb77ec0
- [wrap] caller 0x7b009f: rel32 目标=0x7c978a
    >> 007b009f: call 0x7c978a
       007b00a4: pop ecx
       007b00a5: ret 
       007b00a6: nop 
       007b00a7: nop 
       007b00a8: nop 
       007b00a9: nop 
       007b00aa: nop 
       007b00ab: nop 
- [wrap] caller 0x7b00df: rel32 目标=0x7c978a
    >> 007b00df: call 0x7c978a
       007b00e4: pop ecx
       007b00e5: ret 
       007b00e6: nop 
       007b00e7: nop 
       007b00e8: nop 
       007b00e9: nop 
       007b00ea: nop 
       007b00eb: nop 
- [wrap] caller 0x7b0129: rel32 目标=0x7c978a
    >> 007b0129: call 0x7c978a
       007b012e: pop ecx
       007b012f: ret 
       007b0130: mov dword ptr [0xb77f58], 0x7f70ec
       007b013a: mov ecx, 0xb77f58
       007b013f: jmp 0x65d460
       007b0144: nop 
       007b0145: nop 
       007b0146: nop 
- [wrap] caller 0x7b0169: rel32 目标=0x7c978a
    >> 007b0169: call 0x7c978a
       007b016e: pop ecx
       007b016f: ret 
       007b0170: mov dword ptr [0xb77f70], 0x7f70ec
       007b017a: mov ecx, 0xb77f70
       007b017f: jmp 0x65d460
       007b0184: nop 
       007b0185: nop 
       007b0186: nop 
- [wrap] caller 0x7b01a9: rel32 目标=0x7c978a
    >> 007b01a9: call 0x7c978a
       007b01ae: pop ecx
       007b01af: ret 
       007b01b0: mov dword ptr [0xb77f68], 0x7f6f24
       007b01ba: mov ecx, 0xb77f68
       007b01bf: jmp 0x65d460
       007b01c4: nop 
       007b01c5: nop 
       007b01c6: nop 
- [wrap] caller 0x7b01e9: rel32 目标=0x7c978a
    >> 007b01e9: call 0x7c978a
       007b01ee: pop ecx
       007b01ef: ret 
       007b01f0: mov dword ptr [0xb77f78], 0x7f6f24
       007b01fa: mov ecx, 0xb77f78
       007b01ff: jmp 0x65d460
       007b0204: nop 
       007b0205: nop 
       007b0206: nop 
- [cand] caller 0x7cbde4: rel32 目标=0x7cbe1c
    >> 007cbde4: call 0x7cbe1c
       007cbde9: add esp, 0xc
       007cbdec: ret 
       007cbded: push 0
       007cbdef: push 1
       007cbdf1: push dword ptr [esp + 0xc]
       007cbdf5: call 0x7cbe1c
       007cbdfa: add esp, 0xc
       007cbdfd: ret 
- [cand] caller 0x7cbdf5: rel32 目标=0x7cbe1c
    >> 007cbdf5: call 0x7cbe1c
       007cbdfa: add esp, 0xc
       007cbdfd: ret 
       007cbdfe: push 1
       007cbe00: push 0
       007cbe02: push 0
       007cbe04: call 0x7cbe1c
       007cbe09: add esp, 0xc
       007cbe0c: ret 
- [cand] caller 0x7cbe04: rel32 目标=0x7cbe1c
    >> 007cbe04: call 0x7cbe1c
       007cbe09: add esp, 0xc
       007cbe0c: ret 
       007cbe0d: push 1
       007cbe0f: push 1
       007cbe11: push 0
       007cbe13: call 0x7cbe1c
       007cbe18: add esp, 0xc
       007cbe1b: ret 
- [cand] caller 0x7cbe13: rel32 目标=0x7cbe1c
    >> 007cbe13: call 0x7cbe1c
       007cbe18: add esp, 0xc
       007cbe1b: ret 
       007cbe1c: push edi
       007cbe1d: call 0x7cbec1
       007cbe22: push 1
       007cbe24: pop edi
       007cbe25: cmp dword ptr [0xb78204], edi
       007cbe2b: jne 0x7cbe3e

## 7. 反控（错锚调用数必须为 0）
- 错锚 0x7cbe57: capstone 调用数 0, 字节级 E8 命中 0 -> 全为 0: True
- 错锚 0x7c970d: capstone 调用数 0, 字节级 E8 命中 0 -> 全为 0: True
- 错锚 0x7c978b: capstone 调用数 0, 字节级 E8 命中 0 -> 全为 0: True
- 目标落在 .text 边界之外的 E8 调用: 9 条（已从目标命中统计中显式排除）
- 示例（前 8 条）: [('0x409ff2', '-0x3f3a5f82'), ('0x52eb58', '0x46533e39'), ('0x52ebc1', '-0x1d1f13e8'), ('0x5a0074', '-0x2ba5a599'), ('0x6dfe39', '-0x168e0155'), ('0x70e915', '-0x172c1676'), ('0x783b68', '-0x5874c59'), ('0x7ca1d8', '-0xf82e182')]

## 8. 假设裁定
- H1（循环属独立 teardown 函数，且其直接调用者与 0x7c970c 直接调用者有可复算交集）: False
- H2（0x7c970c 末尾直接 call/jmp/fallthrough 进入循环）: False
- H3（静态证据不足）: True
- 裁定: H3
- 排除理由:
  - H1 不成立：入口候选、候选调用者或 reg/loop 调用者交集至少一项为空。
  - H2 不成立：0x7c970c 函数体内未发现指向循环入口/候选入口的 call 或 jmp，末 ret 也不与入口相邻。

## 9. 仍缺证据
- 本轮为纯静态字节级取证；未验证运行期何时实际调用（禁止启动 gamemd.exe）。
- 间接调用（通过函数指针表 / IAT thunk 转入候选入口）不在 E8 直接调用统计范围内。
- 线性扫描起点为 .text 首字节；若节区内存在未被 skipdata 正确跨越的对齐噪声，可能漏掉个别 E8，故本报告同时给出字节级独立扫描交叉验证。
- 交集只证明字节级可复算的同一上层入口，不证明执行时序上的先后关系。

## 10. 收口统计
- EXE sha256 长度: 64；.text sha256 长度: 64
- E8 直接调用总数: 68253；关注窗口指令记录: 1115；detail 窗口: 循环 36 条 / 0x7c970c 40 条
- EVIDENCE.md 行数将在写盘后统计

--- APPENDIX A（补充单遍取证，同一 EXE） ---
- EXE sha256（复核）: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- A.1 入口 0x7cbe1c 至循环 0x7cbe56 完整区间 detail 反汇编（判断 0x7cbe43 push ebx 是否独立入口）
    007cbe1c: 57                 push edi
    007cbe1d: e89f000000         call 0x7cbec1
    007cbe22: 6a01               push 1
    007cbe24: 5f                 pop edi
    007cbe25: 393d0482b700       cmp dword ptr [0xb78204], edi
    007cbe2b: 7511               jne 0x7cbe3e
    007cbe2d: ff742408           push dword ptr [esp + 8]
    007cbe31: ff15a4117e00       call dword ptr [0x7e11a4]
    007cbe37: 50                 push eax
    007cbe38: ff15b0117e00       call dword ptr [0x7e11b0]
    007cbe3e: 837c240c00         cmp dword ptr [esp + 0xc], 0
    007cbe43: 53                 push ebx
    007cbe44: 8b5c2414           mov ebx, dword ptr [esp + 0x14]
    007cbe48: 893d0082b700       mov dword ptr [0xb78200], edi
    007cbe4e: 881dfc81b700       mov byte ptr [0xb781fc], bl
    007cbe54: 753c               jne 0x7cbe92
    007cbe56: a1c08bb700         mov eax, dword ptr [0xb78bc0]
- A.2 0x7c970c 内两个 0x7cbeXX 调用目标 0x7cbec1 / 0x7cbeca 的函数体
  目标 0x7cbec1:
    007cbec1: 6a0d               push 0xd
    007cbec3: e82d1b0000         call 0x7cd9f5
    007cbec8: 59                 pop ecx
    007cbec9: c3                 ret 
    007cbeca: 6a0d               push 0xd
    007cbecc: e8851b0000         call 0x7cda56
    007cbed1: 59                 pop ecx
    007cbed2: c3                 ret 
    007cbed3: 56                 push esi
    007cbed4: 8b742408           mov esi, dword ptr [esp + 8]
    007cbed8: 3b74240c           cmp esi, dword ptr [esp + 0xc]
    007cbedc: 730d               jae 0x7cbeeb
    007cbede: 8b06               mov eax, dword ptr [esi]
    007cbee0: 85c0               test eax, eax
  目标 0x7cbeca:
    007cbeca: 6a0d               push 0xd
    007cbecc: e8851b0000         call 0x7cda56
    007cbed1: 59                 pop ecx
    007cbed2: c3                 ret 
    007cbed3: 56                 push esi
    007cbed4: 8b742408           mov esi, dword ptr [esp + 8]
    007cbed8: 3b74240c           cmp esi, dword ptr [esp + 0xc]
    007cbedc: 730d               jae 0x7cbeeb
    007cbede: 8b06               mov eax, dword ptr [esi]
    007cbee0: 85c0               test eax, eax
    007cbee2: 7402               je 0x7cbee6
    007cbee4: ffd0               call eax
    007cbee6: 83c604             add esi, 4
    007cbee9: ebed               jmp 0x7cbed8
- A.3 入口候选 0x7cbe1c 的 4 个直接调用者所属上层函数范围（最近 ret 边界与 prologue）
    caller 0x7cbde4: 向前最近 ret = 0x7cbddb，故与入口候选同一上层函数的起点 >= 0x7cbddc
    caller 0x7cbdf5: 向前最近 ret = 0x7cbdec，故与入口候选同一上层函数的起点 >= 0x7cbded
    caller 0x7cbe04: 向前最近 ret = 0x7cbdfd，故与入口候选同一上层函数的起点 >= 0x7cbdfe
    caller 0x7cbe13: 向前最近 ret = 0x7cbe0c，故与入口候选同一上层函数的起点 >= 0x7cbe0d
- A.4 上层函数（ret 0x7cbe1b 之前一段）内是否存在对 0x7c970c / 0x7c978a / 0x7cbe1c 的 E8 调用
    007cbd02: ff506a             call dword ptr [eax + 0x6a]
    007cbd08: ff15c4117e00       call dword ptr [0x7e11c4]
    007cbd23: e8178a0000         call 0x7d473f
    007cbd3a: ff15c4117e00       call dword ptr [0x7e11c4]
    007cbd58: e8fd890000         call 0x7d475a
    007cbd6f: ff15c4117e00       call dword ptr [0x7e11c4]
    007cbd8d: e87f8a0000         call 0x7d4811
    007cbda4: ff15c4117e00       call dword ptr [0x7e11c4]
    007cbdb8: ffd0               call eax
    007cbdc4: e80a010000         call 0x7cbed3
    007cbdd3: e8fb000000         call 0x7cbed3
    007cbde4: e833000000         call 0x7cbe1c   <-- 命中关注目标 0x7cbe1c
    007cbdf5: e822000000         call 0x7cbe1c   <-- 命中关注目标 0x7cbe1c
    007cbe04: e813000000         call 0x7cbe1c   <-- 命中关注目标 0x7cbe1c
    007cbe13: e804000000         call 0x7cbe1c   <-- 命中关注目标 0x7cbe1c
- A.5 入口函数 0x7cbe1c..0x7cbeae 内是否存在对 0x7c970c / 0x7c978a 的 E8 调用（注册/退场是否同体）
    命中 0 处: []
- A.6 0x7cbe43（push ebx 次候选）的直接 E8 调用者数量（字节级）
    0x7cbe1c: 4 处 -> ['0x7cbde4', '0x7cbdf5', '0x7cbe04', '0x7cbe13']
    0x7cbe43: 0 处 -> []
- A.7 修正后的假设裁定
    H1 第一个前提（循环属独立 teardown 函数，入口 0x7cbe1c 由 ret 0x7cbe1b + push edi prologue + 4 个直接 E8 交叉引用支持）: 成立。
    H1 第二个前提（该函数直接调用者与 0x7c970c 直接调用者有交集）: 不成立（callers(0x7c970c)={0x7c978e}，callers(0x7cbe1c)={0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13}，交集为空）。
    H2: 不成立（0x7c970c 以 ret 0x7c9789 结束，函数体内无 call/jmp 到 0x7cbe1c 或循环 0x7cbe56；其内部 0x7cbec1/0x7cbeca 为独立小函数，见 A.2）。
    H3（静态证据不足，不能定位入口或调用者）: 不成立——入口与调用者均已字节级定位。
    综合裁定: H1 结构前提成立但交集判据被否证；H2、H3 均否证。结论为“注册与退场不在同一 E8 直接调用者集合内，也不由 0x7c970c 直接转入”，非“证据不足”。原第 8 节 H3 裁定以此修正为准。
- A.8 仍缺证据: 间接调用（函数指针/IAT/虚表）层面无法由 E8 rel32 扫描覆盖；运行期时序未验证（禁止启动 gamemd.exe）。
