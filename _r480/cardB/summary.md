# S480-R480-B2 · LoadLibraryA / GetModuleFileNameA 一次取证收敛

- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- Size: `4825360` bytes; ImageBase: `0x400000`
- .text VA: `0x401000` .. `0x7e038d` (virtual `0x3df38d`, raw `0x3e0000`@`0x1000`)
- 工具: pefile `2024.8.26`, capstone `5.0.7`

## 1. PE import 独立推导

| API | idx | hint | IAT VA | hint/name RVA | thunk 16B | OFT raw4 | IAT raw4 |
|---|---|---|---|---|---|---|---|
| LoadLibraryA | 84 | 0x1c2 | 0x7e1220 | 0x7943a8 | `c2014c6f61644c696272617279410000` | `a8437900` | `f4fa4000` |
  - thunk 解码: hint=0x1c2, name=`LoadLibraryA`, name_offset=0x4983aa
| GetModuleFileNameA | 54 | 0x124 | 0x7e11a8 | 0x794162 | `24014765744d6f64756c6546696c654e` | `62417900` | `68fb4000` |
  - thunk 解码: hint=0x124, name=`GetModuleFileNameA`, name_offset=0x498164

- GetProcAddress: idx=96 hint=0x13e IAT=0x7e1250
- HeapFree (正控): idx=107 hint=0x19f IAT=0x7e127c
- KERNEL32.dll 导入总数: 162

## 2. ff15 / ff25 裸锚与正反控

| API | IAT | ff15 真实 | ff25 真实 | 错锚+1 | 错锚+2 | 末字节01 | deadbeef | bad_modrm |
|---|---|---|---|---|---|---|---|---|
| LoadLibraryA | 0x7e1220 | 3 | 1 | 0 | 0 | 0 | 0 | 36 |
| GetModuleFileNameA | 0x7e11a8 | 7 | 1 | 0 | 0 | 0 | 0 | 36 |
| HeapFree | 0x7e127c | 4 | 1 | 0 | 0 | 0 | 0 | 36 |

- **LoadLibraryA** ff15: 0x4aecd8,0x4c860e,0x7daeb1
- **LoadLibraryA** ff25: 0x7c8446
- **GetModuleFileNameA** ff15: 0x4c86d1,0x6bb3ae,0x6bbfdb,0x6c7786,0x74fdef,0x7d5b9c,0x7d5f9e
- **GetModuleFileNameA** ff25: 0x7c8476
- **HeapFree** ff15: 0x7c9428,0x7cfaac,0x7cfea9,0x7d034f
- **HeapFree** ff25: 0x7dce62

- 反控判据: 错锚+1/+2、末字节01、deadbeef 全为 0；HeapFree 正控 ff15=4 > 0 → PASS

## 3. 单站点 detail 解码（前3条 / 命中 / 后5条）

### LoadLibraryA@0x4aecd8
- 命中: `call dword ptr [0x7e1220]` @ `ff1520127e00`，对齐回退 back=4，IAT 匹配=True
  - before `0x4aecd4`: `push edi`
  - before `0x4aecd5`: `push ecx`
  - before `0x4aecd6`: `xor esi, esi`
  - after  `0x4aecde`: `mov edi, eax`
  - after  `0x4aece0`: `test edi, edi`
  - after  `0x4aece2`: `je 0x4aed3c`
  - after  `0x4aece4`: `push 0x8201d4`
  - after  `0x4aece9`: `push edi`
- 参数来源: 0x4aecd4 `push edi`, 0x4aecd5 `push ecx`
- EAX 首次消费: 0x4aecde `mov edi, eax`
- 窗口内 IAT 引用: 0x10,0x14,0xffff,0x4aed35,0x4aed3c,0x7e1220,0x7e1224,0x7e1250,0x8201d4；动态 EAX 标记: 0x4aed17 `call eax`

### LoadLibraryA@0x4c860e
- 命中: `call dword ptr [0x7e1220]` @ `ff1520127e00`，对齐回退 back=8，IAT 匹配=True
  - before `0x4c8606`: `add bl, dh`
  - before `0x4c8608`: `stosd dword ptr es:[edi], eax`
  - before `0x4c8609`: `push 0x822174`
  - after  `0x4c8614`: `mov ebp, eax`
  - after  `0x4c8616`: `test ebp, ebp`
  - after  `0x4c8618`: `mov dword ptr [esp + 0x30], ebp`
  - after  `0x4c861c`: `je 0x4c864f`
  - after  `0x4c861e`: `push 0x822140`
- 参数来源: 0x4c8609 `push 0x822174`
- EAX 首次消费: 0x4c8614 `mov ebp, eax`
- 窗口内 IAT 引用: 0x4,0x4068e0,0x4c863b,0x4c864f,0x4c865c,0x4c8669,0x7e11a4,0x7e1200,0x7e1220,0x7e1250,0x820e64,0x822120,0x822140,0x822174,0x8b3a88,0x8b3a90,0x8b3a98；动态 EAX 标记: 无

### LoadLibraryA@0x7daeb1
- 命中: `call dword ptr [0x7e1220]` @ `ff1520127e00`，对齐回退 back=8，IAT 匹配=True
  - before `0x7daea9`: `push edi`
  - before `0x7daeaa`: `jne 0x7daeee`
  - before `0x7daeac`: `push 0x7fa368`
  - after  `0x7daeb7`: `mov edi, eax`
  - after  `0x7daeb9`: `cmp edi, ebx`
  - after  `0x7daebb`: `je 0x7daf24`
  - after  `0x7daebd`: `mov esi, dword ptr [0x7e1250]`
  - after  `0x7daec3`: `push 0x7fa35c`
- 参数来源: 0x7daea9 `push edi`, 0x7daeac `push 0x7fa368`
- EAX 首次消费: 0x7daeb7 `mov edi, eax`
- 窗口内 IAT 引用: 0x7daeee,0x7daf0d,0x7daf24,0x7e1220,0x7e1250,0x7fa338,0x7fa34c,0x7fa35c,0x7fa368,0xb78580,0xb78584,0xb78588；动态 EAX 标记: 无

### LoadLibraryA@0x7c8446
- 命中: `jmp dword ptr [0x7e1220]` @ `ff2520127e00`，对齐回退 back=10，IAT 匹配=True
  - before `0x7c843c`: `sbb al, 0x12`
  - before `0x7c843e`: `jle 0x7c8440`
  - before `0x7c8440`: `jmp dword ptr [0x7e1224]`
  - after  `0x7c844c`: `jmp dword ptr [0x7e1210]`
  - after  `0x7c8452`: `jmp dword ptr [0x7e1218]`
  - after  `0x7c8458`: `jmp dword ptr [0x7e1214]`
  - after  `0x7c845e`: `jmp dword ptr [0x7e115c]`
  - after  `0x7c8464`: `jmp dword ptr [0x7e11b4]`
- 参数来源: 无
- EAX 首次消费: 后 5 条内无
- 窗口内 IAT 引用: 0x12,0x7c8440,0x7e10d0,0x7e10d4,0x7e10d8,0x7e10dc,0x7e1134,0x7e1138,0x7e115c,0x7e1160,0x7e119c,0x7e11a0,0x7e11a4,0x7e11a8,0x7e11ac,0x7e11b4,0x7e1210,0x7e1214,0x7e1218,0x7e1220,0x7e1224；动态 EAX 标记: 无

### GetModuleFileNameA@0x4c86d1
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=5，IAT 匹配=True
  - before `0x4c86cc`: `add byte ptr [eax], al`
  - before `0x4c86ce`: `push eax`
  - before `0x4c86cf`: `push 0`
  - after  `0x4c86d7`: `mov eax, dword ptr [0x8b3a94]`
  - after  `0x4c86dc`: `test eax, eax`
  - after  `0x4c86de`: `je 0x4c8701`
  - after  `0x4c86e0`: `push 0`
  - after  `0x4c86e2`: `push 0`
- 参数来源: 0x4c86ce `push eax`, 0x4c86cf `push 0`
- EAX 首次消费: 0x4c86d7 `mov eax, dword ptr [0x8b3a94]`
- 窗口内 IAT 引用: 0x0,0x10,0x4068e0,0x4c8701,0x4c871b,0x4c8770,0x7e11a8,0x8220d4,0x8b3a94,0xc0000005,0xffffffff；动态 EAX 标记: 无

### GetModuleFileNameA@0x6bb3ae
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=4，IAT 匹配=True
  - before `0x6bb3aa`: `add byte ptr [eax], al`
  - before `0x6bb3ac`: `push eax`
  - before `0x6bb3ad`: `push ecx`
  - after  `0x6bb3b4`: `mov esi, dword ptr [0x7e15e0]`
  - after  `0x6bb3ba`: `lea edx, [esp + 0x19c]`
  - after  `0x6bb3c1`: `push 0x27`
  - after  `0x6bb3c3`: `push edx`
  - after  `0x6bb3c4`: `push 0x7e9520`
- 参数来源: 0x6bb3ac `push eax`, 0x6bb3ad `push ecx`
- EAX 首次消费: 0x6bb3d1 `lea eax, [esp + 0x18]`
- 窗口内 IAT 引用: 0x0,0x27,0x7e11a8,0x7e124c,0x7e15e0,0x7e9510,0x7e9520,0xffffffff；动态 EAX 标记: 无

### GetModuleFileNameA@0x6bbfdb
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=8，IAT 匹配=True
  - before `0x6bbfd3`: `lea eax, [ebp - 0x5f8]`
  - before `0x6bbfd9`: `push eax`
  - before `0x6bbfda`: `push edi`
  - after  `0x6bbfe1`: `mov ebx, 1`
  - after  `0x6bbfe6`: `mov edi, ebx`
  - after  `0x6bbfe8`: `mov dword ptr [ebp - 0x1c], edi`
  - after  `0x6bbfeb`: `lea ecx, [ebp - 0x5f8]`
  - after  `0x6bbff1`: `mov dword ptr [ebp - 0x174], ecx`
- 参数来源: 0x6bbfd9 `push eax`, 0x6bbfda `push edi`
- EAX 首次消费: 0x6bc00e `test eax, eax`
- 窗口内 IAT 引用: 0x0,0x1,0x4,0x8,0x14,0x6bc00e,0x6bc033,0x727cf0,0x7c9cc2,0x7e11a8,0x830a14；动态 EAX 标记: 无

### GetModuleFileNameA@0x6c7786
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=4，IAT 匹配=True
  - before `0x6c7782`: `add byte ptr [eax], al`
  - before `0x6c7784`: `push eax`
  - before `0x6c7785`: `push ecx`
  - after  `0x6c778c`: `lea edx, [esp + 0x284]`
  - after  `0x6c7793`: `or esi, 0xffffffff`
  - after  `0x6c7796`: `push edx`
  - after  `0x6c7797`: `lea ecx, [esp + 0x48]`
  - after  `0x6c779b`: `mov byte ptr [esp + 0x4c], 0`
- 参数来源: 0x6c7784 `push eax`, 0x6c7785 `push ecx`
- EAX 首次消费: 0x6c77df `mov eax, dword ptr [esp + 0x58]`
- 窗口内 IAT 引用: 0x0,0x1,0x65cac0,0x65cb50,0x6c7843,0x7e1150,0x7e11a8,0x7f0904,0xffffffff；动态 EAX 标记: 无

### GetModuleFileNameA@0x74fdef
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=9，IAT 匹配=True
  - before `0x74fde6`: `push eax`
  - before `0x74fde7`: `push ecx`
  - before `0x74fde8`: `mov byte ptr [0x846358], 0`
  - after  `0x74fdf5`: `test eax, eax`
  - after  `0x74fdf7`: `jbe 0x74fee3`
  - after  `0x74fdfd`: `lea edx, [esp + 0xc]`
  - after  `0x74fe01`: `lea eax, [esp + 0x90]`
  - after  `0x74fe08`: `push edx`
- 参数来源: 0x74fde6 `push eax`, 0x74fde7 `push ecx`
- EAX 首次消费: 0x74fdf5 `test eax, eax`
- 窗口内 IAT 引用: 0x0,0x1,0x4,0x74fecc,0x74fee3,0x7c89e0,0x7c89e6,0x7c89ec,0x7c8e17,0x7e11a8,0x846358,0x84639c；动态 EAX 标记: 无

### GetModuleFileNameA@0x7d5b9c
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=4，IAT 匹配=True
  - before `0x7d5b98`: `add byte ptr [eax], al`
  - before `0x7d5b9a`: `push esi`
  - before `0x7d5b9b`: `push ebx`
  - after  `0x7d5ba2`: `mov eax, dword ptr [0xb78ba8]`
  - after  `0x7d5ba7`: `mov dword ptr [0xb781f4], esi`
  - after  `0x7d5bad`: `mov edi, esi`
  - after  `0x7d5baf`: `cmp byte ptr [eax], bl`
  - after  `0x7d5bb1`: `je 0x7d5bb5`
- 参数来源: 0x7d5b9a `push esi`, 0x7d5b9b `push ebx`
- EAX 首次消费: 0x7d5ba2 `mov eax, dword ptr [0xb78ba8]`
- 窗口内 IAT 引用: 0x8,0x14,0x18,0x7c9430,0x7cd917,0x7d5bb5,0x7d5be5,0x7d5c12,0x7e11a8,0xb781dc,0xb781f4,0xb78ba8；动态 EAX 标记: 无

### GetModuleFileNameA@0x7d5f9e
- 命中: `call dword ptr [0x7e11a8]` @ `ff15a8117e00`，对齐回退 back=5，IAT 匹配=True
  - before `0x7d5f99`: `add byte ptr [eax], al`
  - before `0x7d5f9b`: `push eax`
  - before `0x7d5f9c`: `push 0`
  - after  `0x7d5fa4`: `test eax, eax`
  - after  `0x7d5fa6`: `jne 0x7d5fbb`
  - after  `0x7d5fa8`: `lea eax, [ebp - 0x1a4]`
  - after  `0x7d5fae`: `push 0x7f9c5c`
  - after  `0x7d5fb3`: `push eax`
- 参数来源: 0x7d5f9b `push eax`, 0x7d5f9c `push 0`
- EAX 首次消费: 0x7d5fa4 `test eax, eax`
- 窗口内 IAT 引用: 0x0,0x3,0x10,0x3b,0x3c,0x7c91d0,0x7d15a0,0x7d4bf0,0x7d5fbb,0x7d5ffe,0x7e11a8,0x7f9c3c,0x7f9c58,0x7f9c5c；动态 EAX 标记: 无

### GetModuleFileNameA@0x7c8476
- 命中: `jmp dword ptr [0x7e11a8]` @ `ff25a8117e00`，对齐回退 back=10，IAT 匹配=True
  - before `0x7c846c`: `pushal`
  - before `0x7c846d`: `adc dword ptr [esi], edi`
  - before `0x7c8470`: `jmp dword ptr [0x7e11ac]`
  - after  `0x7c847c`: `jmp dword ptr [0x7e11a4]`
  - after  `0x7c8482`: `jmp dword ptr [0x7e11a0]`
  - after  `0x7c8488`: `jmp dword ptr [0x7e119c]`
  - after  `0x7c848e`: `jmp dword ptr [0x7e10d0]`
  - after  `0x7c8494`: `jmp dword ptr [0x7e1134]`
- 参数来源: 无
- EAX 首次消费: 后 5 条内无
- 窗口内 IAT 引用: 0x7e10d0,0x7e10d4,0x7e10d8,0x7e10dc,0x7e10e0,0x7e10e4,0x7e10e8,0x7e10ec,0x7e10f0,0x7e10f4,0x7e10f8,0x7e10fc,0x7e1134,0x7e1138,0x7e119c,0x7e11a0,0x7e11a4,0x7e11a8,0x7e11ac；动态 EAX 标记: 无

### HeapFree@0x7c9428
- 命中: `call dword ptr [0x7e127c]` @ `ff157c127e00`，对齐回退 back=9，IAT 匹配=True
  - before `0x7c941f`: `push esi`
  - before `0x7c9420`: `push 0`
  - before `0x7c9422`: `push dword ptr [0xb78b9c]`
  - after  `0x7c942e`: `pop esi`
  - after  `0x7c942f`: `ret`
  - after  `0x7c9430`: `push dword ptr [0xb782c4]`
  - after  `0x7c9436`: `push dword ptr [esp + 8]`
  - after  `0x7c943a`: `call 0x7c9442`
- 参数来源: 0x7c941f `push esi`, 0x7c9420 `push 0`, 0x7c9422 `push dword ptr [0xb78b9c]`
- EAX 首次消费: 0x7c9452 `test eax, eax`
- 窗口内 IAT 引用: 0x0,0x9,0xc,0x7c9442,0x7c9449,0x7c946b,0x7c946d,0x7c946e,0x7c949d,0x7cd9f5,0x7cda56,0x7cfb13,0x7d06e8,0x7e127c,0x87c584,0xb782c4,0xb78b9c,0xffffffe0；动态 EAX 标记: 无

### HeapFree@0x7cfaac
- 命中: `call dword ptr [0x7e127c]` @ `ff157c127e00`，对齐回退 back=10，IAT 匹配=True
  - before `0x7cfaa2`: `jo 0x7cfab4`
  - before `0x7cfaa4`: `push 0`
  - before `0x7cfaa6`: `push dword ptr [0xb78b9c]`
  - after  `0x7cfab2`: `mov eax, dword ptr [0xb78b94]`
  - after  `0x7cfab7`: `mov edx, dword ptr [0xb78b98]`
  - after  `0x7cfabd`: `lea eax, [eax + eax*4]`
  - after  `0x7cfac0`: `shl eax, 2`
  - after  `0x7cfac3`: `mov ecx, eax`
- 参数来源: 0x7cfaa4 `push 0`, 0x7cfaa6 `push dword ptr [0xb78b9c]`
- EAX 首次消费: 0x7cfab2 `mov eax, dword ptr [0xb78b94]`
- 窗口内 IAT 引用: 0x0,0x2,0xc,0x14,0x7ca090,0x7cfab4,0x7cfaf2,0x7cfb03,0x7e127c,0xb78b88,0xb78b8c,0xb78b90,0xb78b94,0xb78b98,0xb78b9c；动态 EAX 标记: 无

### HeapFree@0x7cfea9
- 命中: `call dword ptr [0x7e127c]` @ `ff157c127e00`，对齐回退 back=9，IAT 匹配=True
  - before `0x7cfea0`: `jbe 0x7cfeb2`
  - before `0x7cfea2`: `push edi`
  - before `0x7cfea3`: `push dword ptr [0xb78b9c]`
  - after  `0x7cfeaf`: `xor eax, eax`
  - after  `0x7cfeb1`: `jmp 0x7cfeca`
  - after  `0x7cfeb3`: `or dword ptr [esi + 8], 0xffffffff`
  - after  `0x7cfeb7`: `mov dword ptr [esi], edi`
  - after  `0x7cfeb9`: `mov dword ptr [esi + 4], edi`
- 参数来源: 0x7cfea2 `push edi`, 0x7cfea3 `push dword ptr [0xb78b9c]`
- EAX 首次消费: 0x7cfeaf `xor eax, eax`
- 窗口内 IAT 引用: 0x1,0x4,0x8,0xf,0x3f,0x204,0x1000,0x7cfeb2,0x7cfeca,0x7cfedf,0x7cfee8,0x7cfefd,0x7e127c,0xb78b94,0xb78b9c,0xffffffff；动态 EAX 标记: 无

### HeapFree@0x7d034f
- 命中: `call dword ptr [0x7e127c]` @ `ff157c127e00`，对齐回退 back=10，IAT 匹配=True
  - before `0x7d0345`: `jo 0x7d0357`
  - before `0x7d0347`: `push 0`
  - before `0x7d0349`: `push dword ptr [0xb78b9c]`
  - after  `0x7d0355`: `mov eax, dword ptr [0xb78b94]`
  - after  `0x7d035a`: `mov edx, dword ptr [0xb78b98]`
  - after  `0x7d0360`: `lea eax, [eax + eax*4]`
  - after  `0x7d0363`: `shl eax, 2`
  - after  `0x7d0366`: `mov ecx, eax`
- 参数来源: 0x7d0347 `push 0`, 0x7d0349 `push dword ptr [0xb78b9c]`
- EAX 首次消费: 0x7d0355 `mov eax, dword ptr [0xb78b94]`
- 窗口内 IAT 引用: 0x0,0x2,0xc,0x13c,0x7ca090,0x7d0357,0x7d03bf,0x7d067c,0x7e127c,0x7e129c,0xb78b90,0xb78b94,0xb78b98,0xb78b9c,0xffffffff；动态 EAX 标记: 无

### HeapFree@0x7dce62
- 命中: `jmp dword ptr [0x7e127c]` @ `ff257c127e00`，对齐回退 back=3，IAT 匹配=True
  - before `0x7dce5f`: `pop esi`
  - before `0x7dce60`: `ret`
  - before `0x7dce61`: `int3`
  - after  `0x7dce68`: `jmp dword ptr [0x7e1278]`
  - after  `0x7dce6e`: `jmp dword ptr [0x7e1274]`
  - after  `0x7dce74`: `jmp dword ptr [0x7e1284]`
  - after  `0x7dce7a`: `jmp dword ptr [0x7e1268]`
  - after  `0x7dce80`: `jmp dword ptr [0x7e1280]`
- 参数来源: 无
- EAX 首次消费: 后 5 条内无
- 窗口内 IAT 引用: 0x7e1268,0x7e1274,0x7e1278,0x7e127c,0x7e1280,0x7e1284,0x7e1288,0x7e1290,0x7e1294,0x7e1298,0x7e129c,0x7e12a0,0x7e12a4,0x7e12a8,0x7e12ac,0x7e12b0,0x7e1330,0x7e134c；动态 EAX 标记: 无

## 4. R479 站点字节核验与调度卡地址差异

| 地址 | 6B | 与 GetProcAddress ff15 模式一致 |
|---|---|---|
| 0x48dd7a | `ff1550127e00` | 是 |
| 0x48ecea | `7e00eb0233c0` | 否 |
| 0x4aecea | `ff1550127e00` | 是 |
| 0x6bc391 | `ff1550127e00` | 是 |
| 0x7ceb14 | `ff1550127e00` | 是 |

- 调度卡写 `0x48ecea`（字节 `7e00eb0233c0`，匹配=False）；R479 cardA 实测 `0x4aecea`（字节 `ff1550127e00`，匹配=True）。
- B2 card writes 0x48ECEA; R479 cardA verified GetProcAddress site is 0x4AECEA. Both were checked; pairwise table uses the verified set and also lists the card site.

## 5. 与 R479 逐对同函数性（距离 / ret-int3 边界 / 判定）

| 目标站点 | R479 | 有符号距离 | 绝对距离 | 跨 ret/int3 | 对齐命中 | 同函数判定 | 已核验边界 |
|---|---|---|---|---|---|---|---|
| 0x4aecd8 | 0x48dd7a | -135006 | 135006 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x48f30d(2v),0x49d469(3v),0x4a23e1(2v),0x4a4add(5v) |
| 0x4aecd8 | 0x4aecea | +18 | 18 | False | 15 | SAME_FUNCTION | 无 |
| 0x4aecd8 | 0x6bc391 | +2152121 | 2152121 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x4e799c(3v),0x55f8b0(3v),0x5c0994(3v),0x5fdf05(6v),0x636ded(6v) |
| 0x4aecd8 | 0x7ceb14 | +3276348 | 3276348 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x5129b9(8v),0x5f1953(6v),0x6b973d(6v),0x72558c(5v),0x777ab0(8v) |
| 0x4aecd8 | 0x48ecea | -131054 | 131054 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x4912fc(8v),0x49b448(7v),0x49f107(4v),0x4a0b82(2v),0x4a322b(7v),0x4a5036(6v),0x4a7c85(5v) |
| 0x4c860e | 0x48dd7a | -239764 | 239764 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4965df(2v),0x49f9a0(4v),0x4a3b32(7v),0x4a86d0(8v),0x4b4def(6v),0x4baffc(7v),0x4c4240(4v) |
| 0x4c860e | 0x4aecea | -104740 | 104740 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x4b4d9d(7v),0x4b675b(4v),0x4b9c4d(5v),0x4c1d69(7v),0x4c4da2(6v),0x4c6549(6v) |
| 0x4c860e | 0x6bc391 | +2047363 | 2047363 | True | - | DIFFERENT_FUNCTION | 0x4c8fdb(5v),0x53c3b0(6v),0x588ff9(8v),0x604794(8v),0x63b07f(3v) |
| 0x4c860e | 0x7ceb14 | +3171590 | 3171590 | True | - | DIFFERENT_FUNCTION | 0x4c8fdb(5v),0x52f680(2v),0x599ebf(4v),0x5ff1c6(4v) |
| 0x4c860e | 0x48ecea | -235812 | 235812 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x49b316(5v),0x4a0463(2v),0x4a4772(4v),0x4b59d0(6v),0x4bbc45(6v),0x4c4b16(8v) |
| 0x7daeb1 | 0x48dd7a | -3461431 | 3461431 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4f77ad(4v),0x55d877(5v),0x5e99b8(5v),0x72c4f5(6v),0x78734f(7v) |
| 0x7daeb1 | 0x4aecea | -3326407 | 3326407 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x5178a2(7v),0x58bd2c(4v),0x65d683(6v),0x6c9520(4v) |
| 0x7daeb1 | 0x6bc391 | -1174304 | 1174304 | True | - | DIFFERENT_FUNCTION | 0x6e4d9c(3v),0x719e19(4v),0x73030f(2v),0x75a0dc(7v) |
| 0x7daeb1 | 0x7ceb14 | -50077 | 50077 | True | - | DIFFERENT_FUNCTION | 0x7ceb22(6v),0x7cf6ac(8v),0x7d16da(3v),0x7d3885(3v),0x7d4faa(7v),0x7d7490(7v),0x7d8181(6v),0x7d96a7(5v) |
| 0x7daeb1 | 0x48ecea | -3457479 | 3457479 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x55ec35(3v),0x5eaa07(4v),0x6be574(2v),0x72c721(7v) |
| 0x7c8446 | 0x48dd7a | -3385036 | 3385036 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4f18a6(8v),0x554c5f(3v),0x5d688d(6v),0x63656f(6v),0x69e5bf(6v),0x7109a2(5v),0x765c81(6v) |
| 0x7c8446 | 0x4aecea | -3250012 | 3250012 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x510ba2(6v),0x5e995b(6v),0x644ab2(4v),0x6acb31(5v),0x71a356(6v) |
| 0x7c8446 | 0x6bc391 | -1097909 | 1097909 | True | - | DIFFERENT_FUNCTION | 0x6dbb53(5v),0x727ef0(6v),0x77d96a(6v) |
| 0x7c8446 | 0x7ceb14 | +26318 | 26318 | True | - | DIFFERENT_FUNCTION | 0x7c91ce(8v),0x7cb2f9(2v),0x7cbbda(5v),0x7cc652(8v),0x7cd988(8v) |
| 0x7c8446 | 0x48ecea | -3381084 | 3381084 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x4f3fcd(7v),0x5567d2(4v),0x5d8a87(3v),0x69ed1c(6v),0x765e70(7v) |
| 0x4c86d1 | 0x48dd7a | -239959 | 239959 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4965df(2v),0x49f9a0(4v),0x4a3b32(7v),0x4a86d0(8v),0x4b4def(6v),0x4baffc(7v),0x4c4240(4v) |
| 0x4c86d1 | 0x4aecea | -104935 | 104935 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x4b4d9d(7v),0x4b675b(4v),0x4b9c4d(5v),0x4c1d69(7v),0x4c4da2(6v),0x4c6549(6v) |
| 0x4c86d1 | 0x6bc391 | +2047168 | 2047168 | True | - | DIFFERENT_FUNCTION | 0x4c8fdb(5v),0x53c3b0(6v),0x588ff9(8v),0x604794(8v),0x63b07f(3v) |
| 0x4c86d1 | 0x7ceb14 | +3171395 | 3171395 | True | - | DIFFERENT_FUNCTION | 0x4c8fdb(5v),0x52f680(2v),0x599ebf(4v),0x5ff1c6(4v) |
| 0x4c86d1 | 0x48ecea | -236007 | 236007 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x49b316(5v),0x4a0463(2v),0x4a4772(4v),0x4b59d0(6v),0x4bbc45(6v),0x4c4b16(8v) |
| 0x6bb3ae | 0x48dd7a | -2283060 | 2283060 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4d485d(3v),0x5178a2(7v),0x5b4689(2v),0x5f37f0(3v),0x66e4f7(2v) |
| 0x6bb3ae | 0x4aecea | -2148036 | 2148036 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x4e799c(3v),0x55f8b0(3v),0x5c0994(3v),0x5fdf05(6v),0x636ded(6v) |
| 0x6bb3ae | 0x6bc391 | +4067 | 4067 | True | - | DIFFERENT_FUNCTION | 0x6bb750(5v),0x6bb8d9(4v),0x6bb8e9(4v),0x6bb98e(5v) |
| 0x6bb3ae | 0x7ceb14 | +1128294 | 1128294 | True | - | DIFFERENT_FUNCTION | 0x6bb750(5v),0x70f808(4v),0x72c0b9(2v),0x74e16a(3v),0x78a72c(4v) |
| 0x6bb3ae | 0x48ecea | -2279108 | 2279108 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x5529e6(4v),0x5b56cb(4v),0x5f42a5(4v),0x62ff37(5v) |
| 0x6bbfdb | 0x48dd7a | -2286177 | 2286177 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4d4934(3v),0x5178e2(6v),0x5b4802(4v),0x5f38b1(3v),0x62fb83(2v) |
| 0x6bbfdb | 0x4aecea | -2151153 | 2151153 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x4e799c(3v),0x55f8b0(3v),0x5c0994(3v),0x5fdf05(6v),0x636ded(6v) |
| 0x6bbfdb | 0x6bc391 | +950 | 950 | True | 12 | DIFFERENT_FUNCTION | 0x6bc337(12v) |
| 0x6bbfdb | 0x7ceb14 | +1125177 | 1125177 | True | - | DIFFERENT_FUNCTION | 0x70f847(5v),0x72c145(7v),0x74e6a1(5v),0x78a7d9(3v),0x7bd114(3v) |
| 0x6bbfdb | 0x48ecea | -2282225 | 2282225 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x552a39(4v),0x5f4310(8v),0x630064(5v) |
| 0x6c7786 | 0x48dd7a | -2333196 | 2333196 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x51f3d7(6v),0x5bc052(4v),0x5fc0ae(2v),0x639733(6v),0x67ecc0(2v) |
| 0x6c7786 | 0x4aecea | -2198172 | 2198172 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x4e8105(2v),0x572fa9(3v),0x5c65ab(4v),0x604804(8v),0x67f5b7(7v) |
| 0x6c7786 | 0x6bc391 | -46069 | 46069 | True | - | DIFFERENT_FUNCTION | 0x6bed4e(2v),0x6c34cf(7v),0x6c58cf(7v) |
| 0x6c7786 | 0x7ceb14 | +1078158 | 1078158 | True | - | DIFFERENT_FUNCTION | 0x6e9cf6(7v),0x71b915(7v),0x72f32b(2v),0x75325b(6v),0x77207d(8v),0x7be541(5v) |
| 0x6c7786 | 0x48ecea | -2329244 | 2329244 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x521312(6v),0x557d04(7v),0x5bc6d9(7v),0x5fd250(8v),0x639f1a(7v) |
| 0x74fdef | 0x48dd7a | -2891893 | 2891893 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x53aa80(7v),0x5ace2a(2v),0x5fc197(3v),0x6a4d95(7v),0x705d3c(5v) |
| 0x74fdef | 0x4aecea | -2756869 | 2756869 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x54d0b4(6v),0x5bc790(7v),0x60527d(8v),0x6af0be(4v),0x70b2cd(3v) |
| 0x74fdef | 0x6bc391 | -604766 | 604766 | True | - | DIFFERENT_FUNCTION | 0x6e0820(2v),0x6f2a61(4v),0x71046f(3v),0x72326f(4v),0x72c6c1(6v),0x736d48(6v) |
| 0x74fdef | 0x7ceb14 | +519461 | 519461 | True | - | DIFFERENT_FUNCTION | 0x74fee2(4v),0x76f175(5v),0x77ce06(8v),0x7a608e(2v),0x7bd365(2v),0x7c8f5d(8v) |
| 0x74fdef | 0x48ecea | -2887941 | 2887941 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x4e671c(3v),0x53bf15(2v),0x5ae88a(2v),0x5fdd16(8v) |
| 0x7d5b9c | 0x48dd7a | -3440162 | 3440162 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4f62be(2v),0x55add2(4v),0x5e7822(4v),0x646e8a(8v),0x6b8932(5v),0x727211(5v),0x77d7ca(3v) |
| 0x7d5b9c | 0x4aecea | -3305138 | 3305138 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x58a2d0(2v),0x5f6e82(4v),0x65829f(5v),0x6bfecf(7v),0x72ba66(5v) |
| 0x7d5b9c | 0x6bc391 | -1153035 | 1153035 | True | - | DIFFERENT_FUNCTION | 0x6e3bee(5v),0x72d825(7v),0x753345(4v),0x775931(5v),0x79bd27(6v),0x7c6265(6v) |
| 0x7d5b9c | 0x7ceb14 | -28808 | 28808 | True | - | DIFFERENT_FUNCTION | 0x7ceb22(6v),0x7cf271(5v),0x7cf77e(6v),0x7d10c1(6v),0x7d2e7e(7v),0x7d4be6(8v) |
| 0x7d5b9c | 0x48ecea | -3436210 | 3436210 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x6485ff(4v),0x77d94d(3v) |
| 0x7d5f9e | 0x48dd7a | -3441188 | 3441188 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4f6463(2v),0x55adf2(4v),0x5e78f4(4v),0x647191(5v),0x6b89f0(5v),0x77d93d(6v) |
| 0x7d5f9e | 0x4aecea | -3306164 | 3306164 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x58a530(3v),0x5f6f10(3v),0x72bb81(6v),0x780939(2v) |
| 0x7d5f9e | 0x6bc391 | -1154061 | 1154061 | True | - | DIFFERENT_FUNCTION | 0x6e3bf4(5v),0x713f34(3v),0x72d88d(7v),0x753398(3v),0x7759a4(8v),0x79bee2(4v),0x7c626c(8v) |
| 0x7d5f9e | 0x7ceb14 | -29834 | 29834 | True | - | DIFFERENT_FUNCTION | 0x7ceb22(6v),0x7cf28e(3v),0x7cf7bc(4v),0x7d217a(6v),0x7d30c0(8v),0x7d4bed(8v) |
| 0x7d5f9e | 0x48ecea | -3437236 | 3437236 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x5e871f(7v),0x7279d2(7v),0x77d9bb(2v) |
| 0x7c8476 | 0x48dd7a | -3385084 | 3385084 | True | - | DIFFERENT_FUNCTION | 0x48ddf4(5v),0x4f18a6(8v),0x554c5f(3v),0x5d688d(6v),0x63656f(6v),0x69e5bf(6v),0x7109a2(5v),0x765c81(6v) |
| 0x7c8476 | 0x4aecea | -3250060 | 3250060 | True | - | DIFFERENT_FUNCTION | 0x4aed43(4v),0x510ba2(6v),0x5e995b(6v),0x644ab2(4v),0x6acb31(5v),0x71a356(6v) |
| 0x7c8476 | 0x6bc391 | -1097957 | 1097957 | True | - | DIFFERENT_FUNCTION | 0x6dbb53(5v),0x727ef0(6v),0x77d96a(6v) |
| 0x7c8476 | 0x7ceb14 | +26270 | 26270 | True | - | DIFFERENT_FUNCTION | 0x7c91ce(8v),0x7cb2f9(2v),0x7cbbda(5v),0x7cc652(8v),0x7cd988(8v) |
| 0x7c8476 | 0x48ecea | -3381132 | 3381132 | True | - | DIFFERENT_FUNCTION | 0x48ecfe(4v),0x4f3fcd(7v),0x5567d2(4v),0x5d8a87(3v),0x69ed1c(6v),0x765e70(7v) |

- E8 直接入站到任一命中站点: 无
- 动态 EAX 解析标记: 4 条

## 6. 判定

- **H2 真实 ff15 call 站点**: **SUPPORTED** — 10 处：LoadLibraryA@0x4aecd8, LoadLibraryA@0x4c860e, LoadLibraryA@0x7daeb1, GetModuleFileNameA@0x4c86d1, GetModuleFileNameA@0x6bb3ae, GetModuleFileNameA@0x6bbfdb, GetModuleFileNameA@0x6c7786, GetModuleFileNameA@0x74fdef, GetModuleFileNameA@0x7d5b9c, GetModuleFileNameA@0x7d5f9e
- **H3 与 R479 同函数/同链**: **SUPPORTED_SAME_FUNCTION** — 同函数对 1，异函数对 59，E8 链接 0
- **H4 仅 ff25 尾调/仅导入**: **NOT_SUPPORTED**

- 稳定性保留: 函数入口/E8 入站层面证据不足的对一律写 INDETERMINATE，不凭地址接近臆断。

## 7. 自测

```json
{
  "sha256_64hex": true,
  "size_positive": true,
  "idx_loadlibrary_84": true,
  "idx_getmodulefilename_54": true,
  "hint_loadlibrary_1c2": true,
  "hint_getmodulefilename_124": true,
  "hint_getprocaddress_13e": true,
  "iat_above_imagebase": true,
  "thunk_hint_and_name": true,
  "negative_controls_all_zero": true,
  "heapfree_positive_nonzero": true,
  "all_real_hits_detail_decode": true,
  "r479_verified_sites_in_text": true,
  "r479_verified_site_bytes_match": true,
  "pairwise_covers_all_target_sites_x_r479": true
}
```

- ALL_SELFTEST_PASS = True
- 复算: `cd /home/t628/projects/ra2-campaign-forge/_r480/cardB && python3 forensic.py`
- 详见 `evidence.json`。
