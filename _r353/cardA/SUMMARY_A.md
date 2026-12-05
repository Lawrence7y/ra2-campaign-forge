SUMMARY A - R353 静态取证结论

## 结论

VERDICT H2 (mixed contexts). 静态语料中 0x7c93e8 的 E8 调用点共 172 个，没有一个在 call 之前以立即数 9 作为最后压栈参数：immediate_9=0，other_immediate=0，register_derived=146，stack_derived=10，unknown=16。键形态不是单一族；调用后窗口的 test/cmp/branch 行数也不一致（分布见下）。H1 被 emitted rows 直接否定；H3 不成立，因为哈希、行数、字节一致性与正负对照全部通过。

限制：本结论只陈述静态字节证据。不声称任何分支被采用，不声称运行时可达、参数值为 9 或记录表被实际访问。

## 输入与哈希

TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=True
TSV_PHYSICAL_LINES 1392706 expected=1392706 match=True
TSV_PARSE_FAILURES 0
PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True
IMAGE_BASE 0x00400000 section_count=5 iat_entries=372
RESULT result.txt sha256 adcf4f85428145b05acc7b6e3b37df85a1abc010e8472dc8b2bc2dd156dcddbe

## 0x7c93e8 函数体（精确边界）

BODY_START 0x007c93e8 BODY_END 0x007c942f rows=29 stop=second_ret rets=2
函数体内 push=10，call=6；直接调用 0x7cd9f5 一次、0x7cda56 两次；IAT 调用 1 次：KERNEL32.dll HeapFree hint 415 @ 0x007e127c。完整 29 行在 result.txt 的 BODY_ROWS_BEGIN/END 段。
BODY_PUSH 0x007c93e8 56 push esi
BODY_PUSH 0x007c93f1 6a09 push 9
BODY_PUSH 0x007c93f8 56 push esi
BODY_PUSH 0x007c9404 56 push esi
BODY_PUSH 0x007c9405 50 push eax
BODY_PUSH 0x007c940b 6a09 push 9
BODY_PUSH 0x007c9417 6a09 push 9
BODY_PUSH 0x007c941f 56 push esi
BODY_PUSH 0x007c9420 6a00 push 0
BODY_PUSH 0x007c9422 ff359c8bb700 push dword ptr [0xb78b9c]
BODY_DIRECT_CALL 0x007c93f3 e8fd450000 call 0x7cd9f5
BODY_DIRECT_CALL 0x007c940d e844460000 call 0x7cda56
BODY_DIRECT_CALL 0x007c9419 e838460000 call 0x7cda56
BODY_IAT_CALL 0x007c9428 ff157c127e00 call dword ptr [0x7e127c] iat=0x007e127c dll=KERNEL32.dll func=HeapFree hint=415

## 调用者表（172 个 E8 直接调用）

每行格式：地址 字节 操作数 键形态 键操作数。非 E8 或间接引用数 0；假目标 0x7c93e9 的调用行数 0。

0x004087d7 e80c0c3c00 0x7c93e8 register_derived esi
0x00409d04 e8dff63b00 0x7c93e8 register_derived eax
0x00409d51 e892f63b00 0x7c93e8 register_derived eax
0x0040a2e9 e8faf03b00 0x7c93e8 register_derived eax
0x0040a305 e8def03b00 0x7c93e8 register_derived eax
0x00433951 e8925a3900 0x7c93e8 register_derived eax
0x00433b6e e875583900 0x7c93e8 register_derived edi
0x00434a51 e892493900 0x7c93e8 register_derived eax
0x00473de0 e803563500 0x7c93e8 register_derived edi
0x0047aad6 e80de93400 0x7c93e8 register_derived eax
0x0047ad28 e8bbe63400 0x7c93e8 register_derived ebp
0x0047add6 e80de63400 0x7c93e8 register_derived eax
0x00525822 e8c13b2a00 0x7c93e8 register_derived eax
0x00525bc4 e81f382a00 0x7c93e8 register_derived ecx
0x00525d93 e850362a00 0x7c93e8 register_derived edx
0x0052602b e8b8332a00 0x7c93e8 register_derived eax
0x005261df e804322a00 0x7c93e8 register_derived edi
0x0052621e e8c5312a00 0x7c93e8 register_derived eax
0x0052638a e859302a00 0x7c93e8 register_derived eax
0x005263ae e835302a00 0x7c93e8 register_derived ecx
0x005263c1 e822302a00 0x7c93e8 register_derived edx
0x0052893d e8a60a2a00 0x7c93e8 register_derived ecx
0x00528951 e8920a2a00 0x7c93e8 register_derived edx
0x0052aafe e8e5e82900 0x7c93e8 register_derived eax
0x0052ab0c e8d7e82900 0x7c93e8 register_derived ecx
0x0052ab25 e8bee82900 0x7c93e8 register_derived eax
0x0052ab47 e89ce82900 0x7c93e8 register_derived eax
0x0052ab8e e855e82900 0x7c93e8 register_derived eax
0x0052abe1 e802e82900 0x7c93e8 register_derived edx
0x0052ad5e e885e62900 0x7c93e8 register_derived eax
0x0052ad6c e877e62900 0x7c93e8 register_derived ecx
0x0052ad85 e85ee62900 0x7c93e8 register_derived eax
0x0052ada7 e83ce62900 0x7c93e8 register_derived eax
0x005b3f64 e87f542100 0x7c93e8 register_derived eax
0x005b4644 e89f4d2100 0x7c93e8 register_derived eax
0x005d5857 e88c3b1f00 0x7c93e8 register_derived eax
0x005e0d67 e87c861e00 0x7c93e8 register_derived ecx
0x005e0f18 e8cb841e00 0x7c93e8 register_derived ecx
0x005e28d6 e80d6b1e00 0x7c93e8 register_derived ebx
0x005e4373 e870501e00 0x7c93e8 register_derived edi
0x005e4722 e8c14c1e00 0x7c93e8 register_derived edx
0x005e4be1 e802481e00 0x7c93e8 register_derived ecx
0x005e5cfe e8e5361e00 0x7c93e8 register_derived eax
0x0065ca4c e897c91600 0x7c93e8 register_derived eax
0x0065cad3 e810c91600 0x7c93e8 register_derived eax
0x0065d3ec e8f7bf1600 0x7c93e8 register_derived eax
0x0068c8df e804cb1300 0x7c93e8 register_derived eax
0x0068e9ea e8f9a91300 0x7c93e8 register_derived eax
0x00690f27 e8bc841300 0x7c93e8 register_derived eax
0x006978a9 e83a1b1300 0x7c93e8 register_derived ecx
0x0069e151 e892b21200 0x7c93e8 register_derived eax
0x0069e1e1 e802b21200 0x7c93e8 register_derived eax
0x0069e26a e879b11200 0x7c93e8 register_derived eax
0x0069e2e9 e8fab01200 0x7c93e8 register_derived eax
0x0069e382 e861b01200 0x7c93e8 register_derived eax
0x0069e3ff e8e4af1200 0x7c93e8 register_derived eax
0x0069e560 e883ae1200 0x7c93e8 register_derived eax
0x0069e688 e85bad1200 0x7c93e8 register_derived eax
0x0069e985 e85eaa1200 0x7c93e8 register_derived eax
0x006be2a5 e83eb11000 0x7c93e8 register_derived eax
0x0075a316 e8cdf00600 0x7c93e8 register_derived edx
0x00777e92 e851150500 0x7c93e8 register_derived esi
0x007a565d e8863d0200 0x7c93e8 register_derived esi
0x007a7f0f e8d4140200 0x7c93e8 register_derived esi
0x007a8440 e8a30f0200 0x7c93e8 register_derived eax
0x007a8aa2 e841090200 0x7c93e8 register_derived eax
0x007a8bdc e807080200 0x7c93e8 register_derived eax
0x007be5fc e8e7ad0000 0x7c93e8 register_derived edx
0x007c8aa7 e83c090000 0x7c93e8 register_derived esi
0x007c8b41 e8a2080000 0x7c93e8 stack_derived dword ptr [esp + 4]
0x007ca7c5 e81eecffff 0x7c93e8 register_derived eax
0x007cd9c1 e822baffff 0x7c93e8 register_derived dword ptr [esi]
0x007cda3c e8a7b9ffff 0x7c93e8 register_derived edi
0x007cdd24 e8bfb6ffff 0x7c93e8 unknown dword ptr [0x87c484]
0x007cde41 e8a2b5ffff 0x7c93e8 stack_derived dword ptr [ebp + 0xc]
0x007cde64 e87fb5ffff 0x7c93e8 stack_derived dword ptr [ebp + 8]
0x007cdf1b e8c8b4ffff 0x7c93e8 unknown dword ptr [0x87c484]
0x007d0f68 e87b84ffff 0x7c93e8 register_derived ebx
0x007d149e e8457fffff 0x7c93e8 register_derived eax
0x007d14ac e8377fffff 0x7c93e8 register_derived eax
0x007d14ba e8297fffff 0x7c93e8 register_derived eax
0x007d14c8 e81b7fffff 0x7c93e8 register_derived eax
0x007d14d6 e80d7fffff 0x7c93e8 register_derived eax
0x007d14e4 e8ff7effff 0x7c93e8 register_derived eax
0x007d14f5 e8ee7effff 0x7c93e8 register_derived eax
0x007d14fc e8e77effff 0x7c93e8 register_derived esi
0x007d2b67 e87c68ffff 0x7c93e8 register_derived dword ptr [esi + 8]
0x007d335c e88760ffff 0x7c93e8 register_derived dword ptr [esi]
0x007d345c e8875fffff 0x7c93e8 register_derived dword ptr [esi + eax]
0x007d3f25 e8be54ffff 0x7c93e8 register_derived edi
0x007d4e8b e85845ffff 0x7c93e8 unknown dword ptr [0xb783a4]
0x007d5b5d e88638ffff 0x7c93e8 unknown dword ptr [0xb78228]
0x007d5e85 e85e35ffff 0x7c93e8 stack_derived dword ptr [esp + 0x10]
0x007d60ea e8f932ffff 0x7c93e8 register_derived esi
0x007d610a e8d932ffff 0x7c93e8 unknown dword ptr [0xb78504]
0x007d6134 e8af32ffff 0x7c93e8 unknown dword ptr [0xb78504]
0x007d64a4 e83f2fffff 0x7c93e8 register_derived dword ptr [esi + 4]
0x007d64ac e8372fffff 0x7c93e8 register_derived dword ptr [esi + 8]
0x007d64b4 e82f2fffff 0x7c93e8 register_derived dword ptr [esi + 0xc]
0x007d64bc e8272fffff 0x7c93e8 register_derived dword ptr [esi + 0x10]
0x007d64c4 e81f2fffff 0x7c93e8 register_derived dword ptr [esi + 0x14]
0x007d64cc e8172fffff 0x7c93e8 register_derived dword ptr [esi + 0x18]
0x007d64d3 e8102fffff 0x7c93e8 register_derived dword ptr [esi]
0x007d64db e8082fffff 0x7c93e8 register_derived dword ptr [esi + 0x20]
0x007d64e3 e8002fffff 0x7c93e8 register_derived dword ptr [esi + 0x24]
0x007d64eb e8f82effff 0x7c93e8 register_derived dword ptr [esi + 0x28]
0x007d64f3 e8f02effff 0x7c93e8 register_derived dword ptr [esi + 0x2c]
0x007d64fb e8e82effff 0x7c93e8 register_derived dword ptr [esi + 0x30]
0x007d6503 e8e02effff 0x7c93e8 register_derived dword ptr [esi + 0x34]
0x007d650b e8d82effff 0x7c93e8 register_derived dword ptr [esi + 0x1c]
0x007d6513 e8d02effff 0x7c93e8 register_derived dword ptr [esi + 0x38]
0x007d651b e8c82effff 0x7c93e8 register_derived dword ptr [esi + 0x3c]
0x007d6526 e8bd2effff 0x7c93e8 register_derived dword ptr [esi + 0x40]
0x007d652e e8b52effff 0x7c93e8 register_derived dword ptr [esi + 0x44]
0x007d6536 e8ad2effff 0x7c93e8 register_derived dword ptr [esi + 0x48]
0x007d653e e8a52effff 0x7c93e8 register_derived dword ptr [esi + 0x4c]
0x007d6546 e89d2effff 0x7c93e8 register_derived dword ptr [esi + 0x50]
0x007d654e e8952effff 0x7c93e8 register_derived dword ptr [esi + 0x54]
0x007d6556 e88d2effff 0x7c93e8 register_derived dword ptr [esi + 0x58]
0x007d655e e8852effff 0x7c93e8 register_derived dword ptr [esi + 0x5c]
0x007d6566 e87d2effff 0x7c93e8 register_derived dword ptr [esi + 0x60]
0x007d656e e8752effff 0x7c93e8 register_derived dword ptr [esi + 0x64]
0x007d6576 e86d2effff 0x7c93e8 register_derived dword ptr [esi + 0x68]
0x007d657e e8652effff 0x7c93e8 register_derived dword ptr [esi + 0x6c]
0x007d6586 e85d2effff 0x7c93e8 register_derived dword ptr [esi + 0x70]
0x007d658e e8552effff 0x7c93e8 register_derived dword ptr [esi + 0x74]
0x007d6596 e84d2effff 0x7c93e8 register_derived dword ptr [esi + 0x78]
0x007d659e e8452effff 0x7c93e8 register_derived dword ptr [esi + 0x7c]
0x007d65ac e8372effff 0x7c93e8 register_derived dword ptr [esi + 0x80]
0x007d65b7 e82c2effff 0x7c93e8 register_derived dword ptr [esi + 0x84]
0x007d65c2 e8212effff 0x7c93e8 register_derived dword ptr [esi + 0x88]
0x007d65cd e8162effff 0x7c93e8 register_derived dword ptr [esi + 0x8c]
0x007d65d8 e80b2effff 0x7c93e8 register_derived dword ptr [esi + 0x90]
0x007d65e3 e8002effff 0x7c93e8 register_derived dword ptr [esi + 0x94]
0x007d65ee e8f52dffff 0x7c93e8 register_derived dword ptr [esi + 0x98]
0x007d65f9 e8ea2dffff 0x7c93e8 register_derived dword ptr [esi + 0x9c]
0x007d6604 e8df2dffff 0x7c93e8 register_derived dword ptr [esi + 0xa0]
0x007d660f e8d42dffff 0x7c93e8 register_derived dword ptr [esi + 0xa4]
0x007d661a e8c92dffff 0x7c93e8 register_derived dword ptr [esi + 0xa8]
0x007d6689 e85a2dffff 0x7c93e8 unknown dword ptr [0xb78508]
0x007d6694 e84f2dffff 0x7c93e8 unknown dword ptr [0xb7850c]
0x007d669f e8442dffff 0x7c93e8 unknown dword ptr [0xb78510]
0x007d66d0 e8132dffff 0x7c93e8 register_derived eax
0x007d66dd e8062dffff 0x7c93e8 register_derived dword ptr [eax + 4]
0x007d66ea e8f92cffff 0x7c93e8 register_derived dword ptr [eax + 8]
0x007d673a e8a92cffff 0x7c93e8 unknown dword ptr [0xb78508]
0x007d6745 e89e2cffff 0x7c93e8 unknown dword ptr [0xb7850c]
0x007d6750 e8932cffff 0x7c93e8 unknown dword ptr [0xb78510]
0x007d6862 e8812bffff 0x7c93e8 register_derived esi
0x007d68a1 e8422bffff 0x7c93e8 unknown dword ptr [0xb78514]
0x007d68e9 e8fa2affff 0x7c93e8 unknown dword ptr [0xb78514]
0x007d6a68 e87b29ffff 0x7c93e8 register_derived eax
0x007d6a70 e87329ffff 0x7c93e8 register_derived dword ptr [esi + 0x10]
0x007d6a78 e86b29ffff 0x7c93e8 register_derived dword ptr [esi + 0x14]
0x007d6a80 e86329ffff 0x7c93e8 register_derived dword ptr [esi + 0x18]
0x007d6a88 e85b29ffff 0x7c93e8 register_derived dword ptr [esi + 0x1c]
0x007d6a90 e85329ffff 0x7c93e8 register_derived dword ptr [esi + 0x20]
0x007d6a98 e84b29ffff 0x7c93e8 register_derived dword ptr [esi + 0x24]
0x007d6c5a e88927ffff 0x7c93e8 register_derived eax
0x007d6c72 e87127ffff 0x7c93e8 register_derived eax
0x007d6c83 e86027ffff 0x7c93e8 stack_derived dword ptr [ebp - 4]
0x007d6c8b e85827ffff 0x7c93e8 stack_derived dword ptr [ebp - 8]
0x007d6c9b e84827ffff 0x7c93e8 stack_derived dword ptr [ebp - 0x10]
0x007d6ca3 e84027ffff 0x7c93e8 stack_derived dword ptr [ebp - 0xc]
0x007d6cc4 e81f27ffff 0x7c93e8 unknown dword ptr [0xb78518]
0x007d6ccf e81427ffff 0x7c93e8 unknown dword ptr [0xb7851c]
0x007daa9b e848e9feff 0x7c93e8 register_derived dword ptr [edi + esi*4]
0x007dab47 e89ce8feff 0x7c93e8 register_derived esi
0x007dafc7 e81ce4feff 0x7c93e8 register_derived edi
0x007dafe6 e8fde3feff 0x7c93e8 register_derived edi
0x007dd0eb e8f8c2feff 0x7c93e8 stack_derived dword ptr [ebp - 8]
0x007dde06 e8ddb5feff 0x7c93e8 stack_derived dword ptr [ebp - 8]

## 键形态计数

KEY_CLASS immediate_9 count=0
KEY_CLASS other_immediate count=0
KEY_CLASS register_derived count=146
KEY_CLASS stack_derived count=10
KEY_CLASS unknown count=16

## 窗口证据

每个调用点均输出 12 行前置窗口、8 行后置窗口、ret 界定的函数起止、前置 push、后置 test/cmp/branch；完整逐行内容见 result.txt 的 4. CALL SITE WINDOWS 段。后置 test/cmp/branch 行数分布：0行:95个, 1行:21个, 2行:34个, 3行:8个, 4行:11个, 5行:3个。
后置窗口无 test/cmp/branch 的调用点示例：0x004087d7，FUNC_START 0x00408608，FUNC_END 0x004087e8，前置 push esi，后置为 add/pop/ret。
WINDOW 0x004087d7 func=0x00408608..0x004087e8 key=register_derived/esi pre_pushes=[0x004087d6 56 push esi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x00409d04 func=0x00409c3a..0x00409d7a key=register_derived/eax pre_pushes=[0x00409d03 50 push eax] post_tcb_count=2 post_tcb=[3bc7 cmp eax, edi ; 7508 jne 0x409d2a]
WINDOW 0x00409d51 func=0x00409c3a..0x00409d7a key=register_derived/eax pre_pushes=[0x00409d50 50 push eax] post_tcb_count=2 post_tcb=[3bc7 cmp eax, edi ; 7509 jne 0x409d7b]
WINDOW 0x0040a2e9 func=0x0040a2d0..0x0040a33d key=register_derived/eax pre_pushes=[0x0040a2d0 53 push ebx ; 0x0040a2d3 56 push esi ; 0x0040a2d4 57 push edi ; 0x0040a2e8 50 push eax] post_tcb_count=2 post_tcb=[3bc7 cmp eax, edi ; 7415 je 0x40a319]
WINDOW 0x0040a305 func=0x0040a2d0..0x0040a33d key=register_derived/eax pre_pushes=[0x0040a2e8 50 push eax ; 0x0040a304 50 push eax] post_tcb_count=2 post_tcb=[3bc7 cmp eax, edi ; 7409 je 0x40a329]
WINDOW 0x00433951 func=0x0043393d..0x0043398a key=register_derived/eax pre_pushes=[0x00433940 56 push esi ; 0x00433950 50 push eax] post_tcb_count=4 post_tcb=[85f6 test esi, esi ; 7429 je 0x433989 ; 85c0 test eax, eax ; 7409 je 0x433970]
WINDOW 0x00433b6e func=0x0043398b..0x00433bff key=register_derived/edi pre_pushes=[0x00433b6d 57 push edi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x00434a51 func=0x00434a3a..0x00434a9f key=register_derived/eax pre_pushes=[0x00434a40 57 push edi ; 0x00434a50 50 push eax] post_tcb_count=4 post_tcb=[85f6 test esi, esi ; 7429 je 0x434a8a ; 85c0 test eax, eax ; 7409 je 0x434a71]
WINDOW 0x00473de0 func=0x00473d03..0x00473df3 key=register_derived/edi pre_pushes=[0x00473dcd 51 push ecx ; 0x00473dce 52 push edx ; 0x00473dd8 53 push ebx ; 0x00473dd9 53 push ebx ; 0x00473ddf 57 push edi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0047aad6 func=0x0047aabd..0x0047ab26 key=register_derived/eax pre_pushes=[0x0047aac0 56 push esi ; 0x0047aacb 57 push edi ; 0x0047aad5 50 push eax] post_tcb_count=2 post_tcb=[85ff test edi, edi ; 75df jne 0x47aacc]
WINDOW 0x0047ad28 func=0x0047ab27..0x0047ad41 key=register_derived/ebp pre_pushes=[0x0047ad0e 68fcc88100 push 0x81c8fc ; 0x0047ad13 6a00 push 0 ; 0x0047ad27 55 push ebp] post_tcb_count=1 post_tcb=[84db test bl, bl]
WINDOW 0x0047add6 func=0x0047adb1..0x0047adf5 key=register_derived/eax pre_pushes=[0x0047adc0 56 push esi ; 0x0047adcb 57 push edi ; 0x0047add5 50 push eax] post_tcb_count=2 post_tcb=[85ff test edi, edi ; 75df jne 0x47adcc]
WINDOW 0x00525822 func=0x005257b8..0x00525848 key=register_derived/eax pre_pushes=[0x00525821 50 push eax] post_tcb_count=1 post_tcb=[3bfb cmp edi, ebx]
WINDOW 0x00525bc4 func=0x00525a5b..0x00525d85 key=register_derived/ecx pre_pushes=[0x00525bc3 51 push ecx] post_tcb_count=3 post_tcb=[85f6 test esi, esi ; 75e6 jne 0x525bc1 ; e911080000 jmp 0x5263f1]
WINDOW 0x00525d93 func=0x00525d88..0x0052640f key=register_derived/edx pre_pushes=[0x00525d92 52 push edx] post_tcb_count=1 post_tcb=[85f6 test esi, esi]
WINDOW 0x0052602b func=0x00525d88..0x0052640f key=register_derived/eax pre_pushes=[0x0052600b 52 push edx ; 0x0052602a 50 push eax] post_tcb_count=2 post_tcb=[85f6 test esi, esi ; 0f845c030000 je 0x5263a9]
WINDOW 0x005261df func=0x00525d88..0x0052640f key=register_derived/edi pre_pushes=[0x005261de 57 push edi] post_tcb_count=4 post_tcb=[84c0 test al, al ; 0f8464fcffff je 0x525e5b ; 84c0 test al, al ; 7544 jne 0x526246]
WINDOW 0x0052621e func=0x00525d88..0x0052640f key=register_derived/eax pre_pushes=[0x0052621d 50 push eax] post_tcb_count=2 post_tcb=[85f6 test esi, esi ; 75e6 jne 0x52621b]
WINDOW 0x0052638a func=0x00525d88..0x0052640f key=register_derived/eax pre_pushes=[0x00526389 50 push eax] post_tcb_count=2 post_tcb=[85f6 test esi, esi ; 75e6 jne 0x526387]
WINDOW 0x005263ae func=0x00525d88..0x0052640f key=register_derived/ecx pre_pushes=[0x00526392 57 push edi ; 0x005263a1 6a00 push 0 ; 0x005263a3 6a00 push 0 ; 0x005263ad 51 push ecx] post_tcb_count=2 post_tcb=[85f6 test esi, esi ; 741a je 0x5263d8]
WINDOW 0x005263c1 func=0x00525d88..0x0052640f key=register_derived/edx pre_pushes=[0x005263a3 6a00 push 0 ; 0x005263ad 51 push ecx ; 0x005263c0 52 push edx] post_tcb_count=3 post_tcb=[85ff test edi, edi ; 75e6 jne 0x5263be ; 85db test ebx, ebx]
WINDOW 0x0052893d func=0x00528660..0x00528971 key=register_derived/ecx pre_pushes=[0x0052891f 50 push eax ; 0x0052892a 50 push eax ; 0x0052893c 51 push ecx] post_tcb_count=2 post_tcb=[3beb cmp ebp, ebx ; 0f8481000000 je 0x5289ce]
WINDOW 0x00528951 func=0x00528660..0x00528971 key=register_derived/edx pre_pushes=[0x0052893c 51 push ecx ; 0x00528950 52 push edx] post_tcb_count=2 post_tcb=[3bf3 cmp esi, ebx ; 75e5 jne 0x52894d]
WINDOW 0x0052aafe func=0x0052aaf0..0x0052ab7e key=register_derived/eax pre_pushes=[0x0052aaf0 53 push ebx ; 0x0052aaf1 56 push esi ; 0x0052aafd 50 push eax] post_tcb_count=1 post_tcb=[3bc3 cmp eax, ebx]
WINDOW 0x0052ab0c func=0x0052aaf0..0x0052ab7e key=register_derived/ecx pre_pushes=[0x0052aaf0 53 push ebx ; 0x0052aaf1 56 push esi ; 0x0052aafd 50 push eax ; 0x0052ab08 51 push ecx] post_tcb_count=2 post_tcb=[3bc3 cmp eax, ebx ; 7425 je 0x52ab43]
WINDOW 0x0052ab25 func=0x0052aaf0..0x0052ab7e key=register_derived/eax pre_pushes=[0x0052ab08 51 push ecx ; 0x0052ab1e 57 push edi ; 0x0052ab24 50 push eax] post_tcb_count=1 post_tcb=[3bfb cmp edi, ebx]
WINDOW 0x0052ab47 func=0x0052aaf0..0x0052ab7e key=register_derived/eax pre_pushes=[0x0052ab32 52 push edx ; 0x0052ab46 50 push eax] post_tcb_count=4 post_tcb=[3bf3 cmp esi, ebx ; 7420 je 0x52ab7c ; 3bcb cmp ecx, ebx ; 7419 je 0x52ab7c]
WINDOW 0x0052ab8e func=0x0052ab7f..0x0052acdd key=register_derived/eax pre_pushes=[0x0052ab80 53 push ebx ; 0x0052ab81 56 push esi ; 0x0052ab8d 50 push eax] post_tcb_count=4 post_tcb=[3bcb cmp ecx, ebx ; 7416 je 0x52abb8 ; 395904 cmp dword ptr [ecx + 4], ebx ; 7411 je 0x52abb8]
WINDOW 0x0052abe1 func=0x0052ab7f..0x0052acdd key=register_derived/edx pre_pushes=[0x0052abda 57 push edi ; 0x0052abe0 52 push edx] post_tcb_count=1 post_tcb=[3bfb cmp edi, ebx]
WINDOW 0x0052ad5e func=0x0052ad49..0x0052adf0 key=register_derived/eax pre_pushes=[0x0052ad50 53 push ebx ; 0x0052ad51 56 push esi ; 0x0052ad5d 50 push eax] post_tcb_count=1 post_tcb=[3bc3 cmp eax, ebx]
WINDOW 0x0052ad6c func=0x0052ad49..0x0052adf0 key=register_derived/ecx pre_pushes=[0x0052ad50 53 push ebx ; 0x0052ad51 56 push esi ; 0x0052ad5d 50 push eax ; 0x0052ad68 51 push ecx] post_tcb_count=2 post_tcb=[3bc3 cmp eax, ebx ; 7425 je 0x52ada3]
WINDOW 0x0052ad85 func=0x0052ad49..0x0052adf0 key=register_derived/eax pre_pushes=[0x0052ad68 51 push ecx ; 0x0052ad7e 57 push edi ; 0x0052ad84 50 push eax] post_tcb_count=1 post_tcb=[3bfb cmp edi, ebx]
WINDOW 0x0052ada7 func=0x0052ad49..0x0052adf0 key=register_derived/eax pre_pushes=[0x0052ad92 52 push edx ; 0x0052ada6 50 push eax] post_tcb_count=4 post_tcb=[3bf3 cmp esi, ebx ; 7420 je 0x52addc ; 3bcb cmp ecx, ebx ; 7419 je 0x52addc]
WINDOW 0x005b3f64 func=0x005b3f4c..0x005b3fea key=register_derived/eax pre_pushes=[0x005b3f50 53 push ebx ; 0x005b3f51 56 push esi ; 0x005b3f63 50 push eax] post_tcb_count=4 post_tcb=[3bc3 cmp eax, ebx ; 7411 je 0x5b3f84 ; 385e12 cmp byte ptr [esi + 0x12], bl ; 740c je 0x5b3f84]
WINDOW 0x005b4644 func=0x005b462e..0x005b46dc key=register_derived/eax pre_pushes=[0x005b4630 53 push ebx ; 0x005b4631 56 push esi ; 0x005b4643 50 push eax] post_tcb_count=4 post_tcb=[3bc3 cmp eax, ebx ; 7411 je 0x5b4664 ; 385e12 cmp byte ptr [esi + 0x12], bl ; 740c je 0x5b4664]
WINDOW 0x005d5857 func=0x005d584b..0x005d585d key=register_derived/eax pre_pushes=[0x005d5856 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x005e0d67 func=0x005e00aa..0x005e1c92 key=register_derived/ecx pre_pushes=[0x005e0d44 683cd6a800 push 0xa8d63c ; 0x005e0d49 50 push eax ; 0x005e0d66 51 push ecx] post_tcb_count=5 post_tcb=[e9890a0000 jmp 0x5e17fd ; 83ffff cmp edi, -1 ; 0f8496010000 je 0x5e0f13 ; 84c0 test al, al ; 0f8589010000 jne 0x5e0f13]
WINDOW 0x005e0f18 func=0x005e00aa..0x005e1c92 key=register_derived/ecx pre_pushes=[0x005e0f17 51 push ecx] post_tcb_count=5 post_tcb=[e9d8080000 jmp 0x5e17fd ; 83f80a cmp eax, 0xa ; 0f8517030000 jne 0x5e1245 ; 3bc3 cmp eax, ebx ; 0f8e1b010000 jle 0x5e1058]
WINDOW 0x005e28d6 func=0x005e2817..0x005e299d key=register_derived/ebx pre_pushes=[0x005e28bb 6a00 push 0 ; 0x005e28c1 50 push eax ; 0x005e28c8 51 push ecx ; 0x005e28cf 53 push ebx ; 0x005e28d5 53 push ebx] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x005e4373 func=0x005e3d0b..0x005e4387 key=register_derived/edi pre_pushes=[0x005e436a 53 push ebx ; 0x005e4372 57 push edi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x005e4722 func=0x005e4388..0x005e475f key=register_derived/edx pre_pushes=[0x005e470a 50 push eax ; 0x005e4717 52 push edx ; 0x005e4721 52 push edx] post_tcb_count=4 post_tcb=[3bc3 cmp eax, ebx ; 0f843dfcffff je 0x5e437b ; 84c9 test cl, cl ; 0f8431fcffff je 0x5e437b]
WINDOW 0x005e4be1 func=0x005e4760..0x005e4bfe key=register_derived/ecx pre_pushes=[0x005e4be0 51 push ecx] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x005e5cfe func=0x005e4bff..0x005e5f0d key=register_derived/eax pre_pushes=[0x005e5cfd 50 push eax] post_tcb_count=4 post_tcb=[83f804 cmp eax, 4 ; 7509 jne 0x5e5d19 ; 84c0 test al, al ; 753d jne 0x5e5d56]
WINDOW 0x0065ca4c func=0x0065c9f6..0x0065ca66 key=register_derived/eax pre_pushes=[0x0065ca2f 50 push eax ; 0x0065ca4b 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0065cad3 func=0x0065cab1..0x0065caf2 key=register_derived/eax pre_pushes=[0x0065cac0 56 push esi ; 0x0065cac3 57 push edi ; 0x0065cad2 50 push eax] post_tcb_count=2 post_tcb=[85ff test edi, edi ; 7507 jne 0x65caf5]
WINDOW 0x0065d3ec func=0x0065d395..0x0065d419 key=register_derived/eax pre_pushes=[0x0065d3cf 50 push eax ; 0x0065d3eb 50 push eax] post_tcb_count=2 post_tcb=[a801 test al, 1 ; 7409 je 0x65d416]
WINDOW 0x0068c8df func=0x0068c8c1..0x0068c956 key=register_derived/eax pre_pushes=[0x0068c8d0 51 push ecx ; 0x0068c8d1 56 push esi ; 0x0068c8de 50 push eax] post_tcb_count=2 post_tcb=[85c9 test ecx, ecx ; 7406 je 0x68c901]
WINDOW 0x0068e9ea func=0x0068cd1a..0x0068eb8d key=register_derived/eax pre_pushes=[0x0068e9e9 50 push eax] post_tcb_count=2 post_tcb=[3bf8 cmp edi, eax ; 7cd6 jl 0x68e9d9]
WINDOW 0x00690f27 func=0x00690f1b..0x00690f2d key=register_derived/eax pre_pushes=[0x00690f26 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x006978a9 func=0x00697836..0x00697ace key=register_derived/ecx pre_pushes=[0x006978a8 51 push ecx] post_tcb_count=3 post_tcb=[3bc3 cmp eax, ebx ; 7e27 jle 0x6978e2 ; 3bcb cmp ecx, ebx]
WINDOW 0x0069e151 func=0x0069e0f3..0x0069e176 key=register_derived/eax pre_pushes=[0x0069e150 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e1e1 func=0x0069e177..0x0069e204 key=register_derived/eax pre_pushes=[0x0069e1e0 50 push eax] post_tcb_count=2 post_tcb=[3bfb cmp edi, ebx ; 7594 jne 0x69e18f]
WINDOW 0x0069e26a func=0x0069e20e..0x0069e312 key=register_derived/eax pre_pushes=[0x0069e269 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e2e9 func=0x0069e20e..0x0069e312 key=register_derived/eax pre_pushes=[0x0069e2e8 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e382 func=0x0069e313..0x0069e429 key=register_derived/eax pre_pushes=[0x0069e381 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e3ff func=0x0069e313..0x0069e429 key=register_derived/eax pre_pushes=[0x0069e3fe 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e560 func=0x0069e4f8..0x0069e570 key=register_derived/eax pre_pushes=[0x0069e55f 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e688 func=0x0069e5c0..0x0069e701 key=register_derived/eax pre_pushes=[0x0069e687 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x0069e985 func=0x0069e930..0x0069e9a7 key=register_derived/eax pre_pushes=[0x0069e984 50 push eax] post_tcb_count=2 post_tcb=[f644240801 test byte ptr [esp + 8], 1 ; 7409 je 0x69e9a4]
WINDOW 0x006be2a5 func=0x006be176..0x006bed4e key=register_derived/eax pre_pushes=[0x006be2a4 50 push eax] post_tcb_count=3 post_tcb=[3bcb cmp ecx, ebx ; 7e27 jle 0x6be2de ; 3bcb cmp ecx, ebx]
WINDOW 0x0075a316 func=0x0075a311..0x0075a320 key=register_derived/edx pre_pushes=[0x0075a307 51 push ecx ; 0x0075a315 52 push edx] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x00777e92 func=0x00777e33..0x00777e9b key=register_derived/esi pre_pushes=[0x00777e7a 57 push edi ; 0x00777e7f 57 push edi ; 0x00777e80 50 push eax ; 0x00777e81 53 push ebx ; 0x00777e91 56 push esi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007a565d func=0x007a5609..0x007a567e key=register_derived/esi pre_pushes=[0x007a5642 51 push ecx ; 0x007a5643 52 push edx ; 0x007a5649 6828f38300 push 0x83f328 ; 0x007a564e 6a00 push 0 ; 0x007a565c 56 push esi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007a7f0f func=0x007a7e94..0x007a7fc3 key=register_derived/esi pre_pushes=[0x007a7ef0 57 push edi ; 0x007a7f0c 56 push esi] post_tcb_count=4 post_tcb=[84c0 test al, al ; 0f85f4020000 jne 0x7a8218 ; 85c0 test eax, eax ; 0f85e7020000 jne 0x7a8218]
WINDOW 0x007a8440 func=0x007a83cc..0x007a8454 key=register_derived/eax pre_pushes=[0x007a843f 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007a8aa2 func=0x007a8457..0x007a8ab6 key=register_derived/eax pre_pushes=[0x007a8aa1 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007a8bdc func=0x007a8ab9..0x007a8bf0 key=register_derived/eax pre_pushes=[0x007a8bdb 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007be5fc func=0x007be5f7..0x007be607 key=register_derived/edx pre_pushes=[0x007be5ea 51 push ecx ; 0x007be5fb 52 push edx] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007c8aa7 func=0x007c8362..0x007c8ab6 key=register_derived/esi pre_pushes=[0x007c8a8e 56 push esi ; 0x007c8a91 6a1b push 0x1b ; 0x007c8aa6 56 push esi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007c8b41 func=0x007c8b3d..0x007c8b47 key=stack_derived/dword ptr [esp + 4] pre_pushes=[0x007c8b3d ff742404 push dword ptr [esp + 4]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007ca7c5 func=0x007ca78c..0x007ca7d7 key=register_derived/eax pre_pushes=[0x007ca7a9 ff7610 push dword ptr [esi + 0x10] ; 0x007ca7c4 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007cd9c1 func=0x007cd989..0x007cd9f4 key=register_derived/dword ptr [esi] pre_pushes=[0x007cd9bc 50 push eax ; 0x007cd9bf ff36 push dword ptr [esi]] post_tcb_count=2 post_tcb=[81fe68c38700 cmp esi, 0x87c368 ; 7cc4 jl 0x7cd996]
WINDOW 0x007cda3c func=0x007cd9f5..0x007cda55 key=register_derived/edi pre_pushes=[0x007cda1c 6a11 push 0x11 ; 0x007cda24 6a11 push 0x11 ; 0x007cda2f 57 push edi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007cdd24 func=0x007cdada..0x007cdd59 key=unknown/dword ptr [0x87c484] pre_pushes=[0x007cdd1c ff3584c48700 push dword ptr [0x87c484]] post_tcb_count=3 post_tcb=[eb0f jmp 0x7cdd41 ; 397d08 cmp dword ptr [ebp + 8], edi ; e96affffff jmp 0x7cdca4]
WINDOW 0x007cde41 func=0x007cdd5a..0x007cde74 key=stack_derived/dword ptr [ebp + 0xc] pre_pushes=[0x007cde38 ff750c push dword ptr [ebp + 0xc]] post_tcb_count=2 post_tcb=[eb18 jmp 0x7cde70 ; 817d0870c38700 cmp dword ptr [ebp + 8], 0x87c370]
WINDOW 0x007cde64 func=0x007cdd5a..0x007cde74 key=stack_derived/dword ptr [ebp + 8] pre_pushes=[0x007cde61 ff7508 push dword ptr [ebp + 8]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007cdf1b func=0x007cdf15..0x007cdf2d key=unknown/dword ptr [0x87c484] pre_pushes=[0x007cdf15 ff3584c48700 push dword ptr [0x87c484]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d0f68 func=0x007d0f45..0x007d107c key=register_derived/ebx pre_pushes=[0x007d0f4c 56 push esi ; 0x007d0f4d 57 push edi ; 0x007d0f52 ff750c push dword ptr [ebp + 0xc] ; 0x007d0f67 53 push ebx] post_tcb_count=3 post_tcb=[e903010000 jmp 0x7d1078 ; 83fee0 cmp esi, -0x20 ; 0f87d9000000 ja 0x7d1059]
WINDOW 0x007d149e func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d1489 50 push eax ; 0x007d149d 50 push eax] post_tcb_count=2 post_tcb=[85c0 test eax, eax ; 7407 je 0x7d14b2]
WINDOW 0x007d14ac func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d149d 50 push eax ; 0x007d14ab 50 push eax] post_tcb_count=2 post_tcb=[85c0 test eax, eax ; 7407 je 0x7d14c0]
WINDOW 0x007d14ba func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d14ab 50 push eax ; 0x007d14b9 50 push eax] post_tcb_count=2 post_tcb=[85c0 test eax, eax ; 7407 je 0x7d14ce]
WINDOW 0x007d14c8 func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d14b9 50 push eax ; 0x007d14c7 50 push eax] post_tcb_count=2 post_tcb=[85c0 test eax, eax ; 7407 je 0x7d14dc]
WINDOW 0x007d14d6 func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d14c7 50 push eax ; 0x007d14d5 50 push eax] post_tcb_count=2 post_tcb=[85c0 test eax, eax ; 7407 je 0x7d14ea]
WINDOW 0x007d14e4 func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d14d5 50 push eax ; 0x007d14e3 50 push eax] post_tcb_count=2 post_tcb=[3d20cb8700 cmp eax, 0x87cb20 ; 7407 je 0x7d14fb]
WINDOW 0x007d14f5 func=0x007d1472..0x007d1511 key=register_derived/eax pre_pushes=[0x007d14e3 50 push eax ; 0x007d14f4 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d14fc func=0x007d1472..0x007d1511 key=register_derived/esi pre_pushes=[0x007d14e3 50 push eax ; 0x007d14f4 50 push eax ; 0x007d14fb 56 push esi] post_tcb_count=2 post_tcb=[ff25d0117e00 jmp dword ptr [0x7e11d0] ; ff25bc127e00 jmp dword ptr [0x7e12bc]]
WINDOW 0x007d2b67 func=0x007d2b54..0x007d2b7e key=register_derived/dword ptr [esi + 8] pre_pushes=[0x007d2b54 56 push esi ; 0x007d2b64 ff7608 push dword ptr [esi + 8]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d335c func=0x007d3320..0x007d3373 key=register_derived/dword ptr [esi] pre_pushes=[0x007d3342 53 push ebx ; 0x007d335a ff36 push dword ptr [esi]] post_tcb_count=2 post_tcb=[81fe808bb700 cmp esi, 0xb78b80 ; 7cb8 jl 0x7d3328]
WINDOW 0x007d345c func=0x007d33fd..0x007d3481 key=register_derived/dword ptr [esi + eax] pre_pushes=[0x007d344d 50 push eax ; 0x007d3459 ff3406 push dword ptr [esi + eax]] post_tcb_count=2 post_tcb=[3b3de09bb700 cmp edi, dword ptr [0xb79be0] ; 7ca5 jl 0x7d3419]
WINDOW 0x007d3f25 func=0x007d3a6d..0x007d453b key=register_derived/edi pre_pushes=[0x007d3f0c 56 push esi ; 0x007d3f0d 50 push eax ; 0x007d3f0e 57 push edi ; 0x007d3f18 57 push edi ; 0x007d3f1a ff75e0 push dword ptr [ebp - 0x20] ; 0x007d3f1d 50 push eax ; 0x007d3f24 57 push edi] post_tcb_count=5 post_tcb=[e998050000 jmp 0x7d44ca ; 85c9 test ecx, ecx ; 750a jne 0x7d3f40 ; 807dfb00 cmp byte ptr [ebp - 5], 0 ; 7e04 jle 0x7d3f4a]
WINDOW 0x007d4e8b func=0x007d4d24..0x007d4faa key=unknown/dword ptr [0xb783a4] pre_pushes=[0x007d4e74 50 push eax ; 0x007d4e75 56 push esi ; 0x007d4e85 ff35a483b700 push dword ptr [0xb783a4]] post_tcb_count=1 post_tcb=[3bc3 cmp eax, ebx]
WINDOW 0x007d5b5d func=0x007d5ac0..0x007d5b78 key=unknown/dword ptr [0xb78228] pre_pushes=[0x007d5b43 57 push edi ; 0x007d5b44 ff36 push dword ptr [esi] ; 0x007d5b57 ff352882b700 push dword ptr [0xb78228]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d5e85 func=0x007d5dc6..0x007d5ef7 key=stack_derived/dword ptr [esp + 0x10] pre_pushes=[0x007d5e70 53 push ebx ; 0x007d5e71 53 push ebx ; 0x007d5e72 55 push ebp ; 0x007d5e73 50 push eax ; 0x007d5e74 ff742424 push dword ptr [esp + 0x24] ; 0x007d5e78 56 push esi ; 0x007d5e79 53 push ebx ; 0x007d5e7a 53 push ebx ; 0x007d5e81 ff742410 push dword ptr [esp + 0x10]] post_tcb_count=2 post_tcb=[eb53 jmp 0x7d5ef1 ; 83f802 cmp eax, 2]
WINDOW 0x007d60ea func=0x007d60d8..0x007d6145 key=register_derived/esi pre_pushes=[0x007d60d3 6a01 push 1 ; 0x007d60d8 56 push esi ; 0x007d60e3 56 push esi ; 0x007d60e9 56 push esi] post_tcb_count=1 post_tcb=[ebe0 jmp 0x7d60d3]
WINDOW 0x007d610a func=0x007d60d8..0x007d6145 key=unknown/dword ptr [0xb78504] pre_pushes=[0x007d60e3 56 push esi ; 0x007d60e9 56 push esi ; 0x007d60f3 ff350485b700 push dword ptr [0xb78504] ; 0x007d6104 ff350485b700 push dword ptr [0xb78504]] post_tcb_count=1 post_tcb=[eb29 jmp 0x7d6142]
WINDOW 0x007d6134 func=0x007d60d8..0x007d6145 key=unknown/dword ptr [0xb78504] pre_pushes=[0x007d6104 ff350485b700 push dword ptr [0xb78504] ; 0x007d6119 ff350485b700 push dword ptr [0xb78504] ; 0x007d612e ff350485b700 push dword ptr [0xb78504]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64a4 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 4] pre_pushes=[0x007d6494 56 push esi ; 0x007d64a1 ff7604 push dword ptr [esi + 4]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64ac func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 8] pre_pushes=[0x007d6494 56 push esi ; 0x007d64a1 ff7604 push dword ptr [esi + 4] ; 0x007d64a9 ff7608 push dword ptr [esi + 8]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64b4 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0xc] pre_pushes=[0x007d6494 56 push esi ; 0x007d64a1 ff7604 push dword ptr [esi + 4] ; 0x007d64a9 ff7608 push dword ptr [esi + 8] ; 0x007d64b1 ff760c push dword ptr [esi + 0xc]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64bc func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x10] pre_pushes=[0x007d6494 56 push esi ; 0x007d64a1 ff7604 push dword ptr [esi + 4] ; 0x007d64a9 ff7608 push dword ptr [esi + 8] ; 0x007d64b1 ff760c push dword ptr [esi + 0xc] ; 0x007d64b9 ff7610 push dword ptr [esi + 0x10]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64c4 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x14] pre_pushes=[0x007d64a1 ff7604 push dword ptr [esi + 4] ; 0x007d64a9 ff7608 push dword ptr [esi + 8] ; 0x007d64b1 ff760c push dword ptr [esi + 0xc] ; 0x007d64b9 ff7610 push dword ptr [esi + 0x10] ; 0x007d64c1 ff7614 push dword ptr [esi + 0x14]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64cc func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x18] pre_pushes=[0x007d64a1 ff7604 push dword ptr [esi + 4] ; 0x007d64a9 ff7608 push dword ptr [esi + 8] ; 0x007d64b1 ff760c push dword ptr [esi + 0xc] ; 0x007d64b9 ff7610 push dword ptr [esi + 0x10] ; 0x007d64c1 ff7614 push dword ptr [esi + 0x14] ; 0x007d64c9 ff7618 push dword ptr [esi + 0x18]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64d3 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi] pre_pushes=[0x007d64a9 ff7608 push dword ptr [esi + 8] ; 0x007d64b1 ff760c push dword ptr [esi + 0xc] ; 0x007d64b9 ff7610 push dword ptr [esi + 0x10] ; 0x007d64c1 ff7614 push dword ptr [esi + 0x14] ; 0x007d64c9 ff7618 push dword ptr [esi + 0x18] ; 0x007d64d1 ff36 push dword ptr [esi]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64db func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x20] pre_pushes=[0x007d64b1 ff760c push dword ptr [esi + 0xc] ; 0x007d64b9 ff7610 push dword ptr [esi + 0x10] ; 0x007d64c1 ff7614 push dword ptr [esi + 0x14] ; 0x007d64c9 ff7618 push dword ptr [esi + 0x18] ; 0x007d64d1 ff36 push dword ptr [esi] ; 0x007d64d8 ff7620 push dword ptr [esi + 0x20]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64e3 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x24] pre_pushes=[0x007d64b9 ff7610 push dword ptr [esi + 0x10] ; 0x007d64c1 ff7614 push dword ptr [esi + 0x14] ; 0x007d64c9 ff7618 push dword ptr [esi + 0x18] ; 0x007d64d1 ff36 push dword ptr [esi] ; 0x007d64d8 ff7620 push dword ptr [esi + 0x20] ; 0x007d64e0 ff7624 push dword ptr [esi + 0x24]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64eb func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x28] pre_pushes=[0x007d64c1 ff7614 push dword ptr [esi + 0x14] ; 0x007d64c9 ff7618 push dword ptr [esi + 0x18] ; 0x007d64d1 ff36 push dword ptr [esi] ; 0x007d64d8 ff7620 push dword ptr [esi + 0x20] ; 0x007d64e0 ff7624 push dword ptr [esi + 0x24] ; 0x007d64e8 ff7628 push dword ptr [esi + 0x28]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64f3 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x2c] pre_pushes=[0x007d64c9 ff7618 push dword ptr [esi + 0x18] ; 0x007d64d1 ff36 push dword ptr [esi] ; 0x007d64d8 ff7620 push dword ptr [esi + 0x20] ; 0x007d64e0 ff7624 push dword ptr [esi + 0x24] ; 0x007d64e8 ff7628 push dword ptr [esi + 0x28] ; 0x007d64f0 ff762c push dword ptr [esi + 0x2c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d64fb func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x30] pre_pushes=[0x007d64d1 ff36 push dword ptr [esi] ; 0x007d64d8 ff7620 push dword ptr [esi + 0x20] ; 0x007d64e0 ff7624 push dword ptr [esi + 0x24] ; 0x007d64e8 ff7628 push dword ptr [esi + 0x28] ; 0x007d64f0 ff762c push dword ptr [esi + 0x2c] ; 0x007d64f8 ff7630 push dword ptr [esi + 0x30]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6503 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x34] pre_pushes=[0x007d64d8 ff7620 push dword ptr [esi + 0x20] ; 0x007d64e0 ff7624 push dword ptr [esi + 0x24] ; 0x007d64e8 ff7628 push dword ptr [esi + 0x28] ; 0x007d64f0 ff762c push dword ptr [esi + 0x2c] ; 0x007d64f8 ff7630 push dword ptr [esi + 0x30] ; 0x007d6500 ff7634 push dword ptr [esi + 0x34]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d650b func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x1c] pre_pushes=[0x007d64e0 ff7624 push dword ptr [esi + 0x24] ; 0x007d64e8 ff7628 push dword ptr [esi + 0x28] ; 0x007d64f0 ff762c push dword ptr [esi + 0x2c] ; 0x007d64f8 ff7630 push dword ptr [esi + 0x30] ; 0x007d6500 ff7634 push dword ptr [esi + 0x34] ; 0x007d6508 ff761c push dword ptr [esi + 0x1c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6513 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x38] pre_pushes=[0x007d64e8 ff7628 push dword ptr [esi + 0x28] ; 0x007d64f0 ff762c push dword ptr [esi + 0x2c] ; 0x007d64f8 ff7630 push dword ptr [esi + 0x30] ; 0x007d6500 ff7634 push dword ptr [esi + 0x34] ; 0x007d6508 ff761c push dword ptr [esi + 0x1c] ; 0x007d6510 ff7638 push dword ptr [esi + 0x38]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d651b func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x3c] pre_pushes=[0x007d64f0 ff762c push dword ptr [esi + 0x2c] ; 0x007d64f8 ff7630 push dword ptr [esi + 0x30] ; 0x007d6500 ff7634 push dword ptr [esi + 0x34] ; 0x007d6508 ff761c push dword ptr [esi + 0x1c] ; 0x007d6510 ff7638 push dword ptr [esi + 0x38] ; 0x007d6518 ff763c push dword ptr [esi + 0x3c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6526 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x40] pre_pushes=[0x007d64f8 ff7630 push dword ptr [esi + 0x30] ; 0x007d6500 ff7634 push dword ptr [esi + 0x34] ; 0x007d6508 ff761c push dword ptr [esi + 0x1c] ; 0x007d6510 ff7638 push dword ptr [esi + 0x38] ; 0x007d6518 ff763c push dword ptr [esi + 0x3c] ; 0x007d6523 ff7640 push dword ptr [esi + 0x40]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d652e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x44] pre_pushes=[0x007d6500 ff7634 push dword ptr [esi + 0x34] ; 0x007d6508 ff761c push dword ptr [esi + 0x1c] ; 0x007d6510 ff7638 push dword ptr [esi + 0x38] ; 0x007d6518 ff763c push dword ptr [esi + 0x3c] ; 0x007d6523 ff7640 push dword ptr [esi + 0x40] ; 0x007d652b ff7644 push dword ptr [esi + 0x44]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6536 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x48] pre_pushes=[0x007d6508 ff761c push dword ptr [esi + 0x1c] ; 0x007d6510 ff7638 push dword ptr [esi + 0x38] ; 0x007d6518 ff763c push dword ptr [esi + 0x3c] ; 0x007d6523 ff7640 push dword ptr [esi + 0x40] ; 0x007d652b ff7644 push dword ptr [esi + 0x44] ; 0x007d6533 ff7648 push dword ptr [esi + 0x48]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d653e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x4c] pre_pushes=[0x007d6510 ff7638 push dword ptr [esi + 0x38] ; 0x007d6518 ff763c push dword ptr [esi + 0x3c] ; 0x007d6523 ff7640 push dword ptr [esi + 0x40] ; 0x007d652b ff7644 push dword ptr [esi + 0x44] ; 0x007d6533 ff7648 push dword ptr [esi + 0x48] ; 0x007d653b ff764c push dword ptr [esi + 0x4c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6546 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x50] pre_pushes=[0x007d6518 ff763c push dword ptr [esi + 0x3c] ; 0x007d6523 ff7640 push dword ptr [esi + 0x40] ; 0x007d652b ff7644 push dword ptr [esi + 0x44] ; 0x007d6533 ff7648 push dword ptr [esi + 0x48] ; 0x007d653b ff764c push dword ptr [esi + 0x4c] ; 0x007d6543 ff7650 push dword ptr [esi + 0x50]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d654e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x54] pre_pushes=[0x007d6523 ff7640 push dword ptr [esi + 0x40] ; 0x007d652b ff7644 push dword ptr [esi + 0x44] ; 0x007d6533 ff7648 push dword ptr [esi + 0x48] ; 0x007d653b ff764c push dword ptr [esi + 0x4c] ; 0x007d6543 ff7650 push dword ptr [esi + 0x50] ; 0x007d654b ff7654 push dword ptr [esi + 0x54]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6556 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x58] pre_pushes=[0x007d652b ff7644 push dword ptr [esi + 0x44] ; 0x007d6533 ff7648 push dword ptr [esi + 0x48] ; 0x007d653b ff764c push dword ptr [esi + 0x4c] ; 0x007d6543 ff7650 push dword ptr [esi + 0x50] ; 0x007d654b ff7654 push dword ptr [esi + 0x54] ; 0x007d6553 ff7658 push dword ptr [esi + 0x58]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d655e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x5c] pre_pushes=[0x007d6533 ff7648 push dword ptr [esi + 0x48] ; 0x007d653b ff764c push dword ptr [esi + 0x4c] ; 0x007d6543 ff7650 push dword ptr [esi + 0x50] ; 0x007d654b ff7654 push dword ptr [esi + 0x54] ; 0x007d6553 ff7658 push dword ptr [esi + 0x58] ; 0x007d655b ff765c push dword ptr [esi + 0x5c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6566 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x60] pre_pushes=[0x007d653b ff764c push dword ptr [esi + 0x4c] ; 0x007d6543 ff7650 push dword ptr [esi + 0x50] ; 0x007d654b ff7654 push dword ptr [esi + 0x54] ; 0x007d6553 ff7658 push dword ptr [esi + 0x58] ; 0x007d655b ff765c push dword ptr [esi + 0x5c] ; 0x007d6563 ff7660 push dword ptr [esi + 0x60]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d656e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x64] pre_pushes=[0x007d6543 ff7650 push dword ptr [esi + 0x50] ; 0x007d654b ff7654 push dword ptr [esi + 0x54] ; 0x007d6553 ff7658 push dword ptr [esi + 0x58] ; 0x007d655b ff765c push dword ptr [esi + 0x5c] ; 0x007d6563 ff7660 push dword ptr [esi + 0x60] ; 0x007d656b ff7664 push dword ptr [esi + 0x64]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6576 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x68] pre_pushes=[0x007d654b ff7654 push dword ptr [esi + 0x54] ; 0x007d6553 ff7658 push dword ptr [esi + 0x58] ; 0x007d655b ff765c push dword ptr [esi + 0x5c] ; 0x007d6563 ff7660 push dword ptr [esi + 0x60] ; 0x007d656b ff7664 push dword ptr [esi + 0x64] ; 0x007d6573 ff7668 push dword ptr [esi + 0x68]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d657e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x6c] pre_pushes=[0x007d6553 ff7658 push dword ptr [esi + 0x58] ; 0x007d655b ff765c push dword ptr [esi + 0x5c] ; 0x007d6563 ff7660 push dword ptr [esi + 0x60] ; 0x007d656b ff7664 push dword ptr [esi + 0x64] ; 0x007d6573 ff7668 push dword ptr [esi + 0x68] ; 0x007d657b ff766c push dword ptr [esi + 0x6c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6586 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x70] pre_pushes=[0x007d655b ff765c push dword ptr [esi + 0x5c] ; 0x007d6563 ff7660 push dword ptr [esi + 0x60] ; 0x007d656b ff7664 push dword ptr [esi + 0x64] ; 0x007d6573 ff7668 push dword ptr [esi + 0x68] ; 0x007d657b ff766c push dword ptr [esi + 0x6c] ; 0x007d6583 ff7670 push dword ptr [esi + 0x70]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d658e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x74] pre_pushes=[0x007d6563 ff7660 push dword ptr [esi + 0x60] ; 0x007d656b ff7664 push dword ptr [esi + 0x64] ; 0x007d6573 ff7668 push dword ptr [esi + 0x68] ; 0x007d657b ff766c push dword ptr [esi + 0x6c] ; 0x007d6583 ff7670 push dword ptr [esi + 0x70] ; 0x007d658b ff7674 push dword ptr [esi + 0x74]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6596 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x78] pre_pushes=[0x007d656b ff7664 push dword ptr [esi + 0x64] ; 0x007d6573 ff7668 push dword ptr [esi + 0x68] ; 0x007d657b ff766c push dword ptr [esi + 0x6c] ; 0x007d6583 ff7670 push dword ptr [esi + 0x70] ; 0x007d658b ff7674 push dword ptr [esi + 0x74] ; 0x007d6593 ff7678 push dword ptr [esi + 0x78]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d659e func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x7c] pre_pushes=[0x007d6573 ff7668 push dword ptr [esi + 0x68] ; 0x007d657b ff766c push dword ptr [esi + 0x6c] ; 0x007d6583 ff7670 push dword ptr [esi + 0x70] ; 0x007d658b ff7674 push dword ptr [esi + 0x74] ; 0x007d6593 ff7678 push dword ptr [esi + 0x78] ; 0x007d659b ff767c push dword ptr [esi + 0x7c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65ac func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x80] pre_pushes=[0x007d657b ff766c push dword ptr [esi + 0x6c] ; 0x007d6583 ff7670 push dword ptr [esi + 0x70] ; 0x007d658b ff7674 push dword ptr [esi + 0x74] ; 0x007d6593 ff7678 push dword ptr [esi + 0x78] ; 0x007d659b ff767c push dword ptr [esi + 0x7c] ; 0x007d65a6 ffb680000000 push dword ptr [esi + 0x80]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65b7 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x84] pre_pushes=[0x007d6583 ff7670 push dword ptr [esi + 0x70] ; 0x007d658b ff7674 push dword ptr [esi + 0x74] ; 0x007d6593 ff7678 push dword ptr [esi + 0x78] ; 0x007d659b ff767c push dword ptr [esi + 0x7c] ; 0x007d65a6 ffb680000000 push dword ptr [esi + 0x80] ; 0x007d65b1 ffb684000000 push dword ptr [esi + 0x84]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65c2 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x88] pre_pushes=[0x007d658b ff7674 push dword ptr [esi + 0x74] ; 0x007d6593 ff7678 push dword ptr [esi + 0x78] ; 0x007d659b ff767c push dword ptr [esi + 0x7c] ; 0x007d65a6 ffb680000000 push dword ptr [esi + 0x80] ; 0x007d65b1 ffb684000000 push dword ptr [esi + 0x84] ; 0x007d65bc ffb688000000 push dword ptr [esi + 0x88]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65cd func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x8c] pre_pushes=[0x007d6593 ff7678 push dword ptr [esi + 0x78] ; 0x007d659b ff767c push dword ptr [esi + 0x7c] ; 0x007d65a6 ffb680000000 push dword ptr [esi + 0x80] ; 0x007d65b1 ffb684000000 push dword ptr [esi + 0x84] ; 0x007d65bc ffb688000000 push dword ptr [esi + 0x88] ; 0x007d65c7 ffb68c000000 push dword ptr [esi + 0x8c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65d8 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x90] pre_pushes=[0x007d659b ff767c push dword ptr [esi + 0x7c] ; 0x007d65a6 ffb680000000 push dword ptr [esi + 0x80] ; 0x007d65b1 ffb684000000 push dword ptr [esi + 0x84] ; 0x007d65bc ffb688000000 push dword ptr [esi + 0x88] ; 0x007d65c7 ffb68c000000 push dword ptr [esi + 0x8c] ; 0x007d65d2 ffb690000000 push dword ptr [esi + 0x90]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65e3 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x94] pre_pushes=[0x007d65a6 ffb680000000 push dword ptr [esi + 0x80] ; 0x007d65b1 ffb684000000 push dword ptr [esi + 0x84] ; 0x007d65bc ffb688000000 push dword ptr [esi + 0x88] ; 0x007d65c7 ffb68c000000 push dword ptr [esi + 0x8c] ; 0x007d65d2 ffb690000000 push dword ptr [esi + 0x90] ; 0x007d65dd ffb694000000 push dword ptr [esi + 0x94]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65ee func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x98] pre_pushes=[0x007d65b1 ffb684000000 push dword ptr [esi + 0x84] ; 0x007d65bc ffb688000000 push dword ptr [esi + 0x88] ; 0x007d65c7 ffb68c000000 push dword ptr [esi + 0x8c] ; 0x007d65d2 ffb690000000 push dword ptr [esi + 0x90] ; 0x007d65dd ffb694000000 push dword ptr [esi + 0x94] ; 0x007d65e8 ffb698000000 push dword ptr [esi + 0x98]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d65f9 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0x9c] pre_pushes=[0x007d65bc ffb688000000 push dword ptr [esi + 0x88] ; 0x007d65c7 ffb68c000000 push dword ptr [esi + 0x8c] ; 0x007d65d2 ffb690000000 push dword ptr [esi + 0x90] ; 0x007d65dd ffb694000000 push dword ptr [esi + 0x94] ; 0x007d65e8 ffb698000000 push dword ptr [esi + 0x98] ; 0x007d65f3 ffb69c000000 push dword ptr [esi + 0x9c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6604 func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0xa0] pre_pushes=[0x007d65c7 ffb68c000000 push dword ptr [esi + 0x8c] ; 0x007d65d2 ffb690000000 push dword ptr [esi + 0x90] ; 0x007d65dd ffb694000000 push dword ptr [esi + 0x94] ; 0x007d65e8 ffb698000000 push dword ptr [esi + 0x98] ; 0x007d65f3 ffb69c000000 push dword ptr [esi + 0x9c] ; 0x007d65fe ffb6a0000000 push dword ptr [esi + 0xa0]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d660f func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0xa4] pre_pushes=[0x007d65d2 ffb690000000 push dword ptr [esi + 0x90] ; 0x007d65dd ffb694000000 push dword ptr [esi + 0x94] ; 0x007d65e8 ffb698000000 push dword ptr [esi + 0x98] ; 0x007d65f3 ffb69c000000 push dword ptr [esi + 0x9c] ; 0x007d65fe ffb6a0000000 push dword ptr [esi + 0xa0] ; 0x007d6609 ffb6a4000000 push dword ptr [esi + 0xa4]] post_tcb_count=1 post_tcb=[391da882b700 cmp dword ptr [0xb782a8], ebx]
WINDOW 0x007d661a func=0x007d6494..0x007d6623 key=register_derived/dword ptr [esi + 0xa8] pre_pushes=[0x007d65dd ffb694000000 push dword ptr [esi + 0x94] ; 0x007d65e8 ffb698000000 push dword ptr [esi + 0x98] ; 0x007d65f3 ffb69c000000 push dword ptr [esi + 0x9c] ; 0x007d65fe ffb6a0000000 push dword ptr [esi + 0xa0] ; 0x007d6609 ffb6a4000000 push dword ptr [esi + 0xa4] ; 0x007d6614 ffb6a8000000 push dword ptr [esi + 0xa8]] post_tcb_count=1 post_tcb=[391da882b700 cmp dword ptr [0xb782a8], ebx]
WINDOW 0x007d6689 func=0x007d6624..0x007d67f8 key=unknown/dword ptr [0xb78508] pre_pushes=[0x007d6665 57 push edi ; 0x007d6666 55 push ebp ; 0x007d666e ff351085b700 push dword ptr [0xb78510] ; 0x007d6683 ff350885b700 push dword ptr [0xb78508]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6694 func=0x007d6624..0x007d67f8 key=unknown/dword ptr [0xb7850c] pre_pushes=[0x007d666e ff351085b700 push dword ptr [0xb78510] ; 0x007d6683 ff350885b700 push dword ptr [0xb78508] ; 0x007d668e ff350c85b700 push dword ptr [0xb7850c]] post_tcb_count=1 post_tcb=[e934010000 jmp 0x7d67f5]
WINDOW 0x007d669f func=0x007d6624..0x007d67f8 key=unknown/dword ptr [0xb78510] pre_pushes=[0x007d666e ff351085b700 push dword ptr [0xb78510] ; 0x007d6683 ff350885b700 push dword ptr [0xb78508] ; 0x007d668e ff350c85b700 push dword ptr [0xb7850c] ; 0x007d6699 ff351085b700 push dword ptr [0xb78510]] post_tcb_count=1 post_tcb=[e934010000 jmp 0x7d67f5]
WINDOW 0x007d66d0 func=0x007d6624..0x007d67f8 key=register_derived/eax pre_pushes=[0x007d66cf 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d66dd func=0x007d6624..0x007d67f8 key=register_derived/dword ptr [eax + 4] pre_pushes=[0x007d66cf 50 push eax ; 0x007d66da ff7004 push dword ptr [eax + 4]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d66ea func=0x007d6624..0x007d67f8 key=register_derived/dword ptr [eax + 8] pre_pushes=[0x007d66cf 50 push eax ; 0x007d66da ff7004 push dword ptr [eax + 4] ; 0x007d66e7 ff7008 push dword ptr [eax + 8]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d673a func=0x007d6624..0x007d67f8 key=unknown/dword ptr [0xb78508] pre_pushes=[0x007d6734 ff350885b700 push dword ptr [0xb78508]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6745 func=0x007d6624..0x007d67f8 key=unknown/dword ptr [0xb7850c] pre_pushes=[0x007d6734 ff350885b700 push dword ptr [0xb78508] ; 0x007d673f ff350c85b700 push dword ptr [0xb7850c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6750 func=0x007d6624..0x007d67f8 key=unknown/dword ptr [0xb78510] pre_pushes=[0x007d6734 ff350885b700 push dword ptr [0xb78508] ; 0x007d673f ff350c85b700 push dword ptr [0xb7850c] ; 0x007d674a ff351085b700 push dword ptr [0xb78510]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6862 func=0x007d6850..0x007d68fa key=register_derived/esi pre_pushes=[0x007d684b 6a01 push 1 ; 0x007d6850 56 push esi ; 0x007d685b 56 push esi ; 0x007d6861 56 push esi] post_tcb_count=1 post_tcb=[ebe0 jmp 0x7d684b]
WINDOW 0x007d68a1 func=0x007d6850..0x007d68fa key=unknown/dword ptr [0xb78514] pre_pushes=[0x007d688a ff351485b700 push dword ptr [0xb78514] ; 0x007d689b ff351485b700 push dword ptr [0xb78514]] post_tcb_count=1 post_tcb=[eb47 jmp 0x7d68f7]
WINDOW 0x007d68e9 func=0x007d6850..0x007d68fa key=unknown/dword ptr [0xb78514] pre_pushes=[0x007d68b5 ff351485b700 push dword ptr [0xb78514] ; 0x007d68e3 ff351485b700 push dword ptr [0xb78514]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a68 func=0x007d6a3d..0x007d6aa1 key=register_derived/eax pre_pushes=[0x007d6a54 56 push esi ; 0x007d6a67 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a70 func=0x007d6a3d..0x007d6aa1 key=register_derived/dword ptr [esi + 0x10] pre_pushes=[0x007d6a54 56 push esi ; 0x007d6a67 50 push eax ; 0x007d6a6d ff7610 push dword ptr [esi + 0x10]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a78 func=0x007d6a3d..0x007d6aa1 key=register_derived/dword ptr [esi + 0x14] pre_pushes=[0x007d6a54 56 push esi ; 0x007d6a67 50 push eax ; 0x007d6a6d ff7610 push dword ptr [esi + 0x10] ; 0x007d6a75 ff7614 push dword ptr [esi + 0x14]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a80 func=0x007d6a3d..0x007d6aa1 key=register_derived/dword ptr [esi + 0x18] pre_pushes=[0x007d6a67 50 push eax ; 0x007d6a6d ff7610 push dword ptr [esi + 0x10] ; 0x007d6a75 ff7614 push dword ptr [esi + 0x14] ; 0x007d6a7d ff7618 push dword ptr [esi + 0x18]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a88 func=0x007d6a3d..0x007d6aa1 key=register_derived/dword ptr [esi + 0x1c] pre_pushes=[0x007d6a67 50 push eax ; 0x007d6a6d ff7610 push dword ptr [esi + 0x10] ; 0x007d6a75 ff7614 push dword ptr [esi + 0x14] ; 0x007d6a7d ff7618 push dword ptr [esi + 0x18] ; 0x007d6a85 ff761c push dword ptr [esi + 0x1c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a90 func=0x007d6a3d..0x007d6aa1 key=register_derived/dword ptr [esi + 0x20] pre_pushes=[0x007d6a67 50 push eax ; 0x007d6a6d ff7610 push dword ptr [esi + 0x10] ; 0x007d6a75 ff7614 push dword ptr [esi + 0x14] ; 0x007d6a7d ff7618 push dword ptr [esi + 0x18] ; 0x007d6a85 ff761c push dword ptr [esi + 0x1c] ; 0x007d6a8d ff7620 push dword ptr [esi + 0x20]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6a98 func=0x007d6a3d..0x007d6aa1 key=register_derived/dword ptr [esi + 0x24] pre_pushes=[0x007d6a6d ff7610 push dword ptr [esi + 0x10] ; 0x007d6a75 ff7614 push dword ptr [esi + 0x14] ; 0x007d6a7d ff7618 push dword ptr [esi + 0x18] ; 0x007d6a85 ff761c push dword ptr [esi + 0x1c] ; 0x007d6a8d ff7620 push dword ptr [esi + 0x20] ; 0x007d6a95 ff7624 push dword ptr [esi + 0x24]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6c5a func=0x007d6aa2..0x007d6ce6 key=register_derived/eax pre_pushes=[0x007d6c59 50 push eax] post_tcb_count=2 post_tcb=[3bc3 cmp eax, ebx ; 7407 je 0x7d6c78]
WINDOW 0x007d6c72 func=0x007d6aa2..0x007d6ce6 key=register_derived/eax pre_pushes=[0x007d6c59 50 push eax ; 0x007d6c71 50 push eax] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6c83 func=0x007d6aa2..0x007d6ce6 key=stack_derived/dword ptr [ebp - 4] pre_pushes=[0x007d6c71 50 push eax ; 0x007d6c80 ff75fc push dword ptr [ebp - 4]] post_tcb_count=1 post_tcb=[eb4c jmp 0x7d6ce4]
WINDOW 0x007d6c8b func=0x007d6aa2..0x007d6ce6 key=stack_derived/dword ptr [ebp - 8] pre_pushes=[0x007d6c71 50 push eax ; 0x007d6c80 ff75fc push dword ptr [ebp - 4] ; 0x007d6c88 ff75f8 push dword ptr [ebp - 8]] post_tcb_count=1 post_tcb=[eb4c jmp 0x7d6ce4]
WINDOW 0x007d6c9b func=0x007d6aa2..0x007d6ce6 key=stack_derived/dword ptr [ebp - 0x10] pre_pushes=[0x007d6c80 ff75fc push dword ptr [ebp - 4] ; 0x007d6c88 ff75f8 push dword ptr [ebp - 8] ; 0x007d6c98 ff75f0 push dword ptr [ebp - 0x10]] post_tcb_count=1 post_tcb=[ebd1 jmp 0x7d6c80]
WINDOW 0x007d6ca3 func=0x007d6aa2..0x007d6ce6 key=stack_derived/dword ptr [ebp - 0xc] pre_pushes=[0x007d6c88 ff75f8 push dword ptr [ebp - 8] ; 0x007d6c98 ff75f0 push dword ptr [ebp - 0x10] ; 0x007d6ca0 ff75f4 push dword ptr [ebp - 0xc]] post_tcb_count=1 post_tcb=[ebd1 jmp 0x7d6c80]
WINDOW 0x007d6cc4 func=0x007d6aa2..0x007d6ce6 key=unknown/dword ptr [0xb78518] pre_pushes=[0x007d6ca0 ff75f4 push dword ptr [ebp - 0xc] ; 0x007d6caa 6a01 push 1 ; 0x007d6caf ff351885b700 push dword ptr [0xb78518]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007d6ccf func=0x007d6aa2..0x007d6ce6 key=unknown/dword ptr [0xb7851c] pre_pushes=[0x007d6caa 6a01 push 1 ; 0x007d6caf ff351885b700 push dword ptr [0xb78518] ; 0x007d6cc9 ff351c85b700 push dword ptr [0xb7851c]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007daa9b func=0x007daa39..0x007dab9e key=register_derived/dword ptr [edi + esi*4] pre_pushes=[0x007daa95 ff34b7 push dword ptr [edi + esi*4]] post_tcb_count=3 post_tcb=[833f00 cmp dword ptr [edi], 0 ; 740b je 0x7daab1 ; ebf0 jmp 0x7daaa1]
WINDOW 0x007dab47 func=0x007daa39..0x007dab9e key=register_derived/esi pre_pushes=[0x007dab3e 53 push ebx ; 0x007dab3f 56 push esi ; 0x007dab46 56 push esi] post_tcb_count=2 post_tcb=[e9e0feffff jmp 0x7daa34 ; 85c0 test eax, eax]
WINDOW 0x007dafc7 func=0x007daf24..0x007dafd4 key=register_derived/edi pre_pushes=[0x007dafb1 56 push esi ; 0x007dafc6 57 push edi] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007dafe6 func=0x007dafd5..0x007db065 key=register_derived/edi pre_pushes=[0x007dafd5 56 push esi ; 0x007dafd6 57 push edi ; 0x007dafd7 50 push eax ; 0x007dafe5 57 push edi] post_tcb_count=3 post_tcb=[eb6b jmp 0x7db059 ; 837d0800 cmp dword ptr [ebp + 8], 0 ; 75d9 jne 0x7dafcd]
WINDOW 0x007dd0eb func=0x007dce61..0x007dd0f7 key=stack_derived/dword ptr [ebp - 8] pre_pushes=[0x007dd0d7 6a13 push 0x13 ; 0x007dd0e1 57 push edi ; 0x007dd0e8 ff75f8 push dword ptr [ebp - 8]] post_tcb_count=0 explicit_none post_tcb=[none]
WINDOW 0x007dde06 func=0x007ddcd6..0x007dde12 key=stack_derived/dword ptr [ebp - 8] pre_pushes=[0x007dddf2 6a13 push 0x13 ; 0x007dddfc 53 push ebx ; 0x007dde03 ff75f8 push dword ptr [ebp - 8]] post_tcb_count=0 explicit_none post_tcb=[none]

## IAT 解析（所发出窗口内）

IAT_CALL_COUNT 11
IAT_CALL site=0x007c9428 row=0x007c9428 ff157c127e00 call dword ptr [0x7e127c] iat=0x007e127c dll=KERNEL32.dll func=HeapFree hint=415
IAT_CALL site=0x007cda32 row=0x007cda32 ff15f4117e00 call dword ptr [0x7e11f4] iat=0x007e11f4 dll=KERNEL32.dll func=InitializeCriticalSection hint=426
IAT_CALL site=0x007cda4d row=0x007cda4d ff15e8117e00 call dword ptr [0x7e11e8] iat=0x007e11e8 dll=KERNEL32.dll func=EnterCriticalSection hint=102
IAT_CALL site=0x007d148a row=0x007d148a ff15b8127e00 call dword ptr [0x7e12b8] iat=0x007e12b8 dll=KERNEL32.dll func=TlsGetValue hint=676
IAT_CALL site=0x007d150a row=0x007d150a ff15ac127e00 call dword ptr [0x7e12ac] iat=0x007e12ac dll=KERNEL32.dll func=TlsSetValue hint=677
IAT_CALL site=0x007d3343 row=0x007d3343 ff15e4117e00 call dword ptr [0x7e11e4] iat=0x007e11e4 dll=KERNEL32.dll func=DeleteCriticalSection hint=85
IAT_CALL site=0x007d344e row=0x007d344e ff15e4117e00 call dword ptr [0x7e11e4] iat=0x007e11e4 dll=KERNEL32.dll func=DeleteCriticalSection hint=85
IAT_CALL site=0x007d5e94 row=0x007d5e94 ff15f4127e00 call dword ptr [0x7e12f4] iat=0x007e12f4 dll=KERNEL32.dll func=FreeEnvironmentStringsW hint=179
IAT_CALL site=0x007dab40 row=0x007dab40 ff152c137e00 call dword ptr [0x7e132c] iat=0x007e132c dll=KERNEL32.dll func=SetEnvironmentVariableA hint=610
IAT_CALL site=0x007dd0e2 row=0x007dd0e2 ff15cc117e00 call dword ptr [0x7e11cc] iat=0x007e11cc dll=KERNEL32.dll func=InterlockedDecrement hint=429
IAT_CALL site=0x007dddfd row=0x007dddfd ff15cc117e00 call dword ptr [0x7e11cc] iat=0x007e11cc dll=KERNEL32.dll func=InterlockedDecrement hint=429

## 对照与校验

tsv_sha=True pe_sha=True rows=True
CONTROL_CHECK_COUNT 1927 CONTROL_FAIL_COUNT 0 CONTROLS_PASS True
每个真实 call 的正向字节一致性与正向反汇编一致；地址+1 的负向对照均解码为不同助记符或操作数且 TSV 无对应行；假目标 0x7c93e9 无匹配 call 行；store 地址同样通过字节与正负对照。

## 轮次

requested_turns=80 actual_assistant_turns_through_summary=8 (harness 精确 turn counter 未暴露，按本会话主助手消息计数)
