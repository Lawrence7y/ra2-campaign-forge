# R293CC/CE Static Evidence: 0x5d7590 EDX initializer vptr chain and 0x7eee74 slot census

Questions:

Q1: Do the six direct E8 callers of 0x5d7590 pass an initialized object in EDX, with a statically recoverable vptr, or is the caller stack object uninitialized? Distinguishing observation: normalized ESP slot equality between a vptr imm32 store and the EDX lea slot at each call.

Q2: Is there static evidence that a slot of vtable 0x7eee74 is read or called through that vptr, or only vptr stores plus vtable data? Distinguishing observation: direct edges to its two vfuncs, indirect slot calls in the relevant function, and an impossible-VA negative control.

Inputs:
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- _r293/lead_recalc_ca_cb.txt sha256 63c6a0b2654b1836f49237738a575b40fbe722b6f14e2a03bbc899b128d96d4e
- _r293/lead_esp_trace_r293cc.txt sha256 6017afb57aa66d3fa18fc43a10d9bb6590fd443094437e227b2e3a63d1da040e

Lead measured findings (all numbers from the two scripts above):

Q1 H1 CONSTRUCTED OBJECT. All six E8 calls to 0x5d7590 lie in one function 0x5d7d3c..0x5d7e4a. Each call has lea ecx,[esp+8] bytes 8d4c2408 and lea edx,[esp+disp] with disp 0xc, 0x10, 0x14, 0x18, 0x1c, 0x20. In the same function, six mov dword ptr [esp+disp],IMM32 stores write distinct vtable addresses to exactly those normalized slots. The pairings, measured with a normalized ESP trace that models the 0x7b4630 callee ret 4, are:

1. 0x5d7d45 c7442410bcee7e00 stores 0x7eeebc; EDX lea 0x5d7d52 [esp+0xc]; call 0x5d7d5a. symbols.json class ?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode.
2. 0x5d7d6c c7442410b0ee7e00 stores 0x7eeeb0; EDX lea [esp+0x10]; call 0x5d7d86. ?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode.
3. 0x5d7d98 c7442414a4ee7e00 stores 0x7eeea4; EDX lea [esp+0x14]; call 0x5d7db2. ?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode.
4. 0x5d7dc4 c744241898ee7e00 stores 0x7eee98; EDX lea [esp+0x18]; call 0x5d7dde. ?$Initializer@VUnholyAlliance@@@MultiplayerGameMode.
5. 0x5d7df0 c744241c8cee7e00 stores 0x7eee8c; EDX lea [esp+0x1c]; call 0x5d7e0a. ?$Initializer@VFreeForAll@@@MultiplayerGameMode.
6. 0x5d7e1c c744242080ee7e00 stores 0x7eee80; EDX lea [esp+0x20]; call 0x5d7e36. ?$Initializer@VMPCooperative@@@MultiplayerGameMode.

All six normalized slots match exactly (12/12, 16/16, 20/20, 24/24, 28/28, 32/32). The preceding call 0x7b4630 is a string-copy constructor that ends 0x7b468b c20400 ret 4, so the push 0x830c00 at 0x5d7d3c cancels; the stack normalization is valid. This closes the prior round H2 PARAMETER: the EDX object is caller-constructed and its vptr is statically known per game mode. It does NOT prove which vfunc is dispatched at runtime; 0x5d7590 saves EDX at 0x5d759a mov [esp+0x6c],edx and later 0x5d79be mov edx,[ecx] loads a vtable-derived pointer for 0x5d79d0 call [edx+4], whose runtime value remains win-main.

Q2 H2 NO SLOT READ EVIDENCE. symbols.json: InitializerBase@MultiplayerGameMode vtable_va 0x7eee74, vfunc_count 2, vfuncs 0x5d7fd0 and 0x4c9150, type_descriptor_va 0x8309c0, col_va 0x807068. A raw imm32 scan of .text finds 9 distinct vptr store instructions writing 0x7eee74: 0x5d7582 c70074ee7e00, 0x5d7cd0 c70174ee7e00, 0x5d7fd9/0x5d7ff9/0x5d8019/0x5d8039/0x5d8059/0x5d8079/0x5d8099 all c70674ee7e00; full .text disasm_lite scan finds 0 direct E8/E9 landing edges to 0x5d7fd0 and 0 to 0x4c9150. A .rdata dword scan for 0x7eee74 returns 0 occurrences. In the function 0x5d7589..0x5d7cc8 there are three indirect slot calls with disp 0 or 4 or 8: 0x5d79d0 ff5204 call [edx+4], 0x5d7b16 ff5008 call [eax+8], 0x5d7bcc ff5208 call [edx+8]; none has a static binding to 0x7eee74. The known vptr store 0x5d7582 c70074ee7e00 mov [eax],0x7eee74 is detected by the imm32 scan; negative scan for impossible VA 0x7eee78 in .text returns 0 hits. Conclusion: evidence for 0x7eee74 is limited to a vptr store and symbol metadata; no static slot-read or direct-call evidence; runtime type and target remain win-main.

Rules D controls: Q1 positive vptr store at 0x5d7d45 detected, negative 0x5d7d4d zero; Q2 positive 0x5d7582 detected, negative 0x7eee78 zero. No invariant modified. No whole-.text detail=True scan; only lite full scan plus small detail windows. No gamemd.exe launch.

Audit adjudication (rule D): deepseek 1338 audit.txt reports C3 FAIL from a capstone linear-sweep desync; lead raw E8 rel32 scan independently confirms exactly six rel32 calls to 0x5d7590 at 0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36, with bytes e831f8ffff/e805f8ffff/e8d9f7ffff/e8adf7ffff/e881f7ffff/e855f7ffff. All other audit checks C1/C2/C3span/C4/C5/C6/C7/C8/C9/C10 PASS. C3 FAIL is REFUTED as a scanner artifact.

Subagent turn accounting from completed background wait: free 1336 succeeded, 31 turns / 5.88 min (no overtime); free 1337 succeeded, 11 turns / 3.08 min (no overtime); audit 1338 succeeded, 25 turns / 11.12 min with OVERTIME flag (budget_min 8.0), final audit.txt 10/10 PASS. No orphan processes remain.
