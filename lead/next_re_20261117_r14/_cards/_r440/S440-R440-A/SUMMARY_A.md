R440 CARD A SUMMARY

Files:
evidence.py  _r440/S440-R440-A/evidence.py
result.txt   _r440/S440-R440-A/result.txt
script_sha256=614a25bd4931c876966622dacb3272cbe343fc2ac0706c6fd741e3a4589103d5
report_sha256=dbdbb3c9e505572e5e94ce35f685541ca032e501cae7f902fb7f3b89712be041

Identity: gamemd.exe size=4825360 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS.
Mapping: ImageBase=0x400000; 0x7C9430 and 0x7CDA0E both map to section .text.
Controls: total=4 pass=4 fail=0.
E8 direct call sites to 0x7C9430: 54; fake target 0x7C9431: 0 sites.
Verdict: H1_SUPPORTED.
At 0x7C9430 the first push stores [0xb782c4]; at 0x7C9436 the read [esp+8] occurs with stack_delta=-4, hence entry_disp=+4, the single pushed 0x18. At 0x7C943A there is a call, and 0x7C943F/0x7C9440 are pop ecx stack cleanups with ecx_read=0. The first ret is 0x7C9441 with bytes c3 and no immediate. In the caller, 0x7CDA0E pushes 0x18, 0x7CDA10 calls 0x7C9430, 0x7CDA15 moves eax to edi, and 0x7CDA17 pops ecx to clean the one dword. No [ebp+0xC], no entry [esp+8] or [esp+0xC], no this-pointer consumption. Return-in-eax is compatible with the caller, but pointer-ness is not inferred from static bytes.
Scope: static bytes only; gamemd.exe was not started; no dynamic work.
