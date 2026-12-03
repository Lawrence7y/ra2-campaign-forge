# R293BM Audit - deepseek - readonly cross-family verification

Readonly audit task on t628, max 50 turns. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in card text, scripts, or output. Write only one file: /home/t628/projects/ra2-campaign-forge/_r293/r293bm/audit.txt. Use ONE Python command that emits every required check, statistics, positive and negative controls, hashes, and conclusion together. Do not modify evidence files or four-piece files. Workdir /home/t628/projects/ra2-campaign-forge.

Audit these draft claims from main session and card B. Give PASS/FAIL per claim with measured numbers and exact addresses. If a claim is overstated, state the narrower defensible wording.

C1. Function 0x5d7590 consumes an incoming EDX parameter, not a local object from 0x52ace0, at the indirect call 0x5d79d0. Evidence: after correcting for callee ret-N cleanup, the normalized stack slot read at 0x5d79b5 mov ecx,[esp+0x78] equals the write at 0x5d759a mov [esp+0x6c],edx with source EDX from function entry. The earlier writes 0x5d75d2 mov [esp+0x78],ebx and 0x5d761d mov [esp+0x78],0x7ea5f4 do NOT alias the read slot. Recompute with a full linear ESP trace including ret-N cleanup of each direct call in 0x5d7590..0x5d79b5, and confirm which writes alias 0x5d79b5.

C2. PE byte anchors are exact: 0x5d7590 81ec14010000; 0x5d75ca 8d4c247c; 0x5d75d2 895c2478; 0x5d75d6 e80537f5ff; 0x5d761d c7442478f4a57e00; 0x5d79b4 57; 0x5d79b5 8b4c2478; 0x5d79be 8b11; 0x5d79d0 ff5204. Hash baselines: exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

C3. Claim from card B: function 0x5d7580 mov eax,ecx / mov [eax],0x7eee74 / ret installs vptr 0x7eee74; vtable 0x7eee74 first slots are 0x5d7fd0, 0x4c9150, 0x807248, 0x5d8090, 0x5d82b0, 0x8070b8. 0x5d7590 appears in NO vtable slot anywhere in .rdata, and has no direct E8 caller, so the local object constructor 0x52ace0 does not install 0x5d7590 as a method. Independently recompute.

C4. Boundary: the incoming EDX source at 0x5d759a is a caller-provided object pointer. Static bytes alone cannot name its runtime class or the runtime target of call [edx+4] at 0x5d79d0; any claim requiring runtime vptr value, dynamic type identity, or indirect call trigger must be deferred to win-main. Confirm the drafted evidence text preserves these limits.

C5. Four-piece invariants: R14_COMMON CR=1081 with next section 2.425, GOAL ledger CR=337 with next section 1478, LEAD_LOCK CR=137, STATUS_BOARD CR=0 and at most 300 lines, BOARD_ARCHIVE CR=2952. A claim may be PASS only if all subchecks pass.
