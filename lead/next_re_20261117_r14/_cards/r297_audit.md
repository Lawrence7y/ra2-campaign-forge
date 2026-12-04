# R297 Audit Card

Goal: independently audit executor cards A and B for R297 using one consolidated Python3 command. Target binary /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Read both result files under /home/t628/projects/ra2-campaign-forge/_r297/. Do not trust their summaries; recompute from bytes.

Check A1: verify E8 direct call census to 0x7d0f45 is exactly 0x7c9745, 0x7daaba, 0x7daae2. Check A2: decode from claimed entries 0x7c9705 and 0x7daa39 to each call and report the exact last conditional branch before each call and the argument-setup instructions; verify or refute A's stated branches jae 0x7c9733, je 0x7daaa4, jge 0x7daad5. Check A3: verify positive control 0x7cfbdf decodes as call 0x7cfe1c and negative control 0x7daab5 decodes as add.

Check B1: verify raw LE32 hit counts for globals 0xB78B94 0xB78B98 0xB78B9C are 16, 13, 17 and negative 0xB78B9D is zero. Check B2: recompute decoded instructions with chunked disasm_lite that resynchronizes after invalid bytes, and count decoded operand references to the three globals; explain the difference between 155215 naive linear instructions and executor's 1394186. Check B3: independently classify raw hits as code references versus data and give ret-bounded body count. Check B4: report the exact sha256, line count and byte size of both result files and compare with executor-reported hashes; flag any mismatch.

Use pefile for section mapping, capstone disasm_lite for broad decode, detail=True only on small hit windows. Never disasm whole .text with detail=True. Emit one compact machine-readable block plus findings. Write full audit to /home/t628/projects/ra2-campaign-forge/_r297/audit_result.md. No backticks in card body. Request 80 turns.
