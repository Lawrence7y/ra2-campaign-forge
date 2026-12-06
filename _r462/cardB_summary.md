# Card B summary (R462 / hy4-free / independent 8-byte-boundary slice)

- EXE `ra2bench/gamemd.exe`: len=4825360, sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected-match=True, ImageBase=0x00400000.
- Target `0x7D0A20`; sites `0x7CC8DA`, `0x7CE014`. Method: per-site 8-byte-boundary slices over [A-0x60,A+0x40+5], local detail decode + de-dup, then sync-rebuilt VA/bytes/text; independent whole-.text rel32 scan + per-hit instruction-boundary verification.
- Slice window insn counts: A=46, B=62.
- Call-site set: bare E8-rel32 hits = 11 (list in evidence); boundary-verified aligned hits = 11; chunked disasm_lite re-sync sweep = 3; aligned==bare = True, chunked==bare = False.
  - NOTE: a naive linear sweep restarted at fixed 64KB boundaries (mid-instruction) desyncs and undercounts; it is NOT authoritative. Authoritative alignment = per-hit decode landing exactly on the E8 (sync_start A=0x7cc7da, B=0x7cdf14).
- Membership: 0x7CC8DA bare=True aligned=True; 0x7CE014 bare=True aligned=True -> both in 11-set = True.
- Push triple (normalized): A=['imm', 'dwordptr[imm]', 'ebx'] ; B=['imm', 'imm', 'dwordptr[ebp+imm]'] ; same=False.
- Pre-call CMP: A=[] ; B=['byte ptr [esi], 0', 'dword ptr [ebp + 0x10], 0'] ; same=False.
- add esp: A=['esp, 0x18', 'esp, 0xc'] ; B=['esp, 0xc', 'esp, 0xc', 'esp, 0xc'] (both include 0xC cleanup).
- Writeback within 0x20 after call: A [esi+4]=False [esi]=False [ebp+8]=False ; B [esi+4]=False [esi]=False [ebp+8]=False -> H1 writeback condition=False.
- Counter-controls: wrong anchor 0x7D0A21 bare=0 aligned=0; random 0x7D0A22 bare=0 aligned=0; deadbeef=0; e841410000=2; e8072a0000=1; func_entry=2.
- VERDICT: **H2**. Both sites are genuine aligned `call 0x7D0A20` members of the 11-set, but they are HETEROGENEOUS: A = memcpy(ebx,[0x87C1E0],0xAC) then field/cursor writeback via [ebp-4]=[esi+0x1C]/[ebp-0xC]; B = memcpy([ebp+0x10],0xB782B8,6) followed immediately by a second guarded memcpy, with no [esi]/[esi+4]/[ebp+8] writeback in 0x20. Push sources, length constants and post-call writeback differ -> cannot be merged as one "same-object buffer cursor advance" pattern.
- Still missing: no runtime trace, no object/identity/aliasing evidence; VA+byte slices prove only data dependency, not buffer-owner semantics (H3 caveat).
- Rounds used: 2 (batched single-command取证 each). OVERTIME: no. No background/child processes; foreground python3 under timeout only.
