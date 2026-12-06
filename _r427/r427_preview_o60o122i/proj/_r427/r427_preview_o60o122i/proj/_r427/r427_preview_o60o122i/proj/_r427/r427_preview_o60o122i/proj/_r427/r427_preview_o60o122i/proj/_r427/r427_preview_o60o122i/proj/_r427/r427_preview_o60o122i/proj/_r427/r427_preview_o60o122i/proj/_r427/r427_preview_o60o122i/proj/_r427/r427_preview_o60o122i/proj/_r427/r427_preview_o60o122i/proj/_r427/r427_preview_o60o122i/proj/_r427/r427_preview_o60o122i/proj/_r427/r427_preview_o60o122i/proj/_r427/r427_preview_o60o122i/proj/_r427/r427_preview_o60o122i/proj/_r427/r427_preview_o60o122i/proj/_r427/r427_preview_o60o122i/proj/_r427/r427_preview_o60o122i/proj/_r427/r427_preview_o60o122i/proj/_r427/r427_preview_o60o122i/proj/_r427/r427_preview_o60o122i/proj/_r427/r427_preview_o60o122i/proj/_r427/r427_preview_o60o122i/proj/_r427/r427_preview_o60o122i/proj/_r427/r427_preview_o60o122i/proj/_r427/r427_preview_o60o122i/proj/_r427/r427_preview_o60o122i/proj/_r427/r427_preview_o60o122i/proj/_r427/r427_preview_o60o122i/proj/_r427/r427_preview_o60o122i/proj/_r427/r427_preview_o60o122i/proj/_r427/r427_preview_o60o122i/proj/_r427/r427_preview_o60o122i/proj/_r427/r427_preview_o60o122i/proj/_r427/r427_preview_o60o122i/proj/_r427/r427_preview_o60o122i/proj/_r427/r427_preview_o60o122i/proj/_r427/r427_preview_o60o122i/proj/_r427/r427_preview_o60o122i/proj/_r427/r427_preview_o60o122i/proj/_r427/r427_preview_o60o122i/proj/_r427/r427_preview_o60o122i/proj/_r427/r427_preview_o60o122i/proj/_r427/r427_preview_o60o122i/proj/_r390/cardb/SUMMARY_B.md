# S390-R390-B SUMMARY

- Harness turns used: 4 (baseline forensics, one-pass generator, syntax-error retry, corrected one-pass rewrite).
- VERDICT: **H2** — no statically locatable write to `dword ptr [0x87c2a4]`.
- Distinguishing observation: A real writer must detail-decode at an instruction boundary to a memory destination with base=0, index=0, disp=0x87c2a4 and CS_AC_WRITE set (e.g. mov dword ptr [0x87c2a4], ...); all four raw dwords are interior displacement bytes of `cmp dword ptr [0x87c2a4], 1` (`833da4c2870001`), whose detail operand is READ-only with no WRITE access, so they are read operands -- not displacement/immediate false positives and not writes.
- File sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`; match=True).
- ImageBase `0x400000`; .text VA `0x401000` raw `0x1000` rsize `0x3e0000`.
- Target raw dword census: 4 occurrences, sections=['.text', '.text', '.text', '.text'], VAs=['0x7d5f08', '0x7d5f79', '0x7d94f3', '0x7d9576'].
- Positive byte controls: 5/5 exact matches.
- Four 512B windows: instruction counts=[191, 172, 183, 186]; mentions=[2, 2, 2, 2]; writes=[0, 0, 0, 0].
- disasm_lite 64KiB chunks: hits=4; all detail-classified as ['READ', 'READ', 'READ', 'READ']; real instruction addresses=['0x7d5f06', '0x7d5f77', '0x7d94f1', '0x7d9574'].
- Raw literal offsets are interior displacement bytes of `cmp dword ptr [0x87c2a4], 1` (bytes `833da4c2870001`), not instruction boundaries.
- Negative controls: +0x10000 raw count=0; text-bounded shifted decode statuses={'0x7e5f08': 'BRANCH', '0x7e5f79': 'NON_BRANCH', '0x7e94f3': 'NON_BRANCH', '0x7e9576': 'NON_BRANCH', '0x7e94f1': 'NON_BRANCH'}; 0xdeadbeef unmapped=True; fake symbol hits=0; write claims=0.
- All conclusions are static/raw-image observations only; no runtime values, call frequency or register state asserted.

## Invariants
- file_sha256: PASS (73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- image_base_0x400000: PASS (0x400000)
- text_section_map: PASS (VA=0x401000 raw=0x1000 rsize=0x3e0000)
- target_raw_dword_count_4_all_text: PASS (4)
- positive_control_bytes: PASS (5/5)
- four_reads_detail_READ_at_boundary: PASS ([('0x7d5f06', 'READ'), ('0x7d5f77', 'READ'), ('0x7d94f1', 'READ'), ('0x7d9574', 'READ')])
- literal_offsets_are_interior_bytes: PASS
- disasm_lite_found_all_four: PASS (hits=4)
- zero_static_writers: PASS (write_claims=0)
- shifted_dword_count_zero: PASS (count=0)
- shifted_decode_nonbranch_or_invalid_or_unmapped: PASS ({'0x7e5f08': 'CODE_DECODE_INVALID', '0x7e5f79': 'CODE_DECODE_INVALID', '0x7e94f3': 'CODE_DECODE_INVALID', '0x7e9576': 'CODE_DECODE_INVALID'})
- deadbeef_unmapped: PASS
- fake_symbol_zero_hits: PASS (hits=0)
- no_runtime_claims: PASS (all statements derive only from raw bytes and static decode)

## Artifacts
- `result.json`: lines=4960, sha256=`e2691621f440fdf8b11d0c015cac1c28c45f73cc33e0032e7f76f3552dc1e194`
- `evidence.txt`: lines=809, sha256=`c777f9e0aa49d9c15f5633ea043e2bdd28b23c554f92e3f5234df5287e69b5f2`
