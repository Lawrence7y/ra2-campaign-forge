# S396 R396 Card B SUMMARY

Static pass only. gamemd.exe was not launched.

## Controls
- PASS: sha256
- PASS: imagebase
- PASS: text_section
- PASS: data_section
- PASS: setter_bytes
- PASS: helper_bytes
- PASS: e8_target_1
- PASS: e8_target_2
- PASS: iat_named_import
- PASS: a3_strictly_between_calls
- PASS: negative_fake_token
- PASS: negative_offset_decode_differs
- PASS: va_offset_roundtrip
- PASS: static_only_no_runtime_claim
- PASS: helper1_enter_import
- PASS: helper2_leave_import
- PASS: helper_table_indexing_0x87c2a8
- PASS: lite_scan_zero_hits_explained

## PE / hash
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- image base: 0x400000
- .text va=0x401000 raw=0x1000 rsize=0x3e0000
- .data va=0x812000 raw=0x412000 rsize=0x6c000

## Setter and E8 arithmetic
- call 0x7d06c1 disp=-11473 target=0x7cd9f5
- call 0x7d06d7 disp=-11398 target=0x7cda56
- a3 store at 0x7d06d2; strictly between calls: True

## Helpers / imports
- helper 0x7cd9f5: EnterCriticalSection call at 0x7cda4d via IAT 0x7e11e8; InitializeCriticalSection at 0x7cda32.
- helper 0x7cda56: LeaveCriticalSection call at 0x7cda63 via IAT 0x7e11ec (not 0x7e11e8).
- IAT 0x7e11e8: [{"dll": "KERNEL32.dll", "name": "EnterCriticalSection", "iat_va": "0x7e11e8", "iat_int": 8262120}]
- table references to 0x87c2a8: helper1 0x7cd9fc/0x7cda04; helper2 0x7cda5c.
- 0x7cda38 mov [esi],edi writes to esi=0x87c2a8+4*arg, not a direct absolute store.

## Lite scan
- .text chunks=62 instructions=1150117 hits=0
- first 30 hit addresses: 
- note: lite op_str does not embed the numeric displacement; detail decode confirms table refs.

## Verdict
- H1
- The real E8 displacements resolve to 0x7cd9f5 and 0x7cda56; the a3 [0xb782c8] store at 0x7d06d2 is strictly between them; helper 0x7cd9f5 reaches EnterCriticalSection via IAT 0x7e11e8, both helpers index 0x87c2a8, and helper 0x7cda56 calls LeaveCriticalSection via IAT 0x7e11ec.
- bracketed Enter-then-Leave: True

## Turn count
- {"harness_turn_count": null, "source": "No HARNESS_TURN_* environment variable is exposed; the harness turn counter is not visible to this executor.", "observable_assistant_turns_estimate": 21, "observable_tool_calls_including_this_run_estimate": 22, "harness_env": {"HARNESS_TASK_ID": "2306", "HARNESS_MEM_AVAIL_MB": "1491.1", "HARNESS_MAX_SUBAGENTS": "2"}}
