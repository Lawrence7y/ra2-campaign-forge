R297V CARD A SUMMARY - verdict
VERDICT=H1_ONE_PHYSICAL_FUNCTION_MULTIPLE_EXITS
Q1: does the branch at 0x49db2a cross a function boundary at 0x49db69?
ANSWER=NO - 0x49db69 is an early exit of one ret-bounded body

DECISIVE OBSERVATIONS
1. 59 branches have src in [0x49db00,0x49e3a9] and target in [0x49db6a,0x49e3a9]; 37 unique targets, all real TSV rows. 1 of them cross the early ret at 0x49db69 (0x49db2a jne 0x49db6a).
2. New frame setup (sub esp, mov ebp,esp, enter, push ebp) in (0x49db69,0x49e3a9] = 0. The only sub esp in the tail is 0x49db00 sub esp,0x134; there is no second sub esp, no mov ebp,esp and no second push ebp anywhere in the tail beyond 0x49db07. A direct call to 0x49db00 at 0x49e3ba independently marks 0x49db00 as a single callable function entry.
3. Exactly 2 rets in the tail: 0x0049db69,0x0049e3a9. Both are preceded within 8 rows by add esp,0x134 (0x0049db63,0x0049e3a3); all_exits_restore_esp_by_0x134=True.
4. The preserve pushes after the early ret (0x49db6a push esi, 0x49db6b push edi) are balanced by 0x49e39f pop edi and 0x49e3a0 pop esi before the final ret, together with 0x49e3a1 pop ebp and 0x49e3a2 pop ebx. They are spill/preserve pushes inside the same 0x134 frame, not a second prologue.
5. Alignment: ret 0x49db69 is followed by another instruction (0x49db6a push esi), ret 0x49e3a9 is followed by alignment nops (0x49e3aa onwards).

CONTROLS
tsv_sha_ok=True pe_sha_ok=True imagebase_ok=True positive=True negative=True pe_matches=118 pe_mismatches=0

Not computable in plain text: a file cannot contain the sha256 of its own final byte string as a fixed point. Inside each output file the two output hashes are therefore reported as payload hashes (all bytes before the SHA256_HEX block). Exact full-file sha256 of every output is printed to stdout after both files are closed, and can be reproduced with sha256sum.

## SHA256_HEX
input_tsv          3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
input_pe           73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
evidence.py        a39fd049f466b09ab1f1343bd9f48b820e364c68cb097d9066a3a6e86619766d
result.txt_payload 0b5e44f7fe6a6c1b667e0088410cedf033053eeb25041cf994233f7c5d30f8c6
SUMMARY_A_payload  5cca757851f64af5a9a52036b060b121e0c90e237262094fa9671c03b8ad516b
# payload = all bytes of that file before its SHA256_HEX block
