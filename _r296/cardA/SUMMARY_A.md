R296 Card A summary

Verdict: H2
Question: can the 13 vptr stores to 0x7e5bc4 be grouped into a small number of ret-bounded bodies with constructor or assignment shape and direct callers
H1 conditions: body_count_le_3=false all_push_esi_in_first4=false all_mov_esi_ecx_in_first4=false all_dest_dword_ptr_esi=false no_direct_e8_callers=true

Counts
TSV rows: 1392706 (expected 1392706)
Exact target stores: 13
Distinct ret-bounded bodies: 12
Fake operand 0x7e5bc5 hits: 0
Fake operand 0x7e5bc3 hits: 0
PE anchors with differing plus-one bytes and valid c706/c700 immediate: 10 of 13

Body table
B01 entry=0x49db6a stores=2 rows=290 push_esi_first4=true mov_esi_ecx_first4=false dest=dword ptr [esi],dword ptr [esi] opcodes=c706=2,c700=0,c744=0,c785=0 direct_calls=0
B02 entry=0x5a6502 stores=1 rows=70 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esp + offset] opcodes=c706=0,c700=0,c744=1,c785=0 direct_calls=0
B03 entry=0x5a82d2 stores=1 rows=54 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esp + offset] opcodes=c706=0,c700=0,c744=1,c785=0 direct_calls=0
B04 entry=0x6263cd stores=1 rows=32 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esi] opcodes=c706=1,c700=0,c744=0,c785=0 direct_calls=0
B05 entry=0x626791 stores=1 rows=46 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esi] opcodes=c706=1,c700=0,c744=0,c785=0 direct_calls=0
B06 entry=0x626998 stores=1 rows=32 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esi] opcodes=c706=1,c700=0,c744=0,c785=0 direct_calls=0
B07 entry=0x626aac stores=1 rows=33 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esi] opcodes=c706=1,c700=0,c744=0,c785=0 direct_calls=0
B08 entry=0x626c5e stores=1 rows=28 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esi] opcodes=c706=1,c700=0,c744=0,c785=0 direct_calls=0
B09 entry=0x626d97 stores=1 rows=37 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [esi] opcodes=c706=1,c700=0,c744=0,c785=0 direct_calls=0
B10 entry=0x627017 stores=1 rows=35 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [eax] opcodes=c706=0,c700=1,c744=0,c785=0 direct_calls=0
B11 entry=0x62716a stores=1 rows=25 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [eax] opcodes=c706=0,c700=1,c744=0,c785=0 direct_calls=0
B12 entry=0x697097 stores=1 rows=144 push_esi_first4=false mov_esi_ecx_first4=false dest=dword ptr [ebp + offset] opcodes=c706=0,c700=0,c744=0,c785=1 direct_calls=0

PE anchors
0x49df1d c706c45b7e00 plus_one=06c45b7e00c7 differs=true immediate=ok
0x49e134 c706c45b7e00 plus_one=06c45b7e00c7 differs=true immediate=ok
0x5a65ba c7442468c45b plus_one=442468c45b7e differs=true immediate=not_applicable
0x5a8376 c7442424c45b plus_one=442424c45b7e differs=true immediate=not_applicable
0x626423 c706c45b7e00 plus_one=06c45b7e00c7 differs=true immediate=ok
0x6267f8 c706c45b7e00 plus_one=06c45b7e0089 differs=true immediate=ok
0x6269e4 c706c45b7e00 plus_one=06c45b7e00c7 differs=true immediate=ok
0x626b06 c706c45b7e00 plus_one=06c45b7e0089 differs=true immediate=ok
0x626caa c706c45b7e00 plus_one=06c45b7e0089 differs=true immediate=ok
0x626de6 c706c45b7e00 plus_one=06c45b7e00c7 differs=true immediate=ok
0x62706d c700c45b7e00 plus_one=00c45b7e00c7 differs=true immediate=ok
0x62719f c700c45b7e00 plus_one=00c45b7e00c7 differs=true immediate=ok
0x697355 c78514290000 plus_one=8514290000c4 differs=true immediate=not_applicable

Controls and hashes
RESULT_SHA256_BODY fbf6944f40859462d5aea7eef87e2a701305f10d3a19150f2e1e946a98b69232
RESULT_SHA256 fbf6944f40859462d5aea7eef87e2a701305f10d3a19150f2e1e946a98b69232
RESULT_FILE_SHA256 023b33934d353ff777eb3d72a66eb0aa4438c3cded479ee0344d50fdad31cddb
TSV_SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=true
PE_SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=true
SUMMARY_CR_COUNT 0 SUMMARY_BACKTICK_COUNT 0
Requested turns: 80; actual executor tool-call turns: 25
