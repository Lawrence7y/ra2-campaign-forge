# R312 Independent Audit

Scope: static only; no game launch. Counts recomputed from _r281_lead/insn.tsv in one streaming pass; executor counts were not trusted. Card B executor output was read from lead/next_re_20261117_r14/_r312/cardB/result.txt.

## Corpus verification

TSV rows: measured=1392706 expected=1392706
Malformed rows: 0
SHA256 tsv measured=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS
SHA256 pe measured=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS
SHA256 sym measured=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 PASS
Header: 401000	53	push	ebx

## Measured counts

Direct call or jmp operand hits to 0x7d1472: 0
Direct call or jmp hits to fake 0x7d1473: 0
Indirect slot operands at 0x7e12ac: 4
Indirect slot operands at 0x7e12b8: 3
Fake slot operands at 0x7e12ad: 0
Fake slot operands at 0x7e12b9: 0
Decoded rows with token 0x87cb20: 3 at 0x7d13fc,0x7d14ed,0x7d4888
Decoded rows with fake token 0x87cb21: 0
Plus-0x50 memory writes: 901
Slot dwords at 0x7e12ac: 0x410d58,0x410d38,0x410d7c,0x410d8c
Slot dwords at 0x7e12b8: 0x410d8c,0x410d9a,0x410dae,0x410dc0
Slot dword array: 0x410d58,0x410d38,0x410d7c,0x410d8c,0x410d8c,0x410d9a,0x410dae,0x410dc0
Slot dwords equal to 0x7d1472: 0

## Bounded PE bytes

0x7dcec2 bytes16=ff25ac127e00ff25 tsv_agree=YES
0x7dceda bytes16=ff25b8127e00ff25 tsv_agree=YES
0x7e12ac bytes16=580d4100380d41007c0d41008c0d4100 tsv_agree=N/A
0x7e12b8 bytes16=8c0d41009a0d4100ae0d4100c00d4100 tsv_agree=N/A
0x7d4888 bytes16=bf20cb8700397e50 tsv_agree=YES
0x7d488d bytes16=397e507527ff35a0 tsv_agree=YES
0x7d48a0 bytes16=8946500f84b90000 tsv_agree=YES
0x7d14ed bytes16=3d20cb8700740750 tsv_agree=YES
0x7d13fc bytes16=c7405020cb8700c7 tsv_agree=YES

## Sequence checks

C body 0x7d482c rows retained in window: 105
D body 0x7d1472 rows retained in window: 62
C_0x7d4888_mov_edi_token: PASS
C_0x7d488d_cmp_esi50_edi: PASS
C_0x7d4890_jne_0x7d48b9: PASS
C_alloc_call_0x7c9430: PASS
C_0x7d48a0_mov_esi50_eax: PASS
C_call_0x7d0a20: PASS
C_push_edi_before_0x7d0a20: PASS
D_0x7d14ed_cmp_token: PASS
D_je_0x7d14f2_skips_free: FAIL
EDI push addresses in C body: 0x7d4834,0x7d48af,0x7d48fd,0x7d4917,0x7d4959

## Controls

HASHES: PASS
ROW_COUNT: PASS
POS_THUNK_7dcec2: PASS
POS_THUNK_7dceda: PASS
POS_INDIRECT_7d150a_SLOT_A: PASS
POS_INDIRECT_7d148a_SLOT_B: PASS
POS_SLOT_DWORDS: PASS
POS_TOKEN_7d13fc_WRITE: PASS
POS_TOKEN_7d4888_BODY: PASS
POS_PE_TSV_MATCH: PASS
NEG_FAKE_0x7d1473: PASS
NEG_FAKE_0x7e12ad: PASS
NEG_FAKE_0x7e12b9: PASS
NEG_FAKE_TOKEN_0x87cb21: PASS
NEG_NO_TOKEN_IN_SLOTS: PASS
ALL_CONTROLS: PASS

## Claim verdicts

A1: PASS
A1 measured: direct call/jmp operand hits to 0x7d1472=0
A1 reason: zero direct branch operands target 0x7d1472 and all negative controls pass.

A2: PASS
A2 measured: thunk operands=True/True slot dwords=0x410d58,0x410d38,0x410d7c,0x410d8c,0x410d8c,0x410d9a,0x410dae,0x410dc0 equal_to_target=0
A2 reason: both alleged thunks are indirect jmps through the two slots, the eight file-backed dwords match the claimed array, none equals 0x7d1472, and no additional direct static reachability was found.

B1: PASS
B1 measured: token rows=3 at 0x7d13fc,0x7d14ed,0x7d4888
B1 reason: exactly the three claimed addresses carry the token 0x87cb20 as a decoded operand and the fake-token control is zero.

B2: REFUTED
B2 measured: six claimed sequence checks=6 EDI-push-before-call=1 destructor-compare=1 skip-free=0
B2 reason: the strict body preserves the shared token in EDI, allocates and installs a private table while passing the old token to 0x7d0a20, and the destructor skips freeing the shared token.

Stream elapsed seconds: 31.66
Max retained rows: 243
