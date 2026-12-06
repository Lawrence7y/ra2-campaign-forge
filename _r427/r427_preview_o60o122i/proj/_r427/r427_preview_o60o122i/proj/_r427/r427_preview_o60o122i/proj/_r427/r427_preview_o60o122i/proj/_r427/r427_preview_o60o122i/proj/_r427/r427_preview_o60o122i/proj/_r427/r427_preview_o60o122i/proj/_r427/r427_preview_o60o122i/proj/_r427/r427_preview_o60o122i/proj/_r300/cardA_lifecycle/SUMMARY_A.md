# R300-A Lifecycle Evidence Summary

- binary sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- tsv sha256: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`
- symbols sha256: `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`
- script sha256: `be17baafc7ce6fe984b067a1cc885a8483ce79817bfc86a9d6d23a720d5318a0`
- result sha256: `247b4eafcdae806cc657239828cf0cda2775826732ea21ad6ebd812362be7b8b`

## Verdict

`LIFECYCLE_STATE verdict SHARED_TABLE_STATE`


## Globals and enclosing functions

### 0xb78b8c (4 refs)

| addr | bytes | mnemonic | operands | func |
|---|---|---|---|---|
| 0x7cf7ac | a38c8bb700 | mov | dword ptr [0xb78b8c], eax | 0x7cf77f |
| 0x7cfaf8 | 890d8c8bb700 | mov | dword ptr [0xb78b8c], ecx | 0x7cf7e8 |
| 0x7cfb63 | a18c8bb700 | mov | eax, dword ptr [0xb78b8c] | 0x7cf7e8 |
| 0x7cfc08 | 891d8c8bb700 | mov | dword ptr [0xb78b8c], ebx | 0x7cf7e8 |

### 0xb78b90 (21 refs)

| addr | bytes | mnemonic | operands | func |
|---|---|---|---|---|
| 0x7cf79c | 8325908bb70000 | and | dword ptr [0xb78b90], 0 | 0x7cf77f |
| 0x7cfa14 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfa47 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfa56 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfa6c | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfa77 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfa89 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfa9c | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfac5 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfae7 | 3b05908bb700 | cmp | eax, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfb03 | a3908bb700 | mov | dword ptr [0xb78b90], eax | 0x7cf7e8 |
| 0x7cfdf5 | 3b1d908bb700 | cmp | ebx, dword ptr [0xb78b90] | 0x7cf7e8 |
| 0x7cfe08 | 8325908bb70000 | and | dword ptr [0xb78b90], 0 | 0x7cf7e8 |
| 0x7d02be | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d02ee | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d02fd | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d0313 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d031e | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d0330 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d0368 | a1908bb700 | mov | eax, dword ptr [0xb78b90] | 0x7d02be |
| 0x7d0387 | 8325908bb70000 | and | dword ptr [0xb78b90], 0 | 0x7d02be |

### 0x87c584 (5 refs)

| addr | bytes | mnemonic | operands | func |
|---|---|---|---|---|
| 0x7c9473 | 3b3584c58700 | cmp | esi, dword ptr [0x87c584] | 0x7c946e |
| 0x7cf762 | a184c58700 | mov | eax, dword ptr [0x87c584] | 0x7cf762 |
| 0x7cf778 | a384c58700 | mov | dword ptr [0x87c584], eax | 0x7cf768 |
| 0x7d0f9a | 3b3584c58700 | cmp | esi, dword ptr [0x87c584] | 0x7d0f45 |
| 0x7d339b | 3b1d84c58700 | cmp | ebx, dword ptr [0x87c584] | 0x7d3374 |


## 0x87c584 consumer windows

See result.txt `=== 0x87c584 CONSUMER WINDOWS ===` for the full next-8-instruction traces.


## Caller counts (direct E8)

- 0x7cf6b1: 1
- 0x7cf6ed: 0
- 0x7cf762: 0
- 0x7cf768: 0
- 0x7cf77f: 1
- 0x7cf7bd: 3
- 0x7cf7e8: 3

## Controls

- True
- True
- True
- True
- True

All controls pass: True

## SELFCHECK

- cited_address_count=30
- PE_mismatch_count=0
