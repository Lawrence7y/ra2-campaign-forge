# R296-A · CALLBACK evidence summary

## Instruction counts
- 0x7c8e17 thunk: **6** instructions (ret-bounded, cap 250)
- 0x7c9442 bridge: **16** instructions (ret-bounded, cap 250)
- 0x7c8e25 body: **57** instructions (prologue through 2nd `[ebp+0x18]` indirect call; indirect calls seen=2, cap 250)

## Proven stack mapping
```
thunk entry: [esp]=ret, [esp+4]=caller dword X
0x7c8e17 push 1       -> [esp]=1, [esp+4]=ret, [esp+8]=X
0x7c8e19 push [esp+8] -> [esp]=X, [esp+4]=1, [esp+8]=ret, [esp+0xc]=X
0x7c8e1d call 0x7c9442 -> bridge entry [esp+4]=X, [esp+8]=1, [esp+0xc]=ret, [esp+0x10]=X
bridge uses [esp+4]=X as arg to 0x7c946e and [esp+8]=1 as retry/flag;
ret-bounded bridge has NO call to 0x7c8e25.
0x7c8e25: [ebp+8]=arg1, [ebp+0xc]=arg2, [ebp+0x10]=arg3, [ebp+0x14]=arg4, [ebp+0x18]=arg5 (own caller)
```
**Setter dword X never reaches 0x7c8e25 `[ebp+0x18]`; the assumed bridge is absent in bytes.**

## Call-site windows verbatim (12 instructions before E8)
### derived 0x5d8730, E8 at 0x5d8752 (12 before + E8)
| addr | bytes | mnemonic | operands |
|---|---|---|---|
| 005d8732 | 8b6c240c | mov | ebp, dword ptr [esp + 0xc] |
| 005d8736 | 56 | push | esi |
| 005d8737 | 85ed | test | ebp, ebp |
| 005d8739 | 57 | push | edi |
| 005d873a | 8bf1 | mov | esi, ecx |
| 005d873c | 747c | je | 0x5d87ba |
| 005d873e | 8b5c2418 | mov | ebx, dword ptr [esp + 0x18] |
| 005d8742 | c6460c00 | mov | byte ptr [esi + 0xc], 0 |
| 005d8746 | 85db | test | ebx, ebx |
| 005d8748 | 7514 | jne | 0x5d875e |
| 005d874a | 8d04ad00000000 | lea | eax, [ebp*4] |
| 005d8751 | 50 | push | eax |
| 005d8752 | e8c0061f00 | call | 0x7c8e17 |

### base 0x5d8590, E8 at 0x5d85b6 (12 before + E8)
| addr | bytes | mnemonic | operands |
|---|---|---|---|
| 005d8592 | 8b6c240c | mov | ebp, dword ptr [esp + 0xc] |
| 005d8596 | 56 | push | esi |
| 005d8597 | 85ed | test | ebp, ebp |
| 005d8599 | 57 | push | edi |
| 005d859a | 8bf1 | mov | esi, ecx |
| 005d859c | 0f848c000000 | je | 0x5d862e |
| 005d85a2 | 8b5c2418 | mov | ebx, dword ptr [esp + 0x18] |
| 005d85a6 | c6460c00 | mov | byte ptr [esi + 0xc], 0 |
| 005d85aa | 85db | test | ebx, ebx |
| 005d85ac | 7514 | jne | 0x5d85c2 |
| 005d85ae | 8d04ad00000000 | lea | eax, [ebp*4] |
| 005d85b5 | 50 | push | eax |
| 005d85b6 | e85c081f00 | call | 0x7c8e17 |

## Callback source descriptions
derived 0x5d8730: source=lea eax,[ebp*4] at 0x5d874a (8d04ad00000000) -> push eax at 0x5d8751 -> E8 0x5d8752; ebp defined by mov ebp,[esp+0xc] at 0x5d8732 = setter stack arg1 (capacity). Value = 4 * caller argument, NOT a fixed function address; no push imm32 of a code address.

base 0x5d8590: source=lea eax,[ebp*4] at 0x5d85ae (8d04ad00000000) -> push eax at 0x5d85b5 -> E8 0x5d85b6; ebp defined by mov ebp,[esp+0xc] at 0x5d8592 = setter stack arg1 (capacity). Value = 4 * caller argument, NOT a fixed function address; no push imm32 of a code address.

Both are `lea eax,[ebp*4]` from the setter's incoming stack argument — a caller-dependent
size, not a fixed callback address. No `push imm32` of a code address appears at either site.

## Symbol lookups
- immediate code-address candidates at cited setter/thunk sites: **none** (thunk `push 1` = literal 1)
- callers of 0x7c8e25 in TSV: ['0x4015d2', '0x734e93'] (count 2)
- immediate pushes before those callers: [('0x4015d2', '0x4015c3', '0x7c8d20'), ('0x4015d2', '0x4015c8', '0x24'), ('0x734e93', '0x734e89', '0x7c8d20'), ('0x734e93', '0x734e8e', '0x28')]
- lookup results: 0x24: in_TSV=False, is_call_target=False, symbols=none ; 0x28: in_TSV=False, is_call_target=False, symbols=none ; 0x7c8d20: in_TSV=True, is_call_target=True, symbols=none
- 0x7c8e17 / 0x7c9442 / 0x7c8e25 / 0x7c8b3d: **no symbol names** in symbols.json classes/vfuncs.
- No runtime identity is claimed.

## Controls
- POSCTRL_1 bytes@0x7c8e17 = 6a01 (expected 6a01): PASS=True
- POSCTRL_2 E8->0x7c8e17 in both setters: base=['0x5d85b6'], derived=['0x5d8752']
- NEGCTRL fake 0x7c8e18: in_TSV=False, is_call_target=False, raw=01ff => not function start

## Byte selfcheck
SELFCHECK cited=105 mismatch=0 details=[]

## Verdict
CALLBACK_VERDICT: CALLER_DEPENDENT

## Hashes
- binary: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- TSV: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`
- script: `233bea63a3a549c6758683fc29bb77e418985822f7b9f0874a3e9ae95f167e4b`
- result: `d8d4e5985301f6198e087467a3e38f06f400b149849892d75a4a31f3a9a22190`
