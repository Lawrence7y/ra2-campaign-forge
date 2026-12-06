# R298-B CALL_CLASS SUMMARY

## Verdict
 CALL_CLASS_VERDICT: HETEROGENEOUS

## Controls
- 0x7c8e17 E8 callers: 2832 (exact 2832: PASS)
- fake-negative 0x7c8e18 callers: 0 (zero: PASS)
- setter calls 0x5d85b6 / 0x5d8704 / 0x5d8752 present: [1, 1, 1]
- SELFCHECK: SELFCHECK cited_address_count=2841 pe_mismatch_count=0 controls=PASS histogram_sum=2832 total17=2832

## Capacity argument distribution
- histogram: {'exact_immediate': 1682, 'register_derived': 1032, 'stack_parameter': 33, 'global_memory': 2, 'this_field': 15, 'register_or_call': 31, 'unknown': 37, 'other': 0}
- distinct literal immediates: 137 (top [('0x10', 232), ('0x8', 176), ('0x1c8', 150), ('0xc', 132), ('0x4', 82), ('0x18', 67), ('0x28', 66), ('0x20', 50), ('0x14', 34), ('0x100', 29), ('0x85', 29), ('0x24', 27), ('0x40', 25), ('0xb0', 24), ('0x188', 21)])
- distinct global addresses: 1 (top [('0xabed14', 2)])

## Callback / overlap
- 0x7c8e17 call sites with `push 0x7c8d20` in 16-instr window: 0 ([])
- 0x7c8e25 call sites: 2; callback push patterns: [('4015d2', ['esi', '0x7c8d20', '0x24', 'eax', 'ecx', 'edx']), ('734e93', ['0x7c8d20', '0x28', 'ecx', 'eax', 'ebx'])]
- direct overlap: []
- e25 site 0x4015d2 region (4015bc,4015f1]: nearby 0x7c8e17 calls=[] inwin=[]
- e25 site 0x734e93 region (734e80,734ebf]: nearby 0x7c8e17 calls=[] inwin=[]

## Hashes
- sha256 TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- sha256 script: dcc96bc02117fe816857185ee151bea39aea0d547dad531a7362b83a0411353c
- sha256 result: 9546e3cc5c75bf34049fb51fab235582b941ded9ca6532e3abe06a49005eb72f
- sha256 PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
