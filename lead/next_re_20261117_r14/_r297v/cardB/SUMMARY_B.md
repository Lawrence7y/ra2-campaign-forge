R297V CARD B SUMMARY - verdict
VERDICT=H1_SAME_TEMPLATE_MODULO_VPTR_AND_CALL_RELOCATIONS
Q2: are the four PAD slot0 bodies byte-identical apart from the vptr immediate?
ANSWER=YES after also masking the four-byte E8 helper displacement; all instruction opcodes, operand sizes, branch-relative targets, field offsets and helper-call ordering are identical. The only literal differences are the vptr immediate, the two call displacements and the absolute branch-target addresses, which are consequences of the bodies sitting at different VAs.

DECISIVE OBSERVATIONS
1. All four ret-bounded slices have 24 rows, 73 instruction bytes and the same instruction sequence: vptr store, test/je, byte flag test/je, push+HELPER, field +4, field +0xd, field +8, push+HELPER, return. No prefix bytes occur.
2. Canonical sequences as literally specified (absolute branch targets retained) are unequal in all six pairs, first difference index 5: je 0x49ee37 / je 0x49f067 / je 0x49f017 / je 0x49efc7. Index 5 is an address literal, not an opcode or ordering difference.
3. After additionally mapping branch targets to signed relative offsets, all six canonical pairs are equal; every conditional branch is +0x17 or +0x10 or +0x09 relative to the next instruction in every body.
4. Raw bytes after masking only the four-byte vptr immediate and the four-byte E8 displacement are equal in all six pairs (73 bytes each, no differing byte). Mask offsets relative to each entry are vptr imm at +8..+11, call displacements at +0x19..+0x1c and +0x3c..+0x3f.
5. Significant-event order is identical: vptr_store -> helper_call#1 -> field_write[esi+4]=0 -> field_write[esi+0xd]=0 -> field_write[esi+8]=0 -> helper_call#2. Only the absolute call addresses differ.

CONTROLS
tsv_sha_ok=True pe_sha_ok=True imagebase_ok=True positive=True negative=True pe_matches=20 pe_mismatches=0

Not computable as a literal fixed point: a file cannot contain the sha256 of its own final bytes. Inside result.txt and SUMMARY_B.md the two output hashes are payload hashes (all bytes before the SHA256_HEX block). Full-file sha256 of all five named files is printed by evidence.py after both output files are closed.

## SHA256_HEX
input_tsv          3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
input_pe           73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
evidence.py        a67828fdbbdbef1919f2909f238c17a3ee5d79d7bb2bc6ab04b331df0c12e54f
result.txt_payload 6ec36cf5a81d50cc9be01e155a9cc1d6c1b131a959c78de93b8ac1c113cee877
SUMMARY_B_payload  ccc1b36475de180cfda9e4e9454f0038fa679734a2083dfe10af180676df45c2
# payload = all bytes before the SHA256_HEX block
