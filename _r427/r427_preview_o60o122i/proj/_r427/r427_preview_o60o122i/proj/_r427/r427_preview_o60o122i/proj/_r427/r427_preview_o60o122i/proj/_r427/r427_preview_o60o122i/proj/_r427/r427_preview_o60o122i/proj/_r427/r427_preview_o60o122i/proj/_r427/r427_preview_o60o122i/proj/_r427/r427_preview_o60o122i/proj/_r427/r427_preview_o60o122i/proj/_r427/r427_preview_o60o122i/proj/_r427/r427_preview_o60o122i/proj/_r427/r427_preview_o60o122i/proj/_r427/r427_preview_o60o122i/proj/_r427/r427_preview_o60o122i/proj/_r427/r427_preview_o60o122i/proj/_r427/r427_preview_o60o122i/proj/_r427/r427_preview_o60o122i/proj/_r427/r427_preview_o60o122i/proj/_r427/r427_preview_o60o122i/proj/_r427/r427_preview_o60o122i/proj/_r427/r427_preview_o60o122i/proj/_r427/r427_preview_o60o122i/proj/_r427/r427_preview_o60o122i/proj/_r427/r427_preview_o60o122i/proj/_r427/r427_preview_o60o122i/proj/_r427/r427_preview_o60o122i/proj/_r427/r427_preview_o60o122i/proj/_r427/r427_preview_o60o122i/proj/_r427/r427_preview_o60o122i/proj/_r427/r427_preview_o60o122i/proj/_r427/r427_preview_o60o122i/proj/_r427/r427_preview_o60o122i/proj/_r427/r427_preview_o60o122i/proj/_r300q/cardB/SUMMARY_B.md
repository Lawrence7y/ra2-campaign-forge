# R300Q Card B Summary

VERDICT=H2
TSV_SHA256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV_LINES=1392706
PE_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
WRITER_TOTAL=192
DEST_SUBSET_COUNT=0
IMM_SUBSET_COUNT=0
REFS_87C2A8_COUNT=4
NEGCTRL_87C2A9_REF_COUNT=0
NEGCTRL_87C2A9_WRITER_IMM_COUNT=0
SHARED_BODY_WRITERS=NONE
RESULT_SHA256=e4dcd58f679252543abdd8cb326e7ffcc8647aafb5e849dc8d03260b8ca543a1

## Writer / body table

writer | tag | prev_ret | strict_start | ret | rows | has_87c2a8 | writer_bytes | imm | dest
--- | --- | --- | --- | --- | --- | --- | --- | --- | ---
40570e | lead_sample | 405638 | 405639 | 405781 | 77 | NO | c78198000000b8e18700 | 87e1b8 | NA
405be2 | lead_sample | 405bd2 | 405be0 | 405bf1 | 6 | NO | c7410c94e28700 | 87e294 | NA
406b2e | lead_sample | 406b09 | 406b10 | 406d31 | 122 | NO | c7053ce78700c0e28700 | 87e2c0 | 87e73c
4293b2 | lead_sample | 429373 | 429376 | 4293b9 | 24 | NO | c702e8f78700 | 87f7e8 | NA
4e4f50 | lead_sample | 4e4f46 | 4e4f50 | 4e4fbf | 15 | NO | c705303f8b00c42b8200 | 822bc4 | 8b3f30

## Justification

All 192 C7 vptr writers (dest-subset 0, imm-subset 0) sit in ret-bounded bodies with zero 0x87c2a8 operand references; the four 0x87c2a8 refs occur only in the 0x7cd9f5 and 0x7cda56 lock-helper bodies, so installation sites are independent.

## Note

result.txt hash covers all bytes except the final hash line (self-consistent).
PE card formula offset VA-0x400000+0x40000 is out of range; standard VA-0x400000 mapping printed instead.
