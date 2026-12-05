# R323-S3 Questions

Q1: does the ret bounded body containing the second direct caller 0x7d13bf of helper 0x7d13f8 belong to any known field-0x50 or vtable object family. The distinguishing observation is whether the strict owner body has a field-0x50 access, a vptr-like immediate store, or a direct call into a known owner. Answer: H2, no such rows in the corrected 29-row body 0x7d1386 through 0x7d13d5.

Q2: what decoded body begins at the static slot raw32 0x00410c70, and is there static evidence tying it to the 0x7d06e8 retry callback. The distinguishing observation is a decoded instruction boundary and strict ret bounded body at 0x00410c70, versus no decoded row there. Answer: H3, 0x00410c70 is the final byte of the instruction at 0x410c6b, not an instruction boundary, so no strict body and no direct static tie to 0x7d06e8.

Full recomputable evidence is in _r323/s3/EVIDENCE.md.
