# R370 Card B Summary

Static-only evidence. No gamemd.exe launch. One bounded Python pass.

Input hashes:

- exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- prior recompute: 01028d4251026894a879417aa4a69a43c4eb9ff795258290cda9e482c1aa70b5

Positive controls: raw E8 scan found 11 sites; lite linear decode found 7 sites; difference 4 sites = 004e0bdc,005bea00,0069cca2,006ac810. All four card sites analyzed independently.

Per-site verdicts:

- 0040d1e3 (file offset 0x0000d1e3): verdict=undecidable. E8 rel32=-8728 target=0x0040afd0. anchors=0, decoded_insns=0, call_boundary=False, pushes_before=0, prim=False, push4=False, push_eax=False. symbols_exact_site=NONE, symbols_exact_consumer=NONE, symbols_near_count=6.
- 0040d2c3 (file offset 0x0000d2c3): verdict=genuine_call. E8 rel32=-8952 target=0x0040afd0. anchors=3, decoded_insns=48, call_boundary=True, pushes_before=7, prim=False, push4=False, push_eax=True. symbols_exact_site=NONE, symbols_exact_consumer=NONE, symbols_near_count=6.
- 004e0bdc (file offset 0x000e0bdc): verdict=undecidable. E8 rel32=-875537 target=0x0040afd0. anchors=0, decoded_insns=0, call_boundary=False, pushes_before=0, prim=False, push4=False, push_eax=False. symbols_exact_site=NONE, symbols_exact_consumer=NONE, symbols_near_count=3.
- 00693910 (file offset 0x00293910): verdict=genuine_call. E8 rel32=-2656581 target=0x0040afd0. anchors=3, decoded_insns=48, call_boundary=True, pushes_before=7, prim=False, push4=False, push_eax=False. symbols_exact_site=NONE, symbols_exact_consumer=NONE, symbols_near_count=4.

Note on premise: the card calls all four sites desynced, but the exact lead method shows 0x0040d1e3 and 0x0040d2c3 ARE lite-decoded. The true raw-minus-lite set is 004e0bdc,005bea00,0069cca2,006ac810. All four card sites were analyzed independently.

Fake controls: fake site 0x40d1e4 bytes=e8ddffff8b target=0x8c40d1c6 (reject because first byte is E8 but target != consumer); fake rel32 0x12345678 target=0x12752860 (reject); fake symbol 0xDEADBEEF absent (reject).

R368 argument pattern at the two known-good sites: push 0x007b46f0, push reg, push 4, push reg. Neither 0x0040d2c3 nor 0x00693910 matches that exact pattern (they push 0x0040d260, 0x4b, 0x34, reg instead), so they are genuine calls to 0x0040afd0 but with a different call-site signature than the R368 examples.

All files LF only, zero CR, zero backticks.
