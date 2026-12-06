# R297AP card A summary

Verdict H1. all three writers have exact decoded cross-body E8 in-edges from 3 structurally distinct caller bodies.

Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.

| target | exact E8 edges | cross-body edges | caller sources | body classification |
|---|---:|---:|---|---|
| 0x5bda40 | 1 | 1 | 0x40d195 | writer body 0x5bda40..0x5bda75 |
| 0x5bdf70 | 1 | 1 | 0x67e870 | writer body 0x5bdf70..0x5be6bf |
| 0x692290 | 1 | 1 | 0x5bda43 | writer body 0x692290..0x6922d8 |

Fake target 0x5bda41 exact edges 0. Positive control 0x692293 to 0x6cfe20 found 1.
Distinct caller bodies 3, distinct structural fingerprints 3.
Checks PASS 5 FAIL 0.
Reproduce with: python3 /home/t628/projects/ra2-campaign-forge/_r297ap/cardA/evidence.py
result.txt sha256 d94111fcfb8255cfb767769398900f4d41b622b051c2f883a687a82667dc183f
