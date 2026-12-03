# R295 round15 A: caller chain verdict

Verdict: H2

## Measured numbers
pe_sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
corpus_sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e lines=1392706
tables=23 stores=89 distinct_store_bodies=55
sorted_site_list_sha256 fdae19495d870629d4bb0bf4b86df20cabad610627b03aee26a07884d4d0e539
decoded_e8_e9_rows=71538 caller_reach_pairs=99 distinct_caller_bodies=37
stores_with_caller=41 stores_without_caller=48 max_cover=7 bodies_ge_45=0
checks_passed=14/14

## Store-to-caller histogram (covered stores -> caller bodies)
cover=7 bodies=2
cover=6 bodies=2
cover=4 bodies=1
cover=3 bodies=4
cover=2 bodies=16
cover=1 bodies=12
Top caller bodies:
caller=0x5add10-5955038 stores=7 tables=7
caller=0x5ade20-5955338 stores=7 tables=7
caller=0x4f1cdb-5185844 stores=6 tables=5
caller=0x7681e0-7769933 stores=6 tables=5
caller=0x76c290-7784143 stores=4 tables=4
caller=0x5ae591-5957072 stores=3 tables=3
caller=0x5ceef0-6090968 stores=3 tables=3
caller=0x5cf5ea-6092462 stores=3 tables=3
caller=0x76d4c9-7789256 stores=3 tables=2
caller=0x40d1b0-4248062 stores=2 tables=1

## Per-table unique versus shared
vt=0x7ee814 stores=3 unique=1 shared=0 no_caller=2
vt=0x7ee8e8 stores=21 unique=1 shared=4 no_caller=16
vt=0x7ee910 stores=8 unique=0 shared=3 no_caller=5
vt=0x7ee938 stores=1 unique=0 shared=1 no_caller=0
vt=0x7ee960 stores=1 unique=0 shared=1 no_caller=0
vt=0x7ee988 stores=3 unique=0 shared=1 no_caller=2
vt=0x7ee9b0 stores=4 unique=0 shared=1 no_caller=3
vt=0x7ee9d8 stores=3 unique=0 shared=1 no_caller=2
vt=0x7eea00 stores=2 unique=0 shared=0 no_caller=2
vt=0x7eea2c stores=4 unique=0 shared=2 no_caller=2
vt=0x7eea54 stores=2 unique=0 shared=2 no_caller=0
vt=0x7eea74 stores=1 unique=0 shared=1 no_caller=0
vt=0x7eea94 stores=1 unique=0 shared=1 no_caller=0
vt=0x7eeab4 stores=3 unique=0 shared=1 no_caller=2
vt=0x7eead4 stores=3 unique=0 shared=1 no_caller=2
vt=0x7eeaf4 stores=5 unique=0 shared=3 no_caller=2
vt=0x7eeb14 stores=1 unique=0 shared=1 no_caller=0
vt=0x7eeb34 stores=1 unique=0 shared=1 no_caller=0
vt=0x7eeb54 stores=6 unique=4 shared=2 no_caller=0
vt=0x7eeb74 stores=9 unique=3 shared=2 no_caller=4
vt=0x7eeb94 stores=3 unique=0 shared=1 no_caller=2
vt=0x7eebb4 stores=3 unique=0 shared=1 no_caller=2
vt=0x7eebe4 stores=1 unique=0 shared=1 no_caller=0

## Controls and selftests
positive_call 0x5d0626 bytes=e812851f00 target=0x7c8b3d
negative_rtti PASS stores=0 callers=0
ret_correction c2_bodies=70 self_test=PASS
named_callee 0x7b4620 calls=190 stores_reached=0
named_callee 0x7b46f0 calls=908 stores_reached=0
named_callee 0x7b6760 calls=386 stores_reached=0
named_callee 0x7c8b3d calls=4498 stores_reached=0

Verdict rule: H1 if one caller body reaches at least 45 stores across distinct tables; H2 if dedicated per-table entries with no such shared caller; H3 if any control fails.
Reproduce: python3 _r295/round15/a/evidence_a.py
