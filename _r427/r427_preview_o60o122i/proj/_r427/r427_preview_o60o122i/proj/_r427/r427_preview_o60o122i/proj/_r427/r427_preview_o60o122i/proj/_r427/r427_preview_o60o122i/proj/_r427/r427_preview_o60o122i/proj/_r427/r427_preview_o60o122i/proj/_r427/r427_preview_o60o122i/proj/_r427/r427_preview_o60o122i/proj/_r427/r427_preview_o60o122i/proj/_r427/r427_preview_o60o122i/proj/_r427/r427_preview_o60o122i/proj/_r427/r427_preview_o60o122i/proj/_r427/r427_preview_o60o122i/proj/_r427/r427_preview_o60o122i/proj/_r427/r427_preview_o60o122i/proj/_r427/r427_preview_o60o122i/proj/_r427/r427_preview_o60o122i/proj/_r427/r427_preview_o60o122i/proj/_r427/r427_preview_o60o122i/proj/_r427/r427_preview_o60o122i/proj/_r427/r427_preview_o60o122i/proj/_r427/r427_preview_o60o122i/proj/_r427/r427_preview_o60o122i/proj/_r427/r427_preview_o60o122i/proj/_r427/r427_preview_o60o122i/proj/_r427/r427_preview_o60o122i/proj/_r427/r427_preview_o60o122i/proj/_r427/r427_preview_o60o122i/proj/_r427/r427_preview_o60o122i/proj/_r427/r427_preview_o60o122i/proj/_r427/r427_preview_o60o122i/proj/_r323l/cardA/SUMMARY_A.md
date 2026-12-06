TASK_ID r323l_a
OUTPUTS /home/t628/projects/ra2-campaign-forge/_r323l/cardA/result.txt
OUTPUTS /home/t628/projects/ra2-campaign-forge/_r323l/cardA/SUMMARY_A.md
OUTPUTS /home/t628/projects/ra2-campaign-forge/_r323l/cardA/evidence.py
SHA256_SCRIPT 3fe363d623f016a1efcb006a5561bb22b550bc04d4e0b4dffcb6221a10f80cfc
SHA256_TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
SHA256_PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_SYMBOLS 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
TSV_ROWS_SCANNED 1392706
BODY_ROWS 185,185,120
DIRECT_E8_VALID 25,25,14
CALL_SITES_TO_FOUR_HELPERS 36
CONTROL_TOTAL 5/5 PASS
BODY_1 0x597760-0x5979f4 rows=185 helper_counts=0x5275c0:16,0x5276d0:0,0x40e320:0,0x7c8d20:0
BODY_2 0x597a30-0x597cf1 rows=185 helper_counts=0x5275c0:0,0x5276d0:16,0x40e320:0,0x7c8d20:0
BODY_3 0x597d60-0x597f31 rows=120 helper_counts=0x5275c0:0,0x5276d0:0,0x40e320:2,0x7c8d20:2
CALL_SITE body=1 site=0x597838 target=0x5275c0
CALL_SITE body=1 site=0x597850 target=0x5275c0
CALL_SITE body=1 site=0x597868 target=0x5275c0
CALL_SITE body=1 site=0x597880 target=0x5275c0
CALL_SITE body=1 site=0x597898 target=0x5275c0
CALL_SITE body=1 site=0x5978b0 target=0x5275c0
CALL_SITE body=1 site=0x5978c8 target=0x5275c0
CALL_SITE body=1 site=0x5978e0 target=0x5275c0
CALL_SITE body=1 site=0x5978f8 target=0x5275c0
CALL_SITE body=1 site=0x597910 target=0x5275c0
CALL_SITE body=1 site=0x597928 target=0x5275c0
CALL_SITE body=1 site=0x597940 target=0x5275c0
CALL_SITE body=1 site=0x597958 target=0x5275c0
CALL_SITE body=1 site=0x597970 target=0x5275c0
CALL_SITE body=1 site=0x597988 target=0x5275c0
CALL_SITE body=1 site=0x5979a0 target=0x5275c0
CALL_SITE body=2 site=0x597b23 target=0x5276d0
CALL_SITE body=2 site=0x597b3d target=0x5276d0
CALL_SITE body=2 site=0x597b57 target=0x5276d0
CALL_SITE body=2 site=0x597b71 target=0x5276d0
CALL_SITE body=2 site=0x597b8b target=0x5276d0
CALL_SITE body=2 site=0x597ba5 target=0x5276d0
CALL_SITE body=2 site=0x597bbf target=0x5276d0
CALL_SITE body=2 site=0x597bd9 target=0x5276d0
CALL_SITE body=2 site=0x597bf3 target=0x5276d0
CALL_SITE body=2 site=0x597c0d target=0x5276d0
CALL_SITE body=2 site=0x597c27 target=0x5276d0
CALL_SITE body=2 site=0x597c41 target=0x5276d0
CALL_SITE body=2 site=0x597c5b target=0x5276d0
CALL_SITE body=2 site=0x597c75 target=0x5276d0
CALL_SITE body=2 site=0x597c8f target=0x5276d0
CALL_SITE body=2 site=0x597ca9 target=0x5276d0
CALL_SITE body=3 site=0x597d92 target=0x7c8d20
CALL_SITE body=3 site=0x597da8 target=0x7c8d20
CALL_SITE body=3 site=0x597dce target=0x40e320
CALL_SITE body=3 site=0x597dd7 target=0x40e320
HELPER_0x5275c0 first_field=esp+16 rw=read at=0x5275c0
HELPER_0x5276d0 first_field=esp+24 rw=read at=0x5276d7
HELPER_0x40e320 first_field=eax+4 rw=write at=0x40e324
HELPER_0x7c8d20 first_field=ebp+12 rw=read at=0x7c8d26
DISTINGUISHING_PAIR 1,2 ranges=0x597760-0x5979f4 and 0x597a30-0x597cf1
DISTINGUISHING_PAIR 1,3 ranges=0x597760-0x5979f4 and 0x597d60-0x597f31
DISTINGUISHING_PAIR 2,3 ranges=0x597a30-0x597cf1 and 0x597d60-0x597f31
VERDICT H1
VERDICT_BASIS distinct_body_pairs=3
CAVEAT no runtime values, dynamic dispatch, object identity or field meaning are asserted
SUMMARY_CR_COUNT 0
SUMMARY_BACKTICK_COUNT 0
