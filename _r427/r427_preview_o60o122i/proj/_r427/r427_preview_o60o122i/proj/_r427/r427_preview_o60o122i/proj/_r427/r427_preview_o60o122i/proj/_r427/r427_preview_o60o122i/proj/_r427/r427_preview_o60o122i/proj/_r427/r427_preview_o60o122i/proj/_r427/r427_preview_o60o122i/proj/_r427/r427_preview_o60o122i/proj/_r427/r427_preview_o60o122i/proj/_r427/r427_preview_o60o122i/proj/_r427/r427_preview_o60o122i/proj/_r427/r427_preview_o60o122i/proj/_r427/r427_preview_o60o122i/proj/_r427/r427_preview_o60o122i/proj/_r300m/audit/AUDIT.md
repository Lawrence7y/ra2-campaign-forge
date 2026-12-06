R300M AUDIT REPORT
root=/home/t628/projects/ra2-campaign-forge
pe_image_base_from_header=0x400000 pe_image_base_used=0x400000
sections=.text va=0x1000 vsize=0x3df38d rawsize=0x3e0000 rawptr=0x1000, .rdata va=0x3e1000 vsize=0x30074 rawsize=0x31000 rawptr=0x3e1000, .data va=0x412000 vsize=0x367be4 rawsize=0x6c000 rawptr=0x412000, .rsrc va=0x77a000 vsize=0x18128 rawsize=0x19000 rawptr=0x47e000, .detour va=0x793000 vsize=0x2718 rawsize=0x3000 rawptr=0x497000
tsv_rows=1392706 sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

=== A ===
A1 0x7d06ca pe=8b35c882b700 section=.text ; 0x7d06d2 pe=a3c882b700 section=.text
PASS A1 | 0x7d06ca=8b35c882b700 (8b35c882b700) 0x7d06d2=a3c882b700 (a3c882b700) rows=1392706
A2 numeric_tokens=4 exact_token_rows=4 declared_tokens=4 declared_exact=4
PASS A2 | 0xb782c8 operand tokens=4 exact 8-hex operand hits=4 report=4/4 rows=1392706
PASS A3 | fake 00b782c9: numeric tokens=0 exact 8-hex operand hits=0 rows=1392706
A4 raw_sha=ee9644a88b03f75d439f54d8645fe393ad2fc32332495d601f67945cb7c8337b declared=1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6 summary_declared=1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6 reconstructed=1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6
PASS A4 | result.txt sha256(raw)=ee9644a88b03f75d439f54d8645fe393ad2fc32332495d601f67945cb7c8337b printed=1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6 summary=1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6 pre-substitution=1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6 rows=1392706
A5 report_verdict=H2 summary_verdict=H2 H1_pairings_line=0
PASS A5 | report body=H2 summary=H2 H1_pairings=0 (label mismatch if unequal)

=== B ===
B1 0x7cd991 pe=bea8c28700 section=.text ; 0x7cda5c pe=ff3485a8c28700 section=.text
PASS B1 | 0x7cd991=bea8c28700 (bea8c28700) 0x7cda5c=ff3485a8c28700 (ff3485a8c28700) rows=1392706
B2 target0x7cd9f5=55 target0x7cda56=71 total=126 declared=126 all_direct=68245
PASS B2 | decoded direct calls 0x7cd9f5=55 0x7cda56=71 total=126 report=126 rows=1392706
PASS B3 | fake 0x7cd9f6 decoded direct calls=0 rows=1392706
B4 raw_sha=7c3f19904607a7d085a3cb2ca73e635538d89ef1a0b671ac24618959b96dd9b8 declared_in_summary=7c3f19904607a7d085a3cb2ca73e635538d89ef1a0b671ac24618959b96dd9b8
PASS B4 | result.txt sha256=7c3f19904607a7d085a3cb2ca73e635538d89ef1a0b671ac24618959b96dd9b8 printed in summary=7c3f19904607a7d085a3cb2ca73e635538d89ef1a0b671ac24618959b96dd9b8 rows=1392706
B5 report_verdict=H1 summary_verdict=H1
PASS B5 | report body=H1 summary=H1 (label mismatch if unequal)

=== C ===
C1 A.result CR=0 backticks=0 bytes=7314
PASS C1 | A.result CR=0 backtick=0 bytes=7314
C1 A.summary CR=0 backticks=0 bytes=791
PASS C1 | A.summary CR=0 backtick=0 bytes=791
C1 B.result CR=0 backticks=0 bytes=168307
PASS C1 | B.result CR=0 backtick=0 bytes=168307
C1 B.summary CR=0 backticks=0 bytes=822
PASS C1 | B.summary CR=0 backtick=0 bytes=822
C2 A.evidence capstone_tokens=[] subprocess_tokens=[] bytes=17286
PASS C2 | A.evidence capstone_detail/disasm=0 subprocess_launch=0 bytes=17286
C2 B.evidence capstone_tokens=[] subprocess_tokens=[] bytes=13773
PASS C2 | B.evidence capstone_detail/disasm=0 subprocess_launch=0 bytes=13773

checks=16 PASS=16 FAIL=0 MISSING=0
AUDIT_FINAL PASS
