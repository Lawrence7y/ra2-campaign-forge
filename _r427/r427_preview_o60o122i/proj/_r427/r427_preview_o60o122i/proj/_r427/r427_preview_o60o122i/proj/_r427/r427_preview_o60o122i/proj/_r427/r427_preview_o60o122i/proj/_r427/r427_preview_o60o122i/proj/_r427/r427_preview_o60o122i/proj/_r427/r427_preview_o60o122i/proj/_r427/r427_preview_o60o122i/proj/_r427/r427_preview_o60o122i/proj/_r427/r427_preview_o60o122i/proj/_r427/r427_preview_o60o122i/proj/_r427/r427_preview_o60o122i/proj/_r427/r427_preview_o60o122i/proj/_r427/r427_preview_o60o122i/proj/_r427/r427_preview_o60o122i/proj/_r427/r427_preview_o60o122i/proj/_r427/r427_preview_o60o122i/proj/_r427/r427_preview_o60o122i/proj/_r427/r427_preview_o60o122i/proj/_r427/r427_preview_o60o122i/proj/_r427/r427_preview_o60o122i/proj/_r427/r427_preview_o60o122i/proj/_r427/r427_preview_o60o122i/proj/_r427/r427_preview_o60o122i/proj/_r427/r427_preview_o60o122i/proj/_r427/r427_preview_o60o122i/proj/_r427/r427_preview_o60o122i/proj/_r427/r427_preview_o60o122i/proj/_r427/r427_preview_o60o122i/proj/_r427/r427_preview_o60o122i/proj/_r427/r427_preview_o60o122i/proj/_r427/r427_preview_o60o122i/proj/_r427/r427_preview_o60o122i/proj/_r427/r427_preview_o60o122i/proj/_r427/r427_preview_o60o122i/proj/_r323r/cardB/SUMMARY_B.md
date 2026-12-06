# R323R Card B Summary

- Task: R323R card B base-register and strict-body test.
- Verdict: H2
- Corpus: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- Script sha256: acf2c1e8a15510656c1081ae474122ef14b058e9e3b6878fbb3745e28b8332d2
- Counts: vtables 10, store sites 30, indirect sites 15, pairs 32, matching pairs 0, PE mismatches 0.
- Controls: 11 total, 0 failures.
- Interpretation: Every store and indirect pair across the ten vtables differs in decoded base register, strict body, or both.
- vtable 0x007e1668: 4 stores checked; zero base-and-body matches.
- vtable 0x007e16b0: 4 stores checked; zero base-and-body matches.
- vtable 0x007e4db8: 2 stores checked; zero base-and-body matches.
- vtable 0x007ee0d4: 2 stores checked; zero base-and-body matches.
- vtable 0x007ee0f4: 4 stores checked; zero base-and-body matches.
- vtable 0x007ee124: 6 stores checked; zero base-and-body matches.
- vtable 0x007ee154: 4 stores checked; zero base-and-body matches.
- vtable 0x007ee27c: 2 stores checked; zero base-and-body matches.
- vtable 0x007ee350: 1 stores checked; zero base-and-body matches.
- vtable 0x007ee3b0: 1 stores checked; zero base-and-body matches.
- Report: _r323r/cardB/result.txt
