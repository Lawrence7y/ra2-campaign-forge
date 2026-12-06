# R300M Card A verdict: H2

Exact operand-token hits on 0xb782c8: 4 rows (7d06ca, 7d06d2, 7d06e2, 7d06e8).
H1 pairings found: 0. Verdict: H2.
H2 reason: 7d06ca is killed by 7d06e0 pop esi; 7d06e2 is killed by 7d06e8 mov eax reload; 7d06e8 ends at 7d06ff ret and its 7d06f5 call eax lies in a different strict body, so no same-body indirect-call pairing exists.
7d06ca loads esi from [0xb782c8] in the installer epilogue; 7d06d2 overwrites the global.
7d06e2 loads eax from [0xb782c8] and returns at 7d06e7 with no indirect branch in range.
Controls passed: 3/3. Negative fake-address check: PASS.
PE verification: 57/57 cited addresses matched, 0 mismatched.
See result.txt for full decoded windows and hashes.
report sha256: 1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6
