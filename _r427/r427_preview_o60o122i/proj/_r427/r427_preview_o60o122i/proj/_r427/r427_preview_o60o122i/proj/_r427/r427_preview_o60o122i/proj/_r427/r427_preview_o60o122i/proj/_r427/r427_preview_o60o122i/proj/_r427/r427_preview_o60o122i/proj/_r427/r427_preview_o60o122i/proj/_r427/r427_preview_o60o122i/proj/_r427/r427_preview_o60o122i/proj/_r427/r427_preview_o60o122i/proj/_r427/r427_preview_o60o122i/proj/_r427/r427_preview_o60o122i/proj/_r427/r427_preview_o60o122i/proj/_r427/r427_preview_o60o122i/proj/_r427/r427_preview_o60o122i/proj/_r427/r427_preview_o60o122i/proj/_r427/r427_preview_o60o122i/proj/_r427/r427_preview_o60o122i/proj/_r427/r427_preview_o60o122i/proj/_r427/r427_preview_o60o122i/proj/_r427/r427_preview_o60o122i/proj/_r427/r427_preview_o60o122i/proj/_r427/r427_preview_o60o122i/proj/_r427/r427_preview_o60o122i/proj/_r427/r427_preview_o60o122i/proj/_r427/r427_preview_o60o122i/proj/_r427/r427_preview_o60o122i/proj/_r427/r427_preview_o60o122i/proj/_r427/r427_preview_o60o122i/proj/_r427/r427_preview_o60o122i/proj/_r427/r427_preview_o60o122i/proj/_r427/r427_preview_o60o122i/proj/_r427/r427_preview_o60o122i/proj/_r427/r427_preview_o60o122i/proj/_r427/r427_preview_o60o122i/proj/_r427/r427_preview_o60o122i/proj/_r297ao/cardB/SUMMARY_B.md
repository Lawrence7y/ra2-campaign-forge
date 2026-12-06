# R297AO Card B Summary

Verdict F: H1
Verdict N: H1

Key decoded edge: 0x6d1779 bytes 7536 jne reaches 0x6d17b1 across the ret at 0x6d17ae.
This edge is cross body under both F and N conventions.
The F-convention adjacency from post-ret nop 0x6d176f into 0x6d1770 is not a decoded edge and is not counted.
Operand token mentions alone are not edges; the 0x6d17b1 token hit is counted only because its decoded target matches.
Negative control fake target 0x6d1771 has zero decoded edges and zero token hits.

TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Row count: 1392706
Result sha256: 05b87af4ca02f5d98c8f3b6f6a9fe6afa268014a354ecbc7f2d165fec7170434
