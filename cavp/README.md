# CAVP vector runner

The runner checks SHA3-256, SHA3-512, SHAKE128 and SHAKE256 against
byte-oriented response files. The four files in `vectors/` provide nine
small regression cases. For broader coverage, download the SHA-3 and SHAKE
byte-oriented archives from the [NIST secure hashing test vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing).

From this directory, build the executable and select the algorithm and file:

```sh
alr exec -- gprbuild -p -P cavp_runner.gpr
./bin/cavp_runner sha3_256 vectors/SHA3_256ShortMsg.rsp
./bin/cavp_runner shake256 /path/to/SHAKE256VariableOut.rsp
```

Each file produces a count of matching and mismatching outputs. A mismatch,
an empty file or an incomplete record gives a nonzero exit status. The runner
supports the ShortMsg and LongMsg formats for all four algorithms and
VariableOut for both SHAKE functions. Monte Carlo and bit-oriented files
are outside its scope. These comparisons provide functional test evidence.
Formal algorithm or module validation requires a separate process.
