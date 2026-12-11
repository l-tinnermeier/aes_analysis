# AES-256 substitution and diffusion analysis

This C++17 project for ECCS-4141 Information Science compares standard AES-256 with an adaptation of the two-S-box cipher proposed by Wenceslao, Gerardo, and Tanguilig. It measures how replacing column mixing with a byte substitution affects execution time and the spread of a one-bit change through the cipher.

## Build and run

From the project root, with CMake 3.16 or later and a C++17 compiler installed:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/aes_analysis
```

Enter a line of text at the first prompt. The program encrypts it with each cipher, prints both ciphertexts in hexadecimal, and decrypts them. At the menu, enter a test number. Enter `0` to exit.

## Experiments

| Option | Experiment | Output |
| --- | --- | --- |
| 1 | Check the standard cipher against an AES-256-CBC known-answer vector, round-trip binary messages and padding boundary cases through both ciphers, and check both S-box pairs for invertibility. | PASS/FAIL for each check |
| 2 | Time CBC encryption and decryption of the same 59,000-byte input over 20 measured trials. | Individual timings, means, and sample standard deviations in milliseconds |
| 3 | Flip each of the 128 plaintext bits separately for 100 blocks while holding the key fixed. | Mean changed bits and bytes per round across 12,800 comparisons per cipher |
| 4 | Flip each of the 256 key bits separately for 100 plaintext–key pairs, expanding each changed key and holding the paired plaintext fixed. | Mean changed bits and bytes per round across 25,600 comparisons per cipher |

The timing experiment includes key expansion, CBC chaining, and padding or padding removal. For reproducible comparisons, record the compiler, build configuration, and machine with the results. The sensitivity experiments operate directly on 16-byte blocks. Round 0 is the state immediately after the initial key addition. Each later row compares the states after the corresponding round.

## What changes in the cipher?

The paper studies AES-128. This project applies its substitution to the 14-round structure and key schedule of AES-256. In rounds 1–13, the modified cipher runs `SubBytes → ShiftRows → SubBytesXOR → AddRoundKey`. Decryption uses the inverse lookup in place of `InvMixColumns`. Both versions retain the original Rijndael S-box for ordinary substitution and key expansion, and both omit column mixing and its replacement in the final round.

The second forward lookup uses the paper’s Table 1 with one correction: entry `0x17` is `0xBF`, consistent with the inverse in Table 2. The printed value `0xBE` duplicates another entry.

With a fixed key, each operation in the modified cipher transforms bytes independently or moves them to new positions. A one-bit plaintext change therefore affects exactly one byte after every round. A key change can affect multiple bytes through the expanded round keys. Tests 3 and 4 measure these effects separately.

## Source layout

- `src/aes.cpp` implements the baseline cipher, key expansion, and CBC helpers.
- `src/aes_modified.cpp` implements the additional substitutions and modified cipher.
- `src/tests.cpp` contains the four experiments.
- `src/main.cpp` runs the demonstration and test menu. The corresponding interfaces are in `include/`.

## References

- The baseline was adapted from [Sikindhar’s AES256bit-Cpp implementation](https://github.com/Sikindhar/AES256bit-Cpp/blob/main/AesMain.cpp).
- Felicisimo V. Wenceslao, Jr., Bobby D. Gerardo, and Bartolome T. Tanguilig III. “Modified AES Algorithm Using Multiple S-Boxes.” EECEA 2015, Manila, Philippines.
- The baseline CBC test uses Appendix F.2.5 of [NIST SP 800-38A](https://doi.org/10.6028/NIST.SP.800-38A).
