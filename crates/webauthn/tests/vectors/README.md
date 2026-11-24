# Reference vectors

| File | Source | License |
|---|---|---|
| `w3c.json` | W3C Web Authentication Level 3, section "Test Vectors", all 15 credentials | W3C Software and Document License |
| `wycheproof_ecdsa.json` | C2SP Wycheproof `testvectors_v1/ecdsa_secp256r1_sha256_test.json`, all 484 tests | Apache-2.0 |
| `wycheproof_ed25519.json` | C2SP Wycheproof `testvectors_v1/ed25519_test.json`, all 210 tests | Apache-2.0 |

Each file names the source commit and the SHA-256 of the file it was extracted from. The Wycheproof files keep only the
fields the tests use.
