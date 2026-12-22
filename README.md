# crypto-lab-hqc-vault

## What It Is

crypto-lab-hqc-vault is a browser-based educational demo centered on HQC, with Reed-Muller and Reed-Solomon shown as concatenated code layers and SHA-256 plus AES-256-GCM used in the illustrative KEM+DEM flow. HQC is an asymmetric post-quantum, code-based key-encapsulation mechanism whose job is to let two parties derive a shared secret over an untrusted channel without relying on a pre-shared symmetric key. The code explicitly presents an illustrative in-browser model with reduced dimensions and helper logic for clarity, so it explains the construction and message flow but is not a production HQC implementation. It also compares HQC against BIKE and ML-KEM to show where the code-based design sits in the broader PQ KEM landscape.

## When to Use It

- Studying code-based post-quantum KEMs alongside lattice-based alternatives. HQC gives a different hardness family than ML-KEM, and this demo makes that algorithmic-diversity tradeoff explicit.
- Teaching how a KEM+DEM workflow fits together. The app lets you derive a shared secret with HQC and then use that secret with AES-256-GCM to encrypt and decrypt a message in the browser.
- Exploring parameter-set tradeoffs across HQC-128, HQC-192, and HQC-256. The UI exposes those exact parameter families so you can inspect how the demo maps level changes to sizes and flow.
- Do NOT use it for production cryptography. The repository labels itself as illustrative, uses an educational helper path, and does not claim to be a constant-time or standards-conformant HQC deployment.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hqc-vault](https://systemslibrarian.github.io/crypto-lab-hqc-vault/)**

The demo lets you choose HQC-128, HQC-192, or HQC-256, generate an illustrative keypair, and run encapsulation plus decapsulation in the browser. It also supports encrypting and decrypting a message with AES-256-GCM after the shared secret is derived, so the KEM+DEM flow is visible end to end. A separate Comparison level control updates the HQC vs BIKE vs ML-KEM table and size bars.

Two hands-on visualizers make the mechanism concrete rather than hex-only. The quasi-cyclic explorer lets you toggle the sparse vector `y` and optionally overlay the full circulant matrix of `h`, so you can see that "XOR of rotations" is literally the matrix-times-vector product `M·y`. The two-layer code explorer uses a toy Reed–Solomon (15,4) code over GF(16) and a Reed–Muller (1,3) code. It shows their 120-bit codeword as 15 blocks × 8 bits: inject bit errors and watch the inner Reed-Muller code fix a single stray bit per block by majority vote, while a whole block that exceeds RM's budget is repaired by the outer Reed-Solomon code as one symbol error. Every counter comes from the same decoder used in decapsulation, so nothing shown is faked. Encapsulation output also renders `u`, `v`, and `d` as labeled shape bars, and the step-through includes a wiring diagram of how the FO tag `d` and shared secret `K` depend on their inputs. Note that `d` is the **Round-4** design: the [HQC team specification dated 12 October 2026](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf) uses a salted Fujisaki-Okamoto transform with *implicit* rejection, so its ciphertext is `(u, v, salt)` without `d`. The demo keeps the older explicit tag to show an observable failure; its output is not current HQC ciphertext.

On a failed toy check, the displayed alternate value is computed from public inputs and a fixed zero seed. It lets students see the two outputs diverge. Secret-dependent fallback in the specified KEM has a different purpose and construction.

The 2026 specification changes the default decapsulation-key representation to a **32-byte compressed seed** and adjusts the sparse weights to `(67, 76)` for HQC-1, `(101, 114)` for HQC-3, and `(132, 150)` for HQC-5 (Tables 8–9; the second value is both `ωr` and `ωe`). Its public-key and ciphertext sizes are respectively 2,241/4,433 bytes, 4,514/8,978 bytes, and 7,237/14,421 bytes. This browser's small sparse-vector private key, error-correction code and older FO check do not implement the revised specification. The comparison table still uses historical Round-4 cycle figures from different platforms; those figures are labeled by provenance and should not be read as a current common-platform speed ranking. NIST selected HQC for standardization in March 2025; a final HQC FIPS has not yet been published on [NIST's selected-algorithms page](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/selected-algorithms).

## What Can Go Wrong

- Side-channel leakage in sparse-vector arithmetic or decoding code. HQC implementations manipulate secret sparse supports and decoder-related state, so variable-time behavior can leak structure that should stay secret.
- Parameter-set mismatch between peers. HQC-128, HQC-192, and HQC-256 use different n, w, w_e, and w_r values, so mixing levels breaks decapsulation and shared-secret agreement.
- Protocol breakage from large artifacts. The published HQC public-key and ciphertext sizes shown in this demo are materially larger than ML-KEM reference sizes, which can stress handshake framing, MTU assumptions, or storage formats.
- Treating an educational helper path as if it were the specified scheme. This repository reduces dimensions in-browser and uses illustrative helper logic, so its correctness and security properties are not a substitute for a full HQC implementation.
- Assuming HQC is the default deployment choice today. The project itself positions HQC as a diversity-track alternative beside ML-KEM, so using it where policy or interoperability expects the current default KEM can create operational problems.

- **Physical fault injection:** [Paiva et al., ePrint 2026/2492 (15 October 2026)](https://eprint.iacr.org/2026/2492) report HQC/BIKE key recovery using valid ciphertexts and faults in decapsulation outside the Fujisaki–Okamoto verification step, with laser fault-injection experiments on an STM32H7 microcontroller. This is a demonstrated hardware attack under physical fault-injection conditions, not a mathematical break of the code-based assumptions or a remote browser attack. Protecting the FO check alone does not cover the full fault surface; constant-time execution addresses timing leakage, not injected faults. This browser demo does not reproduce the hardware attack or establish fault resistance.

- **Masked hardware can still leak:** [Buschkowski, Höher and Güneysu, *Sparse Secrets, Dense Problems*, ePrint 2026/2509 (17 October 2026; preprint)](https://eprint.iacr.org/2026/2509) report a profiled horizontal attack on a masked HQC FPGA multiplier. With 200 traces it locates secret nonzero positions within ±8 places, despite TVLA (test-vector leakage assessment) detecting no leakage after 10 million traces. This approximate position recovery does not establish complete key recovery or a mathematical break of HQC. The authors also add hiding countermeasures. Masking guarantees depend on the model, and a negative leakage test is not a security guarantee. This requires profiled hardware measurements; the browser timing toy does not reproduce the attack or establish hardware resistance. The visible source note is in “8. Side-channel timing toy.”

## Real-World Usage

- NIST post-quantum backup KEM standardization track. HQC was selected by NIST in 2025 for standardization as a code-based alternative, so its most important current real-world use is in standards work rather than broad default deployment.
- liboqs. The Open Quantum Safe library includes HQC parameter sets so engineers can benchmark, test, and integrate HQC in post-quantum evaluation environments.
- oqs-provider for OpenSSL 3. This provider exposes liboqs algorithms, including HQC when enabled, so applications and TLS stacks can run interoperability experiments with HQC-backed KEMs.
- PQClean. PQClean carries clean HQC implementations that downstream projects use for portability, comparison, and implementation review.
- SUPERCOP/eBACS benchmarking. The benchmarking suite includes HQC implementations so implementers can measure key generation, encapsulation, and decapsulation costs across platforms.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hqc-vault
cd crypto-lab-hqc-vault
npm install
npm run dev
```

## Related Demos

- [crypto-lab-kyber-vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/) — ML-KEM, the lattice-based KEM HQC diversifies against.
- [crypto-lab-bike-vault](https://systemslibrarian.github.io/crypto-lab-bike-vault/) — BIKE, the other code-based (QC-MDPC) post-quantum KEM.
- [crypto-lab-mceliece-gate](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/) — Classic McEliece, the conservative Goppa-code KEM in the same family.
- [crypto-lab-hqc-timing](https://systemslibrarian.github.io/crypto-lab-hqc-timing/) — a timing-oracle attack on HQC's decoder, the implementation-security side of this scheme.
- [crypto-lab-syndrome-drain](https://systemslibrarian.github.io/crypto-lab-syndrome-drain/) — decoding-failure (DOOM) attacks across BIKE, HQC, and Classic McEliece.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **HQC specification edition discussed by the lab.** Philippe Gaborit et al. Hamming Quasi-Cyclic (HQC). Specification dated 12 October 2026. [Official specification (no DOI listed)](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf). The lab already distinguishes this edition from its illustrative older ciphertext format; this reference does not change that implementation boundary.
- **ML-KEM comparison standard.** National Institute of Standards and Technology (US). Module-Lattice-Based Key-Encapsulation Mechanism Standard. FIPS 203, NIST, 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). Standard behind the ML-KEM comparison; it is a separate KEM from HQC.
- **AES encryption primitive.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated edition, NIST, 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Defines AES used in the message-encryption part of the demonstration.
- **GCM authenticated-encryption mode.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Defines the GCM mode used by the AES-GCM message flow.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-256, used in the lab’s illustrative in-browser KEM+DEM flow. The hash standard does not turn the reduced-dimension teaching model into an implementation of an official HQC parameter set.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
