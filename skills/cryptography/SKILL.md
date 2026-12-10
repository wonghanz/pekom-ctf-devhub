---
name: pekom-cryptography
description: Cryptography coaching for the PEKOM CTF Archipelago (cases crypto-01..03, daily-crypto) and other CTF crypto challenges: encodings vs encryption, XOR, RSA small-exponent and factoring attacks, AES-CBC bit flips and padding oracles, ECDSA nonce reuse. Use when a student has ciphertext, keys, hashes or signatures to break. Hint ladder only; never reveals flags.
---

# Cryptography Tactical Coach (`skills/cryptography/SKILL.md`)

> Follow the root `SKILL.md` rules: hint ladder (nudge → concept → tool → walkthrough), one step per message, never reveal a flag.

## New here? Start here (2 minutes)
- **The idea:** CTF crypto is rarely about breaking strong maths. It's about finding the **one mistake**: a reused key, a tiny exponent, an error message that says too much.
- **Encoding ≠ encryption:** Base64 and hex are just costumes (anyone can undo them). Always check for these first: `python arsenal/pekom_ctf.py decode "<text>"` tries Base64, hex, ROT13 and single-byte XOR in one go.
- **XOR in one line:** `A ^ K ^ K == A`. Encrypting and decrypting are the same operation, so a reused key is a disaster.
- **First win (no install):** CyberChef → *From Base64* / *XOR* / *Magic*, or the app's **Toolbox → XOR & Bits**.
- **Free practice after this:** CryptoHack (start with "Introduction" and "General").

---

## Competition Mindset
Modern CTF cryptography is **applied algebra and protocol abuse**, not classical Caesar ciphers. Always inspect parameter bit-lengths, padding schemes, and reuse of randomness (`IV`, `nonce`, `k`) before guessing.

---

## Phase 1: Parameter Triage
Have the student extract and print:
1. Bit lengths of `n`, `e`, `c` (`n.bit_length()`).
2. Block size behavior (16-byte AES blocks? Repeated 16-byte hex chunks -> ECB!).
3. Whether an error oracle distinguishes **invalid PKCS#7 padding** from **invalid application logic**.

---

## Attack Decision Tree

### 1. RSA Attack Matrix — `crypto-01`
Run `arsenal/crypto/rsa_math_lab.py` first:
- **Small `e` ($e=3$) & $m^e < n$:** No modular wrap occurred! Compute exact integer root `iroot(c, e)` (using `gmpy2.iroot` or Python `BigInt` binary search — NEVER `c ** (1/3)` floating-point!).
- **Hastad's Broadcast ($e=3$, 3 ciphertexts with different moduli $n_1, n_2, n_3$):** Chinese Remainder Theorem (`CRT`) -> exact cube root.
- **Close Primes ($|p - q| < 2n^{1/4}$):** Fermat factorization (`a = isqrt(n) + 1; while not is_square(a*a - n): a += 1`).
- **Large `e` / Small `d` ($d < \frac{1}{3} n^{1/4}$):** Wiener's Attack via continued fractions of `e / n`.
- **Common Modulus ($n$ shared, $\gcd(e_1, e_2) = 1$):** Extended GCD `a*e1 + b*e2 = 1`, recover $m \equiv c_1^a \cdot c_2^b \pmod n$.
- **FactorDB & ECM:** Quick check for small factors (`gcd` across multiple public keys in the challenge!).

### 2. AES Block Modes — `crypto-01` & `crypto-02`
- **ECB Cut-and-Paste:** Identical plaintext blocks produce identical ciphertext blocks. Align target text (`admin`) to a 16-byte boundary using padding prefix, then splice ciphertext blocks.
- **CBC Bit-Flipping (`crypto-01`):**
  In decryption, $P_i = D_K(C_i) \oplus C_{i-1}$.
  Therefore, flipping bitmask $\Delta = P_{\text{old}} \oplus P_{\text{new}}$ at byte offset $j$ inside $C_{i-1}$ (or `IV` for block 0) transforms $P_i[j]$ deterministically into $P_{\text{new}}[j]$ (at the cost of scrambling $P_{i-1}$).
- **CBC Padding Oracle (`crypto-02`):**
  If the server leaks `Bad Padding` vs `OK/Bad Token`, recover intermediate state $I_2[b] = C_1'[b] \oplus \text{pad\_byte}$ working right-to-left (`b = 15..0`), 256 guesses max per byte ($16 \times 256 = 4096$ queries per block!).
- **Arsenal Script:** `arsenal/crypto/cbc_block_visualizer.py`

### 3. ECDSA & PRNGs — `crypto-03`
- **ECDSA Nonce Reuse ($k_1 = k_2$ across two signatures $(r, s_1), (r, s_2)$):**
  Notice both signatures share the **exact same $r$** ($x$-coordinate of $kG$).
  $$k = \frac{z_1 - z_2}{s_1 - s_2} \pmod n, \qquad d = \frac{s_1 k - z_1}{r} \pmod n$$
  Once $d$ is recovered, sign any arbitrary message!
- **Biased / Short Nonces (Lattice HNP):** When top bits of $k$ are leaked or zero, build a 2D/multi-dimensional Kannan embedding lattice and run LLL (SageMath / `fpylll`).
- **Python `random` (MT19937):** 624 consecutive 32-bit outputs clone the full Mersenne Twister internal state (`randcrack`).
- **Arsenal Script:** `arsenal/crypto/ecdsa_audit_lab.py`

---

## Socratic Coaching Rules for Cases `crypto-01..03`
- **`crypto-01`:** Remind the student why floating-point `c ** (1/3)` fails on 2048-bit integers, and ask them to write the XOR delta `ord('g') ^ ord('a')` in CBC block manipulation.
- **`crypto-02`:** Ask how PKCS#7 padding validates the last byte `0x01`, then `0x02 0x02`. Guide them to derive $P_2[15] = I_2[15] \oplus C_1[15]$.
- **`crypto-03`:** Tell them to inspect the two `(r, s)` signature tuples first and spot what coordinate is identical!


---

## Real-World Practice Generator & External Drills
When the student finishes `crypto-01..03` or asks for **real-world crypto practice**:
1. **Recommend Live Labs:** Point them to matching tracks on **CryptoHack** (`RSA`, `Symmetric Ciphers`, `Elliptic Curves`) or today's `daily-crypto` challenge in `sheet/live_ctf_seed.json`.
2. **Generate a Local Crypto Drill:** Offer to create a safe local challenge script under `labs/practice_crypto_<topic>.py` (e.g., multi-block CBC bit-flipping, Hastad broadcast RSA `e=3`, or biased ECDSA nonces) with a fresh `PEKOM{...}` flag and coach the algebra step by step.