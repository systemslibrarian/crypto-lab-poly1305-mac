# crypto-lab-poly1305-mac

## What It Is

Poly1305 is a one-time message authentication code (MAC) designed by Daniel J. Bernstein. It takes a 32-byte key and a variable-length message and produces a 128-bit authentication tag by evaluating a polynomial over the prime field GF(2^130 − 5). For distinct messages of at most L bytes, [Bernstein §3, Theorem 3.3](https://cr.yp.to/mac/poly1305-20050329.pdf) bounds the probability of a fixed hash difference by 8·⌈L/16⌉ / 2^106 for a uniformly sampled clamped multiplier. An independent uniform one-time pad gives the corresponding changed-message bound for a single attempt after one observed tag. For one block the bound is 2^−103, while a blind uniform tag guess succeeds with probability 2^−128. The multi-attempt Poly1305-AES result and the security of a complete AEAD have separate assumptions and bounds. This demo uses the standalone `poly1305` export from `@noble/ciphers/_poly1305.js` to compute and verify tags entirely in the browser. In the [Challenge](#challenge-forge-a-poly1305-tag-in-python), students write the key-reuse forgery in Python and measure how often it works.

## When to Use It

- **Authenticating a single message under a fresh key** — Poly1305's one-time guarantee makes it ideal when a higher-level protocol (such as ChaCha20-Poly1305) derives a unique key per message.
- **High-throughput MAC in AEAD constructions** — Poly1305's arithmetic is simple enough for constant-time implementations on commodity hardware, making it a common choice inside TLS 1.3 and WireGuard.
- **Replacing HMAC when polynomial MAC performance matters** — On platforms without AES-NI, Poly1305 can be faster than HMAC-SHA-256 while offering a strong forgery bound.
- **When you need a MAC with a provable security bound** — Use the message-length-dependent bound above with its one-time-key and single-attempt assumptions.
- **Do NOT use standalone Poly1305 when you cannot guarantee one-time key usage** — authenticating different messages with a reused full key voids the one-time authentication guarantee. This is a teaching demo, not a production MAC implementation.

## Live Demo

In the playground, VALID means the supplied tag matches the selected message bytes under the current key. Replay tracking belongs to the receiving protocol. The changed-message verification displays a comparison verdict and keeps the original tag on screen.

**[systemslibrarian.github.io/crypto-lab-poly1305-mac](https://systemslibrarian.github.io/crypto-lab-poly1305-mac/)**

Generate a random 32-byte key, type a message, and compute its Poly1305 authentication tag. Both Compute MAC and Show Math reserve the current key for the current message bytes. The playground requires a fresh key after changing those bytes or using the same key in the classroom reuse exercise. It clears any previous playground tag and verification results when the exercise uses that key. Copy becomes available when the current tag has been computed. The separate reuse exercise labels pending entries and clears retired tags when its inputs change. Three verification scenarios let you confirm the original tag, tamper the message (a trailing space, shown as byte 0x20 with the original and changed UTF-8 lengths), or flip a single bit of a single tag byte — all with a 16-position comparison for equal-length tags; each tag byte is drawn as a colored square whose hue encodes its value (0x00 blue → 0xFF red). The Polynomial Stepper visualises the first four blocks with the full recurrence broken into stages — `Acc + Block`, then `× r`, then `mod p → Acc After` — annotates the first block's 0x01 padding and little-endian reading, and includes a "What is clamping?" popover that highlights the affected bytes, lists the exact masks and outlines the bytes whose values changed. When all blocks fit in the table, the stepper derives the tag from the final accumulator and the little-endian pad: add them, reduce modulo 2^128 and encode the result as 16 little-endian bytes. The **Forge a Tag by Reusing One Key** section makes the one-time rule concrete: it signs two short (single-block) messages under one key, then demonstrates the failure of the authentication guarantee. Its short-message example can report multiple candidates. It verifies a synthetic forged tag only when the example determines one candidate.

The forgery is real, not staged: the recovery solves `(c₁ − c₂)·r ≡ (t₁ − t₂) + Δ·2¹²⁸ (mod p)` over the nine possible wrap terms `Δ`, discards every candidate that is not a valid clamped `r` (below 2¹²⁴ and matching the clamp mask) or that fails to reproduce the second tag, and forges only when exactly one candidate survives. That last condition matters: candidates for neighbouring `Δ` differ by `2¹²⁸·(c₁ − c₂)⁻¹ (mod p)`, so two messages that are very close — one byte apart at the same length, like `ab` and `ac` — leave several keys that all explain both captured tags, and the demo says so rather than forging from a guess. A unit test asserts the recovered `r` matches the RFC 8439 key, that any claimed unique recovery really is the sender's `r`, that the forged tag verifies under real `@noble/ciphers` Poly1305 across many random keys, and that the underdetermined message pairs are reported as ambiguous instead of answered.

## Challenge: Forge a Poly1305 Tag in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-poly1305-mac/#challenge) lets
students write and run Python in the page. It has two exercises at advanced level.

| Exercise | How the sender signed the two messages | What the program returns |
| --- | --- | --- |
| Forge a tag after a key was used twice | one key for both messages | a new message and its 16-byte tag |
| Run the same attack against one-time keys | a new key for each message | the same; here no program should win |

Every game makes new random 32-byte keys and two new messages to two different people, such as
`Pay Alice $10` and `Pay Bob $20`, and signs them with this lab's own `computeMAC`. The program
calls `oracle.info()` (free, at most 8 times per game) and receives only the two messages and the
two tags. It returns `message, tag`.

A game is won when two things are true: the message is different from both signed messages, and this
lab's own `verifyMAC` accepts the tag under the key of message 1. The message must be UTF-8 text of
1 to 16 bytes, which is one Poly1305 block. A wrong length, a wrong return type, an exception or a
timeout stops the run as an error and is never counted as a win.

Predicted results, which the tests confirm:

- **The worked solution wins every game with a reused key.** It subtracts the tags, which cancels
  `s`. The last step of a tag, `mod 2^128`, removes `2^128` between 0 and 4 times, so there are nine
  possible values of `r`. For the messages of this game exactly one of them has the form of a
  clamped `r`.
- **A program that ignores this last step wins 11 of 48 games on average, about 23%.** It tries only
  one of the nine values, and that value is right when both tags lost `2^128` equally often.
- **The starter wins no game**, and neither does the solution when it does not subtract the second
  tag.
- **The same solution wins no game with one-time keys**, because the two tags contain different
  values of `s`. The best possible chance there is 2^−103 per game, the one-block bound above.

The result is about this lab's sender, which reuses a key on purpose. It is not about Poly1305 with
a new key for every message.

The rules of the game are in `src/challenge/reused-key-forgery.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `poly1305-mac-python-kit.zip`, which plays the same games on your
own computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python
files. The kit executes them with your local account’s permissions. Its source is in [`python/`](python/),
with its own [README](python/README.md).

## What Can Go Wrong

- **Key reuse** — Poly1305 is a one-time MAC. Authenticating two different messages under the same complete 32-byte key voids its security guarantee. The outcome of the classroom example depends on its inputs.
- **Non-constant-time tag comparison** — Comparing tags with an early-exit `===` loop leaks how many leading bytes matched, giving an attacker a timing oracle to iteratively guess a valid tag.
- **Unclamped r value** — The first 16 bytes of the key must have 22 specific bits zeroed (clamping) before use, and omitting the mask is nonconforming and can change tags; when the input bits already satisfy the mask, clamping leaves that value unchanged. Note the direction of the tradeoff, which is easy to get backwards: clamping is a *performance* measure — it bounds `r` so the field multiplication can run in fast fixed-width limbs without carry overflow — and it *costs* security rather than adding it, shrinking `r`'s space from 2^128 to 2^106. That 2^106 is exactly the denominator in the 8·⌈L/16⌉ / 2^106 forgery bound.
- **Choosing between authentication and authenticated encryption** — Standalone Poly1305 provides authentication with a one-time key. When plaintext must also remain confidential, use an AEAD construction. For ChaCha20-Poly1305, allocate unique nonces per encryption key, verify the full tag before accepting plaintext, and have the surrounding protocol choose the associated data and enforce replay protection. A valid tag can also accompany a message already accepted by the recipient ([RFC 5116 §1.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-1.2)). See [RFC 8439 §§2.6, 2.8 and 4](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8).
- **Nonce misuse in ChaCha20-Poly1305** — In the AEAD construction, repeating a nonce under the same encryption key re-derives the same Poly1305 sub-key, collapsing back to the key-reuse failure above.

## Real-World Usage

- **TLS 1.3** — The `TLS_CHACHA20_POLY1305_SHA256` cipher suite uses Poly1305 inside the AEAD for encrypted records. Initial handshake records such as ClientHello and ServerHello are sent in plaintext. [RFC 8446 §§2, 5.1–5.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1).
- **WireGuard** — Transport data payloads use ChaCha20-Poly1305. Handshake messages also have separate packet MAC fields. See the [WireGuard protocol](https://www.wireguard.com/protocol/).
- **OpenSSH** — The `chacha20-poly1305@openssh.com` cipher uses Poly1305 to authenticate both the packet length and payload, replacing the older HMAC-based transport MACs.
- **NaCl / libsodium `crypto_secretbox`** — The widely deployed `secretbox` construction pairs XSalsa20 encryption with Poly1305 authentication; Keybase, for one, documents its chat message encryption as NaCl's `crypto_secretbox` (XSalsa20, Poly1305).
- **IETF RFC 8439** — The canonical specification for ChaCha20-Poly1305, referenced by QUIC (RFC 9001), Noise Protocol Framework, and other modern protocols.

**Standards reviewed 15 November 2026:** Keybase's own documentation states that "message encryption is done with NaCl's `crypto_secretbox` (XSalsa20, Poly1305)" ([Keybase chat crypto](https://book.keybase.io/docs/chat/crypto)); its [KBFS design](https://book.keybase.io/docs/crypto/kbfs) and [saltpack format](https://saltpack.org/encryption-format-v2) also build on NaCl `secretbox`. Signal, previously named here alongside Keybase, has been removed: none of the six [Signal specifications](https://signal.org/docs/) mentions `secretbox` or XSalsa20, and the [Double Ratchet specification](https://signal.org/docs/specifications/doubleratchet/) recommends encrypting messages with "AES-256 in CBC mode with PKCS#7 padding" authenticated by HMAC.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-poly1305-mac
cd crypto-lab-poly1305-mac
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # unit tests and the Python kit tests
npm run build                     # reading-list check, type check and production build
npm run test:e2e                  # browser, accessibility and Challenge tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **30 unit tests**, 11 of them for the Challenge.
- **13 tests for the Python kit**, which has its own separate Python version of Poly1305 and the game.
- **43 browser tests**, 15 of them for the Challenge. They run real Python in the page, and the
  accessibility gate scans the panel after a finished run and after an error.
- **60 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes
  the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/reused-key-forgery.json` holds the values that the page and the kit must both judge
in the same way. The tags were made with the OpenSSL command line and checked against Python's
`cryptography` package and the published examples of RFC 8439, not with this lab's code.

## Tests

The test suite verifies correctness against the canonical **RFC 8439 §2.5.2** Poly1305 test vector (key, message, clamped `r`, and tag), checks that tampering with either the message or the tag fails verification, and proves the **key-reuse forgery** honestly — recovering the real `r`/`s` from two single-block tags and confirming the forged tag verifies under genuine `@noble/ciphers` Poly1305 for the RFC key and 50 random keys. It also pins the two ways the recovery could lie: every surviving candidate must be a genuine clamped `r` (a candidate of the form `r + k·2¹²⁸` shares the real `r`'s low 16 bytes and would otherwise pass a mask-only test), and message pairs that underdetermine the key must be reported as ambiguous rather than answered with a guess. It also runs an automated [axe-core](https://github.com/dequelabs/axe-core) accessibility audit over the rendered UI. Color contrast for both themes meets WCAG 2.1 AA (≥ 4.5:1 for text).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Poly1305-AES construction.** Daniel J. Bernstein. The Poly1305-AES Message-Authentication Code. Fast Software Encryption (FSE 2005), pp. 32–49, 2005. [doi:10.1007/11502760_3](https://doi.org/10.1007/11502760_3). Introduces the polynomial authenticator with an AES-based nonce-to-pad step. RFC 8439 below specifies the one-time-key profile used in this lab.
- **Poly1305 IETF profile.** Y. Nir, A. Langley. ChaCha20 and Poly1305 for IETF Protocols. RFC 8439, 2018. [doi:10.17487/RFC8439](https://doi.org/10.17487/RFC8439). The Poly1305 definition and interoperability vectors in the IETF profile, alongside ChaCha20-Poly1305.
- **Universal-hashing foundation.** J.Lawrence Carter, Mark N. Wegman. Universal classes of hash functions. Journal of Computer and System Sciences 18(2), pp. 143–154, 1979. [doi:10.1016/0022-0000(79)90044-8](https://doi.org/10.1016/0022-0000(79)90044-8). Carter and Wegman’s foundational universal-hashing paper supplies background for the hash-family abstraction behind polynomial MACs. Use Bernstein’s Poly1305-AES paper and RFC 8439 for the distinct concrete Poly1305 constructions and their exact requirements.
- **Wegman–Carter authentication.** Mark N. Wegman, J. Lawrence Carter. New hash functions and their use in authentication and set equality. Journal of Computer and System Sciences 22(3), pp. 265–279, 1981. [doi:10.1016/0022-0000(81)90033-7](https://doi.org/10.1016/0022-0000(81)90033-7). Uses universal hash functions to authenticate messages, with each tag hidden by a one-time pad. A Poly1305 tag has the same shape: the polynomial in r is the hash and s is the pad.
- **Key recovery on universal-hash MACs.** Helena Handschuh, Bart Preneel. Key-Recovery Attacks on Universal Hash Function Based MAC Algorithms. Advances in Cryptology – CRYPTO 2008, LNCS 5157, pp. 144–161, 2008. [doi:10.1007/978-3-540-85174-5_9](https://doi.org/10.1007/978-3-540-85174-5_9). Key-recovery attacks on MAC algorithms built from universal hash functions, the family Poly1305 belongs to. The key-reuse exhibit and the Challenge recover the key (r, s) of one such MAC from two tags made under one key.
- **Remote timing measurement.** Scott A. Crosby, Dan S. Wallach, Rudolf H. Riedi. Opportunities and Limits of Remote Timing Attacks. ACM Transactions on Information and System Security 12(3), pp. 1–29, 2009. [doi:10.1145/1455526.1455530](https://doi.org/10.1145/1455526.1455530). Designs filters for network jitter that let an attacker measure a server's response times to 15–100 µs across the Internet and to about 100 ns on a local network, and warns that network servers must avoid timing leaks at that accuracy. It measures how observable a server's work is, the condition under which the Constant-Time Verification notes say an early-exit tag comparison can expose how much of a tag matched.
- **Survey of polynomial hashes.** Jean Paul Degabriele, Jan Gilcher, Jérôme Govinden, Kenneth G. Paterson. SoK: Efficient Design and Implementation of Polynomial Hash Functions over Prime Fields. IEEE Symposium on Security and Privacy (S&P 2024), pp. 3128–3146, 2024. [doi:10.1109/sp54263.2024.00132](https://doi.org/10.1109/sp54263.2024.00132). Systematizes what research papers, libraries and developers' blogs know about designing and implementing polynomial hashes over prime fields, asks whether Poly1305's design still fits today's processors, proposes five new candidate designs, and serves as a reference for implementing Poly1305 efficiently: the arithmetic that the Polynomial Stepper shows one block at a time.
- **HMAC authentication construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, RFC Editor, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The HMAC construction is the primary comparison reading for a keyed-hash MAC, distinct from Poly1305’s one-time-key design. The comparison does not make their key-management rules interchangeable.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Babel Hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
