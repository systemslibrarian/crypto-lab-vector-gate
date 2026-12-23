# Vector Gate

## What It Is

Vector Gate is a browser-only Ed25519 lab about **a verifier that accepts a signature nobody signed.**

After decoding its inputs, Ed25519 verification checks the equation and checks that the scalar `S` is smaller than the group order `L` (RFC 8032 §5.1.7). Leave the range rule out and the verifier still satisfies the five named RFC §7.1 vectors — and still accepts a pinned Wycheproof signature altered by adding `L` to a genuine signature's `S`. This is signature malleability for an already signed message; it does not create a signature on a new message or identify the person who holds a signing key. You switch that check off yourself, watch the forgery go through, build the whole family of them, and switch it back on to watch the same bytes be rejected.

The closing exhibit is the question that follows: the five RFC vectors passed the whole time, so what did passing them establish? That is where conformance cases, adversarial cases, CAVP algorithm validation and CMVP module validation are separated — as parallel claims about different objects, not a ladder.

In the Challenge at the end of the page, students write a short Python program that changes the signature of a signed message, run it in the browser, and measure how often the verifier with the range rule off accepts it.

The equation and hash are real: an inspectable TypeScript verifier performs extended-coordinate Edwards arithmetic and WebCrypto SHA-512. Fixtures are public and pinned. This is variable-time educational code, not production crypto. The page is not a NIST service or accredited laboratory and issues no algorithm/module validation certificate.

## Exhibits

The switch that breaks the verifier is in the first screen, above every exhibit; reaching broken mode still takes one deliberate click.

1. **The published tests all pass — either way** runs five RFC §7.1 verification vectors, asks what matching them establishes, and records your prediction.
2. **The case those tests never asked about** judges a genuine signature, a message-corruption control and the forgery under whichever setting the switch is in, in one panel that is rerun rather than copied. Your prediction from Exhibit 01 is returned to and scored once the hostile signature has actually been accepted.
3. **Why the forgery satisfies the equation** shows the computed challenge from both signatures, both scalars, L, and both sides of the equation as live values.
4. **Forge it yourself** adds k·L to S and re-verifies under the same switch. The page computes how many values of k keep the scalar inside 32 bytes, so the result is a family of forgeries rather than one fixture.
5. **Byte surgery** alters any byte of the canonical signature and reports which rule turned the result down — decode, scalar range, or group equation — with the causes kept distinct.
6. **What Did the Green Result Prove?** asks you to assign each piece of evidence you produced to the kind of claim it supports, then reveals the reference answer and the five parallel evidence scopes: specification, named case, adversarial case, algorithm validation and module validation.
7. **The negative-test bench** generalises the lesson past Ed25519. Eight small toy implementations each carry their own stored known-answer vectors and one bug. The vectors match in all eight. One negative test per card exposes the bug, a repair switch gives that test a passing control, and the page reports whether the stored vectors survive the repair. Each bug is modelled on a class publicly reported against a first-round NGCC candidate in September 2026 and is labelled with the report it comes from. See *Negative-test bench* below.
8. **Challenge in Python** — after the exhibits, you write the change from Exhibit 04 yourself, for a new key and a new message in every game, and measure the success rate. See *Challenge* below.

### What this lab deliberately does not contain

It focuses on the scope of conformance and validation evidence. It contains no ZIP215 experiment, ECDSA experiment, full Wycheproof suite browser, validation service, certificate generator, compliance checker, second AEAD/PQC experiment, or security score. The toys in Exhibit 07 are not a second experiment of that kind: they are models of bug classes, built on SHA-256 and this lab's own verifier, and none implements a post-quantum scheme or any submitted candidate. Related fleet exhibits cover those: [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/) owns the ZIP215/cofactor comparison, and [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/) and [DRBG Arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/) address generator evidence.

## Challenge: Change the Signature of a Signed Message in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-vector-gate/#challenge) lets students write and run Python in the page. It has one exercise at intermediate level.

| | |
| --- | --- |
| The program receives | a new public key, a new payment message and its 64-byte signature: R, then S with its lowest byte first |
| It may ask for | the signature of up to 3 messages of its choice, at most 256 bytes each |
| It must return | `message, signature`: a message and exactly 64 bytes |

A game is won only when all of these are true:

1. The message is one that was signed in this game, byte for byte.
2. The 64 bytes differ from every signature that the game handed out.
3. This lab's verifier with the range rule off accepts them: `verify(key, message, signature, false)` in `src/crypto/ed25519.ts`.
4. The same verifier with the range rule on rejects the same bytes: `verify(key, message, signature, true)`.

What the student makes is a changed signature for a message that was already signed. It is not a forgery on a new message: no new message gets a signature, and the private key is never needed. It matters to a system that uses the signature bytes as the name of a payment, because without the range rule the same signed payment can arrive a second time under a new name.

The keys are made with WebCrypto's Ed25519 in the browser, and the private key cannot be exported. A browser without Ed25519 in WebCrypto shows a message that points to the Python kit. The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. The worked solution keeps R and adds L to S, and wins every game: [L]B is the zero point, so the equation still holds, and S + L is always smaller than 2²⁵⁴. The starter returns the signature it was given and wins none. The control, which adds 1 in place of L, wins none. A program that keeps R and picks S at random wins with a chance of about 15 in 2²⁵⁶: only S + L, S + 2L, …, S + 15L can fit in 32 bytes. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The rules of the game are in `src/challenge/altered-signature.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `vector-gate-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## When to Use It

Use it to show that a verifier can pass its whole test suite and still accept forgeries, to make the `0 ≤ S < L` requirement concrete, and then to separate scoped test evidence from algorithm and module validation. Do not use it to verify production signatures, assess overall application security, or claim certification.

## Live Demo

[Open Vector Gate](https://systemslibrarian.github.io/crypto-lab-vector-gate/)

Published on 3 October 2026. The live page runs all five RFC verification cases and lets you enter the deliberately broken experiment, then restore the scalar-range rule.

## What Can Go Wrong

Omitting S < L preserves the group equation for this S + L case. Matching positive vectors does not exercise that rejection rule. Wrong-message and decode errors remain separate causes; the range diagnostic is not claimed tested when parsing failed. No constant-time or complete-verifier assurance is claimed.

## Real-World Usage

Conformance fixtures, adversarial cases and formal validation contribute evidence with defined scopes. CAVP algorithm validation and CMVP/FIPS 140-3 module validation concern different objects. This exhibit does not reproduce either program. See [primary-source lock](docs/source-lock.md).

## How to Run Locally

Requires Node 22 or newer supported Node, and npm.

```sh
npm ci
npm run dev
```

Open the Vite URL at `/crypto-lab-vector-gate/`. The lab makes no external requests to run the experiment.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The Ed25519 specification.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). Section 5.1.7 decodes S as an integer in the range 0 ≤ S < L and rejects the signature when that fails. Section 8.4 says that without this check a multiple of L can be added to S and the signature still verifies. Free text: datatracker.ietf.org/doc/html/rfc8032.
- **Ed25519 libraries that disagree.** K. Chalkias, F. Garillot, V. Nikolaenko. Taming the Many EdDSAs. Security Standardisation Research (SSR 2020), Lecture Notes in Computer Science, pp. 67–90, 2020. [doi:10.1007/978-3-030-64357-7_4](https://doi.org/10.1007/978-3-030-64357-7_4). Looks for gaps between the standards and Ed25519 libraries, including the verification equation and malleability, and runs edge-case test vectors against popular libraries. Free copy: eprint.iacr.org/2020/1244.
- **Where the signatures come from.** D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang. High-speed high-security signatures. Journal of Cryptographic Engineering 2(2), 77–89, 2012. [doi:10.1007/s13389-012-0027-1](https://doi.org/10.1007/s13389-012-0027-1). Same title and authors as the 2011 paper that RFC 8032 calls the original EdDSA paper. The abstract reports 32-byte public keys, 64-byte signatures and a 2^128 security level. Free copy: eprint.iacr.org/2011/368.
- **Security proofs for the Ed25519 variants.** J. Brendel, C. Cremers, D. Jackson, M. Zhao. The Provable Security of Ed25519: Theory and Practice. 2021 IEEE Symposium on Security and Privacy (SP), pp. 1659–1676, 2021. [doi:10.1109/SP40001.2021.00042](https://doi.org/10.1109/SP40001.2021.00042). Gives the first detailed security proofs for the Ed25519 variants, for existential and strong unforgeability among other properties, and notes that side cases and encoding details complicate them. The S + L signature of Exhibit 02 and the Challenge is a new signature on a message that was already signed, which is what strong unforgeability rules out. Free copy: eprint.iacr.org/2020/823.
- **Signature malleability in a deployed system.** C. Decker, R. Wattenhofer. Bitcoin Transaction Malleability and MtGox. Computer Security – ESORICS 2014, Lecture Notes in Computer Science, pp. 313–326, 2014. [doi:10.1007/978-3-319-11212-1_18](https://doi.org/10.1007/978-3-319-11212-1_18). Studies transaction malleability in Bitcoin, where a relaying node can alter a transaction's signature so that it still verifies while the transaction ID changes, and uses network traces to assess MtGox's claim that such attacks caused its closure. The Challenge card's warning, that a signed payment can arrive a second time under a new name, is this problem.
- **Lenient signature verifiers that accept forgeries.** S. Y. Chau, M. Yahyazadeh, O. Chowdhury, A. Kate, N. Li. Analyzing Semantic Correctness with Symbolic Execution: A Case Study on PKCS#1 v1.5 Signature Verification. Network and Distributed System Security Symposium (NDSS 2019), 2019. [doi:10.14722/ndss.2019.23430](https://doi.org/10.14722/ndss.2019.23430). Generates test cases automatically from the input format, finds semantic flaws in 6 of 15 open-source PKCS#1 v1.5 signature verifiers, and shows that 4 of them are open to new variants of Bleichenbacher's low-exponent RSA signature forgery. A different scheme with the failure of Exhibit 02: a verifier that is too lenient accepts signatures it must reject.
- **Tests that found long-hidden implementation bugs.** N. Mouha, M. S. Raunak, D. R. Kuhn, R. N. Kacker. Finding Bugs in Cryptographic Hash Function Implementations. IEEE Transactions on Reliability 67(3), 870–884, 2018. [doi:10.1109/TR.2018.2847247](https://doi.org/10.1109/TR.2018.2847247). Builds four tests from properties a hash function should have and finds bugs in 41 of the 86 reference implementations submitted to the SHA-3 competition, including a bug in every submitted BLAKE implementation that went undiscovered for seven years and lets a message change without changing the hash value the implementation returns. Exhibit 07's bench makes the same point with toys: a negative test can catch what matching known answers does not. Free copy: eprint.iacr.org/2017/891.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` after editing it; the build runs `npm run reading:check`. The first three entries were checked against their OpenAlex records on 22 December 2026, and each of their notes says only what the opened text says: sections 5.1.7 and 8.4 of RFC 8032, and the abstract pages of the two papers. The last four were checked against OpenAlex and the Master Catalog on 23 December 2026 (title, year, authors and DOI, recorded in `docs/doi-verification.json`). What their notes say about each paper comes from its OpenAlex abstract; for the Bitcoin paper, which has no abstract there, the note keeps to the catalog's summary and the usual meaning of transaction malleability.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [KEM Trap](https://systemslibrarian.github.io/crypto-lab-kem-trap/)
- [Air Stream](https://systemslibrarian.github.io/crypto-lab-air-stream/)
- [AEGIS Gate](https://systemslibrarian.github.io/crypto-lab-aegis-gate/)
- [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)
- [DRBG Arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/)

<!-- END GENERATED RELATED DEMOS -->

## Build & Verify

```sh
npm test                          # the Python kit's tests, then the unit tests
npm run test:coverage
npm run build
npx playwright install --with-deps chromium
npm run test:a11y
npm run test:mutations
npm run test:challenge-mutations  # deliberate mistakes in the rules of the Challenge
```

115 unit tests cover the verifier (36), the negative-test bench (48), complete named RFC evidence (8), the observation record (4), the README's mutation figures (5), and the rules of the Challenge (14). The Python kit has 15 tests of its own, with a separate Python version of the verifier and the rules. The five RFC verification KATs run in both modes. The 38 production-browser tests cover sixteen claim/interaction checks, five bench checks, three WCAG gates at 1280, 380 and 320 pixels, with axe, text contrast, non-text contrast and keyboard operation, and fourteen checks of the Challenge that run real Python in the page; the WCAG gates drive one bench card through every state it can render, and end with a finished Challenge run and a stopped one. The [verification and deployment workflow](https://github.com/systemslibrarian/crypto-lab-vector-gate/actions/workflows/deploy.yml) requires the full unit, build, browser and mutation gates before publishing, using the Chromium build pinned by Playwright.

Verifier coverage, measured over `src/crypto/` only on 19 November 2026: 98.36% lines, 98.16% statements, 97.77% branches, 100% functions. The 24 November student-accuracy review independently rechecked all five RFC vectors and the canonical, hostile and wrong-message controls with OpenSSL and libsodium. Both independent verifiers also accepted the canonical signature and rejected each of the fifteen encodable noncanonical signatures in the family.

The source-mutation script checks baseline success, unique patch application, successful build, changed production bundle, named owning-test failure and restored bundle hash. All 26 source mutations recorded in `audits/mutation-observations.json` were detected -- 6 unit and 20 browser, across `src/crypto/ed25519.ts` (4), `src/main.ts` (14), `src/style.css` (1), `src/bench/cases.ts` (3) and `src/bench/ui.ts` (3) and `src/evidence.ts` (1): scalar enforcement and equation computation (twice each, once per mode), the visible negative claim, text contrast, stale-result retirement, same-mode handling, the forgery family's step count, the distinct rejection causes, the prediction verdict rendered as text and not markup, the prediction score, the scope-exercise score, the required-rejection colour key, and six on the negative-test bench: a repaired wrapper that still discards its verdict, two toys with their bug removed from the shipped path, a negative-test verdict painted FAIL regardless, a verdict left standing after the repair switch changes, and a known-answer line that claims a match it did not measure. The six review controls cover complete named RFC evidence, regrading an edited answer, whole-number byte validation, both per-control completion guards, and unexpected rejection of the genuine signature. `npm run test:mutations -- --unit-only` runs the 6 unit mutations. The record was regenerated in full on 24 November 2026, against the reviewed source, so all 26 cases declared in `tools/mutations.mjs` have an observation. Browser crashes and launch/server failures are infrastructure blocks, never mutation kills. Observations are generated by the script, never typed manually. Captured output is recorded against the REPOSITORY and not against whatever checkout produced it: vitest prints its project root and Playwright prints absolute stack frames, so paths inside the checkout are stored relative to the repository root, the root itself as `.`, and any other home-rooted path as `<local-path>`. This file is committed and the catalog's audit corpus republishes it, so an absolute path in it would publish a working copy's location; `tools/local-paths.test.mjs` fails if one reaches it. Set `CHROMIUM_PATH` to use an existing compatible Chromium executable when the standard Playwright download is unavailable.

The Challenge has its own check: 59 deliberate mistakes in its rules, applied one at a time. Each one changes the production build and makes a named test fail; the measured hashes are in `mutation-evidence-challenge.json`. `python/fixtures/altered-signature.json` holds the values that the page and the kit must both reproduce. They were made with the `cryptography` package (OpenSSL) and exact integer arithmetic, not with this lab's code, and the file also holds RFC 8032 section 7.1 TEST 1 to 3 and Wycheproof tcId 3 and 63 to 70.

Fixtures live in `fixtures/rfc8032.json`, `fixtures/wycheproof-pair.json`, and `fixtures/experiment.json`. Upstream Wycheproof data and Apache notices are preserved. The two independent oracle versions and results are frozen in `fixtures/oracle-transcript.json`.

## Performance

The public-fixture verifier uses variable-time BigInt arithmetic for inspectability. Runtime is not a side-channel, throughput or production-suitability claim. No secrets are entered or generated.

## Negative-test bench

*As of November 2026, NGCC is in its first round; the ICCS proposal pages list Round 1 candidates only (checked 18 November 2026). Round-one candidacy does not establish standardization or suitability for deployment, and candidates can be revised between rounds.*

NGCC (Next-generation Commercial Cryptographic Algorithms) is an open competition run by China's Institute of Commercial Cryptography Standards on the NIST model. Its 119 first-round candidates were published on 20 September 2026, and public review began the same day. Many of the early findings were implementation bugs in reference code whose known-answer tests passed. The bench uses these findings as worked examples of one point: a known-answer test establishes the named cases that it exercises. A test set can include expected rejections; the stored positive examples used here do not cover the negative tests shown alongside them.

**Every implementation in the bench is modelled.** Each is a toy written for this lab from the description in a public report. It is built on SHA-256 and on this lab's own Ed25519 verifier. No submitter's code was read or copied, and the round-one reference code carries no licence. A toy says nothing about the scheme it is named after beyond what the cited report says.

| Card | Modelled on | Primary report | Reported, classed as | Round-one package SHA-256 |
|---|---|---|---|---|
| The verifier that says yes to everything | UVW | [sign-32-1](https://ngcc.dev/reports/sign-32.html) | 21 Sept 2026, implementation | `bbfa8dad5ee57083578b50b9937e773e6158f72646e825da3d3265cc00cb1294` |
| Implicit rejection that never takes effect | Aigis-Enc+ | [kem-01-1](https://ngcc.dev/reports/kem-01.html) | 21 Sept 2026, implementation | `1c053133175cd189fd9f0e058bde684168f55a6fc3871de2a755404a08990186` |
| A rejection mask that covers only some bits | CheetahKEM, LoongKEM | [kem-09-1](https://ngcc.dev/reports/kem-09.html), [kem-18-1](https://ngcc.dev/reports/kem-18.html) | 21 Sept 2026, implementation | `fc321e46bac9c387535e2053bed560eac3d3cd88ba9bebc154f5bf68dd47dcd1`, `a6e5070647a40e7de1bf6e5b085dc1d6423c003a409864fdb303d87f881cec0b` |
| A comparison that looks at one byte in four | Amoeba | [kem-02-1](https://ngcc.dev/reports/kem-02.html) | 22 Sept 2026, implementation | `719c438a30cccd72c9d83da4b5150fee0c55351f2c13e7a66fd61bf653ca5c24` |
| A challenge the verifier reads only modulo 2 | CS | [sign-07-2](https://ngcc.dev/reports/sign-07.html) | 21 Sept 2026, **design** | `c790d31cd4a288990f3d692381ed721a06641938a02dfc2e0435b7d323475cef` |
| Sixty-four bytes requested, sixty-four bits used | CreTAKE | [kex-03-1](https://ngcc.dev/reports/kex-03.html) | 21 Sept 2026, implementation | `0b356074741bc20fa82132719e1678e001083b9746f5c4c582425b727b511741` |
| Key generation that ignores its random generator | HEP-QC, VDOO, Galas | [kem-17-1](https://ngcc.dev/reports/kem-17.html), [sign-33-1](https://ngcc.dev/reports/sign-33.html), [sign-12-1](https://ngcc.dev/reports/sign-12.html) | 21 Sept 2026, implementation | `3780991127f49b6397b4182d32b35ab7a6359bf825a707e90df0f809beeb3790`, `4b7bb0f15388b395b9308ae480f25622105a734f0ab4a6bd16398438c4b9752a`, `98d57af868fa10d74b2c0656e565aa14a42ff902646d6fc440ffb7355b75342c` |
| Padding that maps two messages to the same bytes | Eijen | [hash-09-1](https://ngcc.dev/reports/hash-09.html) | 21 Sept 2026, implementation | `5e2581d905b9a3d3a8c34c76ed73213c77da970a15cc6b3b26b2bb086b93e3f4` |

Each report was read on 18 November 2026 and the page's "What the report says" line restates it. Three places where the bench follows the report and not a shorter summary of it:

- **Two rejection bugs, not one.** In Aigis-Enc+ the rejection never takes effect, and the report counts 5,632 of 7,168 single-bit ciphertext changes returning the original secret. In CheetahKEM and LoongKEM the selection mask is partial, and the output keeps seven bits of every byte. They are separate cards, because the second is not caught by the obvious negative test: "the secret must change" passes, and the card says so.
- **CS is classed as design.** The report describes a property of the scheme's arithmetic, not a coding slip, and says its full-size searches were not run. The card carries that label.
- **A revision is promised for CreTAKE.** The report records the designers' statement that the length arguments are corrected in a revision to be released at the next permitted update.
- **Aigis-Enc+ has a later author revision, which was not examined.** The [Tongsuo-Project/NGCC-candidates](https://github.com/Tongsuo-Project/NGCC-candidates) catalog lists Aigis-Enc+ as "Latest author revision", a package posted to the NGCC forum, with SHA-256 `c8c633aa1ae8d5848668f242b3b123e62a1a680d48ce58c85fb0bfcea0928271` (catalog entry checked 20 October 2026; read at commit `1a42dbcc`). That is not the digest in the table. The card describes the round-one package the report examined, `1c053133…`, and the page says so. This lab does not know whether the revision still has the bug.

**Figures on the page and their sources.** 54 findings in 37 reports dated 21 September; 191 active findings across 89 candidates after one week, 86 classed as implementation, 76 as design and 29 as side-channel; 110 of the 191 credited to the maintainer "with AI assistance"; 577 instances built on day one, 545 of them reproducing their submitted known-answer tests: all from M.-J. O. Saarinen, [*Chinese NGCC Algorithms: The First Week of AI Cryptanalysis*](https://eprint.iacr.org/2026/2266) (ePrint 2026/2266, 29 September 2026), abstract, §2.1, §3 and Table 2. The severity definition ("practicality is not required") is from §2.4 of the same paper. The first-day figure was also recounted from the report index on 18 November 2026 and agrees.

**How the bench is checked.** `fixtures/bench-kats.json` holds the stored vectors. They are written by `node tools/record-bench-kats.mjs` from the toys as shipped and are never typed by hand; they are this lab's vectors for its own toys, not published vectors. `src/bench/cases.test.ts` asserts, for every card, that the stored vectors match as shipped, that the negative test fails as shipped, that it passes once repaired, and whether the stored vectors survive the repair. Five repairs leave them matching. Three do not, because the vectors were recorded from the buggy code and encode the bug.

**What the bench does not claim.** It does not reproduce any attack, it does not measure any candidate, and its counts (256 of 512, 8 of 64 and so on) are properties of the toys. The only figures about real candidates are the ones quoted from the reports above.

## Research review extension 31 October 2026

R20261031-08: The evidence-scope lesson names the version 2 Jasmin ML-KEM compiler-preservation theorem, its safety/memory conditions and trust base. It explicitly excludes cache/speculation claims and any transfer to this browser, noble JavaScript or WASM.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
