# SPAKE Gate

**SPAKE2 (RFC 9382) & SPAKE2+ (RFC 9383) over P-256 — a balanced and an augmented PAKE on the same password, side by side, so you can see exactly what each server keeps and what an attacker gets when the database leaks.**

A browser teaching demo in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite. The honest exchanges run in the browser without a backend and keep their values in page memory. The page saves a dark-theme value in browser storage. A successful copy places the selected value on your clipboard.

## What It Is

A **PAKE** (Password-Authenticated Key Exchange) establishes an authenticated shared key without sending the password. A passive recording of an honest exchange does not provide an offline password test. The separate registration-record exposure lesson explains what changes after a compromise.

- **SPAKE2** is a *balanced* PAKE: both parties hold the same secret scalar `w` (derived from the password). The server stores `w`.
- **SPAKE2+** is an *augmented* PAKE. Password derivation splits the KDF output into two parts and reduces them modulo the group order to get `w0` and `w1`. The client can derive both from the password before login. The verifier stores the registration record `(w0, L)`, where `L = w1·P`. The client uses the scalar `w1` during authentication.

With the same password, the two participants in each exchange agree on their own session key. In the lab's SHA-256 profiles, SPAKE2 produces a 16-byte Ke and SPAKE2+ produces a 32-byte K_shared. Their server records also differ:

- Steal a **SPAKE2** database → you have `w`, and `w` is everything the client uses on this service. The scalar allows impersonation as either party while the same credential remains valid. (The plaintext password isn't directly exposed — `w` is a PBKDF2 image — so reuse on *other* sites still needs an offline crack; but impersonation *here* needs none.)
- Steal a **SPAKE2+** database → you have `(w0, L)`. The record exposes the verifier role and enables offline password guessing aimed at recovering the client credential. A finite dictionary can miss the password.

In the **Challenge**, students write this attack themselves in Python. Their program receives one stolen record of each kind and must log in as both users: with the stolen `w` at the SPAKE2 server, and with a password found by an offline search at the SPAKE2+ server.

[RFC 9383 §§3.2–3.4](https://www.rfc-editor.org/rfc/rfc9383.html#section-3.2) specifies the registration record and the inputs for each role. This lesson’s dictionary result concerns the client role.

The SPAKE2 and SPAKE2+ logic is **hand-rolled** over real P-256. The elliptic-curve group and hash primitives come from [`@noble/curves`](https://github.com/paulmillr/noble-curves) and `@noble/hashes`. The manifest declares the `^2.4.0` range for both packages. The [lockfile](package-lock.json) selects their exact versions for `npm ci`. Both packages cite audits of earlier versions. Curves records an audit "at version 2.3.0, in Aug 2026, by [Trail of Bits]" and hashes records one "at version 1.0.0, in Jan 2022, independently, by [Cure53]". The RFC 9382 and RFC 9383 vectors below check specific computations in this build. The M/N masking is written out in full so you can read it. **This is a teaching demo, not production crypto.**

## Exhibits

1. **The M / N mask, stepped** — the headline mechanism. Watch a real Diffie–Hellman share `X = x·P` get blinded to `pA = X + w·M`, inspect this one masked message, then watch the peer subtract `w·M` back off and both sides land on the same shared point `K` (compared byte-for-byte). The key derivation is shown separately.
2. **Why M and N are nothing-up-my-sleeve** — the published P-256 points and the RFC SHA-256 candidate-decoding procedure. The browser checks point validity. Both protocols use the points in their shares, and only SPAKE2+ includes M and N as fields in TT. RFC 9383 §3.3 explicitly allows the adversary to know the discrete logarithm of N under its proof assumptions.
3. **Steal the database** — register one password on a balanced server and an augmented one, steal both, and see what the thief can do. The **cryptographic result** and the **security verdict** are shown as two independent indicators: a forged-but-accepted login reads as **ALARM**, not green. Includes a **real offline dictionary attack** you run against the stolen SPAKE2+ record — it reports whether the password appears in the configured candidate list. A miss establishes only that no candidate in that list matched.
4. **SPAKE2 vs SPAKE2+ vs OPAQUE** — a three-way table of what each server stores, what breaks on compromise, and how registration differs.
5. **Where SPAKE2+ appears in Matter commissioning** — PASE uses a setup passcode extracted from the QR payload or manual pairing code. Those formats carry additional commissioning fields.
6. **Challenge** — write a Python program that logs in with both stolen records, and measure how often it works. The [Challenge section](#challenge-log-in-with-two-stolen-records) below has the rules.

The honest-login panel compares the peers’ group elements and lists the computed
wire shares and confirmation MACs. [RFC 9382 §3.1](https://www.rfc-editor.org/rfc/rfc9382.html#section-3.1) shows A sending cA and B replying with cB. [RFC 9383 §3.3](https://www.rfc-editor.org/rfc/rfc9383.html#section-3.3) has the verifier send confirmV before the prover sends confirmP. A protocol peer must verify the received MAC
before treating the exchange as complete. The panel computes group elements for both peers locally and derives the displayed schedule from one participant-local transcript per protocol. It does not check a received MAC. The expert view shows TT, which contains shared and password-derived values and is kept by the participants.

## When to Use It

- **Use SPAKE2+** for an augmented exchange in which the verifier record does not directly contain the client credential. Protect that record because disclosure can still permit offline password guessing. Matter PASE specifies its own SPAKE2+ profile.
- **Use SPAKE2** only when both endpoints legitimately share the secret and neither is a persistent, breachable store of many users' passwords (e.g. a symmetric pairing between two devices you control).
- **Do NOT use SPAKE2** as a server-side password-authentication scheme for many users. A single database leak is total account takeover with no cracking step. This is the failure the demo exists to show.
- **Do NOT treat any PAKE as a substitute for a strong password.** A compromise can permit offline guessing. Use a password or passcode policy appropriate to the deployment.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-spake-gate/**

The honest exchange runs in your browser. The entered password and derived values stay in the page’s memory. The site saves its theme preference in browser storage. Using a Copy button writes the selected value to your system clipboard.

## Challenge: Log In With Two Stolen Records

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-spake-gate/#challenge) lets
students write and run Python in the page. The level is advanced.

The program receives:

- the record of a SPAKE2 user: the client name, the server name and `w`;
- the record of a different SPAKE2+ user: the client name, the server name, the salt, the iteration
  count, `w0` and `L`;
- a list of 64 common passwords;
- `oracle.pbkdf2(inputs)`, which stretches a list of guesses with the salt and the 2,000 iterations
  of the SPAKE2+ record. Every input counts as one guess, and one game allows 128 guesses.

It returns two values: the 32-byte secret value of the SPAKE2 client, and the password of the SPAKE2+
user. A game is won only when both are true:

1. The SPAKE2 server accepts a login with the returned 32 bytes.
2. The SPAKE2+ server accepts a login with the returned password.

| Exercise | Password of the SPAKE2+ user | Worked program | What the student measures |
| --- | --- | --- | --- |
| Log in with both stolen records | one of the 64 listed passwords | wins every game | SPAKE2 needs no guess. SPAKE2+ needs a search: 64 guesses in one call, or 32.5 on average for a program that stops at the right word |
| Try it when no password is on the list | 20 random characters | wins no game | the stolen `w` still logs in, and the SPAKE2+ login fails |

The password of the SPAKE2 user is always 20 random characters, so it cannot be found with the list.
Every game registers two new users with new names, salts and passwords. The starters win no game. A
program that returns the stolen `w` and always the same listed password wins 1 game out of 64 on
average. An exception, a wrong return type or a timeout stops the run as an error and is never
counted as a win. The result is about this lab's two servers and its short list. It does not say how
safe a real password is.

Registration and both logins use the lab's own code in `src/spake/` and `src/attack/offline.ts`. The
rules of the game are in `src/challenge/stolen-records.ts`. Python runs in the browser with Pyodide,
which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `spake-gate-python-kit.zip`, which plays the same games on your own
computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python files.
The native kit runs them with your local account’s permissions, including access to files and the
network available to that account. Its source is in [`python/`](python/), with its own
[README](python/README.md).

## What Can Go Wrong

- **Parameter provenance.** Compare the public generation procedure in [RFC 9382 Appendix A](https://www.rfc-editor.org/rfc/rfc9382.html#appendix-A) and [RFC 9383 Appendix B](https://www.rfc-editor.org/rfc/rfc9383.html#appendix-B). Point membership checks establish that the values lie on the curve. The proof assumptions depend on the protocol profile.
- **Weak passwords.** A finite dictionary can find a password only if it contains a matching candidate. The cost per check depends on the profile’s password KDF and parameters. The classroom example supplies its own settings.
- **Password setup.** The honest walkthrough uses a fixed teaching password and salt with 2,000 PBKDF2-HMAC-SHA-256 iterations. Both walkthroughs length-prefix the UTF-8 password, client identity, and server identity in that order. The balanced example reduces 48 PBKDF2 output bytes to one scalar. The augmented example splits 80 output bytes into two 40-byte values, then reduces each to a scalar. Rerunning changes the ephemeral scalars. An application profile sets its own KDF and parameters. For example, [Matter Core 1.3 §3.9](https://csa-iot.org/wp-content/uploads/2024/05/matter-1-3-core-specification.pdf#page=80) specifies 1,000–100,000 PBKDF2 iterations.
- **Balanced storage of many users' `w`.** Using SPAKE2 as a server login scheme means the database *is* the set of every user's credential.

## Real-World Usage

- **Matter** uses SPAKE2+ in PASE with the setup passcode carried in the onboarding payload. The device sends the salt and iteration count if the commissioner reports it lacks them. Matter 1.3 derives PASE traffic keys from a 16-byte intermediate `Ke`. The classroom RFC 9383 exchange shows a 32-byte `K_shared`. PASE sets up the commissioning channel before device attestation. Operational CASE uses certificates. Thread can carry Matter traffic and has its own network-commissioning procedure. See [Matter Core 1.3](https://csa-iot.org/wp-content/uploads/2024/05/matter-1-3-core-specification.pdf), §§3.10.4, 4.14 and 5.5.2.
- **SPAKE2** is used in some symmetric device-pairing and Kerberos-adjacent contexts where both sides share the secret.
- **OPAQUE** (RFC 9807) uses a blinded OPRF evaluation followed by client-side stretching of the OPRF output. During credential recovery the client verifies the envelope before relying on the recovered credentials. See [RFC 9807 §§5.2.3 and 6.3.3](https://www.rfc-editor.org/rfc/rfc9807.html#section-5.2.3) and the sibling demo.

## How to Run Locally

```bash
npm install
npm run dev        # start the Vite dev server
npm test           # run the Python kit tests, then the Vitest known-answer + attack tests
npm run build      # production build to dist/
npm run test:a11y  # all browser tests, with the WCAG 2.1 AA gate (axe-core via Playwright)
npm run test:challenge-mutations  # prove that the Challenge tests notice a broken rule
```

Requires Node 20.19+; CI uses Node 24. The kit tests need Python 3.10+. The a11y gate needs a Chromium browser: `npx playwright install chromium`.

## Build & Verify

- **46 tests** (Vitest) — 10 known-answer + 8 attack + 9 primitive controls + 3 audit checks + 1 count check + 15 Challenge tests:
  - **10 known-answer tests** reproducing the RFC vectors bit-for-bit. The examples supply the password-derived scalars as inputs. They exercise the recorded protocol values after password setup:
    - `src/spake/spake2.test.ts` — all **4** RFC 9382 Appendix B SPAKE2 vectors (shares, `K`, transcript, `Ke/Ka`, `KcA/KcB`, both confirmation MACs), plus the M/N constant check.
    - `src/spake/spake2plus.test.ts` — the RFC 9383 Appendix C SPAKE2+ vector (record `L`, shares, `Z`, `V`, transcript, `K_main`, confirmation keys, `K_shared`, both MACs).
  - **8 attack tests** (`src/attack/offline.test.ts`): the offline dictionary attack cracks a weak password and fails on a strong one; the recovered `w1` genuinely reconstructs `L`; a forged SPAKE2+ login built from the cracked halves is accepted by an honest verifier holding only `(w0, L)` — and is **rejected** when `w1` is wrong even though `w0` is right; and a stolen SPAKE2 `w` is accepted by the real verifier while a wrong `w` is rejected.
  - **9 primitive compatibility controls** (`src/spake/primitive-compatibility.test.ts`): P-256 encoding against native ECDH, malformed/off-curve/infinity rejection, scalar boundaries, and SHA-256/HMAC/HKDF/PBKDF2 against Node's independent crypto provider. These controls supplement the published protocol vectors; they do not establish constant-time execution or production suitability.
  - **15 Challenge tests** (`src/challenge/stolen-records.test.ts`): the values in `python/fixtures/stolen-records.json`, each win condition on its own, new users in every game, the limits, and every text that a student can read after a game.
- **21 tests for the Python kit** (`python/tests/`), which has its own separate Python version of both protocols. It reproduces RFC 9382 Appendix B (first example), RFC 9383 Appendix C and the same fixture. The registration values in the fixture were computed with OpenSSL.
- **50 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes the production build and makes a named test fail. The measured hashes are in `mutation-evidence-challenge.json`.
- **40 browser tests**, 14 of them for the Challenge. They run real Python in the page.
- **Accessibility gate:** `@axe-core/playwright` scans the production build for zero WCAG 2.1 A/AA violations in the dark theme, at desktop width and at 380px; the GitHub Pages deploy is blocked if it fails.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original SPAKE2 paper.** M. Abdalla, D. Pointcheval. Simple Password-Based Encrypted Key Exchange Protocols. Topics in Cryptology – CT-RSA 2005, pp. 191–208, Springer, 2005. [doi:10.1007/978-3-540-30574-3_14](https://doi.org/10.1007/978-3-540-30574-3_14). Presents two simple password-based encrypted key exchange protocols derived from Bellovin and Merritt’s EKE, proved secure in the random oracle model from the computational Diffie–Hellman problem; the masked Diffie–Hellman exchange that RFC 9382 specifies, and that the M / N mask walkthrough steps through, comes from this paper.
- **SPAKE2 specification.** W. Ladd. SPAKE2, a Password-Authenticated Key Exchange. RFC 9382, 2023. [doi:10.17487/RFC9382](https://doi.org/10.17487/RFC9382). The symmetric password-authenticated key-exchange specification.
- **SPAKE2+ comparison.** T. Taubert, C. A. Wood. SPAKE2+, an Augmented Password-Authenticated Key Exchange (PAKE) Protocol. RFC 9383, 2023. [doi:10.17487/RFC9383](https://doi.org/10.17487/RFC9383). The separate augmented construction for comparison with SPAKE2.
- **Origin of the augmented PAKE.** S. M. Bellovin, M. Merritt. Augmented Encrypted Key Exchange: A Password-Based Protocol Secure Against Dictionary Attacks and Password File Compromise. 1st ACM Conference on Computer and Communications Security (CCS ’93), pp. 244–250, ACM, 1993. [doi:10.1145/168588.168618](https://doi.org/10.1145/168588.168618). Changes EKE so the host no longer stores the cleartext password: whoever steals the password file can pose as the host to the user and run dictionary attacks, but cannot log in as the user. The stolen-database exhibit and the Challenge show the same split: a stolen SPAKE2 record logs in as the user at once, a stolen SPAKE2+ record only after a dictionary search finds the password.
- **Offline guessing of real passwords.** J. Bonneau. The Science of Guessing: Analyzing an Anonymized Corpus of 70 Million Passwords. 2012 IEEE Symposium on Security and Privacy, pp. 538–552, IEEE, 2012. [doi:10.1109/sp.2012.49](https://doi.org/10.1109/sp.2012.49). Measures the guessing difficulty of almost 70 million Yahoo! passwords and estimates about 20 bits of security against an optimal offline dictionary attack, the attack a stolen SPAKE2+ record allows; the stolen-database exhibit runs it with a short list of common passwords, and the Challenge with 64 equally likely ones rather than real users’ choices.
- **HKDF for PAKE key derivation.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). RFC 5869 defines HKDF. SPAKE2 uses it to derive confirmation keys. SPAKE2+ uses it to derive separate confirmation and shared keys. RFC 9382 §4 and RFC 9383 §3.4 define the respective key schedules.
- **HMAC authentication construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, RFC Editor, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The HMAC construction used with SHA-256 for the key-confirmation and password-derivation components. The selected PAKE profile, not the historical hash examples in this RFC, determines the actual hash choice.
- **P-256 domain parameters.** Lily Chen, Dustin Moody, Andrew Regenscheid, Angela Robinson, Karen Randall. Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters. NIST SP 800-186, 2023. [doi:10.6028/NIST.SP.800-186](https://doi.org/10.6028/NIST.SP.800-186). The authoritative P-256 parameter reference for the group shared by both PAKE examples. RFC 9382 and RFC 9383 separately specify the protocol roles and the M/N masking points.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and Related demos below comes from `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)
- [PAKE Gate](https://systemslibrarian.github.io/crypto-lab-pake-gate/)
- [Point Arithmetic](https://systemslibrarian.github.io/crypto-lab-ec-point-arithmetic/)
- [Curve Lens](https://systemslibrarian.github.io/crypto-lab-curve-lens/)

<!-- END GENERATED RELATED DEMOS -->
