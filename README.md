# crypto-lab-bcrypt-forge

## What It Is

bcrypt is a password hashing function designed by Niels Provos and David Mazières (1999), built on the Blowfish cipher with a deliberately slow and adaptive cost factor. Its cost is an exponent: after one salted key expansion, Eksblowfish runs 2^cost rounds with two ExpandKey calls per round. Cost 6 runs 64 rounds and makes 129 expansion calls; cost 7 runs 128 rounds and makes 257 calls. [Original key schedule](https://www.usenix.org/legacy/events/usenix99/provos/provos_html/node4.html). It is a widely deployed password hashing scheme: Rails' `has_secure_password` depends on bcrypt, PHP's `PASSWORD_DEFAULT` currently aliases bcrypt, Node.js applications commonly use `bcrypt` or `bcryptjs`, and OpenBSD uses bcrypt as its default password hash. On Linux, bcrypt (`$2b$`) is supported through libxcrypt but is *not* the `/etc/shadow` default — most distributions use SHA-512-crypt (`$6$`), and Debian 11+, Ubuntu 22.04+, and Fedora 35+ default to yescrypt (`$y$`). Its adaptive cost factor allows security to be maintained as hardware improves without changing the stored hash format. The security model is one-way: hashes cannot be reversed, only verified.

## When to Use It

- ✅ Storing user passwords in any web application
- ✅ When an existing stack already depends on bcrypt (for example, Rails `has_secure_password` or PHP's current `PASSWORD_DEFAULT`)
- ✅ When FIPS compliance is not required and Argon2 is not available
- ✅ Migrating away from plaintext, MD5, or raw SHA passwords
- ❌ Do not use for general-purpose data encryption (use AES-256-GCM)
- ❌ Do not use for API tokens or session IDs (use secure random bytes)
- ❌ Prefer Argon2id for new systems where you have freedom of choice
- ❌ Do NOT treat this as production crypto — it is a teaching demo, not a hardened auth system

## Live Demo

**[systemslibrarian.github.io/crypto-lab-bcrypt-forge](https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/)**

Six exhibits and a Challenge:

1. **Anatomy** — color-annotated bcrypt output (version/cost/salt/hash), plus a "Why bcrypt is slow" panel that **executes the real Eksblowfish key schedule** at a cost you pick: the grid and round counter are driven by rounds that genuinely completed, so raising the cost by one doubles the round count. Plus an interactive **bcryptjs 3.0.3 72-byte-limit** demo where two long passwords that share a 72-byte prefix cross-verify.
2. **Hash Generator** — live cost slider with real timing.
3. **Benchmark** — cost factors 8–14 with a 250 ms reference for this browser. Equal work factors give equal Eksblowfish round counts on different hardware; elapsed time and monetary cost can differ. All displayed timings and estimates are local to the named browser model and assumptions, not portable attack costs. For a legacy bcrypt deployment, OWASP recommends a cost of at least 10. Measure login latency and capacity under concurrent production load when choosing a setting. [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#bcrypt).
4. **Verify** — compares an early-exit classroom JavaScript loop with a full scan. The measured mode reports browser-local sample means, and the simulated mode illustrates the shapes. Neither mode measures bcrypt verification or establishes an end-to-end timing guarantee.
5. **Alternatives** — algorithm comparison table (bcrypt vs Argon2id vs scrypt vs PBKDF2 vs MD5) with inline definitions for terms like *timing oracle* and *PRF*.
6. **Attack Demo** — plaintext vs unsalted MD5 vs bcrypt, attacked for real. The MD5 scenario builds an **actual precomputed lookup table** (MD5 of every word in the bundled common-password list) and recovers accounts by lookup — an account whose password is not in the list genuinely survives. The bcrypt scenario runs an **actual dictionary attack**: every guess is a real `bcrypt.compare` against a real stored hash, and the panel reports the attempts that executed and the rate measured. A **cost-downgrade selector** re-hashes the database at cost 4, 8, or 12 and reruns the identical attack, so the cost factor is the only variable — at cost 4 the list finishes in seconds and the weak accounts fall; at cost 12 the same attack barely starts. alice/eve share a password so salting's effect is visible at a glance.
7. **Challenge** — write a Python program that recovers the password behind a fresh MD5 or bcrypt record, and measure how many words of a 229-word list a fixed budget of work units lets it try.

A rainbow table would store only chain endpoints and trade memory for lookup time; this exhibit stores every pair, which is the simplest precomputation and enough to make the point about salts.

Every hash is **real, computed in your browser** — never simulated, and no progress bar is driven by a timer. All CPU-heavy work (bcrypt, PBKDF2, MD5) runs in a **Web Worker**, so the UI stays smooth even while hashing at cost 14.

## What Can Go Wrong

- **72-byte input limit:** this lab uses bcryptjs 3.0.3, which processes the first 72 UTF-8 bytes. The ordinary generator rejects over-limit inputs before hashing so the accepted credential matches what the user supplied; the Anatomy exhibit deliberately demonstrates the library behavior. Historical bcrypt versions and other implementations have had different limits. [bcryptjs input limit](https://github.com/dcodeIO/bcrypt.js#security-considerations).
- **Null-byte truncation:** some bcrypt implementations truncate at the first NUL byte, silently weakening passwords that contain one.
- **Cost factor set too low:** a cost that was safe years ago becomes cheap to brute-force as hardware improves, so it must be raised over time.
- **Cost factor set too high:** an excessive cost can turn login into a denial-of-service vector under load.
- **Wrong primitive:** bcrypt is for passwords, not general-purpose encryption, API tokens, or session identifiers.

## Real-World Usage

- Ruby on Rails `has_secure_password` depends on bcrypt.
- PHP's `password_hash()` defaults to the bcrypt algorithm.
- Node.js applications widely use the `bcrypt` / `bcryptjs` libraries for credential storage.
- OpenBSD uses bcrypt as its default password hash — the scheme was designed there (Provos & Mazières, USENIX 1999).
- On Linux, libxcrypt implements bcrypt (`$2b$`) so such hashes verify fine, but it is not the `/etc/shadow` default: distributions ship SHA-512-crypt (`$6$`), or yescrypt (`$y$`) on Debian 11+, Ubuntu 22.04+, and Fedora 35+.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-bcrypt-forge
cd crypto-lab-bcrypt-forge
npm install
npm run dev
```

## Build & Verify

```bash
npm test                         # colocated TypeScript unit and reading tests
npm run test:python              # native Python kit and shared fixtures
npm run build                    # reading and maintenance checks, TypeScript, production Vite build
npm run reading:write            # rewrite Further reading and Related demos from src/reading.json and src/related.json
npm run test:a11y                # production browser, claims, Challenge, and accessibility gates
npm run test:student-mutations   # Tier A challenger/checker mutations
```

The `python/` kit contains the native oracle, runner, starter, worked solution,
shared hash fixtures, and its one pinned dependency. The browser panel links a
ZIP built from this directory.

## Architecture

- **No frameworks.** Vanilla TypeScript, plain CSS with design tokens, mobile-first, WCAG 2.1 AA, dark theme, and `prefers-reduced-motion` support.
- **Web Worker crypto.** `src/crypto-worker.ts` runs bcrypt, PBKDF2, and MD5 off the main thread; `src/crypto-client.ts` is a promise-based RPC wrapper. Timings are measured *inside* the worker, so the benchmark numbers reflect the raw primitive rather than scheduling overhead — and the UI never freezes. Long-running operations (the key schedule, the dictionary attack) stream **genuine progress** back over the same channel, so on-screen counters only ever report work that actually happened.
- **Pure, tested core.** `src/lib.ts` holds DOM-free helpers (MD5, bcrypt-hash parsing, duration formatting, and the common-password wordlist both attacks run against) covered by `npm test` — including MD5 known-answer vectors and a bcryptjs round-trip integration test.

## Deploy to GitHub Pages

This repository includes a workflow at `.github/workflows/deploy-pages.yml`.

1. Push to the `main` branch.
2. In GitHub, go to **Settings > Pages**.
3. Set **Source** to **GitHub Actions**.
4. Wait for the **Deploy to GitHub Pages** workflow to finish.

Your site will be published at:
**https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/**

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Challenge

Students write `def recover(oracle) -> bytes:` in Python using the shared Crypto
Lab panel and dedicated Worker runner pinned at an immutable release. Each game
picks one password at random from the lab's 229-word list (every word equally
likely) and gives the program its fresh record. `oracle.info(None)` is free and
returns the record, scheme, charge per guess, budget and word list;
`oracle.hash(word)` hashes one word exactly like the record. The program wins a
game when the bytes it returns, hashed again, give exactly the record.

The 1,000-unit budget is an explicit model of the attacker's computing time:
one `oracle.hash` call costs 1 unit for MD5, 16 for bcrypt cost 4 and 256 for
bcrypt cost 8, and a call that would go over the budget ends the game with an
error. It is not a portable wall-clock equivalence. The budget counts only
`oracle.hash` calls: a program that hashes words by itself steps outside the
model, so the predictions below are for a program that hashes only through the
oracle.

- **Unsalted MD5:** all 229 words fit, so the ordered search always succeeds.
- **bcrypt, cost 4:** the same program can try 62 words, so 62/229 ≈ 27.1%.
- **bcrypt, cost 8:** 3 words, so 3/229 ≈ 1.3%.
- **Without the idea** (return the first word without hashing): 1/229 in every
  construction.

The game, predictions and Tier A mutation evidence are described in
[docs/attack-challenge.md](docs/attack-challenge.md).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Anatomy and key schedule.** Niels Provos and David Mazières, “A Future-Adaptable Password Scheme,” Proceedings of the FREENIX Track: 1999 USENIX Annual Technical Conference, 1999, pp. 81–91. [Official source (no DOI)](https://www.usenix.org/legacy/event/usenix99/full_papers/provos/provos.pdf). Anatomy and key schedule: Sections 4–5 and Figures 2–3 define Eksblowfish’s initial salted expansion, the repeated key-expansion schedule and bcrypt’s adaptable cost. Challenge: Use the original salt and cost construction to distinguish reusable MD5 work from record-specific bcrypt guesses.
- **Local benchmark.** George Hatzivasilis, Ioannis Papaefstathiou and Charalampos Manifavas, “Password Hashing Competition - Survey and Benchmark,” IACR Cryptology ePrint Archive, Report 2015/265, 2015. [Official source (no DOI)](https://eprint.iacr.org/2015/265). Local benchmark: The survey’s benchmark method shows why timing comparisons belong to a named platform and implementation.
- **Local benchmark.** Donghoon Chang, Arpan Jati, Sweta Mishra and Somitra Kumar Sanadhya, “Performance Analysis of Some Password Hashing Schemes,” IACR Cryptology ePrint Archive, Report 2015/139, 2015. [Official source (no DOI)](https://eprint.iacr.org/2015/139). Local benchmark: The benchmark setup and methodology make the hardware, compiler, memory and repetition assumptions explicit.
- **Remote timing measurement.** Scott A. Crosby, Dan S. Wallach and Rudolf H. Riedi, “Opportunities and Limits of Remote Timing Attacks,” ACM Transactions on Information and System Security, vol. 12, no. 3, 2009, pp. 1–29. [doi:10.1145/1455526.1455530](https://doi.org/10.1145/1455526.1455530). Verify timing: Measures how finely an attacker can time a server’s responses through network jitter, to 15–100 microseconds across the Internet and as good as 100 nanoseconds on a local network, and concludes that security-related server code must avoid timing leaks at that accuracy, the kind of leak this exhibit’s early-exit comparison shows.
- **Password-hashing context.** Jos Wetzels, “Open Sesame: The Password Hashing Competition and Argon2,” IACR Cryptology ePrint Archive, Report 2016/104, 2016. [Official source (no DOI)](https://eprint.iacr.org/2016/104). Password-hashing context: The abstract and introduction place bcrypt in the memory-hard password-hashing and dedicated-hardware context without turning this lab into a policy ranking.
- **Password security case history.** Robert Morris and Ken Thompson, “Password Security: A Case History,” Communications of the ACM, vol. 22, no. 11, 1979, pp. 594–597. [doi:10.1145/359168.359172](https://doi.org/10.1145/359168.359172). Attack demo: The design history of the password scheme of a remotely accessed time-sharing system, reshaped to counter observed attempts to penetrate it and ending in a compromise between security and ease of use, the same trade the cost selector makes between fast logins and slow guessing.
- **Time-memory trade-off tables.** Philippe Oechslin, “Making a Faster Cryptanalytic Time-Memory Trade-Off,” Advances in Cryptology – CRYPTO 2003, Springer, 2003, pp. 617–630. [doi:10.1007/978-3-540-45146-4_36](https://doi.org/10.1007/978-3-540-45146-4_36). Attack demo: Presents a faster cryptanalytic time-memory trade-off, a precomputation that trades memory for lookup time like the one Scenario B contrasts with its full lookup table, and which a per-user salt keeps from being reused across records.
- **Challenge distribution model.** Wenjie Bai and Jeremiah Blocki, “DAHash: Distribution Aware Tuning of Password Hashing Costs,” arXiv, 2021. [doi:10.48550/arXiv.2101.10374](https://doi.org/10.48550/arXiv.2101.10374). Challenge: The cost model and nonuniform password distributions show why this lab’s uniform 229-word rates must not be generalized to real users.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)
- [KDF Chain](https://systemslibrarian.github.io/crypto-lab-kdf-chain/)
- [Phantom Vault](https://systemslibrarian.github.io/crypto-lab-phantom-vault/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)

<!-- END GENERATED RELATED DEMOS -->
