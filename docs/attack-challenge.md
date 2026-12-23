# Bcrypt Forge — Challenge worksheet

## Game contract

Write `def recover(oracle) -> bytes:`. Return the recovered password as 1–72
strict UTF-8 bytes.

- `info(None)` is free and may be called while the game is open. It returns
  the breached record, scheme, ordered 229-word list, modeled budget, and
  modeled charge per candidate.
- `hash(candidate: str)` hashes a 1–72 UTF-8-byte candidate exactly like the
  record. The candidate is checked first (a lone surrogate is refused), then
  the budget. A call that would cross 1,000 modeled units fails the trial
  closed.
- Any invalid call, invalid return type, unawaited browser-oracle work,
  exception, or timeout (4 seconds per game, on the page and in the kit)
  fails closed, also when the program catches the error.
- Each trial samples a fresh uniform wordlist index with crypto randomness.
  bcrypt trials also create a fresh record and salt. A new run samples new
  trials and gets a new run ID.
- The budget counts only `hash` calls. A record's salt is public, so a program
  could hash words by itself and step outside the model: for example, a short
  bcrypt written in JavaScript and reached through `import js` can try the whole
  list at cost 4 within the time limit. The predictions below are for programs
  that hash only through the oracle.

The checker decodes the returned bytes strictly and re-hashes them under the
actual record. Recovery succeeds only when that comparison matches. The page
reports successes, N, success rate, and a Wilson 95% interval from that run.

## Derive before running

For the ordered dictionary program, the expected success rates are exact
fractions (one batch of games varies around them):

- unsalted MD5: `229/229 = 1`;
- bcrypt cost 4: `floor(1000/16) / 229 = 62/229`;
- bcrypt cost 8: `floor(1000/256) / 229 = 3/229`.

These are coverage probabilities for this uniform classroom distribution and
declared symbolic charges. They are not universal password probabilities,
wall-clock attack costs, or hardware benchmarks. A useful negative control
returns the first word without hashing; its expected success rate is 1/229 in
every construction.

## What to explain

1. Why an unsalted table can be reused across records but a salted bcrypt guess
   is record-specific. (The game charges every guess, so it does not measure
   this reuse.)
2. Why the cost exponent changes candidate coverage under a fixed model.
3. Why a real nonuniform password distribution or another device changes the
   practical result without changing the finite arithmetic above.
4. What this toy experiment does not show about production capacity, online
   throttling, memory-hard alternatives, or credential policy.

## Further reading

- Niels Provos and David Mazières, “A Future-Adaptable Password Scheme,” Proceedings of the FREENIX Track: 1999 USENIX Annual Technical Conference, 1999, pp. 81–91; official USENIX publication (no DOI): https://www.usenix.org/legacy/event/usenix99/full_papers/provos/provos.pdf
- George Hatzivasilis, Ioannis Papaefstathiou and Charalampos Manifavas, “Password Hashing Competition - Survey and Benchmark,” IACR Cryptology ePrint Archive, Report 2015/265, 2015; official ePrint (no DOI): https://eprint.iacr.org/2015/265
- Donghoon Chang, Arpan Jati, Sweta Mishra and Somitra Kumar Sanadhya, “Performance Analysis of Some Password Hashing Schemes,” IACR Cryptology ePrint Archive, Report 2015/139, 2015; official ePrint (no DOI): https://eprint.iacr.org/2015/139
- Wenjie Bai and Jeremiah Blocki, “DAHash: Distribution Aware Tuning of Password Hashing Costs,” arXiv, 2021; doi:10.48550/arXiv.2101.10374 — https://doi.org/10.48550/arXiv.2101.10374
- Scott A. Crosby, Dan S. Wallach and Rudolf H. Riedi, “Opportunities and Limits of Remote Timing Attacks,” ACM Transactions on Information and System Security, vol. 12, no. 3, 2009, pp. 1–29; doi:10.1145/1455526.1455530 — https://doi.org/10.1145/1455526.1455530
- Robert Morris and Ken Thompson, “Password Security: A Case History,” Communications of the ACM, vol. 22, no. 11, 1979, pp. 594–597; doi:10.1145/359168.359172 — https://doi.org/10.1145/359168.359172
- Philippe Oechslin, “Making a Faster Cryptanalytic Time-Memory Trade-Off,” Advances in Cryptology – CRYPTO 2003, Springer, 2003, pp. 617–630; doi:10.1007/978-3-540-45146-4_36 — https://doi.org/10.1007/978-3-540-45146-4_36
- Jos Wetzels, “Open Sesame: The Password Hashing Competition and Argon2,” IACR Cryptology ePrint Archive, Report 2016/104, 2016; official ePrint (no DOI): https://eprint.iacr.org/2016/104
