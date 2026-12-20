# VulnTriage — Architecture & Specification

- **Contract:** `contracts/VulnTriage.py` (`0x37ceC0E610374B65Fd37760546473818c69baFd3` on StudioNet).
- **Proof Obligation:** Determines whether a commit-pinned researcher vulnerability report (`report_url`, `report_digest`) falls inside a commit-pinned protocol security scope (`scope_url`, `scope_digest`), includes concrete reproduction steps, and establishes its severity band (`CRITICAL | HIGH | MEDIUM | LOW`).
- **Security Invariants:**
  - Strict `https://raw.githubusercontent.com/` + 40-hex commit SHA validation.
  - SHA-256 recomputed on actual fetched bytes inside `evaluate()`.
  - Full-document analysis up to `50,000` chars per artifact (no silent truncation; exceeds -> `ANALYSIS_LIMIT_EXCEEDED`).
  - `_canonicalize_triage()` runs inside `evaluate()` prior to `gl.eq_principle.prompt_comparative()` AND post-consensus.
- **Frontend:** React + TypeScript + Vite + Tailwind + `framer-motion` + `genlayer-js` (`studionet`), normalizing tx IDs, waiting for `ACCEPTED`, and reading back authoritative on-chain state.
