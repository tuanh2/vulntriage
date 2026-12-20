# VulnTriage

**Decentralized security disclosure and Proof-of-Concept (PoC) severity adjudication powered by SHA-256 commit-pinned proofs and GenLayer validator consensus.**

| Field | Value |
| :--- | :--- |
| **Network** | `GenLayer StudioNet` (Chain ID `61999`) |
| **Contract Address** | `0x37ceC0E610374B65Fd37760546473818c69baFd3` |
| **Explorer** | https://explorer-studio.genlayer.com/address/0x37ceC0E610374B65Fd37760546473818c69baFd3 |
| **Deployer** | `0x6A6916cFe543A8eCA9fC62981C407d4eB997D775` |
| **Deploy Tx Hash** | `0x6feaafb7d962be9b92c8398b7eadcd9e73738037969681911c6f5290d96f420f` (`ACCEPTED`) |
| **Live App (Vercel)** | https://vulntriage-project.vercel.app |

---

## Why This Needs GenLayer

Security disclosure triage is inherently **non-deterministic** and **document-driven**:
1. A smart contract must read unstructured public Markdown documents (the project's `SECURITY.md` scope policy and the researcher's PoC report) directly from a commit-pinned URL (`https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/<path>`).
2. It must judge whether the vulnerability falls within the registered scope, includes reproducible steps, and maps to a valid severity band (`VALID_CRITICAL`, `VALID_HIGH`, `VALID_MEDIUM`, `VALID_LOW`, `OUT_OF_SCOPE`, `INFORMATIONAL`).

Deterministic EVM/Solidity contracts cannot fetch web pages or evaluate natural-language security PoCs without trusting a centralized off-chain oracle. **VulnTriage** performs both inside the Intelligent Contract using GenLayer's `gl.nondet.web.get`, `gl.nondet.exec_prompt`, and `gl.eq_principle.prompt_comparative` validator consensus.

---

## Lifecycle & Fail-Closed Guarantees

```
register_scope (maintainer) ──► ACTIVE ──► deactivate_scope (maintainer)
                                  │
submit_report (researcher) ───────┴──► PENDING
                                          │
                                  adjudicate_report()
                                          │
        ┌─────────────────────────────────┼─────────────────────────────────┐
        ▼                                 ▼                                 ▼
  VALID_CRITICAL / HIGH /          OUT_OF_SCOPE /                    SOURCE_UNAVAILABLE /
  MEDIUM / LOW                     INFORMATIONAL /                   PROVENANCE_MISMATCH /
        │                          AMBIGUOUS                         ANALYSIS_LIMIT_EXCEEDED
        │                                                            (retryable / fail-closed)
        ├──► acknowledge_fix(fix_commit_sha) ──► ACKNOWLEDGED
        └──► revoke_report() ──────────────────► REVOKED
```

### Core Security Invariants
- **Commit-Pinned Provenance + SHA-256 Verification:** Both scope and report URLs must be commit-pinned `raw.githubusercontent.com` URLs with a 40-hex commit SHA. During `adjudicate_report()`, validators compute the SHA-256 digest of both fetched documents and fail closed to `PROVENANCE_MISMATCH` if either hash mismatches the on-chain commitment.
- **No Silent Truncation:** Both documents are bounded to `50,000` characters (`MAX_ANALYSIS_CHARS`). If either exceeds the limit, the contract fails closed to `ANALYSIS_LIMIT_EXCEEDED` with `full_coverage_verified = False` — never silently truncating evidence.
- **Pre-Consensus Cross-Field Canonicalization:** `_canonicalize_triage()` runs **inside `evaluate()`** before `gl.eq_principle.prompt_comparative()` compares validator outputs (and is re-applied post-consensus). Contradictory outputs (e.g., `VALID_*` with `in_scope=False`, `has_repro_steps=False`, or empty findings) are normalized to `AMBIGUOUS` before consensus comparison.
- **Positive-Result Safety Gate:** `is_valid_disclosure(report_ref, expected_commitment)` returns `True` **only** when `verdict` is a `VALID_*` severity, `scope_digest_verified`, `report_digest_verified`, `full_coverage_verified`, `in_scope`, and `has_repro_steps` are all `True`, `not revoked`, and `commitment == expected_commitment`.

---

## Contract Interface (`contracts/VulnTriage.py`)

### Write Methods
| Method | Caller | Description |
| :--- | :--- | :--- |
| `register_scope(scope_ref, title, scope_url, scope_digest)` | Maintainer | Registers a commit-pinned security scope URL and SHA-256 digest. |
| `deactivate_scope(scope_ref)` | Scope maintainer | Deactivates a security scope. |
| `submit_report(report_ref, scope_ref, title, report_url, report_digest)` | Researcher | Submits a commit-pinned PoC report against an active scope. |
| `adjudicate_report(report_ref)` | Anyone | Triggers validator consensus triage, SHA-256 verification, and severity grading. |
| `acknowledge_fix(report_ref, fix_commit_sha)` | Scope maintainer | Records a 40-hex fix commit SHA for a verified valid disclosure. |
| `revoke_report(report_ref)` | Scope maintainer / Owner | Revokes a report, blocking `is_valid_disclosure()`. |

### View Methods
- `is_valid_disclosure(report_ref, expected_commitment) -> bool`
- `get_scope(scope_ref) -> dict`
- `get_report(report_ref) -> dict`
- `list_scopes() -> list[str]`
- `list_reports() -> list[str]`
- `get_totals() -> dict`
- `get_owner() -> str`

---

## Frontend (`frontend/`)

Built with **React 18 + TypeScript + Vite + Tailwind CSS + Framer Motion + `genlayer-js`**:
- **StudioNet Integration:** Direct `genlayer-js` contract reads and MetaMask wallet writes waiting for `ACCEPTED` + authoritative state readback.
- **3D ASCII Consensus Core (`Ascii3DCanvas.tsx`):** Interactive real-time 3D ASCII geometry renderer (`torus`, `cube`, `helix`) with pointer tilt, Play/Pause, and `prefers-reduced-motion` support.
- **Aurora Blend & Lenticular Flip (`LenticularCard.tsx`):** High-contrast obsidian surface with Aurora Blend accents (`#FFE3E8`, `#E7D6FF`, `#C6CFFF`, `#8EB7FF`) and pointer-reactive lenticular flip cards revealing the 4-gate Verification Matrix.

---

## Repository Structure

```text
├── assets/
│   └── vulntriage-logo.png        # 512x512 PNG project icon
├── contracts/
│   └── VulnTriage.py              # GenLayer Intelligent Contract (13 methods)
├── deployments/
│   └── studionet.json             # StudioNet deployment metadata & tx hash
├── docs/                          # Architecture & verification notes
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── Ascii3DCanvas.tsx  # 3D ASCII consensus core visualizer
│   │   │   └── LenticularCard.tsx # Lenticular flip report card
│   │   ├── lib/genlayer.ts        # StudioNet genlayer-js client & tx helper
│   │   ├── App.tsx                # Main 4-step workflow UI
│   │   └── index.css              # Aurora Blend theme & tactile motion tokens
│   └── package.json
├── scripts/                       # Deployment & CLI interaction scripts
├── tests/                         # Direct-mode pytest suite (13 tests)
├── .env.example
├── pyproject.toml
├── requirements.txt
└── vercel.json
```

---

## Local Verification

```powershell
# 1. Contract lint & unit tests
$env:PYTHONUTF8=1
genvm-lint check contracts/VulnTriage.py
pytest tests -v

# 2. Frontend type-check & production build
cd frontend
npm ci
npm run lint
npm run build
```
