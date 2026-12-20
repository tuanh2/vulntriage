# VulnTriage — Decentralized Security Disclosure & Severity Adjudication

A complete **GenLayer Project** combining an Intelligent Contract (`VulnTriage.py`) and an animated `genlayer-js` React/Vite frontend connected to **StudioNet**.

## Deployed Contract (StudioNet)

| Field | Value |
| :--- | :--- |
| **Network** | `StudioNet` (Chain ID `61999`) |
| **Contract Address** | `0x37ceC0E610374B65Fd37760546473818c69baFd3` |
| **Deployer Address** | `0x6A6916cFe543A8eCA9fC62981C407d4eB997D775` |
| **Deploy Tx Hash** | `0x6feaafb7d962be9b92c8398b7eadcd9e73738037969681911c6f5290d96f420f` |
| **Consensus Status** | `ACCEPTED` |
| **Live App (Vercel)** | `https://vulntriage-project.vercel.app` |

## Local Verification

```powershell
# Contract checks
$env:PYTHONUTF8=1
genvm-lint check contracts/VulnTriage.py
pytest tests -v

# Frontend checks
cd frontend
npm ci
npm run lint
npm run build
```
