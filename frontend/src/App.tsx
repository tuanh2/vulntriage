import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  ShieldAlert,
  FileCode2,
  Gavel,
  Wrench,
  Wallet,
  ExternalLink,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import {
  DEFAULT_CONTRACT_ADDRESS,
  EXPLORER_BASE,
  connectBrowserWallet,
  getReadClient,
  isValidRawGithubCommitUrl,
  normalizeMapRecord,
  writeAndWaitAccepted,
} from "./lib/genlayer";
import { Ascii3DCanvas } from "./components/Ascii3DCanvas";
import { LenticularCard, LenticularReport } from "./components/LenticularCard";

type TabId = "scope" | "submit" | "triage" | "ack";

interface ScopeRecord {
  scope_ref: string;
  title: string;
  maintainer: string;
  scope_url: string;
  scope_digest: string;
  active: boolean;
}

const PREVIEW_LENTICULAR_REPORT: LenticularReport = {
  report_ref: "sample-reentrancy-01",
  scope_ref: "vault-core-v1",
  title: "Preview Card — Click Flip icon or hover to test Lenticular Shift",
  verdict: "VALID_HIGH",
  cvss_band: "HIGH (7.0-8.9)",
  scope_digest_verified: true,
  report_digest_verified: true,
  full_coverage_verified: true,
  in_scope: true,
  has_repro_steps: true,
  reason: "Interactive preview: real on-chain reports appear here after submit_report + adjudicate_report.",
  acknowledged: false,
  fix_commit: "",
  revoked: false,
};

const EASE_OUT_EXPO: [number, number, number, number] = [0.22, 1, 0.36, 1];

export default function App() {
  const [contractAddress, setContractAddress] = useState<string>(() => {
    return localStorage.getItem("vulntriage_contract") || DEFAULT_CONTRACT_ADDRESS;
  });
  const [addressInput, setAddressInput] = useState<string>(contractAddress);
  const [wallet, setWallet] = useState<string>("");
  const [activeTab, setActiveTab] = useState<TabId>("scope");

  const [totals, setTotals] = useState<{ scopes: number; reports: number }>({ scopes: 0, reports: 0 });
  const [scopes, setScopes] = useState<ScopeRecord[]>([]);
  const [reports, setReports] = useState<LenticularReport[]>([]);
  const [syncing, setSyncing] = useState<boolean>(false);

  const [txStatus, setTxStatus] = useState<string>("");
  const [lastTxHash, setLastTxHash] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");

  // Form states
  const [scopeRef, setScopeRef] = useState("");
  const [scopeTitle, setScopeTitle] = useState("");
  const [scopeUrl, setScopeUrl] = useState("");
  const [scopeDigest, setScopeDigest] = useState("");

  const [repRef, setRepRef] = useState("");
  const [repScopeRef, setRepScopeRef] = useState("");
  const [repTitle, setRepTitle] = useState("");
  const [repUrl, setRepUrl] = useState("");
  const [repDigest, setRepDigest] = useState("");

  const [triageRef, setTriageRef] = useState("");
  const [ackRef, setAckRef] = useState("");
  const [fixCommit, setFixCommit] = useState("");

  const syncState = useCallback(async () => {
    setSyncing(true);
    setErrorMsg("");
    try {
      const client = getReadClient();
      const rawTotals = await client.readContract({
        address: contractAddress as `0x${string}`,
        functionName: "get_totals",
        args: [],
      });
      const t = normalizeMapRecord<{ scopes: number; reports: number }>(rawTotals);
      setTotals({ scopes: Number(t.scopes || 0), reports: Number(t.reports || 0) });

      const scopeIds = (await client.readContract({
        address: contractAddress as `0x${string}`,
        functionName: "list_scopes",
        args: [],
      })) as string[];

      const loadedScopes = await Promise.all(
        (scopeIds || []).slice(-10).reverse().map(async (id) => {
          const rec = await client.readContract({
            address: contractAddress as `0x${string}`,
            functionName: "get_scope",
            args: [id],
          });
          return normalizeMapRecord<ScopeRecord>(rec);
        })
      );
      setScopes(loadedScopes);

      const reportIds = (await client.readContract({
        address: contractAddress as `0x${string}`,
        functionName: "list_reports",
        args: [],
      })) as string[];

      const loadedReports = await Promise.all(
        (reportIds || []).slice(-10).reverse().map(async (id) => {
          const rec = await client.readContract({
            address: contractAddress as `0x${string}`,
            functionName: "get_report",
            args: [id],
          });
          return normalizeMapRecord<LenticularReport>(rec);
        })
      );
      setReports(loadedReports);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to sync contract state");
    } finally {
      setSyncing(false);
    }
  }, [contractAddress]);

  useEffect(() => {
    syncState();
  }, [syncState]);

  const handleConnect = async () => {
    setErrorMsg("");
    try {
      const addr = await connectBrowserWallet();
      setWallet(addr);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Wallet connection failed");
    }
  };

  const handleApplyContract = () => {
    const trimmed = addressInput.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
      setErrorMsg("Invalid contract address format (expected 0x + 40 hex chars).");
      return;
    }
    localStorage.setItem("vulntriage_contract", trimmed);
    setContractAddress(trimmed);
  };

  const runWrite = async (fn: string, args: (string | number | boolean)[], label: string) => {
    setErrorMsg("");
    setLastTxHash("");
    if (!wallet) {
      setErrorMsg("Connect your Web3 wallet first.");
      return;
    }
    setTxStatus(`Submitting ${label} to StudioNet...`);
    try {
      const res = await writeAndWaitAccepted(wallet, contractAddress, fn, args);
      setLastTxHash(res.txHash);
      setTxStatus(`Transaction ${res.statusName}. Reading back contract state...`);
      await syncState();
      setTxStatus(`${label} verified on-chain (${res.statusName}).`);
    } catch (err) {
      setTxStatus("");
      setErrorMsg(err instanceof Error ? err.message : `${label} failed`);
    }
  };

  const handleRegisterScope = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isValidRawGithubCommitUrl(scopeUrl)) {
      setErrorMsg("Scope URL must be a commit-pinned https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/<path>");
      return;
    }
    await runWrite("register_scope", [scopeRef.trim(), scopeTitle.trim(), scopeUrl.trim(), scopeDigest.trim().toLowerCase()], "Register Scope");
  };

  const handleSubmitReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isValidRawGithubCommitUrl(repUrl)) {
      setErrorMsg("Report URL must be a commit-pinned https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/<path>");
      return;
    }
    await runWrite("submit_report", [repRef.trim(), repScopeRef.trim(), repTitle.trim(), repUrl.trim(), repDigest.trim().toLowerCase()], "Submit Report");
  };

  const handleAdjudicate = async (e: React.FormEvent) => {
    e.preventDefault();
    await runWrite("adjudicate_report", [triageRef.trim()], "Validator Consensus Triage");
  };

  const handleAcknowledge = async (e: React.FormEvent) => {
    e.preventDefault();
    await runWrite("acknowledge_fix", [ackRef.trim(), fixCommit.trim().toLowerCase()], "Acknowledge Fix");
  };

  return (
    <div className="min-h-screen aurora-mesh bg-[#090A0F] text-[#F8FAFC]">
      <header className="sticky top-0 z-30 border-b aurora-border bg-[#090A0F]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#C6CFFF]/35 bg-[#11131D] shadow-inner">
              <ShieldAlert className="h-5 w-5 text-[#FFE3E8]" />
            </div>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">VulnTriage</h1>
              <p className="text-xs text-slate-400">Decentralized Security Disclosure &amp; Severity Adjudication</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span className="rounded-full border border-[#8EB7FF]/35 bg-[#8EB7FF]/10 px-3 py-1 text-xs font-medium text-[#C6CFFF]">
              StudioNet
            </span>
            <a
              href={`${EXPLORER_BASE}/${contractAddress}`}
              target="_blank"
              rel="noreferrer"
              className="btn-tactile inline-flex cursor-pointer items-center gap-1.5 rounded-lg border aurora-border bg-[#11131D] px-3 py-1.5 text-xs font-mono-code text-slate-200 hover:border-[#8EB7FF]/60"
            >
              {contractAddress.slice(0, 8)}...{contractAddress.slice(-6)}
              <ExternalLink className="h-3.5 w-3.5 text-[#8EB7FF]" />
            </a>
            <button
              onClick={handleConnect}
              className="btn-tactile inline-flex cursor-pointer items-center gap-2 rounded-lg aurora-pill-gradient px-3.5 py-1.5 text-xs font-semibold text-[#090A0F] hover:brightness-105"
            >
              <Wallet className="h-3.5 w-3.5" />
              {wallet ? `${wallet.slice(0, 6)}...${wallet.slice(-4)}` : "Connect Wallet"}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-7">
        {/* Hero Stage: 3D ASCII Consensus Core + Aurora Controls */}
        <motion.section
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: EASE_OUT_EXPO }}
          className="grid items-stretch gap-5 lg:grid-cols-12"
        >
          <div className="flex flex-col justify-between gap-4 rounded-2xl border aurora-border bg-[#11131D]/85 p-5 lg:col-span-6">
            <div className="space-y-3">
              <div className="inline-flex items-center gap-2 rounded-full border border-[#FFE3E8]/30 bg-[#FFE3E8]/10 px-3 py-1 text-[11px] font-medium text-[#FFE3E8]">
                Aurora Blend · Commit-Pinned SHA-256 Adjudication
              </div>
              <h2 className="font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
                Tamper-Proof Security Triage by Validator Consensus
              </h2>
              <p className="text-sm leading-relaxed text-slate-300">
                Register commit-pinned security scopes, submit SHA-256 verified PoCs, and let GenLayer validators adjudicate severity across full source coverage without silent truncation.
              </p>
            </div>

            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div className="rounded-xl border border-white/10 bg-[#090A0F]/80 p-3.5">
                  <p className="text-xs text-slate-400">Registered Scopes</p>
                  <p className="mt-1 font-display text-2xl font-bold tabular-nums text-[#C6CFFF]">{totals.scopes}</p>
                </div>
                <div className="flex items-start justify-between rounded-xl border border-white/10 bg-[#090A0F]/80 p-3.5">
                  <div>
                    <p className="text-xs text-slate-400">Submitted Reports</p>
                    <p className="mt-1 font-display text-2xl font-bold tabular-nums text-[#FFE3E8]">{totals.reports}</p>
                  </div>
                  <button
                    onClick={syncState}
                    disabled={syncing}
                    aria-label="Refresh on-chain state"
                    className="btn-tactile cursor-pointer rounded-lg border border-white/15 p-2 text-slate-300 hover:border-[#8EB7FF]/60 hover:text-white"
                    title="Refresh on-chain state"
                  >
                    <RefreshCw className={`h-4 w-4 ${syncing ? "animate-spin" : ""}`} />
                  </button>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <label htmlFor="contract-addr" className="sr-only">
                  StudioNet Contract Address
                </label>
                <input
                  id="contract-addr"
                  value={addressInput}
                  onChange={(e) => setAddressInput(e.target.value)}
                  className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-xs font-mono-code text-slate-200 focus:border-[#8EB7FF] focus:outline-none"
                  placeholder="0x..."
                />
                <button
                  onClick={handleApplyContract}
                  className="btn-tactile cursor-pointer rounded-lg border border-[#C6CFFF]/35 bg-[#1B1F30] px-3.5 py-2 text-xs font-semibold text-[#C6CFFF] hover:border-[#FFE3E8]/50 hover:text-white"
                >
                  Sync
                </button>
              </div>
            </div>
          </div>

          <div className="lg:col-span-6">
            <Ascii3DCanvas />
          </div>
        </motion.section>

        {/* Status / Error Banner */}
        <AnimatePresence>
          {(txStatus || errorMsg) && (
            <motion.div
              initial={{ opacity: 0, y: -6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
              className={`rounded-xl border p-3.5 text-sm flex items-center justify-between gap-3 ${
                errorMsg
                  ? "border-rose-400/40 bg-rose-500/10 text-rose-200"
                  : "border-emerald-400/40 bg-emerald-500/10 text-emerald-200"
              }`}
            >
              <div className="flex items-center gap-2 break-all">
                {errorMsg ? <AlertTriangle className="h-4 w-4 shrink-0" /> : <CheckCircle2 className="h-4 w-4 shrink-0" />}
                <span>{errorMsg || txStatus}</span>
              </div>
              {lastTxHash && (
                <span className="shrink-0 font-mono-code text-xs text-slate-300">
                  Tx: {lastTxHash.slice(0, 10)}...{lastTxHash.slice(-6)}
                </span>
              )}
            </motion.div>
          )}
        </AnimatePresence>

        {/* One Primary Action Stepper */}
        <section className="rounded-2xl border aurora-border bg-[#11131D]/85 p-5">
          <div className="mb-5 flex flex-wrap gap-2 border-b border-white/10 pb-3.5">
            {[
              { id: "scope", label: "1. Register Scope", icon: FileCode2 },
              { id: "submit", label: "2. Submit Report", icon: ShieldAlert },
              { id: "triage", label: "3. Run AI Triage", icon: Gavel },
              { id: "ack", label: "4. Acknowledge Fix", icon: Wrench },
            ].map((tab) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id as TabId)}
                  className={`btn-tactile inline-flex cursor-pointer items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    active
                      ? "aurora-pill-gradient text-[#090A0F]"
                      : "bg-[#090A0F]/80 text-slate-300 hover:text-white border border-white/10"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {tab.label}
                </button>
              );
            })}
          </div>

          <AnimatePresence mode="wait">
            {activeTab === "scope" && (
              <motion.form
                key="scope"
                initial={{ opacity: 0, x: 8 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -8 }}
                transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
                onSubmit={handleRegisterScope}
                className="grid gap-4 md:grid-cols-2"
              >
                <label className="space-y-1.5 text-xs text-slate-300">
                  <span>Scope Ref</span>
                  <input
                    required
                    value={scopeRef}
                    onChange={(e) => setScopeRef(e.target.value)}
                    placeholder="e.g. vault-core-v1"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300">
                  <span>Scope Title</span>
                  <input
                    required
                    value={scopeTitle}
                    onChange={(e) => setScopeTitle(e.target.value)}
                    placeholder="e.g. Core Vault Security Policy"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300 md:col-span-2">
                  <span>Commit-Pinned Raw GitHub URL</span>
                  <input
                    required
                    value={scopeUrl}
                    onChange={(e) => setScopeUrl(e.target.value)}
                    placeholder="https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/SECURITY.md"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm font-mono-code text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300 md:col-span-2">
                  <span>Expected SHA-256 Digest (64 hex chars)</span>
                  <input
                    required
                    value={scopeDigest}
                    onChange={(e) => setScopeDigest(e.target.value)}
                    placeholder="64-character lowercase hex SHA-256"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm font-mono-code text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <button
                  type="submit"
                  className="btn-tactile cursor-pointer md:col-span-2 rounded-lg aurora-pill-gradient px-4 py-2.5 text-sm font-semibold text-[#090A0F] hover:brightness-105"
                >
                  Register Security Scope
                </button>
              </motion.form>
            )}

            {activeTab === "submit" && (
              <motion.form
                key="submit"
                initial={{ opacity: 0, x: 8 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -8 }}
                transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
                onSubmit={handleSubmitReport}
                className="grid gap-4 md:grid-cols-2"
              >
                <label className="space-y-1.5 text-xs text-slate-300">
                  <span>Report Ref</span>
                  <input
                    required
                    value={repRef}
                    onChange={(e) => setRepRef(e.target.value)}
                    placeholder="e.g. poc-reentrancy-01"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300">
                  <span>Target Scope Ref</span>
                  <input
                    required
                    value={repScopeRef}
                    onChange={(e) => setRepScopeRef(e.target.value)}
                    placeholder="e.g. vault-core-v1"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300 md:col-span-2">
                  <span>Vulnerability Summary Title</span>
                  <input
                    required
                    value={repTitle}
                    onChange={(e) => setRepTitle(e.target.value)}
                    placeholder="Concise title of the vulnerability"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300 md:col-span-2">
                  <span>Commit-Pinned PoC Report URL</span>
                  <input
                    required
                    value={repUrl}
                    onChange={(e) => setRepUrl(e.target.value)}
                    placeholder="https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/poc.md"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm font-mono-code text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300 md:col-span-2">
                  <span>Expected Report SHA-256 Digest</span>
                  <input
                    required
                    value={repDigest}
                    onChange={(e) => setRepDigest(e.target.value)}
                    placeholder="64-character lowercase hex SHA-256"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm font-mono-code text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <button
                  type="submit"
                  className="btn-tactile cursor-pointer md:col-span-2 rounded-lg aurora-pill-gradient px-4 py-2.5 text-sm font-semibold text-[#090A0F] hover:brightness-105"
                >
                  Submit Commit-Pinned PoC Report
                </button>
              </motion.form>
            )}

            {activeTab === "triage" && (
              <motion.form
                key="triage"
                initial={{ opacity: 0, x: 8 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -8 }}
                transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
                onSubmit={handleAdjudicate}
                className="flex flex-col gap-4 sm:flex-row sm:items-end"
              >
                <label className="flex-1 space-y-1.5 text-xs text-slate-300">
                  <span>Report Ref to Adjudicate</span>
                  <input
                    required
                    value={triageRef}
                    onChange={(e) => setTriageRef(e.target.value)}
                    placeholder="e.g. poc-reentrancy-01"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <button
                  type="submit"
                  className="btn-tactile cursor-pointer rounded-lg aurora-pill-gradient px-5 py-2.5 text-sm font-semibold text-[#090A0F] hover:brightness-105"
                >
                  Run Validator Consensus Triage
                </button>
              </motion.form>
            )}

            {activeTab === "ack" && (
              <motion.form
                key="ack"
                initial={{ opacity: 0, x: 8 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -8 }}
                transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
                onSubmit={handleAcknowledge}
                className="grid gap-4 md:grid-cols-2"
              >
                <label className="space-y-1.5 text-xs text-slate-300">
                  <span>Report Ref</span>
                  <input
                    required
                    value={ackRef}
                    onChange={(e) => setAckRef(e.target.value)}
                    placeholder="e.g. poc-reentrancy-01"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs text-slate-300">
                  <span>Fix Commit SHA (40 hex chars)</span>
                  <input
                    required
                    value={fixCommit}
                    onChange={(e) => setFixCommit(e.target.value)}
                    placeholder="40-character git commit SHA"
                    className="w-full rounded-lg border border-white/15 bg-[#090A0F] px-3 py-2 text-sm font-mono-code text-white focus:border-[#8EB7FF] focus:outline-none"
                  />
                </label>
                <button
                  type="submit"
                  className="btn-tactile cursor-pointer md:col-span-2 rounded-lg aurora-pill-gradient px-4 py-2.5 text-sm font-semibold text-[#090A0F] hover:brightness-105"
                >
                  Acknowledge Verified Fix
                </button>
              </motion.form>
            )}
          </AnimatePresence>
        </section>

        {/* Live On-Chain Records with Lenticular Flip Cards */}
        <section className="grid gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border aurora-border bg-[#11131D]/85 p-5">
            <h2 className="mb-3 font-display text-sm font-semibold uppercase tracking-wider text-[#C6CFFF]">
              Live Security Scopes ({scopes.length})
            </h2>
            {scopes.length === 0 ? (
              <p className="text-sm text-slate-400">No scopes registered yet on-chain.</p>
            ) : (
              <div className="space-y-3">
                {scopes.map((s) => (
                  <div key={s.scope_ref} className="rounded-xl border border-white/10 bg-[#090A0F]/80 p-3.5 text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-display font-semibold text-[#FFE3E8]">{s.scope_ref}</span>
                      <span className={`rounded px-2 py-0.5 ${s.active ? "bg-emerald-500/15 text-emerald-300" : "bg-slate-800 text-slate-400"}`}>
                        {s.active ? "ACTIVE" : "INACTIVE"}
                      </span>
                    </div>
                    <p className="text-slate-200">{s.title}</p>
                    <p className="font-mono-code text-slate-500 break-all">SHA-256: {s.scope_digest}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-2xl border aurora-border bg-[#11131D]/85 p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold uppercase tracking-wider text-[#FFE3E8]">
                Live Triage Reports ({reports.length})
              </h2>
              <span className="text-[11px] text-slate-400">Hover &amp; Flip for Matrix</span>
            </div>
            {reports.length === 0 ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-400">
                  No on-chain reports yet. Interactive Lenticular Flip preview below:
                </p>
                <LenticularCard report={PREVIEW_LENTICULAR_REPORT} />
              </div>
            ) : (
              <div className="space-y-3">
                {reports.map((r) => (
                  <LenticularCard key={r.report_ref} report={r} />
                ))}
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
