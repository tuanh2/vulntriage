import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  ShieldAlert,
  ShieldCheck,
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

type TabId = "scope" | "submit" | "triage" | "ack";

interface ScopeRecord {
  scope_ref: string;
  title: string;
  maintainer: string;
  scope_url: string;
  scope_digest: string;
  active: boolean;
}

interface ReportRecord {
  report_ref: string;
  scope_ref: string;
  title: string;
  researcher: string;
  report_url: string;
  report_digest: string;
  commitment: string;
  verdict: string;
  cvss_band: string;
  scope_digest_verified: boolean;
  report_digest_verified: boolean;
  full_coverage_verified: boolean;
  in_scope: boolean;
  has_repro_steps: boolean;
  reason: string;
  acknowledged: boolean;
  fix_commit: string;
  revoked: boolean;
}

const VERDICT_COLORS: Record<string, string> = {
  VALID_CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  VALID_HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  VALID_MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  VALID_LOW: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  OUT_OF_SCOPE: "bg-slate-700/40 text-slate-300 border-slate-600",
  INFORMATIONAL: "bg-slate-700/40 text-slate-300 border-slate-600",
  PENDING: "bg-indigo-500/15 text-indigo-300 border-indigo-500/40",
  AMBIGUOUS: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  SOURCE_UNAVAILABLE: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  PROVENANCE_MISMATCH: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  ANALYSIS_LIMIT_EXCEEDED: "bg-rose-500/15 text-rose-300 border-rose-500/40",
};

export default function App() {
  const [contractAddress, setContractAddress] = useState<string>(() => {
    return localStorage.getItem("vulntriage_contract") || DEFAULT_CONTRACT_ADDRESS;
  });
  const [addressInput, setAddressInput] = useState<string>(contractAddress);
  const [wallet, setWallet] = useState<string>("");
  const [activeTab, setActiveTab] = useState<TabId>("scope");

  const [totals, setTotals] = useState<{ scopes: number; reports: number }>({ scopes: 0, reports: 0 });
  const [scopes, setScopes] = useState<ScopeRecord[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);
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
          return normalizeMapRecord<ReportRecord>(rec);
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
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/20 border border-indigo-400/30">
              <ShieldAlert className="h-5 w-5 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight">VulnTriage</h1>
              <p className="text-xs text-slate-400">Decentralized Security Disclosure &amp; Severity Adjudication</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
              StudioNet
            </span>
            <a
              href={`${EXPLORER_BASE}/${contractAddress}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-mono text-slate-300 hover:border-indigo-400/50"
            >
              {contractAddress.slice(0, 8)}...{contractAddress.slice(-6)}
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
            <button
              onClick={handleConnect}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500 transition"
            >
              <Wallet className="h-3.5 w-3.5" />
              {wallet ? `${wallet.slice(0, 6)}...${wallet.slice(-4)}` : "Connect Wallet"}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6">
        {/* How it works + Live Stats */}
        <motion.section
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.25 }}
          className="grid gap-4 md:grid-cols-4"
        >
          <div className="md:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <p className="text-xs font-semibold uppercase tracking-wider text-indigo-400">Workflow</p>
            <p className="mt-1 text-sm text-slate-300">
              Register Scope → Submit Commit-Pinned PoC → Validator Consensus Triage → Fix &amp; Disclosure Gate
            </p>
            <div className="mt-3 flex items-center gap-2">
              <input
                value={addressInput}
                onChange={(e) => setAddressInput(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-mono text-slate-200"
                placeholder="0x..."
              />
              <button
                onClick={handleApplyContract}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium hover:bg-slate-700"
              >
                Sync
              </button>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <p className="text-xs text-slate-400">Registered Scopes</p>
            <p className="mt-2 text-2xl font-bold text-white">{totals.scopes}</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 flex items-start justify-between">
            <div>
              <p className="text-xs text-slate-400">Submitted Reports</p>
              <p className="mt-2 text-2xl font-bold text-white">{totals.reports}</p>
            </div>
            <button
              onClick={syncState}
              disabled={syncing}
              className="rounded-lg border border-slate-700 p-2 text-slate-300 hover:bg-slate-800"
              title="Refresh on-chain state"
            >
              <RefreshCw className={`h-4 w-4 ${syncing ? "animate-spin" : ""}`} />
            </button>
          </div>
        </motion.section>

        {/* Status / Error Banner */}
        <AnimatePresence>
          {(txStatus || errorMsg) && (
            <motion.div
              initial={{ opacity: 0, y: -6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              className={`rounded-xl border p-3.5 text-sm flex items-center justify-between gap-3 ${
                errorMsg
                  ? "border-rose-500/40 bg-rose-500/10 text-rose-200"
                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
              }`}
            >
              <div className="flex items-center gap-2 break-all">
                {errorMsg ? <AlertTriangle className="h-4 w-4 shrink-0" /> : <CheckCircle2 className="h-4 w-4 shrink-0" />}
                <span>{errorMsg || txStatus}</span>
              </div>
              {lastTxHash && (
                <span className="shrink-0 font-mono text-xs text-slate-300">
                  Tx: {lastTxHash.slice(0, 10)}...{lastTxHash.slice(-6)}
                </span>
              )}
            </motion.div>
          )}
        </AnimatePresence>

        {/* One Primary Action Stepper */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-5 flex flex-wrap gap-2 border-b border-slate-800 pb-3">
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
                  className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                    active
                      ? "bg-indigo-600 text-white"
                      : "bg-slate-950/70 text-slate-400 hover:text-slate-200 border border-slate-800"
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
                transition={{ duration: 0.18 }}
                onSubmit={handleRegisterScope}
                className="grid gap-4 md:grid-cols-2"
              >
                <input
                  required
                  value={scopeRef}
                  onChange={(e) => setScopeRef(e.target.value)}
                  placeholder="Scope Ref (e.g. vault-core-v1)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <input
                  required
                  value={scopeTitle}
                  onChange={(e) => setScopeTitle(e.target.value)}
                  placeholder="Scope Title"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <input
                  required
                  value={scopeUrl}
                  onChange={(e) => setScopeUrl(e.target.value)}
                  placeholder="https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/SECURITY.md"
                  className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                />
                <input
                  required
                  value={scopeDigest}
                  onChange={(e) => setScopeDigest(e.target.value)}
                  placeholder="Expected SHA-256 Digest (64 hex chars)"
                  className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                />
                <button
                  type="submit"
                  className="md:col-span-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500"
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
                transition={{ duration: 0.18 }}
                onSubmit={handleSubmitReport}
                className="grid gap-4 md:grid-cols-2"
              >
                <input
                  required
                  value={repRef}
                  onChange={(e) => setRepRef(e.target.value)}
                  placeholder="Report Ref (e.g. poc-reentrancy-01)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <input
                  required
                  value={repScopeRef}
                  onChange={(e) => setRepScopeRef(e.target.value)}
                  placeholder="Target Scope Ref (e.g. vault-core-v1)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <input
                  required
                  value={repTitle}
                  onChange={(e) => setRepTitle(e.target.value)}
                  placeholder="Vulnerability Summary Title"
                  className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <input
                  required
                  value={repUrl}
                  onChange={(e) => setRepUrl(e.target.value)}
                  placeholder="https://raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/poc.md"
                  className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                />
                <input
                  required
                  value={repDigest}
                  onChange={(e) => setRepDigest(e.target.value)}
                  placeholder="Expected Report SHA-256 Digest (64 hex chars)"
                  className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                />
                <button
                  type="submit"
                  className="md:col-span-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500"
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
                transition={{ duration: 0.18 }}
                onSubmit={handleAdjudicate}
                className="flex flex-col gap-4 sm:flex-row"
              >
                <input
                  required
                  value={triageRef}
                  onChange={(e) => setTriageRef(e.target.value)}
                  placeholder="Report Ref to adjudicate (e.g. poc-reentrancy-01)"
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500"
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
                transition={{ duration: 0.18 }}
                onSubmit={handleAcknowledge}
                className="grid gap-4 md:grid-cols-2"
              >
                <input
                  required
                  value={ackRef}
                  onChange={(e) => setAckRef(e.target.value)}
                  placeholder="Report Ref (e.g. poc-reentrancy-01)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
                <input
                  required
                  value={fixCommit}
                  onChange={(e) => setFixCommit(e.target.value)}
                  placeholder="Fix Commit SHA (40 hex chars)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                />
                <button
                  type="submit"
                  className="md:col-span-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500"
                >
                  Acknowledge Verified Fix
                </button>
              </motion.form>
            )}
          </AnimatePresence>
        </section>

        {/* Live On-Chain Records */}
        <section className="grid gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-300">
              Live Security Scopes ({scopes.length})
            </h2>
            {scopes.length === 0 ? (
              <p className="text-sm text-slate-500">No scopes registered yet on-chain.</p>
            ) : (
              <div className="space-y-3">
                {scopes.map((s) => (
                  <div key={s.scope_ref} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-indigo-300">{s.scope_ref}</span>
                      <span className={`rounded px-2 py-0.5 ${s.active ? "bg-emerald-500/15 text-emerald-300" : "bg-slate-800 text-slate-400"}`}>
                        {s.active ? "ACTIVE" : "INACTIVE"}
                      </span>
                    </div>
                    <p className="text-slate-200">{s.title}</p>
                    <p className="font-mono text-slate-500 break-all">SHA-256: {s.scope_digest}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
            <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-300">
              Live Triage Reports ({reports.length})
            </h2>
            {reports.length === 0 ? (
              <p className="text-sm text-slate-500">No vulnerability reports submitted yet on-chain.</p>
            ) : (
              <div className="space-y-3">
                {reports.map((r) => (
                  <div key={r.report_ref} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{r.report_ref}</span>
                      <span className={`rounded border px-2 py-0.5 font-semibold ${VERDICT_COLORS[r.verdict] || "bg-slate-800 text-slate-300"}`}>
                        {r.verdict}
                      </span>
                    </div>
                    <p className="text-slate-300">{r.title}</p>
                    <div className="flex flex-wrap gap-2 text-[11px] text-slate-400">
                      <span>Scope: {r.scope_ref}</span>
                      <span>•</span>
                      <span>Digests: {r.scope_digest_verified && r.report_digest_verified ? "Verified" : "Unverified"}</span>
                      <span>•</span>
                      <span>Full Coverage: {r.full_coverage_verified ? "Yes" : "No"}</span>
                      {r.acknowledged && (
                        <>
                          <span>•</span>
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ShieldCheck className="h-3 w-3" /> Fixed ({r.fix_commit.slice(0, 8)})
                          </span>
                        </>
                      )}
                    </div>
                    {r.reason && <p className="text-slate-400">{r.reason}</p>}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
