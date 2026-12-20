import { createClient } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
import type { TransactionHash } from "genlayer-js/types";

export const DEFAULT_CONTRACT_ADDRESS =
  (import.meta.env.VITE_CONTRACT_ADDRESS as string | undefined)?.trim() ||
  "0x37ceC0E610374B65Fd37760546473818c69baFd3";

export const EXPLORER_BASE = "https://explorer-studio.genlayer.com/address";

export function normalizeTxId(value: unknown): string {
  if (typeof value === "string") return value;
  if (
    value &&
    typeof value === "object" &&
    "txId" in value &&
    typeof (value as { txId: unknown }).txId === "string"
  ) {
    return (value as { txId: string }).txId;
  }
  throw new Error("INVALID_TRANSACTION_ID");
}

export function normalizeMapRecord<T = Record<string, unknown>>(raw: unknown): T {
  if (raw instanceof Map) {
    const out: Record<string, unknown> = {};
    raw.forEach((v, k) => {
      out[String(k)] = typeof v === "bigint" ? Number(v) : v;
    });
    return out as T;
  }
  if (raw && typeof raw === "object") {
    return raw as T;
  }
  return {} as T;
}

export function isValidRawGithubCommitUrl(url: string): boolean {
  const clean = url.trim();
  const prefix = "https://raw.githubusercontent.com/";
  if (!clean.startsWith(prefix)) return false;
  const rest = clean.slice(prefix.length);
  if (/[@?#\\\s]/.test(rest)) return false;
  const parts = rest.split("/");
  if (parts.length < 4) return false;
  return /^[0-9a-f]{40}$/.test(parts[2]);
}

export function getReadClient() {
  return createClient({ chain: studionet });
}

export function getWalletClient(accountAddress: string) {
  return createClient({
    chain: studionet,
    account: accountAddress as `0x${string}`,
  });
}

export async function connectBrowserWallet(): Promise<string> {
  const eth = (window as unknown as { ethereum?: { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> } }).ethereum;
  if (!eth) {
    throw new Error("No Web3 wallet detected. Please install MetaMask or Rabby.");
  }
  const accounts = (await eth.request({ method: "eth_requestAccounts" })) as string[];
  if (!accounts || accounts.length === 0) {
    throw new Error("No wallet account authorized.");
  }
  return accounts[0];
}

export async function writeAndWaitAccepted(
  accountAddress: string,
  contractAddress: string,
  functionName: string,
  args: (string | number | boolean)[]
): Promise<{ txHash: string; statusName: string }> {
  const client = getWalletClient(accountAddress);
  const fees = await client.estimateTransactionFeesForWrite({
    address: contractAddress as `0x${string}`,
    functionName,
    args,
    value: 0n,
  });
  const rawTx = await client.writeContract({
    address: contractAddress as `0x${string}`,
    functionName,
    args,
    value: 0n,
    fees,
  });
  const txHash = normalizeTxId(rawTx);
  const receipt = await client.waitForTransactionReceipt({
    hash: txHash as TransactionHash,
    waitUntil: "decided",
    retries: 60,
    interval: 4000,
  });
  return {
    txHash,
    statusName: String((receipt as { statusName?: string }).statusName || "ACCEPTED"),
  };
}
