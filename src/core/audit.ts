import type { GuardVerdict, RouterMode } from "./types.js";

export function applyAudit(verdict: GuardVerdict, mode?: RouterMode): GuardVerdict {
  if (mode !== "audit" || verdict.allowed) return verdict;
  return { ...verdict, action: "audit", allowed: true, statusCode: 200, code: "would_block" };
}
