import { isAllowlisted, matchExtraBlockPatterns, matchRouterModel, matchRouterProvider } from "./matchers.js";
import type { GuardVerdict, RouterPolicyOptions } from "./types.js";

// LiteLLM accepts both {model: name} and {name: [alternate, ...]}.
export function fallbackModels(entry: object): string[] {
  const models: string[] = [];
  for (const [key, value] of Object.entries(entry)) {
    if (key === "model" && typeof value === "string") models.push(value);
    else if (Array.isArray(value)) {
      models.push(key);
      for (const item of value) if (typeof item === "string") models.push(item);
    } else models.push(key);
  }
  return models;
}

function isModelBlockedByPolicy(
  modelValue: string,
  policy?: RouterPolicyOptions
): boolean {
  if (isAllowlisted([modelValue], policy?.allowlist)) {
    return false;
  }
  if (matchRouterModel(modelValue) !== null) {
    return true;
  }
  return (
    matchExtraBlockPatterns(
      [{ signal: "body.model", value: modelValue }],
      policy?.extraBlockPatterns
    ) !== null
  );
}

export function resolveOriginalModelHeader(
  parsedObject: Record<string, unknown> | null,
  verdict: GuardVerdict
): string | undefined {
  if (
    (verdict.matchedSignal === "body.models" ||
      verdict.matchedSignal === "body.fallbacks") &&
    verdict.matchedValue
  ) {
    return verdict.matchedValue;
  }
  if (parsedObject && typeof parsedObject.model === "string") {
    return parsedObject.model;
  }
  return undefined;
}

export function rewriteFallbackBody(
  originalObj: Record<string, unknown>,
  fallbackModel: string,
  verdict: GuardVerdict,
  policy?: RouterPolicyOptions
): Record<string, unknown> {
  const rewritten: Record<string, unknown> = {
    ...originalObj,
  };

  const triggeredByListOnly =
    verdict.matchedSignal === "body.models" || verdict.matchedSignal === "body.fallbacks";

  if (typeof rewritten.model === "string") {
    if (!triggeredByListOnly || isModelBlockedByPolicy(rewritten.model, policy)) {
      rewritten.model = fallbackModel;
    }
  } else if (!Array.isArray(rewritten.models)) {
    rewritten.model = fallbackModel;
  }

  if (Array.isArray(rewritten.models)) {
    const cleaned: unknown[] = [];
    for (const item of rewritten.models) {
      if (typeof item === "string" && isModelBlockedByPolicy(item, policy)) {
        if (!cleaned.includes(fallbackModel)) {
          cleaned.push(fallbackModel);
        }
      } else {
        if (typeof item === "string" && item === fallbackModel && cleaned.includes(fallbackModel)) {
          continue;
        }
        cleaned.push(item);
      }
    }
    rewritten.models = cleaned.length > 0 ? cleaned : [fallbackModel];
  }

  if (Array.isArray(rewritten.fallbacks)) {
    const cleanedFallbacks: unknown[] = [];
    for (const entry of rewritten.fallbacks) {
      if (typeof entry === "string") {
        if (!isModelBlockedByPolicy(entry, policy)) {
          cleanedFallbacks.push(entry);
        } else if (!cleanedFallbacks.includes(fallbackModel)) {
          cleanedFallbacks.push(fallbackModel);
        }
      } else if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        if (!fallbackModels(entry).some((model) => isModelBlockedByPolicy(model, policy))) {
          cleanedFallbacks.push(entry);
        }
      } else {
        cleanedFallbacks.push(entry);
      }
    }
    rewritten.fallbacks = cleanedFallbacks;
  }

  if ("provider" in rewritten && matchRouterProvider(rewritten.provider) !== null) {
    if (typeof rewritten.provider === "string" || Array.isArray(rewritten.provider)) {
      delete rewritten.provider;
    } else if (rewritten.provider && typeof rewritten.provider === "object") {
      const provObj = { ...(rewritten.provider as Record<string, unknown>) };
      const stripList = (val: unknown): unknown =>
        Array.isArray(val)
          ? val.filter((item) => typeof item !== "string" || matchRouterProvider(item) === null)
          : val;
      if (Array.isArray(provObj.only)) {
        const filtered = stripList(provObj.only) as unknown[];
        if (filtered.length === 0) {
          delete provObj.only;
        } else {
          provObj.only = filtered;
        }
      }
      if (Array.isArray(provObj.order)) {
        const filtered = stripList(provObj.order) as unknown[];
        if (filtered.length === 0) {
          delete provObj.order;
        } else {
          provObj.order = filtered;
        }
      }
      for (const k of ["name", "id", "slug", "provider"]) {
        if (typeof provObj[k] === "string" && matchRouterProvider(provObj[k]) !== null) {
          delete provObj[k];
        }
      }
      if (Object.keys(provObj).length === 0) {
        delete rewritten.provider;
      } else {
        rewritten.provider = provObj;
      }
    }
  }

  return rewritten;
}
