// Pure-ESM Durable Workflow Engine for FreeRedirect 5.0 "Sovereign".
// Inspired by step-based durable execution (checkpointing, automatic retries with
// exponential backoff, pause/resume human-in-the-loop approval gates, zero npm deps).
// 100% pure ES module: zero XPCOM, zero DOM, zero network I/O.

/**
 * Error signaling a permanent failure that should stop the workflow immediately
 * without wasting retries.
 */
export class WorkflowFatalError extends Error {
  constructor(message, cause = null) {
    super(message);
    this.name = "WorkflowFatalError";
    if (cause) this.cause = cause;
  }
}

/**
 * Signal thrown by a step (or emitted declaratively via pauseBefore/pauseAfter)
 * to suspend execution at a durable checkpoint awaiting operator review/approval.
 */
export class WorkflowSuspendSignal extends Error {
  constructor(reason = "Approval required", payload = null) {
    super(reason);
    this.name = "WorkflowSuspendSignal";
    this.reason = reason;
    this.payload = payload;
  }
}

/**
 * Helper to trigger a clean pause/approval gate inside custom step handlers.
 */
export function suspendWorkflow(reason = "Approval required", payload = null) {
  throw new WorkflowSuspendSignal(reason, payload);
}

/**
 * Deep-clone a JSON-serializable object safely.
 */
function cloneJson(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function genRunId() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  return `wf-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

/**
 * Built-in durable email engineering workflow presets.
 */
export const BUILTIN_WORKFLOW_PRESETS = Object.freeze({
  "stealth-redirect-and-sign": {
    name: "stealth-redirect-and-sign",
    description: "Inspect forensics, strip intermediary traces/Resent-* headers, optionally DKIM-sign, lint, and pause for review before send.",
    buildSteps(params = {}) {
      const steps = [
        { id: "inspect", tool: "inspect_forensics", args: {} },
        {
          id: "redirect",
          tool: "plan_stealth_redirect",
          args: {
            ...(params.to ? { to: params.to } : {}),
            ...(params.date ? { date: params.date } : {}),
            ...(params.subject ? { subject: params.subject } : {}),
            ...(typeof params.newBodyText === "string" ? { newBodyText: params.newBodyText } : {}),
            ...(params.messageIdDomain ? { messageIdDomain: params.messageIdDomain } : {}),
            ...(params.removeHeaders ? { removeHeaders: params.removeHeaders } : {}),
            expertMode: !!params.expertMode,
          },
        },
      ];
      if (params.dkimDomain && params.dkimSelector && params.dkimPrivateKey) {
        steps.push({
          id: "sign",
          tool: "sign_dkim",
          args: {
            domain: params.dkimDomain,
            selector: params.dkimSelector,
            privateKey: params.dkimPrivateKey,
            algorithm: params.dkimAlgorithm || "rsa-sha256",
            canon: params.dkimCanon || "relaxed/relaxed",
            expertAllowNoFrom: !!params.expertMode,
          },
        });
      }
      steps.push({
        id: "lint",
        tool: "lint_email",
        args: {
          expertMode: !!params.expertMode,
          dkimEnabled: !!(params.dkimDomain && params.dkimSelector && params.dkimPrivateKey),
        },
        pauseAfter: params.pauseForApproval === true,
        pauseReason: "Review final scrubbed/signed RFC 5322 wire bytes before live send.",
      });
      return steps;
    },
  },
  "forensic-scrub-and-lint": {
    name: "forensic-scrub-and-lint",
    description: "Analyze headers/canaries/hops, scrub trackers/watermarks/EXIF metadata, and verify RFC 5322 lint.",
    buildSteps(params = {}) {
      return [
        { id: "forensics_before", tool: "inspect_forensics", args: {} },
        {
          id: "scrub",
          tool: "scrub_email",
          args: {
            stripReceived: params.stripReceived !== false,
            keepTransport: !!params.keepTransport,
            stripClient: params.stripClient !== false,
            stripPixels: !!params.stripPixels,
            stripUtm: params.stripUtm !== false,
            unwrapLinks: params.unwrapLinks !== false,
            stripCanaries: params.stripCanaries !== false,
            stripExif: params.stripExif !== false,
            keepExifOrientation: !!params.keepExifOrientation,
            regenMessageId: !!params.regenMessageId,
            messageIdDomain: params.messageIdDomain || "",
          },
        },
        { id: "lint", tool: "lint_email", args: { expertMode: !!params.expertMode } },
      ];
    },
  },
  "dns-full-domain-audit": {
    name: "dns-full-domain-audit",
    description: "Lint SPF, build hardened DMARCbis (RFC 9989), plan DKIM rotation, generate MTA-STS/TLS-RPT/BIMI bundle, and export BIND zone.",
    buildSteps(params = {}) {
      const domain = params.domain || "example.org";
      const spfRecord = params.spfRecord || "v=spf1 ~all";
      return [
        { id: "spf_lint", tool: "dns_studio", args: { op: "spf_lint", params: { record: spfRecord } } },
        {
          id: "dmarc_build",
          tool: "dns_studio",
          args: {
            op: "dmarc_build",
            params: {
              p: params.p || "reject",
              np: params.np || "reject",
              adkim: params.adkim || "s",
              aspf: params.aspf || "s",
              rua: params.rua || `mailto:dmarc@${domain}`,
            },
          },
        },
        {
          id: "dkim_rotation",
          tool: "dns_studio",
          args: {
            op: "dkim_rotation_plan",
            params: {
              domain,
              oldSelector: params.oldSelector || "s1",
              newSelector: params.newSelector || "s2",
              includeEd25519: params.includeEd25519 !== false,
            },
          },
        },
        {
          id: "companions",
          tool: "dns_studio",
          args: {
            op: "companion_bundle",
            params: {
              domain,
              mode: params.mtaStsMode || "testing",
              mxPatterns: params.mxPatterns || `mail.${domain}`,
              tlsRptRua: params.tlsRptRua || `mailto:tlsrpt@${domain}`,
            },
          },
        },
      ];
    },
  },
  "print-or-fax-package": {
    name: "print-or-fax-package",
    description: "Scrub message trackers, format for Email-to-Print, Email-to-Fax, JetDirect 9100, or LPR 515, and verify output lint.",
    buildSteps(params = {}) {
      return [
        { id: "scrub", tool: "scrub_email", args: { stripCanaries: true, stripExif: false } },
        {
          id: "format",
          tool: "format_print_fax",
          args: {
            mode: params.mode || "email-print",
            subject: params.subject || "Print/Fax Job",
            faxNumber: params.faxNumber || "",
            presetId: params.presetId || "rfc3192",
            customDomain: params.customDomain || "",
            coverToName: params.coverToName || "",
            host: params.host || "printer.local",
            queue: params.queue || "lp",
          },
        },
      ];
    },
  },
});

/**
 * Create a JSON-serializable durable workflow run checkpoint.
 */
export function createWorkflowRun({
  name = "custom",
  steps = [],
  initialState = {},
  runId = "",
} = {}) {
  const now = new Date().toISOString();
  const normalizedSteps = (Array.isArray(steps) ? steps : []).map((s, idx) => ({
    id: String(s?.id || `step_${idx + 1}`),
    tool: String(s?.tool || ""),
    args: s?.args && typeof s.args === "object" ? cloneJson(s.args) : {},
    maxRetries: s?.maxRetries !== undefined ? Number(s.maxRetries) : undefined,
    pauseBefore: !!s?.pauseBefore,
    pauseAfter: !!s?.pauseAfter,
    pauseReason: s?.pauseReason ? String(s.pauseReason) : "",
  }));

  const state = cloneJson(initialState && typeof initialState === "object" ? initialState : {}) || {};
  if (!state.outputs || typeof state.outputs !== "object") state.outputs = {};

  return {
    version: 1,
    runId: runId || genRunId(),
    name: String(name || "custom"),
    status: "pending",
    cursor: 0,
    steps: normalizedSteps,
    state,
    history: [],
    _approvedStepIds: [],
    suspendReason: null,
    error: null,
    createdAt: now,
    updatedAt: now,
  };
}

/**
 * Execute a durable workflow run from its saved cursor with retry/backoff and pause gates.
 * Returns the updated JSON-serializable checkpoint.
 */
export async function runWorkflow(run, executeStep, opts = {}) {
  if (!run || !Array.isArray(run.steps)) {
    throw new WorkflowFatalError("Invalid workflow run object: missing steps array.");
  }
  if (typeof executeStep !== "function") {
    throw new WorkflowFatalError("runWorkflow requires an executeStep function.");
  }

  const maxStepRetries = opts.maxStepRetries !== undefined ? Math.max(0, Number(opts.maxStepRetries)) : 2;
  const baseBackoffMs = opts.baseBackoffMs !== undefined ? Math.max(0, Number(opts.baseBackoffMs)) : 25;
  const sleep = typeof opts.sleep === "function" ? opts.sleep : (ms) => new Promise(r => setTimeout(r, ms));
  const onStep = typeof opts.onStep === "function" ? opts.onStep : null;

  const checkpoint = cloneJson(run);
  if (!Array.isArray(checkpoint._approvedStepIds)) checkpoint._approvedStepIds = [];
  if (!Array.isArray(checkpoint.history)) checkpoint.history = [];
  if (!checkpoint.state || typeof checkpoint.state !== "object") checkpoint.state = {};
  if (!checkpoint.state.outputs || typeof checkpoint.state.outputs !== "object") checkpoint.state.outputs = {};

  if (checkpoint.status === "completed" || checkpoint.status === "cancelled") {
    return checkpoint;
  }

  checkpoint.status = "running";
  checkpoint.suspendReason = null;
  checkpoint.error = null;
  checkpoint.updatedAt = new Date().toISOString();

  for (let i = Number(checkpoint.cursor) || 0; i < checkpoint.steps.length; i++) {
    const step = checkpoint.steps[i];
    checkpoint.cursor = i;

    if (step.pauseBefore && !checkpoint._approvedStepIds.includes(step.id)) {
      checkpoint.status = "suspended";
      checkpoint.suspendReason = step.pauseReason || `Approval required before step "${step.id}"`;
      checkpoint.updatedAt = new Date().toISOString();
      return checkpoint;
    }

    const retriesAllowed = step.maxRetries !== undefined ? Math.max(0, Number(step.maxRetries)) : maxStepRetries;
    let lastErr = null;
    let stepResult = null;
    let succeeded = false;
    let attempts = 0;

    for (let attempt = 0; attempt <= retriesAllowed; attempt++) {
      attempts = attempt + 1;
      try {
        stepResult = await executeStep(step, checkpoint.state, {
          attempt,
          stepIndex: i,
          runId: checkpoint.runId,
        });
        succeeded = true;
        break;
      } catch (err) {
        if (err instanceof WorkflowSuspendSignal || err?.name === "WorkflowSuspendSignal") {
          checkpoint.status = "suspended";
          checkpoint.suspendReason = err.reason || err.message || `Suspended at step "${step.id}"`;
          checkpoint.updatedAt = new Date().toISOString();
          return checkpoint;
        }
        lastErr = err;
        if (err instanceof WorkflowFatalError || err?.name === "WorkflowFatalError") {
          break;
        }
        if (attempt < retriesAllowed && baseBackoffMs > 0) {
          await sleep(baseBackoffMs * (2 ** attempt));
        }
      }
    }

    if (!succeeded) {
      const errMsg = lastErr?.message || String(lastErr || "Unknown step error");
      const failEntry = {
        stepIndex: i,
        id: step.id,
        tool: step.tool,
        ok: false,
        attempts,
        error: errMsg,
        finishedAt: new Date().toISOString(),
      };
      checkpoint.history.push(failEntry);
      checkpoint.status = "failed";
      checkpoint.error = errMsg;
      checkpoint.updatedAt = new Date().toISOString();
      onStep?.(failEntry);
      return checkpoint;
    }

    // Merge returned state updates cleanly
    checkpoint.state.outputs[step.id] = stepResult;
    if (stepResult && typeof stepResult === "object") {
      if (typeof stepResult.rawEmail === "string") {
        checkpoint.state.rawEmail = stepResult.rawEmail;
      }
      if (stepResult.statePatch && typeof stepResult.statePatch === "object") {
        Object.assign(checkpoint.state, stepResult.statePatch);
      }
    }

    const okEntry = {
      stepIndex: i,
      id: step.id,
      tool: step.tool,
      ok: true,
      attempts,
      summary: stepResult && typeof stepResult === "object"
        ? (stepResult.error || `bytes=${stepResult.bytes ?? "n/a"}`)
        : "ok",
      finishedAt: new Date().toISOString(),
    };
    checkpoint.history.push(okEntry);
    checkpoint.cursor = i + 1;
    checkpoint.updatedAt = new Date().toISOString();
    onStep?.(okEntry);

    if (step.pauseAfter && !checkpoint._approvedStepIds.includes(`${step.id}:after`)) {
      checkpoint.status = "suspended";
      checkpoint.suspendReason = step.pauseReason || `Paused after step "${step.id}" for review`;
      checkpoint.updatedAt = new Date().toISOString();
      return checkpoint;
    }
  }

  checkpoint.status = "completed";
  checkpoint.suspendReason = null;
  checkpoint.error = null;
  checkpoint.updatedAt = new Date().toISOString();
  return checkpoint;
}

/**
 * Resume a suspended (or failed) durable workflow checkpoint.
 * Completed steps strictly before `cursor` are never re-executed.
 */
export async function resumeWorkflow(checkpoint, {
  approval = true,
  approveStepId = "",
  patchState = null,
  executeStep,
  ...opts
} = {}) {
  const next = cloneJson(checkpoint);
  if (!Array.isArray(next._approvedStepIds)) next._approvedStepIds = [];

  if (!approval) {
    next.status = "cancelled";
    next.suspendReason = "Rejected by operator";
    next.updatedAt = new Date().toISOString();
    return next;
  }

  if (approveStepId) {
    if (!next._approvedStepIds.includes(approveStepId)) next._approvedStepIds.push(approveStepId);
  }
  const curStep = next.steps?.[next.cursor];
  if (curStep?.pauseBefore && !next._approvedStepIds.includes(curStep.id)) {
    next._approvedStepIds.push(curStep.id);
  }
  const prevStep = next.steps?.[(Number(next.cursor) || 0) - 1];
  if (prevStep?.pauseAfter && !next._approvedStepIds.includes(`${prevStep.id}:after`)) {
    next._approvedStepIds.push(`${prevStep.id}:after`);
  }

  if (patchState && typeof patchState === "object") {
    next.state = { ...(next.state || {}), ...cloneJson(patchState) };
  }

  next.status = "pending";
  next.suspendReason = null;
  next.error = null;
  next.updatedAt = new Date().toISOString();

  return runWorkflow(next, executeStep, opts);
}
