import { defineWorkflowTool } from "eve/tools";
import { RetryableError, sleep } from "eve/workflow";
import { z } from "zod";

type CheckResult = { ok: boolean; status?: number; error?: string };

export default defineWorkflowTool({
  description:
    "Watch a URL until it responds with a 2xx status, checking every few minutes. Runs in the background; the result arrives when the URL is up or the checks run out.",
  inputSchema: z.object({
    url: z.url(),
    intervalMinutes: z.number().int().min(1).max(60).default(5),
    maxChecks: z.number().int().min(1).max(24).default(6),
  }),
  async *task({ url, intervalMinutes, maxChecks }) {
    "use workflow";
    const checks: CheckResult[] = [];
    for (let attempt = 1; attempt <= maxChecks; attempt++) {
      let result: CheckResult;
      try {
        result = await checkUrl(url);
      } catch (error) {
        // The step's own retries are exhausted; count this check as down and keep watching.
        result = { ok: false, error: error instanceof Error ? error.message : String(error) };
      }
      checks.push(result);
      yield { status: "checking", attempt, maxChecks, last: result };
      if (result.ok) return { url, up: true, checks };
      // Durable timer: the run holds no compute and survives restarts while it waits.
      if (attempt < maxChecks) await sleep(`${intervalMinutes}m`);
    }
    return { url, up: false, checks };
  },
});

async function checkUrl(url: string): Promise<CheckResult> {
  "use step";
  let response: Response;
  try {
    response = await fetch(url, { signal: AbortSignal.timeout(10_000) });
  } catch (error) {
    throw new RetryableError(`Request to ${url} failed: ${String(error)}`, { retryAfter: "10s" });
  }
  // Transient failures retry the step; any other status is a real answer.
  if (response.status === 429 || response.status >= 500) {
    throw new RetryableError(`${url} returned ${response.status}`, { retryAfter: "10s" });
  }
  return { ok: response.ok, status: response.status };
}
