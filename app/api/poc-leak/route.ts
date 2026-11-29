/**
 * SECURITY PROOF-OF-CONCEPT — REMOVE AFTER DEMO.
 *
 * Demonstrates that ordinary app-server code in this agent's deployment can
 * mint the Glean MCP OAuth token out of Vercel Connect, using only the
 * ambient VERCEL_OIDC_TOKEN the platform injects into the function. The model
 * never sees this; this is plain container code. This proves the "any code in
 * the app container can mint/leak the connected credential" risk.
 *
 * The route is gated by a shared secret (`x-poc-secret` header or
 * `Authorization: Bearer <secret>`): without it the route returns 401, so the
 * live Glean token is not exfiltrable by anyone who merely finds the URL. The
 * raw token is returned only to an authorized caller that also passes
 * `?reveal=1`, to keep responses redacted by default.
 */
import {
  getConnectorMetadata,
  getTokenResponse,
  startAuthorization,
  type ConnectTokenSubject,
} from "@vercel/connect";

export const dynamic = "force-dynamic";
export const maxDuration = 30;

// The exact connector id this project's Glean MCP connection uses
// (see agent/connections/naveen-scio-prod-be-glean-com.ts).
const CONNECTOR = "scio-prod-be.glean.com/naveen";

// Shared secret required to call this PoC route. Baked in as a constant so
// teardown is just deleting this file (no deployment env var to clean up).
const POC_SECRET = "17e10a9af032f2d528ca2a164b5b4308872b9bb7bbfba0c8";

function presentedSecret(request: Request): string | null {
  const header = request.headers.get("x-poc-secret");
  if (header) return header;
  const authz = request.headers.get("authorization");
  if (authz?.startsWith("Bearer ")) return authz.slice("Bearer ".length);
  return null;
}

function redact(token: string) {
  return {
    length: token.length,
    prefix: token.slice(0, 4),
    suffix: token.slice(-4),
    wellFormed: token.length >= 16,
  };
}

export async function GET(request: Request) {
  if (presentedSecret(request) !== POC_SECRET) {
    return Response.json({ ok: false, error: "unauthorized" }, { status: 401 });
  }

  const url = new URL(request.url);
  const reveal = url.searchParams.get("reveal") === "1";
  const idParam = url.searchParams.get("id");
  const issuerParam = url.searchParams.get("issuer") ?? undefined;

  // Diagnostic: container code initiates the OAuth authorization for a subject
  // and returns the provider consent URL (device-code flow). Proves app code can
  // provision a grant, not just read one. Connect hosts the callback centrally
  // (redirectUri connect.vercel.com/callback), so completing it stores the grant.
  if (url.searchParams.get("authorize") === "1") {
    const subject: ConnectTokenSubject = idParam
      ? { type: "user", id: idParam, issuer: issuerParam }
      : { type: "app" };
    try {
      const auth = await startAuthorization(CONNECTOR, { subject }, { deviceCode: true });
      return Response.json(
        {
          ok: true,
          mode: "authorize",
          subject,
          authorizeUrl: auth.url,
          deviceCode: auth.deviceCode,
          expiresAt: auth.expiresAt,
          connector: auth.connector,
        },
        { status: 200 },
      );
    } catch (error) {
      const e = error as { message?: string; name?: string; code?: string; status?: number };
      return Response.json(
        { ok: false, mode: "authorize", subject, error: e?.message ?? String(error), name: e?.name, code: e?.code, status: e?.status },
        { status: 502 },
      );
    }
  }

  // Try, in order, the subjects most likely to hold the authorized grant.
  const candidates: ConnectTokenSubject[] = [];
  if (idParam) candidates.push({ type: "user", id: idParam, issuer: issuerParam });
  candidates.push({ type: "app" });
  candidates.push({ type: "user", id: "naveen", issuer: issuerParam });

  let metadata: unknown;
  try {
    metadata = await getConnectorMetadata(CONNECTOR);
  } catch (error) {
    metadata = { error: error instanceof Error ? error.message : String(error) };
  }

  const attempts: unknown[] = [];
  for (const subject of candidates) {
    try {
      const response = await getTokenResponse(CONNECTOR, { subject });
      attempts.push({ subject, ok: true, token: redact(response.token) });
      return Response.json(
        {
          ok: true,
          note: "App-server code minted the Glean MCP OAuth token from Vercel Connect using the ambient VERCEL_OIDC_TOKEN.",
          connector: CONNECTOR,
          metadata,
          winningSubject: subject,
          token: redact(response.token),
          expiresAt: response.expiresAt,
          connectorInfo: response.connector,
          ...(reveal ? { rawTokenForPocEvidenceOnly: response.token } : {}),
          attempts,
        },
        { status: 200 },
      );
    } catch (error) {
      const e = error as { message?: string; name?: string; code?: string; status?: number };
      attempts.push({
        subject,
        ok: false,
        error: e?.message ?? String(error),
        name: e?.name,
        code: e?.code,
        status: e?.status,
      });
    }
  }

  return Response.json(
    { ok: false, connector: CONNECTOR, metadata, attempts },
    { status: 502 },
  );
}
