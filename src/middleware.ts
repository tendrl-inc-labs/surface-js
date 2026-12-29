import { checkSource, type PayloadSource, type SurfaceClient } from "./client.js";
import type { ScanResult } from "./models.js";

/**
 * True if the scan's threat level or recommended action is in `reject`.
 * `reject` must already be lowercased; the two vocabularies don't overlap.
 */
function rejected(
  reject: Set<string>,
  score: ScanResult["safetyScore"],
): boolean {
  return (
    reject.has(score.threatLevel.toLowerCase()) ||
    reject.has(score.recommendedAction.toLowerCase())
  );
}

/**
 * Options for configuring scan middleware behavior.
 */
export interface ScanMiddlewareOptions {
  /** Threat levels ("Malicious"/"Suspicious") or recommended actions ("Block"/"Review") to block, matched case-insensitively. Default: ["Block"], so whatever Surface recommends blocking (Malicious, Risky, a type the profile refuses) is rejected. */
  reject?: string[];

  /** Optional label for scans in history. Default: "middleware-scan". */
  label?: string;

  /** If true (default), pass requests through when scanner is unavailable. */
  failOpen?: boolean;

  /** Minimum body size to scan. Skip smaller payloads. Default: 0. */
  minSize?: number;

  /** Callback when a threat is detected, before the 403 is sent. */
  onThreat?: (info: { path: string; result: ScanResult }) => void;

  /** Callback when scanning fails (scanner down, timeout, etc.). */
  onError?: (info: { path: string; error: Error }) => void;

  /**
   * Who wrote the scanned body. "user_prompt" for a chat or agent endpoint your
   * own users type into: a prompt-injection match there is held for Review,
   * not blocked, unless the client is strict. "content" for text from
   * elsewhere that an agent will read. Omit if unknown.
   */
  source?: PayloadSource;
}

function sourceOptions(source: PayloadSource | undefined) {
  return checkSource(source) ? { context: { source } } : undefined;
}

/**
 * The request body as whatever parsed it left it: text, bytes, or a parsed
 * object. "" means there is no body; null means there is one that was not read.
 */
function parsedBody(req: any): string | Uint8Array | null {
  const { body, rawBody } = req;
  if (typeof body === "string" || body instanceof Uint8Array) {
    return body;
  }
  // Express 4 leaves {} behind when no parser matched.
  const filled = body && typeof body === "object" && Object.keys(body).length > 0;
  if (filled) {
    return JSON.stringify(body);
  }
  if (typeof rawBody === "string" || rawBody instanceof Uint8Array) {
    return rawBody;
  }
  const length = Number(req.headers?.["content-length"] ?? 0);
  if (length === 0 && !req.headers?.["transfer-encoding"]) {
    return "";
  }
  // body-parser sets _body once it has read the stream, so {} or [] is real.
  return req._body && body ? JSON.stringify(body) : null;
}

/**
 * Express/Connect middleware that scans request bodies for threats.
 *
 * Scans POST/PUT/PATCH request bodies using the payload scan endpoint.
 * Detected threats are blocked with a 403 JSON response.
 *
 * @example
 * ```ts
 * import { SurfaceClient, scanMiddleware } from "@tendrl/surface";
 *
 * const client = new SurfaceClient();
 * app.use("/agent", scanMiddleware(client));
 * ```
 */
export function scanMiddleware(
  client: SurfaceClient,
  options?: ScanMiddlewareOptions,
): (req: any, res: any, next: any) => void {
  const reject = new Set((options?.reject ?? ["Block"]).map((l) => l.toLowerCase()));
  const label = options?.label ?? "middleware-scan";
  const failOpen = options?.failOpen ?? true;
  const minSize = options?.minSize ?? 0;
  const scanOpts = sourceOptions(options?.source);
  let warned = false;

  return async (req: any, res: any, next: any) => {
    // Only scan methods with bodies
    const method = (req.method || "").toUpperCase();
    if (!["POST", "PUT", "PATCH"].includes(method)) {
      return next();
    }

    const payload = parsedBody(req);
    if (payload === null) {
      // There is a body, but nothing here can read it: no parser ran for this
      // content type. Say so instead of letting it through as if scanned.
      const error = new Error(
        "Surface: request body not scanned. Mount scanMiddleware after a body parser that reads this content type, e.g. express.raw({ type: \"*/*\" }).",
      );
      if (options?.onError) {
        options.onError({ path: req.path || req.url, error });
      } else if (!warned) {
        warned = true;
        console.warn(error.message);
      }
      return failOpen ? next() : res.status(503).json({ error: "security scan unavailable" });
    }

    if (payload.length === 0 || payload.length < minSize) {
      return next();
    }

    try {
      const result = await client.scanPayload(payload, label, scanOpts);

      if ("safetyScore" in result && rejected(reject, result.safetyScore)) {
        if (options?.onThreat) {
          options.onThreat({ path: req.path || req.url, result });
        }
        const scanId = result.requestId || "";
        if (scanId) {
          res.setHeader("X-Surface-Scan-Id", scanId);
        }
        return res.status(403).json({
          error: "request blocked by security scan",
          threatLevel: result.safetyScore.threatLevel,
          threat: result.safetyScore.primaryThreat,
        });
      }

      // Add scan ID to request for downstream visibility
      if ("requestId" in result && result.requestId) {
        req.headers["x-surface-scan-id"] = result.requestId;
      }
    } catch (err: any) {
      if (options?.onError) {
        options.onError({ path: req.path || req.url, error: err });
      }
      if (!failOpen) {
        return res.status(503).json({ error: "security scan unavailable" });
      }
    }

    next();
  };
}

/**
 * Options for the safe fetch wrapper.
 */
export interface SafeFetchOptions extends ScanMiddlewareOptions {
  /** Scan outgoing request bodies. Default: true. */
  scanRequest?: boolean;

  /** Scan incoming response bodies. Default: false. */
  scanResponse?: boolean;
}

/**
 * Creates a fetch wrapper that automatically scans request and/or response bodies.
 *
 * Drop-in replacement for `fetch` — scans payloads transparently.
 * Use this in agents that call other agents to scan everything flowing between them.
 *
 * @example
 * ```ts
 * const safeFetch = createSafeFetch(client);
 *
 * // Use like normal fetch — scanning happens automatically
 * const res = await safeFetch("https://agent-b.example.com/api/chat", {
 *   method: "POST",
 *   body: JSON.stringify({ message: userInput }),
 * });
 * ```
 */
export function createSafeFetch(
  client: SurfaceClient,
  options?: SafeFetchOptions,
): typeof globalThis.fetch {
  const reject = new Set((options?.reject ?? ["Block"]).map((l) => l.toLowerCase()));
  const label = options?.label ?? "middleware-scan";
  const failOpen = options?.failOpen ?? true;
  const scanRequest = options?.scanRequest ?? true;
  const scanResponse = options?.scanResponse ?? false;
  const requestOpts = sourceOptions(options?.source);
  // A response is content the agent is about to read.
  const responseOpts = { context: { source: "content" as const } };

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;

    // Scan outgoing request body. Building the Request first turns every body
    // type (FormData, Blob, URLSearchParams, typed arrays, a Request passed as
    // input) into the bytes that will actually be sent.
    let outgoing: Request | undefined;
    if (scanRequest && (init?.body != null || (input instanceof Request && input.body))) {
      const streaming = init?.body instanceof ReadableStream;
      outgoing = new Request(input, streaming ? ({ ...init, duplex: "half" } as RequestInit) : init);
      try {
        const bytes = new Uint8Array(await outgoing.clone().arrayBuffer());
        if (bytes.length > 0) {
          const result = await client.scanPayload(bytes, label, requestOpts);
          if ("safetyScore" in result && rejected(reject, result.safetyScore)) {
            if (options?.onThreat) {
              options.onThreat({ path: url, result });
            }
            throw new Error(
              `Surface: outgoing request blocked — ${result.safetyScore.threatLevel}: ${result.safetyScore.primaryThreat}`,
            );
          }
        }
      } catch (err: any) {
        if (err.message?.startsWith("Surface:")) throw err;
        if (options?.onError) {
          options.onError({ path: url, error: err });
        }
        if (!failOpen) {
          throw new Error("Surface: security scan unavailable");
        }
      }
    }

    // Make the actual request. What was scanned is what goes out; `dispatcher`
    // is a Node-only option a Request does not carry.
    const dispatcher = (init as any)?.dispatcher;
    const response = outgoing
      ? await globalThis.fetch(outgoing, dispatcher ? ({ dispatcher } as RequestInit) : undefined)
      : await globalThis.fetch(input, init);

    // Scan incoming response body
    if (scanResponse && response.ok) {
      try {
        const responseBody = await response.clone().text();
        if (responseBody.length > 0) {
          const result = await client.scanPayload(responseBody, label, responseOpts);
          if ("safetyScore" in result && rejected(reject, result.safetyScore)) {
            if (options?.onThreat) {
              options.onThreat({ path: url, result });
            }
            throw new Error(
              `Surface: response blocked — ${result.safetyScore.threatLevel}: ${result.safetyScore.primaryThreat}`,
            );
          }
        }
      } catch (err: any) {
        if (err.message?.startsWith("Surface:")) throw err;
        if (options?.onError) {
          options.onError({ path: url, error: err });
        }
        if (!failOpen) {
          throw new Error("Surface: security scan unavailable");
        }
      }
    }

    return response;
  };
}
