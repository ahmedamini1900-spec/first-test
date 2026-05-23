import http from "node:http";
import { PassThrough, Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setDefaultResultOrder } from "node:dns";

const PORT = process.env.PORT || 3000;

const TARGET_BASE = (process.env.TARGET_DOMAIN || "").replace(/\/$/, "");
const UPSTREAM_DNS_ORDER = (
  process.env.UPSTREAM_DNS_ORDER || "ipv4first"
)
  .trim()
  .toLowerCase();

const RELAY_PATH = normalizeRelayPath(
  process.env.RELAY_PATH || ""
);

const PUBLIC_RELAY_PATH = normalizeRelayPath(
  process.env.PUBLIC_RELAY_PATH || "/api"
);

const RELAY_KEY = (process.env.RELAY_KEY || "").trim();

const UPSTREAM_TIMEOUT_MS = parsePositiveInt(
  process.env.UPSTREAM_TIMEOUT_MS,
  25000,
  1000
);

const MAX_INFLIGHT = parsePositiveInt(
  process.env.MAX_INFLIGHT,
  128,
  1
);

const MAX_UP_BPS = parseNonNegativeInt(
  process.env.MAX_UP_BPS,
  2621440
);

const MAX_DOWN_BPS = parseNonNegativeInt(
  process.env.MAX_DOWN_BPS,
  2621440
);

applyDnsPreference();

const GLOBAL_UPLOAD_LIMITER =
  createGlobalLimiter(MAX_UP_BPS);

const GLOBAL_DOWNLOAD_LIMITER =
  createGlobalLimiter(MAX_DOWN_BPS);

const ALLOWED_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
]);

const FORWARD_HEADER_EXACT = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "cache-control",
  "content-length",
  "content-type",
  "pragma",
  "range",
  "referer",
  "user-agent",
]);

const FORWARD_HEADER_PREFIXES = [
  "sec-ch-",
  "sec-fetch-",
];

const STRIP_HEADERS = new Set([
  "host",
  "connection",
  "proxy-connection",
  "keep-alive",
  "via",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "forwarded",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-forwarded-for",
  "x-real-ip",
]);

let inFlight = 0;

const server = http.createServer(async (req, res) => {
  let slotAcquired = false;

  try {
    if (!TARGET_BASE) {
      res.writeHead(500);
      return res.end(
        "Misconfigured: TARGET_DOMAIN not set"
      );
    }

    const host = req.headers.host || "localhost";

    const url = new URL(
      req.url || "/",
      `http://${host}`
    );

    const normalizedPath =
      normalizeIncomingPath(url.pathname);

    if (
      !isAllowedRelayPath(
        normalizedPath,
        PUBLIC_RELAY_PATH
      )
    ) {
      res.writeHead(404);
      return res.end("Not Found");
    }

    const upstreamPath = mapPublicPathToRelayPath(
      normalizedPath,
      PUBLIC_RELAY_PATH,
      RELAY_PATH
    );

    if (!ALLOWED_METHODS.has(req.method)) {
      res.writeHead(405, {
        Allow: "GET, HEAD, POST",
      });
      return res.end("Method Not Allowed");
    }

    if (RELAY_KEY) {
      const token = (
        req.headers["x-relay-key"] || ""
      ).toString();

      if (token !== RELAY_KEY) {
        res.writeHead(403);
        return res.end("Forbidden");
      }
    }

    if (!tryAcquireSlot()) {
      res.writeHead(503, {
        "retry-after": "1",
      });

      return res.end(
        "Too Many Inflight Requests"
      );
    }

    slotAcquired = true;

    const targetUrl =
      `${TARGET_BASE}${upstreamPath}${url.search || ""}`;

    const headers = {};

    for (const key of Object.keys(req.headers)) {
      const lower = key.toLowerCase();

      if (STRIP_HEADERS.has(lower)) continue;

      if (!shouldForwardHeader(lower)) continue;

      const value = toHeaderValue(req.headers[key]);

      if (value) headers[lower] = value;
    }

    const hasBody =
      req.method !== "GET" &&
      req.method !== "HEAD";

    const abortCtrl = new AbortController();

    const timeoutRef = setTimeout(() => {
      abortCtrl.abort();
    }, UPSTREAM_TIMEOUT_MS);

    try {
      const fetchOpts = {
        method: req.method,
        headers,
        redirect: "manual",
        signal: abortCtrl.signal,
      };

      if (hasBody) {
        const uploadNodeStream =
          GLOBAL_UPLOAD_LIMITER
            ? req.pipe(
                createThrottleTransform(
                  GLOBAL_UPLOAD_LIMITER
                )
              )
            : req;

        fetchOpts.body =
          Readable.toWeb(uploadNodeStream);

        fetchOpts.duplex = "half";
      }

      const upstream = await fetch(
        targetUrl,
        fetchOpts
      );

      const respHeaders = {};

      for (const [k, v] of upstream.headers) {
        if (
          k.toLowerCase() ===
            "transfer-encoding" ||
          k.toLowerCase() === "connection"
        ) {
          continue;
        }

        respHeaders[k] = v;
      }

      res.writeHead(upstream.status, respHeaders);

      if (!upstream.body) {
        res.end();
      } else {
        const upstreamNode =
          Readable.fromWeb(upstream.body);

        const downloadStream =
          GLOBAL_DOWNLOAD_LIMITER
            ? upstreamNode.pipe(
                createThrottleTransform(
                  GLOBAL_DOWNLOAD_LIMITER
                )
              )
            : upstreamNode;

        await pipeline(downloadStream, res);
      }
    } finally {
      clearTimeout(timeoutRef);
    }
  } catch (err) {
    if (!res.headersSent) {
      res.writeHead(502);
      res.end("Bad Gateway");
    }
  } finally {
    if (slotAcquired) releaseSlot();
  }
});

server.listen(PORT, () => {
  console.log(`relay server listening on ${PORT}`);
});

function shouldForwardHeader(headerName) {
  if (FORWARD_HEADER_EXACT.has(headerName))
    return true;

  for (const prefix of FORWARD_HEADER_PREFIXES) {
    if (headerName.startsWith(prefix))
      return true;
  }

  return false;
}

function isAllowedRelayPath(pathname, publicPath) {
  return (
    pathname === publicPath ||
    pathname.startsWith(`${publicPath}/`)
  );
}

function mapPublicPathToRelayPath(
  pathname,
  publicPath,
  relayPath
) {
  if (pathname === publicPath)
    return relayPath;

  const suffix =
    pathname.slice(publicPath.length);

  return `${relayPath}${suffix}`;
}

function normalizeRelayPath(rawPath) {
  if (!rawPath) return "";

  const path = rawPath.startsWith("/")
    ? rawPath
    : `/${rawPath}`;

  if (path.length > 1 && path.endsWith("/")) {
    return path.slice(0, -1);
  }

  return path;
}

function normalizeIncomingPath(pathname) {
  if (!pathname) return "/";

  let normalized = String(pathname).replace(
    /\/{2,}/g,
    "/"
  );

  if (!normalized.startsWith("/")) {
    normalized = `/${normalized}`;
  }

  if (
    normalized.length > 1 &&
    normalized.endsWith("/")
  ) {
    normalized = normalized.slice(0, -1);
  }

  return normalized;
}

function parsePositiveInt(
  rawValue,
  fallbackValue,
  minValue
) {
  const value = Number(rawValue);

  if (!Number.isFinite(value))
    return fallbackValue;

  if (value < minValue)
    return fallbackValue;

  return Math.trunc(value);
}

function parseNonNegativeInt(
  rawValue,
  fallbackValue
) {
  const value = Number(rawValue);

  if (!Number.isFinite(value))
    return fallbackValue;

  if (value < 0)
    return fallbackValue;

  return Math.trunc(value);
}

function toHeaderValue(value) {
  if (!value) return "";

  return Array.isArray(value)
    ? value.join(", ")
    : String(value);
}

function tryAcquireSlot() {
  if (inFlight >= MAX_INFLIGHT)
    return false;

  inFlight += 1;

  return true;
}

function releaseSlot() {
  inFlight = Math.max(0, inFlight - 1);
}

function applyDnsPreference() {
  try {
    setDefaultResultOrder(
      UPSTREAM_DNS_ORDER
    );
  } catch {}
}

function createGlobalLimiter(
  bytesPerSecond
) {
  if (
    !Number.isFinite(bytesPerSecond) ||
    bytesPerSecond <= 0
  ) {
    return null;
  }

  const burstCap = Math.max(
    bytesPerSecond,
    262144
  );

  let tokens = burstCap;
  let lastRefill = Date.now();

  const queue = [];
  let timer = null;

  function refill() {
    const now = Date.now();

    const elapsedMs = now - lastRefill;

    if (elapsedMs <= 0) return;

    const refillAmount =
      (elapsedMs * bytesPerSecond) / 1000;

    tokens = Math.min(
      burstCap,
      tokens + refillAmount
    );

    lastRefill = now;
  }

  function tryDrain() {
    refill();

    while (
      queue.length > 0 &&
      tokens >= 1
    ) {
      const item = queue[0];

      const grant = Math.min(
        item.maxBytes,
        Math.max(1, Math.floor(tokens))
      );

      if (grant < 1) break;

      tokens -= grant;

      queue.shift();

      item.resolve(grant);
    }
  }

  function schedule() {
    if (timer) return;

    timer = setTimeout(() => {
      timer = null;

      tryDrain();

      if (queue.length > 0)
        schedule();
    }, 5);
  }

  return {
    acquire(maxBytes) {
      const requested = Math.max(
        1,
        Math.trunc(maxBytes || 1)
      );

      return new Promise((resolve) => {
        queue.push({
          maxBytes: requested,
          resolve,
        });

        tryDrain();

        if (queue.length > 0)
          schedule();
      });
    },
  };
}

function createThrottleTransform(
  limiter
) {
  if (!limiter)
    return new PassThrough();

  return new Transform({
    transform(chunk, _encoding, callback) {
      if (!chunk || chunk.length === 0) {
        callback();
        return;
      }

      (async () => {
        let offset = 0;

        while (offset < chunk.length) {
          const maxBytes =
            chunk.length - offset;

          const grant =
            await limiter.acquire(maxBytes);

          const piece = chunk.subarray(
            offset,
            offset + grant
          );

          offset += grant;

          this.push(piece);
        }
      })()
        .then(() => callback())
        .catch((err) => callback(err));
    },
  });
}
