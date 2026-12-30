/**
 * KESCO WFM Shared Sync Backend — Cloudflare Worker + Private R2 Bucket
 * ---------------------------------------------------------------------
 * Pairs with GitHub Pages (psxlabs.github.io) so when an authorized user
 * enters UPLOAD_PASSWORD and clicks "Publish Full Data for Everyone",
 * the uploaded snapshot is saved in R2 and served to every teammate 24/7.
 *
 * Required Bindings / Secrets in Cloudflare Worker Settings:
 *   1. R2 Bucket binding:  SNAPSHOT_BUCKET   (point to a PRIVATE R2 bucket)
 *   2. Secret env var:     UPLOAD_PASSWORD   (your chosen upload password)
 *   3. Optional env var:   ALLOWED_ORIGIN    (e.g. https://psxlabs.github.io; defaults to *)
 */

const OBJECT_KEY = "kesco/snapshot.bin";

function corsHeaders(env) {
  const origin = (env && env.ALLOWED_ORIGIN) ? env.ALLOWED_ORIGIN : "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Snapshot-Mode, X-Source-Label",
    "Access-Control-Expose-Headers": "ETag, X-Snapshot-Mode, X-Snapshot-Version, X-Updated-At, X-Source-Label"
  };
}

function jsonResp(env, status, obj) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      ...corsHeaders(env),
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

async function sha256Bytes(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

async function verifyPassword(request, env) {
  if (!env.UPLOAD_PASSWORD) {
    return { ok: false, status: 500, error: "Server UPLOAD_PASSWORD secret not configured" };
  }
  const auth = request.headers.get("Authorization") || "";
  const spaceIdx = auth.indexOf(" ");
  if (spaceIdx === -1 || auth.slice(0, spaceIdx).toLowerCase() !== "bearer") {
    return { ok: false, status: 401, error: "Missing Bearer password" };
  }
  const provided = auth.slice(spaceIdx + 1).trim();
  if (!provided) return { ok: false, status: 401, error: "Empty password" };

  const a = await sha256Bytes(provided);
  const b = await sha256Bytes(String(env.UPLOAD_PASSWORD));
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  if (diff !== 0) return { ok: false, status: 401, error: "Invalid upload password" };
  return { ok: true };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(env) });
    }

    if (!env.SNAPSHOT_BUCKET) {
      return jsonResp(env, 500, { ok: false, error: "R2 binding SNAPSHOT_BUCKET not configured" });
    }

    if (path === "/api/status" && method === "GET") {
      const head = await env.SNAPSHOT_BUCKET.head(OBJECT_KEY);
      if (!head) {
        return jsonResp(env, 200, { ok: true, hasSnapshot: false, authRequired: true });
      }
      const cm = head.customMetadata || {};
      return jsonResp(env, 200, {
        ok: true,
        hasSnapshot: true,
        mode: cm.mode || "full",
        size: head.size,
        version: cm.version || head.etag || String(head.size),
        updatedAt: cm.updatedAt || (head.uploaded ? head.uploaded.toISOString() : ""),
        sourceLabel: cm.sourceLabel || "Shared Snapshot",
        authRequired: true
      });
    }

    if (path === "/api/verify-password" && method === "POST") {
      const chk = await verifyPassword(request, env);
      if (!chk.ok) return jsonResp(env, chk.status, { ok: false, error: chk.error });
      return jsonResp(env, 200, { ok: true });
    }

    if (path === "/api/snapshot" && (method === "GET" || method === "HEAD")) {
      const obj = method === "HEAD"
        ? await env.SNAPSHOT_BUCKET.head(OBJECT_KEY)
        : await env.SNAPSHOT_BUCKET.get(OBJECT_KEY);
      if (!obj) return jsonResp(env, 404, { ok: false, error: "No snapshot published yet." });
      const cm = obj.customMetadata || {};
      const headers = {
        ...corsHeaders(env),
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
        "Content-Length": String(obj.size),
        "ETag": `"${cm.version || obj.etag || obj.size}"`,
        "X-Snapshot-Mode": cm.mode || "full",
        "X-Snapshot-Version": cm.version || obj.etag || String(obj.size),
        "X-Updated-At": cm.updatedAt || (obj.uploaded ? obj.uploaded.toISOString() : ""),
        "X-Source-Label": cm.sourceLabel || "Shared Snapshot"
      };
      return new Response(method === "HEAD" ? null : obj.body, { status: 200, headers });
    }

    if (path === "/api/snapshot" && method === "POST") {
      const chk = await verifyPassword(request, env);
      if (!chk.ok) return jsonResp(env, chk.status, { ok: false, error: chk.error });

      const maxBytes = (Number(env.MAX_UPLOAD_MB) || 95) * 1024 * 1024;
      const cl = Number(request.headers.get("Content-Length") || 0);
      if (cl > maxBytes) {
        return jsonResp(env, 413, { ok: false, error: `Upload exceeds ${Math.round(maxBytes / 1048576)} MB limit` });
      }

      const bodyBuf = await request.arrayBuffer();
      if (!bodyBuf.byteLength) return jsonResp(env, 400, { ok: false, error: "Empty upload" });
      if (bodyBuf.byteLength > maxBytes) {
        return jsonResp(env, 413, { ok: false, error: `Upload exceeds ${Math.round(maxBytes / 1048576)} MB limit` });
      }

      const head = new Uint8Array(bodyBuf, 0, Math.min(8, bodyBuf.byteLength));
      const isGz = head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b;
      const isKbn = head.length >= 4 && head[0] === 75 && head[1] === 66 && head[2] === 78 && head[3] === 49;
      const isJson = head.length >= 1 && (head[0] === 123 || head[0] === 32);
      if (!isGz && !isKbn && !isJson) {
        return jsonResp(env, 400, { ok: false, error: "Invalid snapshot payload" });
      }

      const mode = (request.headers.get("X-Snapshot-Mode") || "full").toLowerCase() === "summary" ? "summary" : "full";
      const sourceLabel = (request.headers.get("X-Source-Label") || "Shared Snapshot").slice(0, 120);
      const updatedAt = new Date().toISOString();
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bodyBuf));
      const version = Array.from(digest.slice(0, 8)).map(b => b.toString(16).padStart(2, "0")).join("");

      await env.SNAPSHOT_BUCKET.put(OBJECT_KEY, bodyBuf, {
        httpMetadata: { contentType: "application/octet-stream" },
        customMetadata: { mode, sourceLabel, updatedAt, version }
      });

      return jsonResp(env, 200, {
        ok: true,
        mode,
        size: bodyBuf.byteLength,
        version,
        updatedAt,
        sourceLabel
      });
    }

    if (path === "/api/snapshot" && method === "DELETE") {
      const chk = await verifyPassword(request, env);
      if (!chk.ok) return jsonResp(env, chk.status, { ok: false, error: chk.error });
      await env.SNAPSHOT_BUCKET.delete(OBJECT_KEY);
      return jsonResp(env, 200, { ok: true });
    }

    return jsonResp(env, 404, { ok: false, error: "Not found" });
  }
};
