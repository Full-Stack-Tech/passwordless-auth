// SPDX-License-Identifier: AGPL-3.0-or-later
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Gateway } from "./gateway.js";

// Minimal node:http <-> Fetch adapter so the gateway runs as a plain Node
// service on the homelab. No framework, no dependency.

export function serve(gateway: Gateway, opts: { port: number; host?: string }): Server {
  const server = createServer((req, res) => {
    void handle(gateway, req, res).catch((err) => {
      console.error("[gateway] request error:", err);
      if (!res.headersSent) res.writeHead(500);
      res.end("Internal error");
    });
  });
  server.listen(opts.port, opts.host);
  console.log(`[gateway] listening on http://${opts.host ?? "0.0.0.0"}:${opts.port}`);
  return server;
}

async function handle(gateway: Gateway, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const request = await toRequest(req);
  const response = await gateway.handler(request);

  const headers: Record<string, string | string[]> = {};
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() !== "set-cookie") headers[key] = value;
  });
  const setCookie = response.headers.getSetCookie?.() ?? [];
  if (setCookie.length) headers["set-cookie"] = setCookie;

  res.writeHead(response.status, headers);
  const body = response.body ? Buffer.from(await response.arrayBuffer()) : undefined;
  res.end(body);
}

async function toRequest(req: IncomingMessage): Promise<Request> {
  const host = req.headers.host ?? "gateway.local";
  const url = `http://${host}${req.url ?? "/"}`;

  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) v.forEach((x) => headers.append(k, x));
    else if (v != null) headers.set(k, v);
  }

  let body: Uint8Array | undefined;
  const method = req.method ?? "GET";
  if (method !== "GET" && method !== "HEAD") {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    body = new Uint8Array(Buffer.concat(chunks));
  }

  return new Request(url, { method, headers, body: body as BodyInit | undefined });
}