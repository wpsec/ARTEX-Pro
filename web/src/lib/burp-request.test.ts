import { burpRequestForCopy, burpSourceProtocol } from "./burp-request";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import net from "node:net";
import readline from "node:readline";
import test from "node:test";

test("HTTP/2 text becomes a complete Burp-compatible request without adding credentials", () => {
  const packet = "GET /download HTTP/2.0\nHost: download.example.test\nAccept: */*\nX-Tenant: fixture";
  assert.equal(burpSourceProtocol(packet), "HTTP/2.0");
  assert.equal(
    burpRequestForCopy(packet),
    "GET /download HTTP/1.1\r\nHost: download.example.test\r\nAccept: */*\r\nX-Tenant: fixture\r\n\r\n",
  );
  assert.doesNotMatch(burpRequestForCopy(packet), /Authorization:|Cookie:/i);
  assert.equal(burpRequestForCopy(burpRequestForCopy(packet)), burpRequestForCopy(packet));
});

test("copy preserves all header values, duplicate headers, and the body including trailing newlines", () => {
  const body = '{"value":"fixture"}\n\n';
  const head = [
    "POST /records HTTP/2",
    "Host: download.example.test",
    "Authorization: Bearer fixture-session",
    "Cookie: session=fixture-cookie",
    "X-Signature: fixture-signature==",
    "X-Tag: first",
    "X-Tag: second",
    "Content-Length: " + Buffer.byteLength(body),
  ];
  const copied = burpRequestForCopy(head.join("\n") + "\n\n" + body);
  assert.equal(copied, head.join("\r\n").replace("HTTP/2\r\n", "HTTP/1.1\r\n") + "\r\n\r\n" + body);
});

test("HTTP/1 packets retain their version and non-request text stays intact", () => {
  assert.equal(
    burpRequestForCopy("GET / HTTP/1.0\nHost: download.example.test\n"),
    "GET / HTTP/1.0\r\nHost: download.example.test\r\n\r\n",
  );
  assert.equal(burpRequestForCopy("HTTP/1.1 401 Unauthorized\n"), "HTTP/1.1 401 Unauthorized\n");
});

test("a real HTTP/1 server rejects literal HTTP/2.0 with 505 and accepts the copied request", async (t) => {
  const fixture = spawn(
    "python3",
    [
      "-u",
      "-c",
      [
        "from http.server import BaseHTTPRequestHandler, HTTPServer",
        "class Handler(BaseHTTPRequestHandler):",
        " def do_GET(self):",
        "  self.send_response(200)",
        "  self.send_header('Content-Length', '2')",
        "  self.end_headers()",
        "  self.wfile.write(b'ok')",
        " def log_message(self, *args): pass",
        "server = HTTPServer(('127.0.0.1', 0), Handler)",
        "print(server.server_address[1], flush=True)",
        "server.serve_forever()",
      ].join("\n"),
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  t.after(() => {
    fixture.kill();
  });
  const lines = readline.createInterface({ input: fixture.stdout });
  t.after(() => {
    lines.close();
  });
  const [firstLine] = await once(lines, "line", { signal: AbortSignal.timeout(5000) });
  const port = Number(firstLine);
  assert.ok(port > 0);

  const send = (packet: string) =>
    new Promise<string>((resolve, reject) => {
      const socket = net.createConnection({ host: "127.0.0.1", port });
      let response = "";
      socket.setEncoding("utf8");
      socket.setTimeout(3000, () => socket.destroy(new Error("HTTP fixture timed out")));
      socket.on("connect", () => {
        socket.write(packet);
      });
      socket.on("data", (data: string) => {
        response += data;
      });
      socket.on("error", reject);
      socket.on("end", () => {
        resolve(response);
      });
    });
  const packet = `GET /download HTTP/2.0\r\nHost: 127.0.0.1:${port}\r\nConnection: close`;
  assert.match(await send(packet + "\r\n\r\n"), /^HTTP\/1\.[01] 505 /);
  assert.match(await send(burpRequestForCopy(packet)), /^HTTP\/1\.[01] 200 /);
});
