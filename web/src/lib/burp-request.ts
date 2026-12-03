export function burpSourceProtocol(packet: string): string | undefined {
  return /\s(HTTP\/2(?:\.0)?)$/i.exec(packet.split(/\r?\n/, 1)[0] ?? "")?.[1];
}

// Burp selects HTTP/2 separately from the HTTP/1-style text in its editor.
// Sending a literal HTTP/2.0 request line over HTTP/1 causes a 505 response.
export function burpRequestForCopy(packet: string, lineEnding: "\n" | "\r\n" = "\r\n"): string {
  if (!/^[A-Z]+\s+\S+\s+HTTP\/(?:1\.[01]|2(?:\.0)?)\r?$/i.test(packet.split("\n", 1)[0] ?? "")) {
    return packet;
  }

  const separator = /\r?\n\r?\n/.exec(packet);
  const head = separator ? packet.slice(0, separator.index) : packet.replace(/(?:\r?\n)+$/, "");
  const body = separator ? packet.slice(separator.index + separator[0].length) : "";
  const headers = head.split(/\r?\n/);
  headers[0] = headers[0].replace(/HTTP\/2(?:\.0)?$/i, "HTTP/1.1");

  // Only the header framing changes; header values and body bytes stay intact.
  return headers.join(lineEnding) + lineEnding + lineEnding + body;
}
