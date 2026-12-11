import { burpRequestForCopy, burpSourceProtocol } from "./burp-request";
import { scoreCVSS4Base } from "./cvss-v4";
import { statusMeta } from "./status";
import { TARGET_HONEYPOT_SIGNAL_LABELS } from "./target-honeypot-labels";
import type { Finding } from "./types";

type ReportSection =
  | "description"
  | "location"
  | "scope"
  | "process"
  | "chain"
  | "remediation"
  | "acceptance"
  | "reproduction"
  | "python";

const repairVerificationTitle = "修复后验证";
const repairVerificationLabel = `**${repairVerificationTitle}**`;
const sectionNames = new Map<string, ReportSection>([
  ["描述", "description"],
  ["漏洞描述", "description"],
  ["测试过程", "process"],
  ["发现过程与攻击思路", "process"],
  ["影响链路", "chain"],
  ["攻击链路", "chain"],
  ["修复", "remediation"],
  ["修复建议", "remediation"],
  ["复测标准", "acceptance"],
  ["修复验收", "acceptance"],
  [repairVerificationTitle, "acceptance"],
  ["Burp 复现", "reproduction"],
  ["Burp 复现包", "reproduction"],
  ["复现记录", "reproduction"],
  ["复现脚本（Python）", "python"],
  ["POC 脚本（Python）", "python"],
  ["PoC 脚本（Python）", "python"],
  ["Python 自动复现", "python"],
]);

const pythonSourceLocation = /^(?:[a-z0-9_][a-z0-9_.-]*\/)*[a-z0-9_][a-z0-9_.-]*\.py(?::[1-9]\d*)?$/i;
const locationLine = /^(?:[-*+]\s+)?(?:触发位置[：:]|\*\*触发位置(?:[：:]\*\*|\*\*[：:]))\s*(.*)$/;
const reportFieldLine = /^(?:[-*+]\s+)?(?:\*\*)?([^：:*]+)(?:\*\*)?[：:](?:\*\*)?\s*(.*)$/;
const testFactsMarker = "<!-- artex:developer-test-facts-v1 -->";
const reportFieldsMarker = "<!-- artex:developer-report-fields-v1 -->";
const chainStage = /^(入口|校验缺口|实际影响)[：:]\s*/;
const implementationOnly =
  /^(?:源码位置(?:与(?:现有|当前|具体)实现)?|(?:现有|当前|具体)实现|根因)(?:尚未|未|待)(?:核实|确认|定位|验证)[。！？；]?$/;
const appendixMarker = /^(?:\\)?<!--\s*artex:bound-traffic-evidence\s*-->(?:\\)?$/;
const packetFence = /^(?:http|https|curl)(?:\s|$)/i;
const requestLine = /(?:^|[\s`])(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)\s+(?:\/|https?:|\*)/i;
const rawHTTPPacketLine = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)\s+\S+\s+HTTP\/\d(?:\.\d)?$/i;
const rawCredentialHeader = /^(?:authorization|proxy-authorization|cookie|set-cookie|token|api[-_ ]?key|password)\s*:/i;
const credentials =
  /\b(?:authorization|proxy-authorization|cookie|set-cookie|token|api[-_ ]?key|password)\s*[:=]|\bbearer\s+\S|(?:密码|令牌|密钥|凭据)\s*[:：=]/i;
const deliveryPlaceholderTemplate = /(?:\{\{[^{}\r\n]+\}\}|\$\{[^{}\r\n]+\})/;
const deliveryPlaceholderAngle = /<([^>\r\n]{1,160})>/g;
const deliveryPlaceholderTerm =
  /(?:普通用户|管理员|该账号|当前账号|自建|上述|下述|真实|有效|待替换|替换|填写|填入|捕获|会话(?:获取)?|jwt|token|uid|base64|aes|sql|密钥|密码|角色\s*id|资源\s*id|用户\s*id)/i;
const deliveryPlaceholderLiteral =
  /(?:\breplace(?:[_ -]?with)(?:[_ -][a-z0-9]+)*|\bplaceholder(?:[_ -][a-z0-9]+)*|\bchange[_ -]?me\b|\btodo\b|\bredacted\b|\byour[_ -]?(?:jwt|token|cookie|id|key)\b)/i;
const tooling =
  /(?:^|\s)(?:curl|wget|python[23]?|bash|sh|powershell|ncat|sqlmap)\s+|\bHTTP\/\d|[├└│]|<[^>]+>|\]\(|https?:\/\/|\[[^\]]+\]|\{[^}]+\}/i;
const hostOrPath =
  /(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,}\b)|(?:^|\s|[（(：:])(?:[a-z]:\\|\.{0,2}\/)[^\s。]+/i;
const internalNotes =
  /(?:证据|对照|判据|属主|所有者(?:是|为|等于)|字节|上传腿|(?:首轮|次轮|第[一二三四五六七八九十\d]+轮)上传|\bseq\b|\bsha(?:1|256|512)\b|\b(?:差分|阴性)\b)/i;
const processOutcome =
  /观察到|测试(?:中|时|记录)?(?:发现|确认|显示)|(?:成功|未能)(?:读取|访问|修改|创建|删除|执行)|返回了?|仍然|仍可|拒绝|未验证|未覆盖|不属于|超出|重复|无权|未登录|权限不足/;
const scopeCondition =
  /普通用户|低权限|管理员|已登录|未登录|拥有权限|只在|仅在|仅限|仅证明|仅表明|仅观察到|前提是|仅能|只能|未能|未见|未读取|未获得|未复现|没有(?:取得|读取|返回|看到|发现)|未(?:出现|返回|执行|发生|验证|覆盖|测试|检查)|尚未(?:核实|验证)|无法确认|不足以确认|不代表|不能(?:确认|说明|证明)/;
const expectedBehavior =
  /预期|修复后|应(?:当|能|可|仅|被|继续|正常|成功|拒绝|禁止|返回|保持|停止|阻止|校验|限制|记录|失效)|不应|不再|不得|仍(?:可|能|然)|可(?:正常|继续)|无法(?:读取|访问|修改|执行)|不能(?:读取|访问|修改|执行)|保持不变/;
const testExpectation = /^预期/;
const processInstruction =
  /^(?:第[一二三四五六七八九十\d]+步|步骤|先|然后|接着|再次|通过以下|向.+发送|发送|发起|请求(?!(?:已|未)?被拒绝)|调用|执行|运行(?!会话)|替换|构造|将.+(?:改|换)为|在.+(?:输入|运行(?!会话)|发送))|(?:按顺序|参数(?:设置|改为)|请求体|请求头)/;
const packetOrCommandLine = /^(?:(?:host|content-type|content-length|user-agent|referer)\s*:|[{}]|\$\s)/i;

type ParsedHTTPRequest = {
  url: string;
  method: string;
  headers: [string, string][];
  body: string;
  bodyBase64?: string;
  packet: string;
};

type BoundHTTPRequest = ParsedHTTPRequest & {
  sourceProtocol?: string;
  step: number;
  description: string;
  responsePacket?: string;
  expectedStatus?: number;
};

type BurpReportRequest = {
  sourceProtocol?: string;
  step: number;
  description: string;
  packet: string;
  targetURL?: string;
};

type BoundHTTPRequestSelection = {
  requests: BoundHTTPRequest[];
  packets: BurpReportRequest[];
  incompleteCount: number;
  pythonUnavailableCount: number;
  placeholderCount: number;
};

function unescapeEvidenceMetadata(value: string) {
  return value
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&#34;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&amp;", "&")
    .replaceAll("\\_", "_")
    .replaceAll("\\[", "[")
    .replaceAll("\\]", "]")
    .replaceAll("\\*", "*")
    .replaceAll("\\`", "`")
    .replaceAll("\\{", "{")
    .replaceAll("\\}", "}")
    .replaceAll("\\<", "<")
    .replaceAll("\\>", ">")
    .replaceAll("\\|", "|")
    .replaceAll("\\\\", "\\")
    .replaceAll("\\r", "\r")
    .replaceAll("\\n", "\n");
}

function parseBoundHTTPRequest(urlValue: string, packet: string): ParsedHTTPRequest | undefined {
  const urlText = unescapeEvidenceMetadata(urlValue.trim()).replace(/\\([:/])/g, "$1");
  let url: URL;
  try {
    url = new URL(urlText);
  } catch {
    return undefined;
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || !url.hostname) return undefined;

  const separator = /\r?\n\r?\n/.exec(packet);
  const headerText = separator ? packet.slice(0, separator.index) : packet;
  const body = separator ? packet.slice(separator.index + separator[0].length) : "";
  const [requestLine, ...headerLines] = headerText.split(/\r?\n/);
  const request = /^([A-Z]+)\s+(\S+)\s+HTTP\/\d(?:\.\d)?$/i.exec(requestLine ?? "");
  if (!request) return undefined;

  const headers: [string, string][] = [];
  for (const line of headerLines) {
    const match = /^([^:\s]+):[ \t]*(.*)$/.exec(line);
    if (!match) return undefined;
    headers.push([match[1], match[2]]);
  }

  const host = headers
    .find(([name]) => name.toLowerCase() === "host")?.[1]
    .trim()
    .toLowerCase();
  const defaultPort = url.protocol === "https:" ? "443" : "80";
  const hostMatchesURL =
    host === url.host.toLowerCase() || (!url.port && host === `${url.hostname.toLowerCase()}:${defaultPort}`);
  if (!host || !hostMatchesURL) return undefined;

  const requestTarget = request[2];
  let replayURL: URL;
  try {
    replayURL = new URL(requestTarget, url.origin);
  } catch {
    return undefined;
  }
  if (replayURL.protocol !== url.protocol || replayURL.host.toLowerCase() !== url.host.toLowerCase()) return undefined;

  const binaryBody =
    /^\[二进制正文，原始长度 \d+ 字节；以下为原始字节的 Base64 编码\]\r?\n([A-Za-z0-9+/=\r\n]*)\s*$/.exec(body);
  if (binaryBody) {
    return {
      url: replayURL.toString(),
      method: request[1].toUpperCase(),
      headers,
      body: "",
      bodyBase64: binaryBody[1].replace(/\s/g, ""),
      packet,
    };
  }
  if (body === "[该方向的 HTTP 报文未留存]") return undefined;
  return { url: replayURL.toString(), method: request[1].toUpperCase(), headers, body, packet };
}

function boundHTTPRequestFromReport(packet: string, targetURL: string): ParsedHTTPRequest | undefined {
  const [requestLine, ...headerLines] = packet.split(/\r?\n/);
  const request = /^([A-Z]+)\s+(\S+)\s+HTTP\/\d(?:\.\d)?$/i.exec(requestLine ?? "");
  if (!request) return undefined;
  const candidates = [targetURL];
  if (/^https?:\/\//i.test(request[2])) candidates.push(request[2]);
  for (const line of headerLines) {
    const header = /^(origin|referer):\s*(https?\\?:\\?\/\/\S+)\s*$/i.exec(line);
    if (header) candidates.push(header[2]);
  }
  for (const candidate of candidates) {
    if (!candidate.trim()) continue;
    const parsed = parseBoundHTTPRequest(candidate, packet);
    if (parsed) return parsed;
  }
  return undefined;
}

function hasReplayPlaceholder(packet: string) {
  const separator = /\r?\n\r?\n/.exec(packet);
  const headerText = separator ? packet.slice(0, separator.index) : packet;
  const body = separator ? packet.slice(separator.index + separator[0].length) : "";
  for (const line of headerText.split(/\r?\n/).slice(1)) {
    const header = /^[^:\s]+:[ \t]*(.*)$/.exec(line);
    if (
      header &&
      (deliveryPlaceholderTemplate.test(header[1]) ||
        deliveryPlaceholderLiteral.test(header[1]) ||
        /<[^>\r\n]{1,160}>/.test(header[1]))
    ) {
      return true;
    }
  }
  if (deliveryPlaceholderTemplate.test(body) || deliveryPlaceholderLiteral.test(body)) return true;
  for (const match of body.matchAll(deliveryPlaceholderAngle)) {
    if (deliveryPlaceholderTerm.test(match[1])) return true;
  }
  return false;
}

function splitConcatenatedHTTPPackets(packet: string) {
  const starts: number[] = [];
  let offset = 0;
  for (const line of packet.match(/[^\n]*\n|[^\n]+$/g) ?? []) {
    if (rawHTTPPacketLine.test(line.trim())) starts.push(offset);
    offset += line.length;
  }
  if (starts.length <= 1 || starts[0] !== 0) return [packet];
  return starts.map((start, index) => {
    const request = packet.slice(start, starts[index + 1]);
    return index + 1 < starts.length ? request.replace(/\r?\n$/, "") : request;
  });
}

function boundHTTPRequestsForReplay(content: string): BoundHTTPRequestSelection {
  const requests: BoundHTTPRequest[] = [];
  const packets: BurpReportRequest[] = [];
  let incompleteCount = 0;
  let pythonUnavailableCount = 0;
  let placeholderCount = 0;
  let inBurpSection = false;
  let fence = "";
  let packet: string[] = [];
  let targetURL = "";
  let description = "";
  let sourceProtocol: string | undefined;

  const finishPacket = () => {
    const rawPackets = splitConcatenatedHTTPPackets(packet.join("").replace(/\r?\n$/, ""));
    for (const [index, rawPacket] of rawPackets.entries()) {
      const requestLine = /^([A-Z]+)\s+\S+\s+HTTP\/\d(?:\.\d)?$/im.test(rawPacket);
      const host = /^Host:\s*[^<>\s][^<>]*$/im.test(rawPacket);
      const step = packets.length + 1;
      if (!requestLine || !host) {
        incompleteCount++;
        continue;
      }
      const normalizedPacket = burpRequestForCopy(rawPacket, "\n");
      const originalProtocol = burpSourceProtocol(rawPacket) ?? sourceProtocol;
      const hasPlaceholder = hasReplayPlaceholder(normalizedPacket);
      const parsed = boundHTTPRequestFromReport(normalizedPacket, targetURL);
      let displayTargetURL: string | undefined;
      if (parsed) {
        displayTargetURL = parsed.url;
      } else if (targetURL) {
        displayTargetURL = unescapeEvidenceMetadata(targetURL);
      }
      const record = {
        step,
        description: index === 0 ? description : `链路请求 ${index + 1}`,
        packet: normalizedPacket,
        sourceProtocol: originalProtocol,
        targetURL: displayTargetURL,
      };
      packets.push(record);
      if (hasPlaceholder) {
        placeholderCount++;
        continue;
      }
      if (!parsed) {
        pythonUnavailableCount++;
        continue;
      }
      requests.push({ ...parsed, step, description: record.description, sourceProtocol: originalProtocol });
    }
  };

  for (const sourceLine of content.match(/[^\n]*\n|[^\n]+$/g) ?? []) {
    const line = sourceLine.replace(/\r?\n$/, "");
    const trimmed = line.trim();
    if (fence) {
      const marker = /^(`+|~+)/.exec(trimmed)?.[0] ?? "";
      const closing = marker[0] === fence[0] && marker.length >= fence.length && !trimmed.slice(marker.length).trim();
      if (closing) {
        finishPacket();
        fence = "";
        packet = [];
        targetURL = "";
        description = "";
        sourceProtocol = undefined;
      } else {
        packet.push(sourceLine);
      }
      continue;
    }
    const heading = /^##\s+(.+?)\s*$/.exec(trimmed);
    if (heading) {
      inBurpSection = heading[1].trim() === "Burp 复现";
      continue;
    }
    if (appendixMarker.test(trimmed)) break;
    if (!inBurpSection) continue;
    const protocol = /^原始协议[：:]\s*(HTTP\/2(?:\.0)?)(?:[；;。\s]|$)/i.exec(trimmed);
    if (protocol) {
      sourceProtocol = protocol[1];
      continue;
    }
    const address = /^(?:[-*+]\s*)?(?:目标地址|请求地址)[：:]\s*(\S+)\s*$/.exec(trimmed);
    if (address) {
      targetURL = address[1];
      continue;
    }
    const stepDescription = /^(?:[-*+]\s*)?(?:复现)?步骤\s*\d+[：:]\s*(.+)$/.exec(trimmed);
    if (stepDescription) {
      description = stepDescription[1].trim();
      continue;
    }
    const opening = /^(`{3,}|~{3,})http\s*$/i.exec(trimmed);
    if (opening) {
      fence = opening[1];
      packet = [];
    }
  }
  if (fence) incompleteCount++;
  return { requests, packets, incompleteCount, pythonUnavailableCount, placeholderCount };
}

function embeddedDeliveryPoCScript(content: string) {
  let inBurpSection = false;
  let inPoCSection = false;
  let fence = "";
  const lines: string[] = [];
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!fence) {
      const topHeading = /^##\s+(.+?)\s*$/.exec(trimmed);
      if (topHeading) {
        inBurpSection = topHeading[1].trim() === "Burp 复现";
        inPoCSection = false;
        continue;
      }
      const heading = /^###\s+(.+?)\s*$/.exec(trimmed);
      if (heading) {
        inPoCSection = inBurpSection && heading[1].trim() === "PoC 脚本（Python）";
        continue;
      }
      if (!inPoCSection) continue;
      const opening = /^(`{3,}|~{3,})python\s*$/i.exec(trimmed);
      if (opening) {
        fence = opening[1];
        continue;
      }
      continue;
    }
    const marker = /^(`+|~+)/.exec(trimmed)?.[0] ?? "";
    const closing = marker[0] === fence[0] && marker.length >= fence.length && !trimmed.slice(marker.length).trim();
    if (closing) return lines.join("\n").trim();
    lines.push(line);
  }
  return "";
}

function pythonString(value: string) {
  return JSON.stringify(value).replace(/[\u2028\u2029]/g, (char) => (char === "\u2028" ? "\\u2028" : "\\u2029"));
}

function pythonBody(request: BoundHTTPRequest) {
  if (request.bodyBase64) return `base64.b64decode(${pythonString(request.bodyBase64)})`;
  if (request.body) return `${pythonString(request.body)}.encode("utf-8")`;
  return "None";
}

function pythonProxySetup() {
  return [
    "def select_proxy():",
    '    proxy_text = os.environ.get("BURP_PROXY", "http://127.0.0.1:8080").strip()',
    "    if not proxy_text:",
    "        return None",
    '    proxy = urlsplit(proxy_text if "://" in proxy_text else "http://" + proxy_text)',
    '    if proxy.scheme != "http" or not proxy.hostname:',
    '        print("BURP_PROXY 无效，改为直连目标。", file=sys.stderr)',
    "        return None",
    "    try:",
    "        with socket.create_connection((proxy.hostname, proxy.port or 8080), timeout=2):",
    "            pass",
    "    except OSError:",
    '        print("Burp 代理不可用，改为直连目标。", file=sys.stderr)',
    "        return None",
    "    return proxy",
  ];
}

function renderSinglePythonReplayScript(request: BoundHTTPRequest) {
  const headers = JSON.stringify(request.headers, null, 4);
  const body = pythonBody(request);
  return [
    `# 请求 ${request.step}${request.description ? `：${request.description}` : ""}`,
    "# 默认先经 Burp 发送；Burp 代理不可用时自动改为直连。",
    "# 示例：BURP_PROXY=http://127.0.0.1:8080 python3 replay.py",
    "# HTTPS 拦截时，可通过 BURP_CA_CERT 指向 Burp CA PEM 证书。",
    "# 将 BURP_PROXY 设为空字符串可禁用 Burp 代理。",
    "import base64",
    "import http.client",
    "import os",
    "import socket",
    "import ssl",
    "import sys",
    "from urllib.parse import urlsplit",
    "",
    `TARGET_URL = ${pythonString(request.url)}`,
    `METHOD = ${pythonString(request.method)}`,
    `HEADERS = ${headers}`,
    `BODY = ${body}`,
    `EXPECTED_STATUS = ${request.expectedStatus ?? "None"}`,
    "",
    ...pythonProxySetup(),
    "",
    "def main():",
    "    target = urlsplit(TARGET_URL)",
    "    target_host = target.hostname",
    '    target_port = target.port or (443 if target.scheme == "https" else 80)',
    '    target_path = target.path or "/"',
    "    if target.query:",
    '        target_path += "?" + target.query',
    "    proxy = select_proxy()",
    '    if target.scheme == "https":',
    "        context = ssl.create_default_context()",
    '        ca_file = os.environ.get("BURP_CA_CERT", "").strip()',
    "        if ca_file and proxy:",
    "            context.load_verify_locations(cafile=ca_file)",
    "        if proxy:",
    "            connection = http.client.HTTPSConnection(proxy.hostname, proxy.port or 8080, timeout=30, context=context)",
    "            connection.set_tunnel(target_host, target_port)",
    "        else:",
    "            connection = http.client.HTTPSConnection(target_host, target_port, timeout=30, context=context)",
    '    elif target.scheme == "http":',
    "        connection = http.client.HTTPConnection(proxy.hostname, proxy.port or 8080, timeout=30) if proxy else http.client.HTTPConnection(target_host, target_port, timeout=30)",
    "        if proxy:",
    '            target_path = target.scheme + "://" + target.netloc + target_path',
    "    else:",
    '        raise SystemExit("仅支持 HTTP/HTTPS 证据")',
    "",
    '    captured_host = any(name.lower() == "host" for name, _ in HEADERS)',
    "    connection.putrequest(METHOD, target_path, skip_host=captured_host, skip_accept_encoding=True)",
    "    had_content_length = False",
    "    for name, value in HEADERS:",
    "        lowered = name.lower()",
    '        if lowered == "transfer-encoding":',
    "            continue",
    '        if lowered == "content-length":',
    "            had_content_length = True",
    "            continue",
    "        connection.putheader(name, value)",
    "    if BODY is not None:",
    '        connection.putheader("Content-Length", str(len(BODY)))',
    "    elif had_content_length:",
    '        connection.putheader("Content-Length", "0")',
    "    connection.endheaders(BODY)",
    "    response = connection.getresponse()",
    '    print(f"HTTP {response.status} {response.reason}")',
    "    if EXPECTED_STATUS is not None and response.status != EXPECTED_STATUS:",
    '        print(f"预期 HTTP {EXPECTED_STATUS}，实际 HTTP {response.status}", file=sys.stderr)',
    "    for name, value in response.getheaders():",
    '        print(f"{name}: {value}")',
    '    sys.stdout.buffer.write(b"\\n" + response.read())',
    "    connection.close()",
    "",
    'if __name__ == "__main__":',
    "    main()",
  ].join("\n");
}

function renderMultiplePythonReplayScript(requests: BoundHTTPRequest[]) {
  const entries = requests
    .map((request, index) => {
      const body = pythonBody(request);
      return [
        "    {",
        `        "label": ${pythonString(`请求 ${index + 1}${request.description ? `：${request.description}` : ""}`)},`,
        `        "url": ${pythonString(request.url)},`,
        `        "method": ${pythonString(request.method)},`,
        `        "headers": ${JSON.stringify(request.headers)},`,
        `        "body": ${body},`,
        `        "expected_status": ${request.expectedStatus ?? "None"},`,
        "    },",
      ].join("\n");
    })
    .join("\n");
  return [
    "# 按漏洞利用链路顺序重放报告列出的请求。",
    "# 默认先经 Burp 发送；Burp 代理不可用时自动改为直连。",
    "# 示例：BURP_PROXY=http://127.0.0.1:8080 python3 replay.py",
    "# HTTPS 拦截时，可通过 BURP_CA_CERT 指向 Burp CA PEM 证书。",
    "# 将 BURP_PROXY 设为空字符串可禁用 Burp 代理。",
    "import base64",
    "import http.client",
    "import os",
    "import socket",
    "import ssl",
    "import sys",
    "from urllib.parse import urlsplit",
    "",
    "REQUESTS = [",
    entries,
    "]",
    "",
    ...pythonProxySetup(),
    "",
    "def send_request(request, proxy):",
    '    target = urlsplit(request["url"])',
    "    target_host = target.hostname",
    '    target_port = target.port or (443 if target.scheme == "https" else 80)',
    '    target_path = target.path or "/"',
    "    if target.query:",
    '        target_path += "?" + target.query',
    '    if target.scheme == "https":',
    "        context = ssl.create_default_context()",
    '        ca_file = os.environ.get("BURP_CA_CERT", "").strip()',
    "        if ca_file and proxy:",
    "            context.load_verify_locations(cafile=ca_file)",
    "        if proxy:",
    "            connection = http.client.HTTPSConnection(proxy.hostname, proxy.port or 8080, timeout=30, context=context)",
    "            connection.set_tunnel(target_host, target_port)",
    "        else:",
    "            connection = http.client.HTTPSConnection(target_host, target_port, timeout=30, context=context)",
    '    elif target.scheme == "http":',
    "        connection = http.client.HTTPConnection(proxy.hostname, proxy.port or 8080, timeout=30) if proxy else http.client.HTTPConnection(target_host, target_port, timeout=30)",
    "        if proxy:",
    '            target_path = target.scheme + "://" + target.netloc + target_path',
    "    else:",
    '        raise SystemExit("仅支持 HTTP/HTTPS 证据")',
    "",
    '    captured_host = any(name.lower() == "host" for name, _ in request["headers"])',
    '    connection.putrequest(request["method"], target_path, skip_host=captured_host, skip_accept_encoding=True)',
    "    had_content_length = False",
    '    for name, value in request["headers"]:',
    "        lowered = name.lower()",
    '        if lowered == "transfer-encoding":',
    "            continue",
    '        if lowered == "content-length":',
    "            had_content_length = True",
    "            continue",
    "        connection.putheader(name, value)",
    '    body = request["body"]',
    "    if body is not None:",
    '        connection.putheader("Content-Length", str(len(body)))',
    "    elif had_content_length:",
    '        connection.putheader("Content-Length", "0")',
    "    try:",
    "        connection.endheaders(body)",
    "        response = connection.getresponse()",
    "        print(f\"[{request['label']}] HTTP {response.status} {response.reason}\", flush=True)",
    '        expected_status = request["expected_status"]',
    "        if expected_status is not None and response.status != expected_status:",
    "            print(f\"[{request['label']}] 预期 HTTP {expected_status}，实际 HTTP {response.status}\", file=sys.stderr)",
    "        for name, value in response.getheaders():",
    '            print(f"{name}: {value}")',
    '        sys.stdout.buffer.write(b"\\n" + response.read() + b"\\n")',
    "    finally:",
    "        connection.close()",
    "",
    "def main():",
    "    proxy = select_proxy()",
    "    for request in REQUESTS:",
    "        send_request(request, proxy)",
    "",
    'if __name__ == "__main__":',
    "    main()",
  ].join("\n");
}

function renderPythonReplayScript(requests: BoundHTTPRequest[]) {
  return requests.length === 1
    ? renderSinglePythonReplayScript(requests[0])
    : renderMultiplePythonReplayScript(requests);
}

function markdownHTTPPacket(packet: string) {
  let fenceLength = 3;
  for (const match of packet.matchAll(/`+/g)) {
    fenceLength = Math.max(fenceLength, match[0].length + 1);
  }
  const fence = "`".repeat(fenceLength);
  return `${fence}http\n${packet}\n${fence}`;
}

const quotedSourceLocation =
  /`((?:[a-z0-9_][a-z0-9_.-]*\/)*[a-z0-9_][a-z0-9_.-]*\.(?:go|tsx?|jsx?|py|java|kt|rs|cs|rb|php|vue|svelte|cpp|cc|c|h|hpp):[1-9]\d{0,6}(?::[1-9]\d{0,6})?)`/gi;

function takeProse(lines: string[], mode: ReportSection, structured = false): string[] {
  const sentences = new Set<string>();
  for (const line of lines) {
    const value = line.replace(/^\s*(?:[-*+]|\d+[.)、])\s*/, "").trim();
    if (!value || packetOrCommandLine.test(value)) continue;
    for (const source of value.match(/[^。！？；]+[。！？；]?/g) ?? []) {
      const explicitObservation = /^(?:观察结果|实际结果|测试结果|结果|已观察到)[：:]\s*/.exec(source.trim());
      const stage = mode === "chain" ? chainStage.exec(source.trim()) : null;
      const prefix = explicitObservation ?? stage;
      const sentence = prefix ? source.trim().slice(prefix[0].length) : source;
      let prose = sentence
        .trim()
        .replace(/[（(]\s*(?:seq\s*[\d\s–—-]+|\d+\s*字节)\s*[）)]/gi, "")
        .replace(/逐字节(?:完全)?相同/g, "相同")
        .replace(/^(?:根据|依据)(?:现有|已有|当前)?证据[，,]\s*/, "")
        .replace(/证据(?:不足以证明|尚不足以证明)/g, "尚不足以确认")
        .replace(/(?:现有|已有)?证据(?:表明|显示)/g, "测试显示");
      if (mode === "scope") {
        prose = prose.replace(/^\s*(?:PR|UI|VC|VI|VA|SC|SI|SA)[:：][A-Z]\s*[，,：:]\s*/, "");
      }
      if (mode === "process") prose = prose.replace(/^(?:独立)?对照(?:检查|测试)?[：:]\s*/, "");
      if (mode === "chain") {
        prose = prose
          .replace(/^(?:HTTP\s*)?[1-5]\d{2}(?:[：:]\s*|\s+(?=返回|拒绝))/i, "")
          .replace(/\s*\b[1-9]\d*\s*(?:B|KB|MB)\b\s*的\s*/gi, "");
      }
      if (mode === "remediation" && implementationOnly.test(prose)) continue;
      // 源码位置能帮助研发定位；交付报告保留原始业务和认证条件。
      const proseForChecks = mode === "remediation" ? prose.replace(quotedSourceLocation, "") : prose;
      if (
        !prose ||
        (mode !== "acceptance" && internalNotes.test(proseForChecks)) ||
        rawHTTPPacketLine.test(proseForChecks) ||
        rawCredentialHeader.test(proseForChecks)
      ) {
        continue;
      }
      if (!structured && mode !== "remediation" && processInstruction.test(prose)) continue;
      if (mode === "scope" && !scopeCondition.test(prose)) continue;
      if (!structured && mode === "acceptance" && !expectedBehavior.test(prose)) continue;
      if (
        (mode === "process" || mode === "chain") &&
        !stage &&
        !explicitObservation &&
        !processOutcome.test(prose) &&
        !scopeCondition.test(prose) &&
        !(mode === "process" && testExpectation.test(prose))
      ) {
        continue;
      }
      if (stage) prose = `${stage[1]}：${prose}`;
      sentences.add(mode === "remediation" ? prose.replace(quotedSourceLocation, "$1") : prose);
    }
  }
  return [...sentences];
}

function reproductionStepObservations(lines: string[]) {
  const observations = new Map<number, string[]>();
  let step: number | undefined;
  for (const line of lines) {
    const value = line.trim();
    const stepMatch = /^(?:[-*+]\s*)?(?:复现)?步骤\s*(\d+)[：:]\s*/.exec(value);
    if (stepMatch) {
      step = Number(stepMatch[1]);
      continue;
    }
    if (step === undefined) continue;
    const observation = /^(?:[-*+]\s*)?(?:观察结果|实际结果|响应要点|结果)[：:]\s*(.+)$/.exec(value);
    if (!observation) continue;
    const text = observation[1].trim();
    if (!text) continue;
    const existing = observations.get(step) ?? [];
    if (!existing.includes(text)) existing.push(text);
    observations.set(step, existing);
  }
  return observations;
}

function readReportFields(lines: string[]) {
  const fields = new Map<string, string[]>();
  let label = "";
  let parts: string[] = [];
  const flush = () => {
    if (label && parts.length) fields.set(label, [...(fields.get(label) ?? []), parts.join(" ")]);
    label = "";
    parts = [];
  };
  for (const line of lines) {
    const trimmed = line.trim();
    if (label && trimmed && line.startsWith("  ")) {
      parts.push(trimmed);
      continue;
    }
    flush();
    const field = reportFieldLine.exec(trimmed);
    if (!field) continue;
    label = field[1].trim();
    if (field[2].trim()) parts.push(field[2].trim());
  }
  flush();
  return fields;
}

function splitDeliveryReport(content: string) {
  const sections: Record<ReportSection, string[]> = {
    description: [],
    location: [],
    scope: [],
    process: [],
    chain: [],
    remediation: [],
    acceptance: [],
    reproduction: [],
    python: [],
  };
  let title = "";
  let section: ReportSection | undefined;
  let parent: ReportSection | undefined;
  let fence = "";
  let inChainFence = false;
  let httpExample = false;
  let nonHTTP = false;
  const markedSections = new Set<ReportSection>();

  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const fenceLine = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
    if (fenceLine) {
      const [, marker, suffix] = fenceLine;
      if (!fence) {
        if (section) sections[section].push("");
        fence = marker;
        inChainFence = section === "chain" && /^text\s*$/i.test(suffix.trim());
        if (section === "reproduction" && packetFence.test(suffix.trim())) httpExample = true;
      } else if (marker[0] === fence[0] && marker.length >= fence.length && !suffix.trim()) {
        fence = "";
        inChainFence = false;
      }
      continue;
    }
    if (fence) {
      if (inChainFence) {
        const node = line.trimEnd();
        if (node.trim()) sections.chain.push(node);
      }
      continue;
    }
    if (appendixMarker.test(line.trim())) {
      break;
    }

    if (parent === "remediation" && line.trimEnd() === repairVerificationLabel) {
      section = "acceptance";
      continue;
    }
    const heading = /^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$/.exec(line);
    if (heading) {
      const level = heading[1].length;
      const name = heading[2].trim().replace(/[：:]$/, "");
      if (level === 1 && !title) title = name;
      if (parent === "remediation" && name === repairVerificationTitle) {
        section = "acceptance";
        continue;
      }
      const next = sectionNames.get(name);
      if (level <= 2) parent = next;
      section = next;
      if (level > 2 && parent === "description" && name === "定级依据") section = "scope";
      if (level > 2 && next !== "reproduction" && /未验证|未覆盖/.test(name)) section = parent;
      continue;
    }
    if (section === "reproduction" && /Burp\s*不适用/i.test(line)) nonHTTP = true;
    if (section === "process" && line.trim() === testFactsMarker) markedSections.add(section);
    if ((section === "description" || section === "remediation") && line.trim() === reportFieldsMarker) {
      markedSections.add(section);
    }
    if (!section) continue;
    if (/^\s{4}|^\s*>|^\s*<!--/.test(line)) {
      sections[section].push("");
      continue;
    }
    const location = section === "description" && !markedSections.has(section) ? locationLine.exec(line.trim()) : null;
    sections[location ? "location" : section].push(location?.[1] ?? line);
  }
  return { title, sections, httpExample, nonHTTP, markedSections };
}

function escapeMarkdownText(value: string) {
  return value.replace(/[\\`*_{}[\]<>|]/g, "\\$&");
}

function deliveryReportTitle(...names: string[]) {
  return (
    names
      .map((name) => name.replace(/\s+/g, " ").trim())
      .find(
        (name) => name && ![requestLine, credentials, tooling, hostOrPath, internalNotes].some((r) => r.test(name)),
      ) ?? "漏洞报告"
  );
}

const HONEYPOT_TITLE_WARNING = "【疑似蜜罐】";

function currentFindingReportTitle(honeypotSuspected: boolean, ...names: string[]) {
  const prefix = honeypotSuspected ? HONEYPOT_TITLE_WARNING : "";
  const title = deliveryReportTitle(...names.map((name) => name.trim().replace(/^(?:【疑似蜜罐】\s*)+/, "")));
  return prefix + title;
}

export function formatRecordedFindingReport(findingId: string, finding: Finding) {
  const title = escapeMarkdownText(currentFindingReportTitle(Boolean(finding.honeypot_suspected), finding.name ?? "", finding.vulnclass));
  const severity = escapeMarkdownText(statusMeta("severity", finding.severity).label);
  const status = escapeMarkdownText(statusMeta("finding", finding.status).label);
  const summary = takeProse(finding.summary.split(/\r?\n/), "description").map(escapeMarkdownText).join("\n\n");
  const evidenceStatus = {
    matched: "证据引用与平台留存记录匹配。",
    unmatched: "证据引用未能与平台留存记录匹配，相关结论仍需核对。",
    not_assessed: "证据引用尚未核对。",
  }[finding.evidence_check_status ?? "not_assessed"];
  const endpoint = finding.target_endpoint;
  const attribution = endpoint && Number.isSafeInteger(endpoint.asset_id) && endpoint.asset_id > 0 &&
    Number.isInteger(endpoint.port) && endpoint.port > 0 && endpoint.port <= 65535 &&
    ["http", "https", "tcp"].includes(endpoint.scheme)
    ? `端点归属：资产 #${endpoint.asset_id} · ${endpoint.scheme}/${endpoint.port}。`
    : "端点归属：缺少可靠的结构化端点记录。";
  const warningReason = finding.honeypot_suspected && finding.honeypot_signal
    ? finding.honeypot_signal === "service_observation"
      ? "已记录端点处置"
      : TARGET_HONEYPOT_SIGNAL_LABELS[finding.honeypot_signal]
    : undefined;

  return {
    findingId,
    title,
    severity,
    attribution: warningReason ? `${attribution} 当前蜜罐标记依据：${warningReason}。` : attribution,
    markdown: [
      `## #${findingId} · ${title}`,
      `登记等级：${severity} · 处置状态：${status}`,
      "CVSS 4.0：待评估",
      "向量：待评估",
      "### 漏洞描述",
      summary || "该发现已登记，现有摘要未提供可用于交付的现象或影响说明。",
      "已确认影响：登记摘要未单独记录已确认的业务影响，待核实。",
      "触发位置：待核实。",
      "### 测试过程",
      "- 测试角色：登记记录未提供，待核实。",
      "- 预期行为：登记记录未提供，待核实。",
      "- 实际结果：见漏洞描述中的登记摘要。",
      "- 未验证范围：此登记摘要中的影响范围及证据引用待核实。",
      evidenceStatus,
      "#### Burp 复现包",
      "未附完整原始 HTTP 请求报文。",
      "#### 攻击链路",
      "登记记录未提供可逐项确认的入口、校验缺口和实际影响，待核实。",
      "#### 复现脚本",
      "尚未提供完整的验证或复核请求，未生成复现脚本。",
      "### 修复建议",
      "请依据已记录的异常和证据核实受影响功能后，补充具体修复措施。",
      repairVerificationLabel,
      "- 修复后应确认异常行为已消除，且正常业务仍可使用。",
    ]
      .filter(Boolean)
      .join("\n\n"),
  };
}

type DeliveryReportOptions = {
  name?: string;
  category?: string;
  summary?: string;
  cvssVector?: string;
  findingId?: string;
  reportEvidenceVersion?: number;
  currentEvidenceVersion?: number;
  hasDetailedReport?: boolean;
  honeypotSuspected?: boolean;
  stale?: boolean;
};

export function prepareDeveloperDeliveryReport(
  content: string,
  {
    name = "",
    category = "",
    summary = "",
    cvssVector = "",
    reportEvidenceVersion,
    currentEvidenceVersion,
    hasDetailedReport,
    honeypotSuspected,
    stale,
  }: DeliveryReportOptions = {},
) {
  if (!content.trim()) return { markdown: "", severity: "待评估", issues: ["交付报告未保存"] };

  const { title, sections, httpExample, nonHTTP, markedSections } = splitDeliveryReport(content);
  const displayName = honeypotSuspected === undefined
    ? deliveryReportTitle(name, title, category)
    : currentFindingReportTitle(honeypotSuspected, name, title, category);
  const score = scoreCVSS4Base(cvssVector);
  const rating = score
    ? `CVSS 4.0：${score.score.toFixed(1)}（${score.severity}）\n\n向量：\`${score.vector}\``
    : "CVSS 4.0：待评估";
  const descriptionFields = markedSections.has("description") ? readReportFields(sections.description) : undefined;
  const description = takeProse(
    descriptionFields ? (descriptionFields.get("漏洞现象") ?? []) : sections.description,
    "description",
  );
  if (!descriptionFields) {
    if (!description.length && summary) description.push(...takeProse(summary.split(/\r?\n/), "description"));
    description.push(...takeProse(sections.scope, "scope").filter((sentence) => !description.includes(sentence)));
  }
  const affectedFunction = takeProse(descriptionFields?.get("受影响功能") ?? [], "description");
  const location = takeProse(descriptionFields?.get("触发位置") ?? sections.location, "location");
  const testFacts = markedSections.has("process") ? readReportFields(sections.process) : undefined;
  const process = testFacts
    ? []
    : takeProse(sections.process, "process").filter((sentence) => !description.includes(sentence));
  const chain = sections.chain.map((line) => line.trimEnd()).filter((line) => line.trim());
  if (!chain.length && process.length > 1 && !process.some((sentence) => testExpectation.test(sentence))) {
    const outcome = process.findIndex((sentence) => !/未验证|未覆盖|尚未/.test(sentence));
    if (outcome >= 0) chain.push(...process.splice(outcome, 1));
  }
  const remediationFields = markedSections.has("remediation") ? readReportFields(sections.remediation) : undefined;
  const remediation = takeProse(
    remediationFields ? (remediationFields.get("修复措施") ?? []) : sections.remediation,
    "remediation",
  );
  const acceptance = takeProse(
    remediationFields ? (remediationFields.get("修复后验收") ?? []) : sections.acceptance,
    "acceptance",
    Boolean(remediationFields),
  ).filter((sentence) => !remediation.includes(sentence));
  const {
    requests: replayRequests,
    packets: burpPackets,
    incompleteCount: incompleteReplayRequestCount,
    pythonUnavailableCount,
    placeholderCount,
  } = boundHTTPRequestsForReplay(content);
  const replayObservations = reproductionStepObservations(sections.reproduction);
  const embeddedPoC = embeddedDeliveryPoCScript(content);
  let reproduction = "原报告未注明复现记录。";
  if (burpPackets.length) {
    reproduction = [
      "以下内容按漏洞利用顺序保留，可分别导入 Burp Suite Repeater 手工复现或复测。",
      ...(incompleteReplayRequestCount
        ? [`另有 ${incompleteReplayRequestCount} 个复现步骤的请求不完整，未生成可重放请求。`]
        : []),
      ...burpPackets.map((request) =>
        [
          `步骤 ${request.step}：${request.description || "按此请求复现漏洞"}`,
          ...(request.targetURL ? [`目标地址：${request.targetURL}`] : []),
          ...(request.sourceProtocol
            ? [
                `原始协议：${request.sourceProtocol}；以下为 HTTP/1.1 文本表示。按原协议复测时，在 Burp Inspector 中选择 HTTP/2。`,
              ]
            : []),
          markdownHTTPPacket(request.packet),
          ...(replayObservations.get(request.step) ?? []).map((observation) => `观察结果：${observation}`),
        ].join("\n\n"),
      ),
    ].join("\n\n");
  } else if (nonHTTP) {
    reproduction = "Burp 不适用：本次为非 HTTP 测试。";
  } else if (incompleteReplayRequestCount) {
    reproduction = incompleteReplayRequestCount
      ? `Burp 复现章节中有 ${incompleteReplayRequestCount} 个请求不完整，未生成可重放请求。`
      : "Burp 复现章节未提供完整请求。";
  } else if (httpExample) {
    reproduction = "原报告包含 HTTP 复测说明，但 Burp 复现章节未留存完整请求。";
  } else {
    reproduction = "Burp 复现章节未提供完整请求。";
  }
  const formatSentence = (sentence: string) =>
    escapeMarkdownText(/[。！？；.!?]$/.test(sentence) ? sentence : `${sentence}。`);
  const paragraph = (sentences: string[], fallback: string) =>
    sentences.length ? sentences.map(formatSentence).join("") : fallback;
  const testProcess = (() => {
    if (!testFacts) return paragraph(process, "原报告未提供可直接用于交付的测试摘要。");
    const fields: string[] = [];
    if (testFacts.has("验证步骤")) {
      fields.push(
        `- 验证步骤：${paragraph(takeProse(testFacts.get("验证步骤") ?? [], "description", true), "待核实。")}`,
      );
    }
    const results = testFacts.get("验证结果") ?? testFacts.get("实际结果");
    if (results) {
      fields.push(`- 验证结果：${paragraph(takeProse(results, "description", true), "待核实。")}`);
    }
    const limits = testFacts.get("影响范围与限制") ?? testFacts.get("未验证范围");
    if (limits) {
      fields.push(`- 影响范围与限制：${paragraph(takeProse(limits, "description", true), "待核实。")}`);
    }
    return fields.join("\n");
  })();

  const pythonFields = readReportFields(sections.python);
  const pythonLocations = (pythonFields.get("用例位置") ?? [])
    .map((line) =>
      line
        .trim()
        .replace(/^`([^`]+)`[。.]?$/, "$1")
        .replace(/[。.]$/, ""),
    )
    .filter((line) => pythonSourceLocation.test(line));
  const pythonExpected = takeProse(
    pythonFields.get("预期结果") ?? pythonFields.get("预期行为") ?? [],
    "acceptance",
    true,
  );
  const python = [
    ...[...new Set(pythonLocations)].map((location) => `用例位置：\`${location}\``),
    ...(pythonLocations.length ? [`预期结果：${paragraph(pythonExpected, "原报告未记录。")}`] : []),
  ];
  if (embeddedPoC && !placeholderCount) {
    python.push(
      "该 PoC 使用报告记录的协议和操作验证问题，并输出实际结果；运行前确认目标与测试范围。",
      `\`\`\`python\n${embeddedPoC}\n\`\`\``,
    );
  } else if (replayRequests.length) {
    python.push(
      "PoC 脚本按上方完整利用链生成，认证信息、业务参数和请求正文均保留采集原值。脚本默认先通过本机 Burp（`http://127.0.0.1:8080`）发送；Burp 未启动、端口不可达或代理配置无效时仅输出提示并改为直连，不会因此退出。可用 `BURP_PROXY` 指定代理，设为空字符串可禁用代理；HTTPS 拦截可设置 `BURP_CA_CERT` 信任 Burp CA。",
      `\`\`\`python\n${renderPythonReplayScript(replayRequests)}\n\`\`\``,
    );
  }

  const issues: string[] = [];
  if (hasDetailedReport === false) issues.push("详细报告未保存");
  if (hasDetailedReport === undefined) issues.push("详细报告保存状态未知");
  if (!score) issues.push("缺少有效的 CVSS 4.0 评分");
  if (stale) {
    issues.push("测试记录有更新，交付前请核对报告");
  } else if (reportEvidenceVersion === undefined || currentEvidenceVersion === undefined) {
    issues.push("报告证据版本待核对");
  } else if (reportEvidenceVersion !== currentEvidenceVersion) {
    issues.push("测试记录有更新，交付前请核对报告");
  }
  if (!nonHTTP) {
    if (!burpPackets.length) issues.push("Burp 复现章节缺少完整原始 HTTP 请求报文");
    if (incompleteReplayRequestCount) issues.push("Burp 复现章节存在不完整 HTTP 请求报文");
    if (placeholderCount) issues.push("部分 Burp 请求仍含待替换占位符，未生成 PoC 脚本");
    if (pythonUnavailableCount) issues.push("部分 Burp 请求缺少带协议的目标地址，未生成 PoC 脚本");
    if (replayRequests.some((request) => request.bodyBase64)) {
      issues.push("留存请求正文为二进制，无法直接复制使用");
    }
  } else if (!embeddedPoC || placeholderCount) {
    issues.push("非 HTTP 报告缺少可运行 PoC 脚本");
  }

  const markdown = [
    `# ${escapeMarkdownText(displayName)}`,
    rating,
    "## 漏洞描述",
    paragraph(description, "原报告的开发说明待整理。"),
    ...(affectedFunction.length ? [`受影响功能：${paragraph(affectedFunction, "待核实。")}`] : []),
    ...(descriptionFields
      ? [`已确认影响：${paragraph(takeProse(descriptionFields.get("已确认影响") ?? [], "description"), "待核实。")}`]
      : []),
    ...(descriptionFields?.has("测试范围")
      ? [`测试范围：${paragraph(takeProse(descriptionFields.get("测试范围") ?? [], "description"), "待核实。")}`]
      : []),
    `触发位置：${paragraph(location, "页面入口或接口归属待核实。")}`,
    "## 攻击链路",
    chain.length ? ["```text", ...chain, "```"].join("\n") : "攻击入口、请求动作与实际影响待核实。",
    "## 测试过程",
    testProcess,
    "## Burp 复现",
    reproduction,
    ...(python.length ? ["### PoC 脚本（Python）", ...python] : []),
    "## 修复建议",
    paragraph(remediation, "修复建议待补充，请写明要调整的行为和修复后的预期结果。"),
    ...(acceptance.length || remediationFields
      ? [
          repairVerificationLabel,
          (acceptance.length ? acceptance : ["待核实。"]).map((line) => `- ${escapeMarkdownText(line)}`).join("\n"),
        ]
      : []),
  ].join("\n\n");
  return {
    markdown,
    severity: score ? score.severity : "待评估",
    issues,
  };
}

export function formatDeveloperDeliveryReport(content: string, options?: DeliveryReportOptions) {
  return prepareDeveloperDeliveryReport(content, options).markdown;
}
