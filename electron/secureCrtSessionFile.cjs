const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const {
  PUTTY_VALUE_FLAGS,
  parsePort,
  toDeepLinkUrl,
} = require("./puttyCommandLine.cjs");
const {
  SECURECRT_VALUE_FLAGS,
} = require("./secureCrtCommandLine.cjs");

const SSH_PROTOCOL = "ssh";
const TELNET_PROTOCOL = "telnet";
const DEFAULT_SSH_PORT = 22;
const DEFAULT_TELNET_PORT = 23;
const MAX_SESSION_FILE_BYTES = 10 * 1024 * 1024;

const OPEN_TERMINAL_PATH_ARG = "--open-terminal-path";
const OPEN_TERMINAL_SHELL_ARG = "--open-terminal-shell";
const OPEN_TERMINAL_VALUE_FLAGS = new Set([
  OPEN_TERMINAL_PATH_ARG,
  OPEN_TERMINAL_SHELL_ARG,
]);

// Additional VanDyke SecureCRT options that take a following value operand and
// must never let that operand be mistaken for a standalone session file path.
// Kept separate from secureCrtCommandLine.cjs so 4A/PAM strict CLI validation
// continues to reject unknown switches on /SSH2 launches.
const SECURECRT_EXTRA_VALUE_FLAGS = new Set([
  "/f",
  "/script",
  "/arg",
  "/color_scheme",
  "/pos",
  "/cipher",
  "/mac",
  "/baud",
  "/data",
  "/parity",
  "/stop",
  "/local",
  "/remote",
]);

const SECURECRT_CLI_SIGNAL_FLAGS = new Set([
  "/ssh",
  "/ssh1",
  "/ssh2",
  "/telnet",
  "/serial",
  "/rlogin",
  "/tapi",
  "/raw",
  "/password",
  "/passphrase",
]);

const PUTTY_CLI_SIGNAL_FLAGS = new Set([
  "-ssh",
  "-telnet",
  "-raw",
  "-rlogin",
  "-serial",
  "-ssh-connection",
  "-supdup",
  "-pw",
  "-pwfile",
  "-l",
  "-P",
  "-p",
]);

function stripWrappingQuotes(value) {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2
    && ((trimmed.startsWith("\"") && trimmed.endsWith("\""))
      || (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed.replace(/^["']|["']$/g, "");
}

function stripOuterDoubleQuotes(value) {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 0x22 /* '"' */) {
    start += 1;
  }
  while (end > start && value.charCodeAt(end - 1) === 0x22 /* '"' */) {
    end -= 1;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function parseSecureCrtPort(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string" && typeof raw !== "number") return null;
  const trimmed = stripOuterDoubleQuotes(String(raw).trim());
  if (!trimmed) return undefined;
  // SecureCRT INI dword ports are 8-digit hex (e.g. 000008ae -> 2222).
  if (/^[0-9a-fA-F]{8}$/.test(trimmed)) {
    const hex = Number.parseInt(trimmed, 16);
    return Number.isInteger(hex) && hex >= 1 && hex <= 65535 ? hex : null;
  }
  if (!/^\d+$/.test(trimmed)) return null;
  return parsePort(trimmed);
}

function isOpenTerminalFlag(arg) {
  return arg === OPEN_TERMINAL_PATH_ARG
    || arg === OPEN_TERMINAL_SHELL_ARG
    || (typeof arg === "string" && (
      arg.startsWith(`${OPEN_TERMINAL_PATH_ARG}=`)
      || arg.startsWith(`${OPEN_TERMINAL_SHELL_ARG}=`)
    ));
}

function isSecureCrtSessionValueFlag(arg) {
  if (typeof arg !== "string") return false;
  const lower = arg.toLowerCase();
  return SECURECRT_VALUE_FLAGS.has(lower) || SECURECRT_EXTRA_VALUE_FLAGS.has(lower);
}

function hasCliLaunchSignal(argv) {
  if (!Array.isArray(argv)) return false;
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (typeof arg !== "string" || !arg) continue;
    if (OPEN_TERMINAL_VALUE_FLAGS.has(arg)) {
      const next = argv[index + 1];
      if (typeof next === "string" && next.trim() && !isOpenTerminalFlag(next)) {
        index += 1;
      }
      continue;
    }
    const lower = arg.toLowerCase();
    if (SECURECRT_CLI_SIGNAL_FLAGS.has(lower) || PUTTY_CLI_SIGNAL_FLAGS.has(arg)) {
      return true;
    }
    if (isSecureCrtSessionValueFlag(arg)) {
      const next = argv[index + 1];
      if (
        typeof next === "string"
        && next.trim()
        && !isSecureCrtSessionValueFlag(next)
        && !SECURECRT_CLI_SIGNAL_FLAGS.has(next.toLowerCase())
      ) {
        index += 1;
      }
      continue;
    }
    if (PUTTY_VALUE_FLAGS.has(arg)) {
      const next = argv[index + 1];
      if (
        typeof next === "string"
        && next.trim()
        && !PUTTY_VALUE_FLAGS.has(next)
        && !PUTTY_CLI_SIGNAL_FLAGS.has(next)
      ) {
        index += 1;
      }
    }
  }
  return false;
}

function isElectronExecutableName(arg) {
  if (typeof arg !== "string") return false;
  const base = arg.replace(/^.*[/\\]/, "").toLowerCase();
  return base === "electron" || base === "electron.exe";
}

function isArgvNoise(arg, index, argv) {
  if (typeof arg !== "string") return true;
  if (index === 0) return true;
  if (arg === "." || arg === "--") return true;
  if (arg.startsWith("--")) return true;
  if (
    index === 1
    && isElectronExecutableName(argv?.[0])
    && /\.(?:js|cjs|mjs|asar)$/i.test(arg)
  ) {
    return true;
  }
  return false;
}

/**
 * Candidate path only — never claim every .ini/.xml as SecureCRT. Content
 * sniffing happens when the file is read, and ordinary .ini/.xml files return
 * empty without warnings or error dialogs.
 */
function isSecureCrtSessionPathCandidate(arg) {
  if (typeof arg !== "string" || !arg.trim()) return false;
  const trimmed = stripWrappingQuotes(arg);
  if (!trimmed || /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return false;
  if (/\.(?:ini|xml)$/i.test(trimmed)) return true;
  // Session files under SecureCRT's Sessions tree sometimes lose an extension
  // when forwarded by bastion launchers; still require content sniff later.
  const baseName = trimmed.replace(/^.*[/\\]/, "");
  if (/[/\\]Sessions[/\\][^/\\]+$/i.test(trimmed) && baseName && !/\.[a-z0-9]+$/i.test(baseName)) {
    return true;
  }
  return false;
}

function collectSecureCrtSessionPaths(argv) {
  if (!Array.isArray(argv) || hasCliLaunchSignal(argv)) return [];
  const paths = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (typeof arg !== "string") continue;
    if (OPEN_TERMINAL_VALUE_FLAGS.has(arg)) {
      const next = argv[index + 1];
      if (typeof next === "string" && next.trim() && !isOpenTerminalFlag(next)) {
        index += 1;
      }
      continue;
    }
    if (isSecureCrtSessionValueFlag(arg)) {
      const next = argv[index + 1];
      if (
        typeof next === "string"
        && next.trim()
        && !isSecureCrtSessionValueFlag(next)
        && !SECURECRT_CLI_SIGNAL_FLAGS.has(next.toLowerCase())
      ) {
        index += 1;
      }
      continue;
    }
    if (PUTTY_VALUE_FLAGS.has(arg)) {
      const next = argv[index + 1];
      if (
        typeof next === "string"
        && next.trim()
        && !PUTTY_VALUE_FLAGS.has(next)
        && !PUTTY_CLI_SIGNAL_FLAGS.has(next)
      ) {
        index += 1;
      }
      continue;
    }
    if (isArgvNoise(arg, index, argv)) continue;
    if (!isSecureCrtSessionPathCandidate(arg)) continue;
    paths.push(stripWrappingQuotes(arg));
  }
  return paths;
}

function decodeSessionFileContent(raw) {
  if (Buffer.isBuffer(raw)) {
    if (raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xfe) {
      return raw.subarray(2).toString("utf16le");
    }
    if (raw.length >= 2 && raw[0] === 0xfe && raw[1] === 0xff) {
      const byteLength = raw.length - 2 - ((raw.length - 2) % 2);
      const swapped = Buffer.allocUnsafe(byteLength);
      for (let i = 0; i < byteLength; i += 2) {
        swapped[i] = raw[i + 3];
        swapped[i + 1] = raw[i + 2];
      }
      return swapped.toString("utf16le");
    }
    if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
      return raw.subarray(3).toString("utf8");
    }
    return raw.toString("utf8");
  }
  return String(raw).replace(/^\uFEFF/, "");
}

function looksLikeSecureCrtIni(text) {
  if (typeof text !== "string") return false;
  const cleaned = text.replace(/^\uFEFF/, "");
  return /(?:^|\n)[ \t]*[SDB][ \t]*:[ \t]*"(?:Hostname|Protocol Name)"[ \t]*=/im.test(cleaned);
}

function looksLikeSecureCrtXml(text) {
  if (typeof text !== "string") return false;
  const cleaned = text.replace(/^\uFEFF/, "");
  if (!/<[ \t\r\n]*key\b/i.test(cleaned)) return false;
  if (!/\bname[ \t\r\n]*=[ \t\r\n]*["']Hostname["']/i.test(cleaned)) return false;
  return /\bname[ \t\r\n]*=[ \t\r\n]*["']Protocol Name["']/i.test(cleaned)
    || /<[ \t\r\n]*VanDyke\b/i.test(cleaned);
}

function hasControlCharacters(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

function normalizeSecureCrtHostname(rawHost) {
  if (typeof rawHost !== "string") return null;
  const trimmed = rawHost.trim();
  if (!trimmed) return null;

  let hostname = trimmed;
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const unbracketed = trimmed.slice(1, -1);
    if (!unbracketed || !unbracketed.includes(":")) return null;
    hostname = unbracketed;
  }

  // Reject C0/C1 control chars, whitespace, quotes, semicolons, percent-encoding, and URL delimiters.
  if (hasControlCharacters(hostname)) {
    return null;
  }
  if (/[\s@/\\?#[\]%"'`;]/.test(hostname)) {
    return null;
  }
  if (hostname.includes(":") && net.isIP(hostname) !== 6) {
    return null;
  }
  return hostname;
}

function normalizeUsername(rawUsername) {
  if (typeof rawUsername !== "string") return undefined;
  const trimmed = rawUsername.trim();
  if (!trimmed) return undefined;
  if (hasControlCharacters(trimmed)) return null;
  return trimmed;
}

function isSafeDeepLinkUrl(url) {
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return false;
  }
  return (
    (parsedUrl.protocol === "ssh:" || parsedUrl.protocol === "telnet:")
    && Boolean(parsedUrl.hostname)
    && parsedUrl.pathname === ""
    && parsedUrl.search === ""
    && parsedUrl.hash === ""
    && parsedUrl.password === ""
  );
}

function normalizeProtocolName(raw) {
  const value = String(raw || "").trim().toLowerCase();
  if (!value) return null;
  if (value === "ssh" || value === "ssh1" || value === "ssh2" || value === "ssh-2") {
    return SSH_PROTOCOL;
  }
  if (value === "telnet") return TELNET_PROTOCOL;
  return null;
}

function sshVersionFromProtocolName(raw) {
  const value = String(raw || "").trim().toLowerCase();
  if (value === "ssh1") return "ssh1";
  if (value === "ssh2" || value === "ssh-2" || value === "ssh") return "ssh2";
  return undefined;
}

function resolveSessionPort(session) {
  if (session.protocol === TELNET_PROTOCOL) {
    if (session.port === null) return null;
    return session.port ?? DEFAULT_TELNET_PORT;
  }
  if (session.sshVersion === "ssh1") {
    if (session.ssh1Port !== undefined) return session.ssh1Port;
    if (session.port !== undefined) return session.port;
    return DEFAULT_SSH_PORT;
  }
  if (session.sshVersion === "ssh2") {
    if (session.ssh2Port !== undefined) return session.ssh2Port;
    if (session.port !== undefined) return session.port;
    return DEFAULT_SSH_PORT;
  }
  if (session.ssh2Port !== undefined) return session.ssh2Port;
  if (session.ssh1Port !== undefined) return session.ssh1Port;
  if (session.port !== undefined) return session.port;
  return DEFAULT_SSH_PORT;
}

function sessionToDeepLink(session) {
  const hostname = normalizeSecureCrtHostname(session?.hostname);
  if (!hostname) return null;
  const protocol = session.protocol || SSH_PROTOCOL;
  if (protocol !== SSH_PROTOCOL && protocol !== TELNET_PROTOCOL) return null;
  const port = resolveSessionPort(session);
  if (port === null) return null;
  const username = normalizeUsername(session.username);
  if (username === null) return null;

  // Encrypted Password / Password V2 fields are intentionally never used.
  const url = toDeepLinkUrl({
    protocol,
    username,
    hostname,
    port: port || undefined,
  });
  if (!isSafeDeepLinkUrl(url)) return null;

  const tabName = typeof session.tabName === "string"
    ? session.tabName.trim() || undefined
    : undefined;
  return {
    protocol,
    url,
    hostname,
    ...(username ? { username } : {}),
    ...(port ? { port } : {}),
    ...(tabName ? { tabName } : {}),
  };
}

/**
 * Parse VanDyke SecureCRT session INI (Config\Sessions\*.ini).
 * Line shape: S:"Hostname"=host  /  D:"[SSH2] Port"=000008ae
 * Encrypted Password / Password V2 values are never treated as usable secrets.
 */
function parseSecureCrtIniText(text) {
  if (typeof text !== "string" || !text.trim()) return [];
  const cleaned = text.replace(/^\uFEFF/, "");
  if (!looksLikeSecureCrtIni(cleaned)) return [];

  const sessions = [];
  let current = {};

  const flush = () => {
    if (current.hasHostname && current.hostname) sessions.push(current);
    current = {};
  };

  for (const rawLine of cleaned.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("//")) continue;
    const kv = line.match(/^[SDB][ \t]*:[ \t]*"([^"]+)"[ \t]*=(.*)$/i);
    if (!kv) continue;
    const key = kv[1].trim().toLowerCase();
    const value = stripOuterDoubleQuotes(kv[2].trim());

    if (key === "hostname") {
      if (current.hasHostname && current.hostname) flush();
      current.hasHostname = true;
      current.hostname = value;
    } else if (key === "username") {
      current.username = value || undefined;
    } else if (key === "port") {
      current.port = parseSecureCrtPort(value);
    } else if (key === "[ssh2] port") {
      current.ssh2Port = parseSecureCrtPort(value);
    } else if (key === "[ssh1] port") {
      current.ssh1Port = parseSecureCrtPort(value);
    } else if (key === "protocol name") {
      current.protocolNameRaw = value;
      current.sshVersion = sshVersionFromProtocolName(value);
      current.protocol = normalizeProtocolName(value) || undefined;
    } else if (key === "session name") {
      current.tabName = value || undefined;
    }
  }
  flush();

  return sessions
    .map((session) => {
      // Missing Protocol Name -> SSH (common on older session files).
      // Explicit unsupported protocols (RDP, Serial, ...) are skipped.
      if (session.protocolNameRaw && !session.protocol) return null;
      return sessionToDeepLink({
        ...session,
        protocol: session.protocol || SSH_PROTOCOL,
      });
    })
    .filter(Boolean);
}

function xmlUnescape(value) {
  return String(value).replace(
    /&(?:#(\d+)|#x([0-9a-fA-F]+)|(lt|gt|quot|apos|amp));/gi,
    (full, dec, hex, named) => {
      if (dec !== undefined) {
        const code = Number.parseInt(dec, 10);
        return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
      }
      if (hex !== undefined) {
        const code = Number.parseInt(hex, 16);
        return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
      }
      switch (named.toLowerCase()) {
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "quot":
          return "\"";
        case "apos":
          return "'";
        case "amp":
          return "&";
        default:
          return full;
      }
    },
  );
}

function isXmlWhitespace(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function isXmlNameStart(code) {
  return (code >= 0x41 && code <= 0x5a) // A-Z
    || (code >= 0x61 && code <= 0x7a) // a-z
    || code === 0x5f; // _
}

function isXmlNameChar(code) {
  return isXmlNameStart(code)
    || (code >= 0x30 && code <= 0x39) // 0-9
    || code === 0x3a // :
    || code === 0x2e // .
    || code === 0x2d; // -
}

function readXmlAttrName(attrs) {
  const len = attrs.length;
  let i = 0;
  while (i < len) {
    while (
      i < len
      && (isXmlWhitespace(attrs.charCodeAt(i)) || attrs.charCodeAt(i) === 0x2f /* '/' */)
    ) {
      i += 1;
    }
    if (i >= len) break;
    const nameStart = i;
    while (
      i < len
      && !isXmlWhitespace(attrs.charCodeAt(i))
      && attrs.charCodeAt(i) !== 0x3d /* '=' */
      && attrs.charCodeAt(i) !== 0x2f /* '/' */
    ) {
      i += 1;
    }
    const attrName = attrs.slice(nameStart, i).toLowerCase();
    while (i < len && isXmlWhitespace(attrs.charCodeAt(i))) {
      i += 1;
    }
    if (i >= len || attrs.charCodeAt(i) !== 0x3d /* '=' */) {
      continue;
    }
    i += 1; // skip '='
    while (i < len && isXmlWhitespace(attrs.charCodeAt(i))) {
      i += 1;
    }
    if (i >= len) break;
    const quote = attrs.charCodeAt(i);
    if (quote === 0x22 /* '"' */ || quote === 0x27 /* "'" */) {
      const valStart = i + 1;
      const valEnd = attrs.indexOf(quote === 0x22 ? "\"" : "'", valStart);
      if (valEnd === -1) break;
      if (attrName === "name") {
        return xmlUnescape(attrs.slice(valStart, valEnd));
      }
      i = valEnd + 1;
    } else {
      const valStart = i;
      while (i < len && !isXmlWhitespace(attrs.charCodeAt(i))) {
        i += 1;
      }
      if (attrName === "name") {
        return xmlUnescape(attrs.slice(valStart, i));
      }
    }
  }
  return "";
}

/**
 * Strictly linear O(N) single-pass SecureCRT XML export reader
 * (Tools -> Export Settings). Walks nested <key name="..."> frames without
 * backtracking regexes; unclosed comments or tags terminate the scan cleanly.
 */
function parseSecureCrtXmlText(text) {
  if (typeof text !== "string" || !text.trim()) return [];
  const src = text.replace(/^\uFEFF/, "");
  if (!looksLikeSecureCrtXml(src)) return [];

  const len = src.length;
  const stack = [];
  const sessions = [];
  let capture = null;
  let pos = 0;

  const applyField = (frame, fieldName, rawValue, alreadyUnescaped = false) => {
    if (!frame || !fieldName) return;
    const key = fieldName.trim().toLowerCase();
    const trimmed = String(rawValue || "").trim();
    const value = alreadyUnescaped ? trimmed : xmlUnescape(trimmed);
    if (key === "hostname") {
      frame.hostname = value;
    } else if (key === "username") {
      frame.username = value || undefined;
    } else if (key === "port") {
      frame.port = parseSecureCrtPort(value);
    } else if (key === "[ssh2] port") {
      frame.ssh2Port = parseSecureCrtPort(value);
    } else if (key === "[ssh1] port") {
      frame.ssh1Port = parseSecureCrtPort(value);
    } else if (key === "protocol name") {
      frame.protocolNameRaw = value;
      frame.sshVersion = sshVersionFromProtocolName(value);
      frame.protocol = normalizeProtocolName(value) || undefined;
    } else if (key === "session name") {
      frame.tabName = value || undefined;
    }
  };

  const flushFrame = (frame) => {
    if (!frame?.hostname) return;
    if (frame.protocolNameRaw && !frame.protocol) return;
    const protocol = frame.protocol || SSH_PROTOCOL;
    if (protocol !== SSH_PROTOCOL && protocol !== TELNET_PROTOCOL) return;
    const tabName = frame.tabName || frame.name || undefined;
    const parsed = sessionToDeepLink({
      hostname: frame.hostname,
      username: frame.username,
      port: frame.port,
      ssh1Port: frame.ssh1Port,
      ssh2Port: frame.ssh2Port,
      sshVersion: frame.sshVersion,
      protocol,
      tabName,
    });
    if (parsed) sessions.push(parsed);
  };

  while (pos < len) {
    const lt = src.indexOf("<", pos);
    if (lt === -1) break;

    if (src.startsWith("<!--", lt)) {
      const commentEnd = src.indexOf("-->", lt + 4);
      if (commentEnd === -1) break;
      if (capture) {
        if (lt > capture.pos) {
          capture.chunks.push(xmlUnescape(src.slice(capture.pos, lt)));
        }
        pos = commentEnd + 3;
        capture.pos = pos;
      } else {
        pos = commentEnd + 3;
      }
      continue;
    }

    if (src.startsWith("<![CDATA[", lt)) {
      const cdataEnd = src.indexOf("]]>", lt + 9);
      if (cdataEnd === -1) break;
      if (capture) {
        if (lt > capture.pos) {
          capture.chunks.push(xmlUnescape(src.slice(capture.pos, lt)));
        }
        capture.chunks.push(src.slice(lt + 9, cdataEnd));
        pos = cdataEnd + 3;
        capture.pos = pos;
      } else {
        pos = cdataEnd + 3;
      }
      continue;
    }

    const nextCode = lt + 1 < len ? src.charCodeAt(lt + 1) : 0;
    if (nextCode === 0x3f /* '?' */) {
      const piEnd = src.indexOf("?>", lt + 2);
      if (piEnd === -1) break;
      capture = null;
      pos = piEnd + 2;
      continue;
    }
    if (nextCode === 0x21 /* '!' */) {
      const declEnd = src.indexOf(">", lt + 2);
      if (declEnd === -1) break;
      capture = null;
      pos = declEnd + 1;
      continue;
    }

    let cursor = lt + 1;
    let isClose = false;
    if (cursor < len && src.charCodeAt(cursor) === 0x2f /* '/' */) {
      isClose = true;
      cursor += 1;
    }
    while (cursor < len && isXmlWhitespace(src.charCodeAt(cursor))) {
      cursor += 1;
    }

    const nameStart = cursor;
    if (cursor < len && isXmlNameStart(src.charCodeAt(cursor))) {
      cursor += 1;
      while (cursor < len && isXmlNameChar(src.charCodeAt(cursor))) {
        cursor += 1;
      }
    }
    if (cursor === nameStart) {
      capture = null;
      pos = lt + 1;
      continue;
    }
    const tagName = src.slice(nameStart, cursor).toLowerCase();
    const attrStart = cursor;

    let quote = 0;
    let gtIndex = -1;
    while (cursor < len) {
      const ch = src.charCodeAt(cursor);
      if (quote !== 0) {
        if (ch === quote) quote = 0;
      } else if (ch === 0x22 /* '"' */ || ch === 0x27 /* "'" */) {
        quote = ch;
      } else if (ch === 0x3e /* '>' */) {
        gtIndex = cursor;
        break;
      }
      cursor += 1;
    }
    if (gtIndex === -1) {
      // Unclosed tag at EOF — terminate immediately without backtracking.
      break;
    }

    let back = gtIndex - 1;
    while (back >= attrStart && isXmlWhitespace(src.charCodeAt(back))) {
      back -= 1;
    }
    const isSelfClosing = !isClose && back >= attrStart && src.charCodeAt(back) === 0x2f /* '/' */;
    const tagEnd = gtIndex + 1;

    if (capture) {
      if (isClose && tagName === capture.kind) {
        if (capture.chunks.length === 0) {
          applyField(stack[stack.length - 1], capture.name, src.slice(capture.pos, lt), false);
        } else {
          if (lt > capture.pos) {
            capture.chunks.push(xmlUnescape(src.slice(capture.pos, lt)));
          }
          applyField(stack[stack.length - 1], capture.name, capture.chunks.join(""), true);
        }
        capture = null;
        pos = tagEnd;
        continue;
      }
      // Unexpected nested/mismatched tag while capturing a scalar field.
      capture = null;
    }

    if (!isClose && (tagName === "string" || tagName === "dword")) {
      const name = readXmlAttrName(src.slice(attrStart, gtIndex));
      if (isSelfClosing) {
        applyField(stack[stack.length - 1], name, "", true);
      } else {
        capture = { kind: tagName, name, pos: tagEnd, chunks: [] };
      }
      pos = tagEnd;
      continue;
    }

    if (!isClose && tagName === "key") {
      if (!isSelfClosing) {
        const name = readXmlAttrName(src.slice(attrStart, gtIndex));
        stack.push({
          name,
          hostname: undefined,
          username: undefined,
          port: undefined,
          ssh1Port: undefined,
          ssh2Port: undefined,
          sshVersion: undefined,
          protocol: undefined,
          protocolNameRaw: undefined,
          tabName: undefined,
        });
      }
      pos = tagEnd;
      continue;
    }

    if (isClose && tagName === "key") {
      const frame = stack.pop();
      if (frame) flushFrame(frame);
    }

    pos = tagEnd;
  }

  return sessions;
}

function parseSecureCrtSessionText(text) {
  if (typeof text !== "string" || !text.trim()) return [];
  if (looksLikeSecureCrtXml(text)) return parseSecureCrtXmlText(text);
  if (looksLikeSecureCrtIni(text)) return parseSecureCrtIniText(text);
  return [];
}

function deriveTabNameFromPath(filePath) {
  const base = String(filePath || "")
    .replace(/^.*[/\\]/, "")
    .replace(/\.(?:ini|xml)$/i, "")
    .trim();
  return base || undefined;
}

function resolveSessionFilePath(filePath, baseDirectory) {
  const cleaned = stripWrappingQuotes(filePath);
  if (!cleaned) return "";
  if (
    baseDirectory
    && !path.isAbsolute(cleaned)
    && !path.win32.isAbsolute(cleaned)
  ) {
    return path.resolve(baseDirectory, cleaned);
  }
  return cleaned;
}

function parseSecureCrtSessionFile(
  filePath,
  { baseDirectory, maxBytes = MAX_SESSION_FILE_BYTES, fsModule = fs } = {},
) {
  if (typeof filePath !== "string" || !filePath.trim()) return [];
  const resolved = resolveSessionFilePath(filePath, baseDirectory);
  if (!isSecureCrtSessionPathCandidate(resolved)) return [];
  try {
    if (typeof fsModule.statSync === "function") {
      const stat = fsModule.statSync(resolved);
      if (typeof stat.isFile === "function" && !stat.isFile()) return [];
      if (typeof stat.size === "number" && stat.size > maxBytes) return [];
    } else if (typeof fsModule.existsSync === "function" && !fsModule.existsSync(resolved)) {
      return [];
    }
    const raw = fsModule.readFileSync(resolved);
    const byteLength = Buffer.isBuffer(raw)
      ? raw.byteLength
      : Buffer.byteLength(String(raw), "utf8");
    if (byteLength > maxBytes) return [];
    const parsed = parseSecureCrtSessionText(decodeSessionFileContent(raw));
    if (parsed.length === 0) return [];
    const fallbackTabName = deriveTabNameFromPath(resolved);
    return parsed.map((session) => ({
      ...session,
      ...(session.tabName || fallbackTabName
        ? { tabName: session.tabName || fallbackTabName }
        : {}),
    }));
  } catch {
    return [];
  }
}

function collectSecureCrtSessionDeepLinkIntents(argv, options = {}) {
  const paths = collectSecureCrtSessionPaths(argv);
  const result = { ssh: [], telnet: [] };
  for (const filePath of paths) {
    const parsed = parseSecureCrtSessionFile(filePath, options);
    for (const item of parsed) {
      const intent = {
        rawUrl: item.url,
        ...(item.tabName ? { tabName: item.tabName } : {}),
      };
      if (item.protocol === TELNET_PROTOCOL) result.telnet.push(intent);
      else if (item.protocol === SSH_PROTOCOL) result.ssh.push(intent);
    }
  }
  return result;
}

function collectSecureCrtSessionDeepLinks(argv, options = {}) {
  const intents = collectSecureCrtSessionDeepLinkIntents(argv, options);
  return {
    ssh: intents.ssh.map((intent) => intent.rawUrl),
    telnet: intents.telnet.map((intent) => intent.rawUrl),
  };
}

function collectSecureCrtSessionDeepLinkUrls(argv, options = {}) {
  const { ssh, telnet } = collectSecureCrtSessionDeepLinks(argv, options);
  return [...ssh, ...telnet];
}

module.exports = {
  MAX_SESSION_FILE_BYTES,
  collectSecureCrtSessionDeepLinkIntents,
  collectSecureCrtSessionDeepLinkUrls,
  collectSecureCrtSessionDeepLinks,
  collectSecureCrtSessionPaths,
  hasCliLaunchSignal,
  isSecureCrtSessionPathCandidate,
  looksLikeSecureCrtIni,
  looksLikeSecureCrtXml,
  parseSecureCrtIniText,
  parseSecureCrtSessionFile,
  parseSecureCrtSessionText,
  parseSecureCrtXmlText,
};
