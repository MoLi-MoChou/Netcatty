const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const vm = require("node:vm");
const deepLink = require("./deepLink.cjs");
const {
  collectXshellSessionDeepLinkIntents,
  collectXshellSessionDeepLinkUrls,
  collectXshellSessionPaths,
  isXshellSessionPath,
  parseXshellSessionText,
  parseXshellSessionFile,
  reportInvalidXshellSessionFile,
} = require("./xshellSessionFile.cjs");

const SAMPLE = `[CONNECTION]
Port=59759
Protocol=SSH
Host=127.0.0.1

[CONNECTION:AUTHENTICATION]
UserName=root
Password=PCZencryptedNotUsable
`;

test("isXshellSessionPath matches .xsh files", () => {
  assert.equal(isXshellSessionPath(String.raw`C:\Users\a\Sessions\root(SSH)@1.2.3.4.xsh`), true);
  assert.equal(isXshellSessionPath("session.XSH"), true);
  assert.equal(isXshellSessionPath("readme.txt"), false);
});

test("parseXshellSessionText reads Host Port UserName and ignores Password", () => {
  const parsed = parseXshellSessionText(SAMPLE);
  assert.equal(parsed?.hostname, "127.0.0.1");
  assert.equal(parsed?.port, 59759);
  assert.equal(parsed?.username, "root");
  assert.equal(parsed?.url, "ssh://root@127.0.0.1:59759");
  assert.equal(parsed?.password, undefined);
});

test("parseXshellSessionText handles case-insensitive INI, bare and bracketed IPv6 hosts, and UTF-8 BOM", () => {
  const parsed = parseXshellSessionText(
    "\uFEFF[Connection]\nhost=2001:db8::10\nport=2222\nprotocol=ssh\n[connection:Authentication]\nusername=ops\n",
  );
  assert.equal(parsed?.hostname, "2001:db8::10");
  assert.equal(parsed?.url, "ssh://ops@[2001:db8::10]:2222");

  const bracketedLoopback = parseXshellSessionText(
    "[CONNECTION]\nProtocol=SSH\nHost=[::1]\nPort=60609\n[CONNECTION:AUTHENTICATION]\nUserName=root\n",
  );
  assert.equal(bracketedLoopback?.hostname, "::1");
  assert.equal(bracketedLoopback?.url, "ssh://root@[::1]:60609");

  const bracketedDefaultPort = parseXshellSessionText(
    "[CONNECTION]\nProtocol=SSH\nHost=[2001:db8::1]\nPort=\n",
  );
  assert.equal(bracketedDefaultPort?.hostname, "2001:db8::1");
  assert.equal(bracketedDefaultPort?.port, undefined);
  assert.equal(bracketedDefaultPort?.url, "ssh://[2001:db8::1]");
});

test("parseXshellSessionText rejects non-SSH protocols, missing hosts, malicious Host= values, and invalid Port=", () => {
  assert.equal(parseXshellSessionText("[CONNECTION]\nProtocol=TELNET\nHost=127.0.0.1\nPort=23\n"), null);
  assert.equal(parseXshellSessionText("[CONNECTION]\nProtocol=SSH\nPort=22\n"), null);

  for (const badHost of [
    "attacker@127.0.0.1",
    "127.0.0.1/evil",
    String.raw`127.0.0.1\evil`,
    "127.0.0.1?x=1",
    "127.0.0.1#frag",
    "127.0.0.1 -oProxyCommand=evil",
    "127.0.0.1\t22",
    "127.0.0.1%23frag",
    "[[::1]]",
    "[::1",
    "::1]",
    "[127.0.0.1]",
    "127.0.0.1:2222",
    "[::1]:2222",
  ]) {
    assert.equal(
      parseXshellSessionText(`[CONNECTION]\nProtocol=SSH\nHost=${badHost}\nPort=22\n`),
      null,
      `expected Host=${badHost} to be rejected`,
    );
  }

  for (const badPort of ["abc", "99999", "0", "-22", "22.5", "0x16", "1e2"]) {
    assert.equal(
      parseXshellSessionText(`[CONNECTION]\nProtocol=SSH\nHost=127.0.0.1\nPort=${badPort}\n`),
      null,
      `expected Port=${badPort} to be rejected instead of falling back to 22`,
    );
  }
});

test("collectXshellSessionPaths finds argv session files and ignores noise", () => {
  const paths = collectXshellSessionPaths([
    String.raw`C:\Program Files\Netcatty\Netcatty.exe`,
    "--flag",
    String.raw`C:\Users\alice\AppData\Roaming\NetSarang\Xshell\Sessions\root(SSH)@172.21.17.125.xsh`,
  ]);
  assert.equal(paths.length, 1);
  assert.match(paths[0], /\.xsh$/i);
});

test("collectXshellSessionDeepLinkIntents reads UTF-8, UTF-16 LE, tabName, and relative paths", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-xsh-"));
  const utf8Path = path.join(dir, "root(SSH)@172.21.17.125.xsh");
  const utf16Name = "utf16-session.xsh";
  const utf16Path = path.join(dir, utf16Name);
  fs.writeFileSync(utf8Path, SAMPLE, "utf8");
  fs.writeFileSync(utf16Path, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(SAMPLE, "utf16le")]));
  try {
    const intents = collectXshellSessionDeepLinkIntents(
      ["Netcatty.exe", utf8Path, utf16Name],
      { baseDirectory: dir },
    );
    assert.deepEqual(intents, [
      {
        rawUrl: "ssh://root@127.0.0.1:59759",
        tabName: "root(SSH)@172.21.17.125",
      },
      {
        rawUrl: "ssh://root@127.0.0.1:59759",
        tabName: "utf16-session",
      },
    ]);
    assert.deepEqual(
      collectXshellSessionDeepLinkUrls(["Netcatty.exe", utf8Path]),
      ["ssh://root@127.0.0.1:59759"],
    );
    assert.equal(parseXshellSessionFile(utf8Path)?.tabName, "root(SSH)@172.21.17.125");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("invalid .xsh launches surface consistent error dialogs across cold-start, second-instance, and open-file", () => {
  const shown = [];
  const warnings = [];
  reportInvalidXshellSessionFile("/tmp/broken.xsh", {
    dialog: { showErrorBox: (title, content) => shown.push({ title, content }) },
    logWarn: (...args) => warnings.push(args),
  });
  assert.equal(shown.length, 1);
  assert.equal(shown[0].title, "Unable to Open Xshell Session");
  assert.match(shown[0].content, /broken\.xsh/);
  assert.equal(warnings.length, 1);

  assert.deepEqual(
    collectXshellSessionPaths(["Netcatty.exe", "--open-terminal-path", "/tmp/broken.xsh"]),
    [],
  );

  const mainSource = fs.readFileSync(path.join(__dirname, "main.cjs"), "utf8");
  const coldStartStart = mainSource.indexOf("await drainColdStartLaunchIntents();");
  const coldStartEnd = mainSource.indexOf("// Trigger auto-update check", coldStartStart);
  assert.ok(coldStartStart >= 0 && coldStartEnd > coldStartStart);
  const coldStartSlice = mainSource.slice(coldStartStart, coldStartEnd);
  assert.match(coldStartSlice, /initialInvalidXshellPaths/);
  assert.match(coldStartSlice, /reportInvalidXshellSessionFile/);

  // Execute the cold-start post-settle slice when an invalid .xsh was passed on process.argv.
  const coldStartErrors = [];
  const coldStartContext = vm.createContext({
    ...deepLink,
    drainColdStartLaunchIntents: async () => {},
    notifyColdStartIntentsSettled: () => {},
    win: {},
    initialDeepLinkQueueItems: { ssh: [], telnet: [] },
    process: { argv: ["Netcatty.exe", "/tmp/cold-broken.xsh"] },
    electronModule: {
      dialog: {
        showErrorBox: (title, content) => coldStartErrors.push({ title, content }),
      },
    },
    console: { warn: () => {} },
  });
  return vm.runInContext(`(async () => { ${coldStartSlice} })()`, coldStartContext).then(() => {
    assert.equal(coldStartErrors.length, 1);
    assert.match(coldStartErrors[0].content, /cold-broken\.xsh/);
  });
});
