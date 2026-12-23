const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const vm = require("node:vm");

const deepLink = require("./deepLink.cjs");
const { hasOpenTerminalLaunchArgs } = require("./openTerminalPath.cjs");
const {
  MAX_SESSION_FILE_BYTES,
  collectSecureCrtSessionDeepLinkIntents,
  collectSecureCrtSessionDeepLinkUrls,
  collectSecureCrtSessionDeepLinks,
  collectSecureCrtSessionPaths,
  isSecureCrtSessionPathCandidate,
  parseSecureCrtIniText,
  parseSecureCrtSessionFile,
  parseSecureCrtXmlText,
} = require("./secureCrtSessionFile.cjs");

const SAMPLE_INI = [
  'S:"Hostname"=127.0.0.1',
  'S:"Username"=root',
  'S:"Protocol Name"=SSH2',
  'D:"[SSH2] Port"=0000e97f',
  'S:"Password"=legacy-encrypted-secret',
  'S:"Password V2"=02:encryptedNotUsable',
].join("\n");

const SAMPLE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!-- <key name="CommentedOut"><string name="Hostname">ignored.example.com</string> -->
<VanDyke version="3.0">
  <key name="Sessions">
    <key name="Default">
      <string name="Protocol Name">SSH2</string>
      <string name="Hostname"></string>
      <dword name="[SSH2] Port">22</dword>
    </key>
    <key name="Production">
      <key other="name='FakeAttr'" name="Gateway &amp; Bastion">
        <string name="Protocol Name">SSH2</string>
        <string name="Hostname">gateway.example.com</string>
        <dword name="[SSH2] Port">2202</dword>
        <string name="Username">deploy</string>
        <string name="Password V2">securecrt-secret-sentinel</string>
        <key name="Terminal">
          <dword name="Cols">132</dword>
        </key>
      </key>
    </key>
    <key name="Desktop">
      <string name="Protocol Name">RDP</string>
      <string name="Hostname">desktop.example.com</string>
      <dword name="Port">3389</dword>
    </key>
    <key name="Router">
      <string name="Protocol Name">Telnet</string>
      <string name="Hostname">router.example.com</string>
      <dword name="Port">23</dword>
      <string name="Username">admin</string>
    </key>
  </key>
</VanDyke>
`;

test("isSecureCrtSessionPathCandidate matches .ini/.xml and Sessions/* candidates only", () => {
  assert.equal(isSecureCrtSessionPathCandidate(String.raw`C:\VanDyke\Config\Sessions\prod.ini`), true);
  assert.equal(isSecureCrtSessionPathCandidate("export.XML"), true);
  assert.equal(isSecureCrtSessionPathCandidate(String.raw`C:\VanDyke\Config\Sessions\bastion`), true);
  assert.equal(isSecureCrtSessionPathCandidate("session.xsh"), false);
  assert.equal(isSecureCrtSessionPathCandidate("readme.txt"), false);
  assert.equal(isSecureCrtSessionPathCandidate("https://example.com/config.xml"), false);
  assert.equal(isSecureCrtSessionPathCandidate("ssh://root@10.0.0.1"), false);
});

test("parseSecureCrtIniText reads Hostname, hex Port, Username and ignores encrypted Password fields", () => {
  const parsed = parseSecureCrtIniText(SAMPLE_INI);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].hostname, "127.0.0.1");
  assert.equal(parsed[0].port, 59775);
  assert.equal(parsed[0].username, "root");
  assert.equal(parsed[0].url, "ssh://root@127.0.0.1:59775");
  assert.equal(parsed[0].password, undefined);
  assert.equal(parsed[0].url.includes("encrypted"), false);
});

test("parseSecureCrtIniText supports alphabetical key ordering, BOM, IPv6 brackets, and Session Name", () => {
  const ordered = parseSecureCrtIniText([
    '\uFEFFD:"[SSH1] Port"=00000016',
    'D:"[SSH2] Port"=000008ae',
    'S:"Hostname"=[::1]',
    'S:"Protocol Name"=SSH2',
    'S:"Session Name"=Loopback Tunnel',
    'S:"Username"=ops',
  ].join("\r\n"));
  assert.deepEqual(ordered, [{
    protocol: "ssh",
    url: "ssh://ops@[::1]:2222",
    hostname: "::1",
    username: "ops",
    port: 2222,
    tabName: "Loopback Tunnel",
  }]);

  const bareIpv6 = parseSecureCrtIniText([
    'S:"Hostname"=2001:db8::10',
    'S:"Protocol Name"=SSH1',
    'D:"[SSH1] Port"=000008af',
  ].join("\n"));
  assert.equal(bareIpv6[0]?.hostname, "2001:db8::10");
  assert.equal(bareIpv6[0]?.port, 2223);
  assert.equal(bareIpv6[0]?.url, "ssh://[2001:db8::10]:2223");
});

test("parseSecureCrtIniText prefers protocol-specific hex ports and defaults missing protocol to SSH", () => {
  const ssh2 = parseSecureCrtIniText([
    'S:"Hostname"=ssh2.example.com',
    'S:"Protocol Name"=SSH2',
    'D:"[SSH2] Port"=000008ae',
    'D:"[SSH1] Port"=00000017',
    'D:"Port"=00000000',
  ].join("\n"));
  const ssh1 = parseSecureCrtIniText([
    'S:"Hostname"=ssh1.example.com',
    'S:"Protocol Name"=SSH1',
    'D:"[SSH1] Port"=000008af',
    'D:"[SSH2] Port"=00000016',
  ].join("\n"));
  const telnet = parseSecureCrtIniText([
    'S:"Hostname"=telnet.example.com',
    'S:"Protocol Name"=Telnet',
    'D:"Port"=0000090f',
  ].join("\n"));
  const legacyNoProto = parseSecureCrtIniText([
    'S:"Hostname"=legacy.example.com',
  ].join("\n"));

  assert.equal(ssh2[0]?.port, 2222);
  assert.equal(ssh1[0]?.port, 2223);
  assert.equal(telnet[0]?.protocol, "telnet");
  assert.equal(telnet[0]?.port, 2319);
  assert.equal(telnet[0]?.url, "telnet://telnet.example.com:2319");
  assert.equal(legacyNoProto[0]?.url, "ssh://legacy.example.com:22");
});

test("parseSecureCrtIniText and parseSecureCrtXmlText reject unsupported protocols, malicious Hostnames/Usernames, and invalid Ports", () => {
  assert.deepEqual(parseSecureCrtIniText([
    'S:"Hostname"=desktop.example.com',
    'S:"Protocol Name"=RDP',
    'D:"Port"=00000d3d',
  ].join("\n")), []);

  for (const badHost of [
    "attacker@127.0.0.1",
    "127.0.0.1/evil",
    String.raw`127.0.0.1\evil`,
    "127.0.0.1?x=1",
    "127.0.0.1#frag",
    "127.0.0.1 -oProxyCommand=evil",
    "127.0.0.1\t22",
    "127.0.0.1%23frag",
    "host\"quote",
    "host'quote",
    "host`tick",
    "host;semi",
    "host\u0085c1",
    "host\u009fc1",
    "[[::1]]",
    "[::1",
    "::1]",
    "[127.0.0.1]",
    "127.0.0.1:2222",
    "[::1]:2222",
  ]) {
    assert.deepEqual(
      parseSecureCrtIniText(`S:"Hostname"=${badHost}\nS:"Protocol Name"=SSH2\n`),
      [],
      `expected INI Hostname=${JSON.stringify(badHost)} to be rejected`,
    );
  }

  for (const badXmlHost of [
    "127.0.0.1&#x2f;evil",
    "127.0.0.1&quot;evil",
    "127.0.0.1&#x85;evil",
  ]) {
    assert.deepEqual(
      parseSecureCrtXmlText(
        `<VanDyke><key name="Bad"><string name="Protocol Name">SSH2</string><string name="Hostname">${badXmlHost}</string></key></VanDyke>`,
      ),
      [],
      `expected XML Hostname=${badXmlHost} to be rejected`,
    );
  }

  for (const badUser of ["root\u0000evil", "root\u0007bell", "root\u0085nel"]) {
    assert.deepEqual(
      parseSecureCrtIniText(`S:"Hostname"=127.0.0.1\nS:"Protocol Name"=SSH2\nS:"Username"=${badUser}\n`),
      [],
      `expected INI Username with control char to be rejected`,
    );
  }
  assert.deepEqual(
    parseSecureCrtXmlText(
      '<VanDyke><key name="BadUser"><string name="Protocol Name">SSH2</string><string name="Hostname">127.0.0.1</string><string name="Username">root&#x00;evil</string></key></VanDyke>',
    ),
    [],
  );

  for (const badPort of [
    "0",
    "00000000",
    "00010000",
    "ffffffff",
    "65536",
    "99999",
    "abc",
    "-22",
    "22.5",
    "0x16",
    "1e2",
  ]) {
    assert.deepEqual(
      parseSecureCrtIniText(`S:"Hostname"=127.0.0.1\nS:"Protocol Name"=SSH2\nD:"[SSH2] Port"=${badPort}\n`),
      [],
      `expected INI [SSH2] Port=${badPort} to be rejected instead of falling back to 22`,
    );
    assert.deepEqual(
      parseSecureCrtXmlText(
        `<VanDyke><key name="BadPort"><string name="Protocol Name">Telnet</string><string name="Hostname">127.0.0.1</string><dword name="Port">${badPort}</dword></key></VanDyke>`,
      ),
      [],
      `expected XML Port=${badPort} to be rejected instead of falling back to 23`,
    );
  }
});

test("parseSecureCrtXmlText opens SSH and Telnet sessions from a batch export with tabName and skips RDP/Default", () => {
  const parsed = parseSecureCrtXmlText(SAMPLE_XML);
  assert.deepEqual(parsed, [
    {
      protocol: "ssh",
      url: "ssh://deploy@gateway.example.com:2202",
      hostname: "gateway.example.com",
      username: "deploy",
      port: 2202,
      tabName: "Gateway & Bastion",
    },
    {
      protocol: "telnet",
      url: "telnet://admin@router.example.com:23",
      hostname: "router.example.com",
      username: "admin",
      port: 23,
      tabName: "Router",
    },
  ]);
});

test("parseSecureCrtXmlText stays linear O(N) on 30,000 unclosed tags or comments (ReDoS regression)", () => {
  const validPrefix = [
    '<VanDyke version="3.0">',
    '  <key name="Sessions">',
    '    <key name="FastNode">',
    '      <string name="Protocol Name">SSH2</string>',
    '      <string name="Hostname">10.0.0.1</string>',
    "    </key>",
  ].join("\n");

  const unclosedTagsXml = `${validPrefix}\n${"<a ".repeat(30_000)}`;
  const startTags = performance.now();
  const parsedFromUnclosedTags = parseSecureCrtXmlText(unclosedTagsXml);
  const elapsedTagsMs = performance.now() - startTags;
  assert.ok(elapsedTagsMs < 200, `unclosed <a scan took ${elapsedTagsMs.toFixed(2)}ms (expected < 200ms)`);
  assert.equal(parsedFromUnclosedTags.length, 1);
  assert.equal(parsedFromUnclosedTags[0].url, "ssh://10.0.0.1:22");

  const unclosedCommentsXml = `${validPrefix}\n${"<!--".repeat(30_000)}`;
  const startComments = performance.now();
  const parsedFromUnclosedComments = parseSecureCrtXmlText(unclosedCommentsXml);
  const elapsedCommentsMs = performance.now() - startComments;
  assert.ok(elapsedCommentsMs < 200, `unclosed <!-- scan took ${elapsedCommentsMs.toFixed(2)}ms (expected < 200ms)`);
  assert.equal(parsedFromUnclosedComments.length, 1);
  assert.equal(parsedFromUnclosedComments[0].url, "ssh://10.0.0.1:22");
});

test("collectSecureCrtSessionPaths skips CLI value operands (/F, /SCRIPT, --open-terminal-*) and protocol launches (/SERIAL, -serial)", () => {
  const paths = collectSecureCrtSessionPaths([
    "electron",
    "electron/main.cjs",
    "--open-terminal-path",
    "--open-terminal-shell",
    "pwsh.ini",
    "--open-terminal-path",
    String.raw`C:\ignored\open-terminal.ini`,
    "-sessionlog",
    String.raw`C:\ignored\putty-log.ini`,
    "/LOG",
    String.raw`C:\ignored\scrt-log.xml`,
    "/F",
    String.raw`C:\VanDyke\Config\Sessions\ignored-folder.ini`,
    "/SCRIPT",
    String.raw`C:\scripts\login.ini`,
    "/ARG",
    "arg.xml",
    "/COLOR_SCHEME",
    "scheme.ini",
    "/POS",
    "pos.ini",
    "/T",
    String.raw`C:\Users\a\AppData\Roaming\VanDyke\Config\Sessions\root@host.ini`,
    "not-a-session.txt",
  ]);
  assert.deepEqual(paths, [
    String.raw`C:\Users\a\AppData\Roaming\VanDyke\Config\Sessions\root@host.ini`,
  ]);

  for (const cliLaunch of [
    ["Netcatty.exe", "/SERIAL", String.raw`C:\VanDyke\Config\Sessions\prod.ini`],
    ["Netcatty.exe", "/SERIAL", "/F", String.raw`C:\VanDyke\Config\Sessions\prod.ini`],
    ["Netcatty.exe", "/RLOGIN", "export.xml"],
    ["Netcatty.exe", "/TAPI", "export.xml"],
    ["Netcatty.exe", "-serial", "prod.ini"],
    ["Netcatty.exe", "-raw", "prod.ini"],
    ["Netcatty.exe", "-rlogin", "prod.ini"],
  ]) {
    assert.deepEqual(
      collectSecureCrtSessionPaths(cliLaunch),
      [],
      `expected ${cliLaunch.join(" ")} not to collect session paths`,
    );
  }
});

test("parseSecureCrtSessionFile and collectSecureCrtSessionDeepLinkIntents support UTF-8 BOM, UTF-16 LE/BE BOM, baseDirectory, tabName, and size limits", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-securecrt-"));
  const utf8BomName = "root@127.0.0.1.ini";
  const utf8BomPath = path.join(dir, utf8BomName);
  const utf16LeName = "utf16le-export.xml";
  const utf16LePath = path.join(dir, utf16LeName);
  const utf16BeName = "utf16be-session.ini";
  const utf16BePath = path.join(dir, utf16BeName);
  const hugePath = path.join(dir, "huge.ini");

  fs.writeFileSync(
    utf8BomPath,
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(SAMPLE_INI, "utf8")]),
  );
  fs.writeFileSync(
    utf16LePath,
    Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(SAMPLE_XML, "utf16le")]),
  );
  const utf16LeBody = Buffer.from(
    'S:"Hostname"=10.20.30.40\nS:"Protocol Name"=SSH2\nD:"[SSH2] Port"=00000016\n',
    "utf16le",
  );
  const utf16BeBody = Buffer.allocUnsafe(utf16LeBody.length);
  for (let i = 0; i < utf16LeBody.length; i += 2) {
    utf16BeBody[i] = utf16LeBody[i + 1];
    utf16BeBody[i + 1] = utf16LeBody[i];
  }
  fs.writeFileSync(utf16BePath, Buffer.concat([Buffer.from([0xfe, 0xff]), utf16BeBody]));
  fs.writeFileSync(hugePath, `${SAMPLE_INI}\n#${"x".repeat(512)}\n`, "utf8");

  try {
    const intents = collectSecureCrtSessionDeepLinkIntents(
      ["Netcatty.exe", utf8BomName, utf16LeName, utf16BeName],
      { baseDirectory: dir },
    );
    assert.deepEqual(intents, {
      ssh: [
        { rawUrl: "ssh://root@127.0.0.1:59775", tabName: "root@127.0.0.1" },
        { rawUrl: "ssh://deploy@gateway.example.com:2202", tabName: "Gateway & Bastion" },
        { rawUrl: "ssh://10.20.30.40:22", tabName: "utf16be-session" },
      ],
      telnet: [
        { rawUrl: "telnet://admin@router.example.com:23", tabName: "Router" },
      ],
    });
    assert.deepEqual(
      collectSecureCrtSessionDeepLinks(["Netcatty.exe", utf8BomPath]),
      { ssh: ["ssh://root@127.0.0.1:59775"], telnet: [] },
    );
    assert.deepEqual(
      collectSecureCrtSessionDeepLinkUrls(["Netcatty.exe", utf16LePath]),
      [
        "ssh://deploy@gateway.example.com:2202",
        "telnet://admin@router.example.com:23",
      ],
    );
    assert.equal(MAX_SESSION_FILE_BYTES, 10 * 1024 * 1024);
    assert.deepEqual(parseSecureCrtSessionFile(hugePath, { maxBytes: 128 }), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("content sniff silently ignores ordinary INI and XML files without warnings", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-securecrt-plain-"));
  const iniPath = path.join(dir, "desktop.ini");
  const plistPath = path.join(dir, "Info.xml");
  fs.writeFileSync(iniPath, "[.ShellClassInfo]\nLocalizedResourceName=@shell32.dll,-21787\n", "utf8");
  fs.writeFileSync(
    plistPath,
    '<?xml version="1.0"?><plist><dict><key>Hostname</key><string>example.com</string></dict></plist>\n',
    "utf8",
  );
  try {
    assert.deepEqual(parseSecureCrtSessionFile(iniPath), []);
    assert.deepEqual(parseSecureCrtSessionFile(plistPath), []);
    assert.deepEqual(
      collectSecureCrtSessionDeepLinks(["Netcatty.exe", iniPath, plistPath]),
      { ssh: [], telnet: [] },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("main.cjs open-file and second-instance route SecureCRT SSH/Telnet sessions with tabName and pass ordinary files through", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-securecrt-main-"));
  const xmlName = "SCRTConfig.xml";
  const xmlPath = path.join(dir, xmlName);
  const ordinaryIniPath = path.join(dir, "ordinary.ini");
  fs.writeFileSync(xmlPath, SAMPLE_XML, "utf8");
  fs.writeFileSync(ordinaryIniPath, "[Section]\nKey=Value\n", "utf8");

  try {
    const mainSource = fs.readFileSync(path.join(__dirname, "main.cjs"), "utf8");
    const openFileStart = mainSource.indexOf('app.on("open-file"');
    const secondInstanceEnd = mainSource.indexOf("// Application lifecycle", openFileStart);
    assert.ok(openFileStart >= 0 && secondInstanceEnd > openFileStart);

    const listeners = new Map();
    const queuedDeepLinks = [];
    const queuedOpenPaths = [];
    const warnings = [];

    const context = vm.createContext({
      ...deepLink,
      app: {
        on: (event, handler) => {
          listeners.set(event, handler);
        },
      },
      sshDeepLinkEnabled: false,
      jmsDeepLinkEnabled: false,
      queueSshDeepLink: (url, opts) => queuedDeepLinks.push({ kind: "ssh", url, ...opts }),
      queueTelnetDeepLink: (url, opts) => queuedDeepLinks.push({ kind: "telnet", url, ...opts }),
      queueJmsDeepLink: (url) => queuedDeepLinks.push({ kind: "jms", url }),
      queueOpenTerminalPath: (target) => queuedOpenPaths.push(target),
      hasOpenTerminalLaunchArgs,
      resolveOpenTerminalRequestsFromArgs: () => [],
      queueResolvedOpenTerminalPaths: () => {},
      focusMainWindow: () => true,
      createAndShowMainWindow: () => Promise.resolve(),
      electronModule: { dialog: { showErrorBox: () => warnings.push("dialog") } },
      console: { warn: (...args) => warnings.push(args), error: () => {} },
    });

    vm.runInContext(mainSource.slice(openFileStart, secondInstanceEnd), context);

    // 1. open-file on SecureCRT XML queues both SSH and Telnet with viaCommandLine and tabName.
    listeners.get("open-file")({ preventDefault: () => {} }, xmlPath);
    assert.deepEqual(queuedDeepLinks, [
      {
        kind: "ssh",
        url: "ssh://deploy@gateway.example.com:2202",
        viaCommandLine: true,
        tabName: "Gateway & Bastion",
      },
      {
        kind: "telnet",
        url: "telnet://admin@router.example.com:23",
        viaCommandLine: true,
        tabName: "Router",
      },
    ]);
    assert.deepEqual(queuedOpenPaths, []);

    // 2. open-file on ordinary .ini does not warn/dialog and falls through to queueOpenTerminalPath.
    queuedDeepLinks.length = 0;
    listeners.get("open-file")({ preventDefault: () => {} }, ordinaryIniPath);
    assert.deepEqual(queuedDeepLinks, []);
    assert.deepEqual(queuedOpenPaths, [ordinaryIniPath]);
    assert.deepEqual(warnings, []);

    // 3. second-instance with relative SecureCRT XML queues both SSH and Telnet even when sshDeepLinkEnabled is false.
    queuedDeepLinks.length = 0;
    const rawArgs = [xmlName];
    listeners.get("second-instance")(null, ["Netcatty.exe", ...rawArgs], dir, {
      rawLaunchArgv: [...rawArgs],
    });
    assert.deepEqual(queuedDeepLinks, [
      {
        kind: "ssh",
        url: "ssh://deploy@gateway.example.com:2202",
        viaCommandLine: true,
        tabName: "Gateway & Bastion",
      },
      {
        kind: "telnet",
        url: "telnet://admin@router.example.com:23",
        viaCommandLine: true,
        tabName: "Router",
      },
    ]);
    assert.deepEqual(warnings, []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
