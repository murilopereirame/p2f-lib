// A mock peer-to-file server for testing the C client.
// Same crypto as the real server (see js/test/core.test.ts).
//
//   node tools/mock_server.mjs <root_dir> <port> <token>
// Env: CUT_AFTER=N    drop the first /api/raw stream after N bytes
//      CUT_EVERY=N    drop every /api/raw answer after N bytes
//      HANG_RAW=a,b,...  these /api/raw requests (1 is the first) send 100000
//                     bytes and then nothing more; "all" is every one
//      MAX_RAW=N      503 for more than N /api/raw answers at the same time
//      PEAK_LOG=file  write the most /api/raw answers at the same time to file
//      IGNORE_RANGE=1 answer Range requests with 200 and the whole file
//      TLS_CERT=cert.pem TLS_KEY=key.pem  serve HTTPS (TLS 1.2 max, as on many servers)
//      PREPARE_MS=N   a file needs N ms of "preparing" before /api/torrent
//                     has its metadata (like the real server hashing a big
//                     file). With async=1: 202 + progress. Without: the
//                     request waits.
//      OLD_SERVER=1   ignore async=1 (a server from before the 202 answer)
//      TORRENT_FAIL=a,b,...  the first /api/torrent requests fail, in order:
//                     drop (close the connection), 404html (a proxy page),
//                     404json (the server's own 404), 503
//      RAW_FAIL=N:a,b,...  after N /api/raw requests, the next ones fail, in
//                     order: 404html, 404json, 503
//      PIECE_LEN=N    torrent piece length (default 262144)
//      RANGE_LOG=file append each /api/raw Range header (or "-") to file
//      LISTEN=addr    the address to listen on (default 127.0.0.1)
//      HOST_LOG=file  append each Host header to file
//      NO_TORRENT=1   send no torrentBase64 (an old server: no repair)
//      CORRUPT_RANGES=N  the first N bounded range answers have one byte
//                     flipped (bad data on the wire)
//      MOUNTS=name=dir,...  more mounts, with the ids 2, 3, ... (the root is
//                     mount 1, "default")
//      USER_MOUNT=id  the mount set for this user
//      DENY_DEFAULT=1 this user cannot reach the default mount
//      NO_MOUNTS=1    a server from before mounts
import http from "node:http";
import https from "node:https";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const [root, port, token] = process.argv.slice(2);
const cutAfter = process.env.CUT_AFTER ? Number(process.env.CUT_AFTER) : -1;
const ignoreRange = process.env.IGNORE_RANGE === "1";
let cutDone = false;
const cutEvery = Number(process.env.CUT_EVERY ?? -1);
const hangRaw = (process.env.HANG_RAW ?? "").split(",");
const maxRaw = Number(process.env.MAX_RAW ?? Infinity);
let rawNow = 0, rawPeak = 0;
const prepareMs = Number(process.env.PREPARE_MS ?? 0);
const oldServer = process.env.OLD_SERVER === "1";
const torrentFail = (process.env.TORRENT_FAIL ?? "").split(",").filter(Boolean);
const [rawSkip, rawKinds] = (process.env.RAW_FAIL ?? "0:").split(":");
const rawFail = rawKinds.split(",").filter(Boolean);
let rawCount = 0;
const prepareStart = new Map(); // path -> ms
const pieceLen = Number(process.env.PIECE_LEN ?? 262144);
const rangeLog = process.env.RANGE_LOG;
const noTorrent = process.env.NO_TORRENT === "1";
let corruptRanges = Number(process.env.CORRUPT_RANGES ?? 0);

const server = crypto.createECDH("prime256v1");
server.generateKeys();
const serverPub = server.getPublicKey().toString("base64");
const fileKeys = new Map(); // path -> { key, iv, sha }

// A single-file torrent over the ciphertext, like the real server's.
function bstr(b) { return Buffer.concat([Buffer.from(`${b.length}:`), b]); }
function makeTorrent(name, cipher) {
  const hashes = [];
  for (let i = 0; i < cipher.length; i += pieceLen) {
    hashes.push(crypto.createHash("sha1").update(cipher.subarray(i, i + pieceLen)).digest());
  }
  return Buffer.concat([
    Buffer.from("d8:announce0:4:info"),
    Buffer.from(`d6:lengthi${cipher.length}e4:name`), bstr(Buffer.from(name)),
    Buffer.from(`12:piece lengthi${pieceLen}e6:pieces`), bstr(Buffer.concat(hashes)),
    Buffer.from("7:privatei1eee"),
  ]);
}

function keysFor(abs) {
  if (!fileKeys.has(abs)) {
    const plain = fs.readFileSync(abs);
    const sha = crypto.createHash("sha256").update(plain).digest("hex");
    const key = crypto.randomBytes(32), iv = crypto.randomBytes(16);
    const c = crypto.createCipheriv("aes-256-ctr", key, iv);
    const cipher = Buffer.concat([c.update(plain), c.final()]);
    const torrent = makeTorrent(path.basename(abs), cipher).toString("base64");
    fileKeys.set(abs, { key, iv, sha, torrent });
  }
  return fileKeys.get(abs);
}

function ctrCounter(iv, blockIndex) {
  const c = Buffer.from(iv);
  let carry = BigInt(blockIndex);
  for (let i = 15; i >= 0 && carry > 0n; i--) {
    const sum = BigInt(c[i]) + (carry & 0xffn);
    c[i] = Number(sum & 0xffn);
    carry = (carry >> 8n) + (sum >> 8n);
  }
  return c;
}

function wrap(clientPubB64, plain) {
  const shared = server.computeSecret(Buffer.from(clientPubB64, "base64"));
  const wk = Buffer.from(crypto.hkdfSync("sha256", shared, Buffer.alloc(0), "p2f-key-wrap", 32));
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", wk, nonce);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]).toString("base64");
}

// JSON sent in two writes, so Node uses chunked transfer encoding.
function json(res, status, obj) {
  const s = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json" });
  const mid = Math.floor(s.length / 2);
  res.write(s.slice(0, mid));
  res.end(s.slice(mid));
}

const mounts = [{ id: 1, name: "default", dir: root, isDefault: true },
  ...(process.env.MOUNTS ?? "").split(",").filter(Boolean).map((m, i) => (
    { id: i + 2, name: m.slice(0, m.indexOf("=")), dir: m.slice(m.indexOf("=") + 1), isDefault: false }))];
const reachable = mounts.filter((m) => !(m.isDefault && process.env.DENY_DEFAULT === "1"));
const noMounts = process.env.NO_MOUNTS === "1";

// As the real server: an id, else a name; none is the default mount.
function mountOf(param) {
  if (!param || noMounts) return mounts[0];
  return (/^\d+$/.test(param) && mounts.find((m) => m.id === Number(param))) || mounts.find((m) => m.name === param);
}

function resolve(top, rel) {
  const abs = path.resolve(top, rel || ".");
  if (!abs.startsWith(path.resolve(top))) return null;
  return abs;
}

const handler = (req, res) => {
  if (process.env.HOST_LOG) fs.appendFileSync(process.env.HOST_LOG, `${req.headers.host}\n`);
  const url = new URL(req.url, "http://x");
  if (req.headers.authorization !== `Bearer ${token}`) return json(res, 401, { error: "unauthorized" });
  const rel = url.searchParams.get("path") ?? "";
  if (url.pathname === "/api/info") {
    return json(res, 200, { name: "mock", version: "0", webrtcSeeding: false, ecdhPublicKey: serverPub,
      auth: { required: true, needsSetup: false, authenticated: true } });
  }
  if (url.pathname === "/api/mounts" && !noMounts) {
    return json(res, 200, { mounts: reachable.map(({ id, name, isDefault }) => ({ id, name, isDefault })) });
  }
  if (url.pathname === "/api/me") {
    return json(res, 200, { username: "mock", role: "user", defaultMountId: Number(process.env.USER_MOUNT) || null });
  }
  if (url.pathname === "/api/mounts") return json(res, 404, { error: "no route" });
  const mount = mountOf(url.searchParams.get("mount"));
  if (!mount) return json(res, 404, { error: "no such mount" });
  if (!reachable.includes(mount)) return json(res, 403, { error: "no access to this mount" });
  const abs = resolve(mount.dir, rel);
  if (!abs || !fs.existsSync(abs)) return json(res, 404, { error: "not found" });
  const st = fs.statSync(abs);

  if (url.pathname === "/api/list") {
    if (!st.isDirectory()) return json(res, 400, { error: "not a directory" });
    const entries = fs.readdirSync(abs).sort().map((name) => {
      const s = fs.statSync(path.join(abs, name));
      return { name, type: s.isDirectory() ? "dir" : "file", size: s.isDirectory() ? null : s.size, mtime: s.mtimeMs };
    });
    return json(res, 200, { path: rel, entries });
  }
  if (url.pathname === "/api/torrent") {
    const fail = torrentFail.shift();
    if (fail === "drop") return req.socket.destroy();
    if (fail === "404html") {
      res.writeHead(404, { "Content-Type": "text/html" });
      return res.end("<html><body>404 page not found</body></html>");
    }
    if (fail === "404json") return json(res, 404, { error: "no such file or directory" });
    if (fail === "503") return json(res, 503, { error: "busy" });
    if (!st.isFile()) return json(res, 400, { error: "not a file" });
    if (prepareMs > 0) {
      if (!prepareStart.has(abs)) prepareStart.set(abs, Date.now());
      const left = prepareStart.get(abs) + prepareMs - Date.now();
      if (left > 0) {
        if (url.searchParams.get("async") === "1" && !oldServer) {
          res.setHeader("Retry-After", "1");
          const done = Math.floor(st.size * (1 - left / prepareMs));
          return json(res, 202, { preparing: true, bytesDone: done, bytesTotal: st.size });
        }
        return setTimeout(() => handler(Object.assign(req, {}), res), left + 5);
      }
    }
    const k = keysFor(abs);
    return json(res, 200, { name: path.basename(abs), length: st.size, infoHash: "x", pieceLength: 16384,
      announce: [], webseed: "", magnet: "", torrentBase64: noTorrent ? "" : k.torrent,
      encKeyWrapped: wrap(url.searchParams.get("ck"), Buffer.concat([k.key, k.iv])), plainSha256: k.sha });
  }
  if (url.pathname === "/api/raw") {
    const k = keysFor(abs);
    if (rangeLog) fs.appendFileSync(rangeLog, `${req.headers.range ?? "-"}\n`);
    const fail = rawCount++ >= Number(rawSkip) ? rawFail.shift() : undefined;
    if (fail === "404json") return json(res, 404, { error: "no such file or directory" });
    if (fail) {
      res.writeHead(fail === "503" ? 503 : 404, { "Content-Type": "text/html", Server: "proxy/1.0" });
      return res.end("<html>a page from the proxy</html>");
    }
    if (rawNow >= maxRaw) {
      res.writeHead(503, { "Content-Type": "text/html", Server: "proxy/1.0" });
      return res.end("<html>too many connections</html>");
    }
    rawNow++;
    res.on("close", () => rawNow--);
    if (rawNow > rawPeak && process.env.PEAK_LOG) fs.writeFileSync(process.env.PEAK_LOG, `${rawPeak = rawNow}`);
    const hang = hangRaw.includes("all") || hangRaw.includes(String(rawCount));
    let start = 0, end = st.size - 1;
    const m = /bytes=(\d+)-(\d*)/.exec(req.headers.range ?? "");
    if (m && !ignoreRange) {
      start = Number(m[1]);
      if (m[2]) end = Math.min(Number(m[2]), st.size - 1);
    }
    const bounded = !!(m && m[2] && !ignoreRange);
    if (bounded && start > end) {
      res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
      return res.end();
    }
    const corrupt = bounded && corruptRanges > 0;
    if (corrupt) corruptRanges--;
    const blockStart = start - (start % 16);
    const drop = start - blockStart;
    const cipher = crypto.createCipheriv("aes-256-ctr", k.key, ctrCounter(k.iv, blockStart / 16));
    const ranged = start > 0 || bounded;
    const headers = { "Content-Type": "application/octet-stream", "Content-Length": end - start + 1, "Accept-Ranges": "bytes" };
    if (ranged) headers["Content-Range"] = `bytes ${start}-${end}/${st.size}`;
    res.writeHead(ranged ? 206 : 200, headers);
    let sent = 0, dropLeft = drop;
    const cut = cutEvery >= 0 || (cutAfter >= 0 && !cutDone);
    const cutAt = cutEvery >= 0 ? cutEvery : cutAfter;
    if (cut) cutDone = true;
    const rs = fs.createReadStream(abs, end >= blockStart ? { start: blockStart, end } : { start: blockStart });
    let flipped = false;
    rs.on("data", (chunk) => {
      let out = cipher.update(chunk);
      if (dropLeft > 0) { const d = Math.min(dropLeft, out.length); out = out.subarray(d); dropLeft -= d; }
      if (corrupt && !flipped && out.length > 0) { out = Buffer.from(out); out[0] ^= 0xff; flipped = true; }
      if (hang && sent + out.length > 100000) {
        res.write(out.subarray(0, 100000 - sent));
        rs.destroy();
        return;
      }
      if (cut && sent + out.length > cutAt) {
        res.write(out.subarray(0, cutAt - sent));
        rs.destroy();
        res.socket.destroy();
        return;
      }
      sent += out.length;
      res.write(out);
    });
    rs.on("end", () => res.end());
    return;
  }
  json(res, 404, { error: "no route" });
};

const srv = process.env.TLS_CERT
  ? https.createServer({ cert: fs.readFileSync(process.env.TLS_CERT), key: fs.readFileSync(process.env.TLS_KEY),
      maxVersion: "TLSv1.2" }, handler)
  : http.createServer(handler);
srv.listen(Number(port), process.env.LISTEN || "127.0.0.1", () => console.log(`mock on ${port}`));
