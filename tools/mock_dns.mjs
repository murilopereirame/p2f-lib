// A mock DNS server (UDP) for testing the built-in DNS client.
//   node tools/mock_dns.mjs <port> [address]      (default 127.0.0.1)
// Names:
//   myserver.test   -> A 127.0.0.1
//   alias.test      -> CNAME myserver.test, then A 127.0.0.1 (compressed names)
//   empty.test      -> no address (empty answers)
//   v6.test         -> AAAA ::1 only
//   dual.test       -> A 127.0.0.1 and AAAA ::1
//   noaaaa.test     -> A 127.0.0.1; an AAAA question gets no answer
//   nxaaaa.test     -> A 127.0.0.1; an AAAA question gets NXDOMAIN
//   refused.test    -> A 127.0.0.2, 127.0.0.1
//   slow.test       -> A 127.0.0.3, 127.0.0.1
//   anything else   -> NXDOMAIN
import dgram from "node:dgram";

const port = Number(process.argv[2]);
const address = process.argv[3] || "127.0.0.1";
const sock = dgram.createSocket(address.includes(":") ? "udp6" : "udp4");

const A = 1, AAAA = 28;
const v4 = (last) => Buffer.from([127, 0, 0, last]);
const v6 = Buffer.concat([Buffer.alloc(15), Buffer.from([1])]); // ::1
const hosts = {
  "myserver.test": { [A]: [v4(1)] },
  "empty.test": {},
  "v6.test": { [AAAA]: [v6] },
  "dual.test": { [A]: [v4(1)], [AAAA]: [v6] },
  "noaaaa.test": { [A]: [v4(1)], [AAAA]: "silent" },
  "nxaaaa.test": { [A]: [v4(1)], [AAAA]: "nxdomain" },
  "refused.test": { [A]: [v4(2), v4(1)] },
  "slow.test": { [A]: [v4(3), v4(1)] },
};

function readName(buf, off) {
  const labels = [];
  while (buf[off] !== 0) { labels.push(buf.subarray(off + 1, off + 1 + buf[off]).toString()); off += 1 + buf[off]; }
  return [labels.join(".").toLowerCase(), off + 1];
}
function encName(name) {
  return Buffer.concat([...name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
}
function rr(nameBytes, type, data) {
  const h = Buffer.alloc(10);
  h.writeUInt16BE(type, 0); h.writeUInt16BE(1, 2); h.writeUInt32BE(60, 4); h.writeUInt16BE(data.length, 8);
  return Buffer.concat([nameBytes, h, data]);
}

sock.on("message", (msg, rinfo) => {
  const [name, qend] = readName(msg, 12);
  const question = msg.subarray(12, qend + 4);
  const hdr = Buffer.from(msg.subarray(0, 12));
  hdr[2] = 0x81; hdr[3] = 0x80; // QR, RD, RA, rcode 0
  hdr.writeUInt16BE(1, 4); hdr.writeUInt16BE(0, 6); hdr.writeUInt16BE(0, 8); hdr.writeUInt16BE(0, 10);
  const ptrQ = Buffer.from([0xc0, 12]); // pointer to the question name
  const type = msg.readUInt16BE(qend);
  const found = hosts[name]?.[type] ?? [];
  let answers = [];
  if (found === "silent") return;
  if (name === "alias.test") {
    const target = encName("myserver.test");
    const cnameOff = 12 + question.length + 2 + 10; // where the CNAME rdata starts
    answers = [rr(ptrQ, 5, target)];
    if (type === A) answers.push(rr(Buffer.from([0xc0, cnameOff]), A, v4(1)));
  } else if (!hosts[name] || found === "nxdomain") hdr[3] = 0x83; // NXDOMAIN
  else answers = found.map((ip) => rr(ptrQ, type, ip));
  hdr.writeUInt16BE(answers.length, 6);
  sock.send(Buffer.concat([hdr, question, ...answers]), rinfo.port, rinfo.address);
});
sock.bind(port, address, () => console.log(`dns on ${port}`));
