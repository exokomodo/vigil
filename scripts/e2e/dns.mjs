// The two ends of the DNS test in linux.bash, without packages to install.
//
//   dns.mjs serve <address> <answer> <file>    answer every A question, and write its name to <file>.
//                                              The address of outside.test is <address>
//   dns.mjs lookup <address:port> <name> <udp|tcp>    print the first A record, or the error
import { appendFileSync } from "node:fs";
import dgram from "node:dgram";
import net from "node:net";

const [mode, ...args] = process.argv.slice(2);
if (mode === "serve") serve(...args);
else if (mode === "lookup") await lookup(...args);
else throw new Error(`unknown mode ${mode}`);

function nameEnd(message) {
  let at = 12;
  while (message[at] !== 0) at += message[at] + 1;
  return at + 1;
}

function questionName(message) {
  const labels = [];
  for (let at = 12; message[at] !== 0; at += message[at] + 1) {
    labels.push(message.toString("latin1", at + 1, at + 1 + message[at]));
  }
  return labels.join(".").toLowerCase();
}

function reply(message, address, file) {
  appendFileSync(file, `${questionName(message)}\n`);
  const question = message.subarray(12, nameEnd(message) + 4);
  const isA = question.readUInt16BE(question.length - 4) === 1;
  const header = Buffer.from([message[0], message[1], 0x81, 0x80, 0, 1, 0, isA ? 1 : 0, 0, 0, 0, 0]);
  const record = Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...address.split(".").map(Number)]);
  return Buffer.concat(isA ? [header, question, record] : [header, question]);
}

function framed(message) {
  return Buffer.concat([Buffer.from([message.length >> 8, message.length & 0xff]), message]);
}

function serve(host, address, file) {
  const answer = (message) => reply(message, questionName(message) === "outside.test" ? host : address, file);
  const udp = dgram.createSocket("udp4");
  udp.on("message", (message, from) => udp.send(answer(message), from.port, from.address));
  udp.bind(53, host);
  net
    .createServer((socket) => {
      socket.on("error", () => socket.destroy());
      socket.once("data", (data) => socket.end(framed(answer(data.subarray(2)))));
    })
    .listen(53, host);
}

async function lookup(server, name, transport) {
  const [host, port] = server.split(":");
  const labels = name.split(".").map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)]));
  const query = Buffer.concat([
    Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ...labels,
    Buffer.from([0, 0, 1, 0, 1]),
  ]);
  const answer = await Promise.race([
    transport === "tcp" ? overTcp(query, host, Number(port)) : overUdp(query, host, Number(port)),
    new Promise((resolve) => setTimeout(resolve, 1500, "no answer")),
  ]).catch((error) => error.code ?? String(error));
  console.log(typeof answer === "string" ? answer : firstAddress(answer));
  process.exit(0);
}

// Follows no aliases: the checks only compare addresses.
function firstAddress(message) {
  const rcode = message[3] & 0x0f;
  if (rcode !== 0) return `rcode ${rcode}`;
  if (message.readUInt16BE(6) === 0) return "no records";
  return [...message.subarray(message.length - 4)].join(".");
}

function overUdp(query, host, port) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket("udp4");
    socket.on("error", reject);
    socket.on("message", resolve);
    socket.connect(port, host, () => socket.send(query, (error) => error && reject(error)));
  });
}

function overTcp(query, host, port) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host, () => socket.write(framed(query)));
    socket.on("error", reject);
    socket.on("data", (data) => resolve(data.subarray(2)));
  });
}
