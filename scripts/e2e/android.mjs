// What the emulated phone reaches on this computer in android.bash, without packages to install.
//
//   android.mjs <directory>
//
// Listens on loopback, which the emulator shows to the phone as 10.0.2.2. It writes its ports to ports.json, and needs
// tls.crt, tls.key and the port of vigil-server in server.port.
import { appendFileSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import dgram from "node:dgram";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";

const file = (name) => path.join(process.argv[2], name);
const listen = (server) =>
  new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));

// The app refuses plain HTTP, so this puts TLS in front of vigil-server.
const serverPort = Number(readFileSync(file("server.port"), "utf8"));
const front = tls.createServer({ cert: readFileSync(file("tls.crt")), key: readFileSync(file("tls.key")) }, (phone) => {
  const server = net.connect(serverPort, "127.0.0.1");
  phone.pipe(server).pipe(phone);
  phone.on("error", () => server.destroy());
  server.on("error", () => phone.destroy());
});
front.on("tlsClientError", (problem) => console.log(`TLS with the phone failed: ${problem.code}`));

// One line for each report of the test app. The page for requests to the ally is filled in once the file "ask" says what
// to ask for, and the page for offline codes with what stands in the file "code". The start screen closes once there is a
// file "looked". What they show goes to screen.txt.
const toType = new Map([
  ["/looked", file("looked")],
  ["/ask", file("ask")],
  ["/code", file("code")],
]);
const reports = http.createServer((request, response) => {
  let body = "";
  request.on("data", (part) => (body += part));
  request.on("end", () => {
    const said = toType.get(request.url);
    if (said) {
      response.end(existsSync(said) ? readFileSync(said) : "");
      return;
    }
    if (request.url === "/screen") {
      writeFileSync(file("screen.new"), body);
      renameSync(file("screen.new"), file("screen.txt"));
      response.writeHead(204).end();
      return;
    }
    appendFileSync(file("reports.jsonl"), `${JSON.stringify(JSON.parse(body))}\n`);
    response.writeHead(204).end();
  });
});

// The site names in the TLS greetings that arrive. They are in the clear, so nothing has to be decoded.
const greetings = net.createServer((phone) => {
  let text = "";
  phone.setTimeout(10_000, () => phone.destroy());
  phone.on("error", () => {});
  phone.on("data", (part) => {
    text += part.toString("latin1");
    const name = /r\d+\.example\.(?:com|net)/.exec(text);
    if (!name) return;
    appendFileSync(file("greetings.txt"), `${name[0]}\n`);
    phone.destroy();
  });
});

const echo = dgram.createSocket("udp4");
echo.on("message", (message, from) => echo.send(message, from.port, from.address));
const echoPort = new Promise((resolve) => echo.bind(0, "127.0.0.1", () => resolve(echo.address().port)));

writeFileSync(file("reports.jsonl"), "");
writeFileSync(file("greetings.txt"), "");
const ports = {
  front: await listen(front),
  reports: await listen(reports),
  greetings: await listen(greetings),
  echo: await echoPort,
};
writeFileSync(file("ports.new"), JSON.stringify(ports));
renameSync(file("ports.new"), file("ports.json"));
