// Stands in for `vigil-browser-helper` and the daemon behind it, under a policy that blocks every site that nobody
// listed, or one that hides pictures on unknown sites: sends the message in FILE, and then answers from the tables in it.
// It adds each question for the ally to FILE.ally, also those about a site.
//
//   node extension.helper.mjs FILE

import { appendFile, readFile } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";

const { message, hosts = {}, pictures = {}, slow = [], ally = {}, sites = null } = JSON.parse(await readFile(process.argv[2], "utf8"));

function send(value) {
  const json = Buffer.from(JSON.stringify(value));
  // Browsers use the byte order of the machine.
  process.stdout.write(Buffer.concat([Buffer.from(new Uint32Array([json.length]).buffer), json]));
}

send(message);
let received = Buffer.alloc(0);
for await (const chunk of process.stdin) {
  received = Buffer.concat([received, chunk]);
  while (received.length >= 4) {
    const end = 4 + new Uint32Array(Uint8Array.from(received.subarray(0, 4)).buffer)[0];
    if (received.length < end) break;
    const request = JSON.parse(received.subarray(4, end));
    const { host, document, ally: question } = request;
    received = received.subarray(end);
    if (question !== undefined) {
      await appendFile(`${process.argv[2]}.ally`, `${JSON.stringify(question)}\n`);
      send({ ally: ally[question] });
    }
    if ("ask_site" in request || "site_status" in request) {
      await appendFile(`${process.argv[2]}.ally`, `${JSON.stringify(request)}\n`);
      if (sites) send({ asked_site: "ask_site" in request ? sites.ask : sites.status });
    }
    // It never answers about a host that is not in the table.
    if (Object.hasOwn(hosts, host)) send({ host, page: hosts[host] });
    if (Object.hasOwn(pictures, document)) {
      if (slow.includes(document)) await sleep(1000);
      send({ host: document, pictures: pictures[document] });
    }
  }
}
