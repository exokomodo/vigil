// Stands in for `vigil-browser-helper` and the daemon behind it, under a policy that blocks every site that nobody
// listed, or one that hides pictures on unknown sites: sends the message in FILE, and then answers from the tables in it.
//
//   node extension.helper.mjs FILE

import { readFile } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";

const { message, hosts = {}, pictures = {}, slow = [] } = JSON.parse(await readFile(process.argv[2], "utf8"));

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
    const { host, document } = JSON.parse(received.subarray(4, end));
    received = received.subarray(end);
    // It never answers about a host that is not in the table.
    if (Object.hasOwn(hosts, host)) send({ host, page: hosts[host] });
    if (Object.hasOwn(pictures, document)) {
      if (slow.includes(document)) await sleep(1000);
      send({ host: document, pictures: pictures[document] });
    }
  }
}
