// Stands for the parts of a computer that linux.bash does not have: a Wayland session that says what is in front, and
// systemd with the helper that ends programs.
//
//   node session.mjs report <socket of the daemon> <file with the number of the process in front, or empty> <log> <file>
//     The log gets the number of each process whose window the daemon wants to close. If the last file exists, the
//     program does as it is asked and ends.
//   node session.mjs notices <socket>
//     Prints the notices that the daemon has for this account.
//   node session.mjs ask-ally <socket>
//     Does what a press on the button of a notice does, and prints the answer.
//   node session.mjs helper <socket> <log>
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { connect, createServer } from "node:net";

const [mode, socket, file, asked, obeys] = process.argv.slice(2);

function report() {
  const pid = Number(readFileSync(file, "utf8"));
  const front = pid > 0 ? { window: { pid, class: null } } : "nothing";
  const daemon = connect(socket);
  daemon.on("error", () => {}); // It is restarted while this runs.
  daemon.on("data", (answer) => {
    if (String(answer) !== "close") throw new Error("another answer");
    appendFileSync(asked, `${pid}\n`);
    if (existsSync(obeys)) process.kill(pid, "SIGTERM");
  });
  daemon.end(JSON.stringify({ session: "1", front }));
}

function runs(pid) {
  try {
    // A process that has ended stays here as a zombie until its parent asks.
    return !/\) [ZX] /.test(readFileSync(`/proc/${pid}/stat`, "latin1"));
  } catch {
    return false;
  }
}

/** Ends the process of an order, if the order has the right name, start time and account for it. */
function close(order) {
  const read = (name) => readFileSync(`/proc/${order.pid}/${name}`);
  const comm = read("comm").subarray(0, -1).toString("base64");
  const stat = read("stat").toString("latin1");
  const started = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]);
  const uid = Number(/^Uid:\t(\d+)/m.exec(read("status").toString("latin1"))[1]);
  if (comm !== order.comm_b64 || started !== order.start_time || uid !== order.uid) {
    return Promise.resolve({ refused: "other_start_time" });
  }
  process.kill(order.pid, "SIGTERM");
  return new Promise((resolve) => {
    const poll = setInterval(() => {
      if (!runs(order.pid)) {
        clearInterval(poll);
        resolve("closed");
      }
    }, 50);
  });
}

if (mode === "report") {
  setInterval(report, 1000);
} else if (mode === "notices") {
  connect(socket).pipe(process.stdout);
} else if (mode === "ask-ally") {
  const daemon = connect({ path: socket, allowHalfOpen: true });
  daemon.pipe(process.stdout);
  daemon.end(JSON.stringify({ ally: "ask" }));
} else if (mode === "helper") {
  createServer({ allowHalfOpen: true }, (daemon) => {
    daemon.on("error", () => {});
    daemon.once("data", async (line) => {
      const { version, request } = JSON.parse(line);
      if (version !== 1) throw new Error("another version");
      const answer = request === "self_test" ? "self_test_passed" : await close(request.close);
      appendFileSync(file, `${JSON.stringify(request)} ${JSON.stringify(answer)}\n`);
      daemon.end(`${JSON.stringify(answer)}\n`);
    });
  }).listen(socket);
} else {
  throw new Error("unknown mode");
}
