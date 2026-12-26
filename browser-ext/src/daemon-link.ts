// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Gets an ally's grants from the Vigil daemon on the same computer, through the program that the browser starts
// for this extension. A grant counts only with the signature of the ally, and a time only with that of the
// server. How long ago the server signed it is not signed.

import type { ClockContext, ExtensionPolicy } from "./filter.js";
import { SignedClock, verifyGrant, verifyServerTime, type VerifiedGrant } from "./grants.js";

/** The name in the file that tells the browser about `vigil-browser-helper`. */
const NATIVE_HOST = "org.exokomodo.vigil";
/** How long a page that is blocked otherwise waits for the daemon after a start. */
const ANSWER_TIMEOUT_MS = 2000;

export interface NativePort {
  onMessage: { addListener(cb: (message: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void };
  disconnect(): void;
}

/** What the browser offers to a `DaemonLink`. */
export interface LinkHost {
  connect(name: string): NativePort;
  /** Called when a connection has ended. */
  handleDisconnect(): void;
  /** The time that `saveTime` was given last, whatever is stored there now. */
  loadTime(): Promise<unknown>;
  saveTime(time: number): Promise<void>;
}

interface Keys {
  ally: string;
  server: string;
  device: string;
}

/** The grants in force, and the time to compare them with. */
export interface Exceptions {
  grants: readonly VerifiedGrant[];
  clock: ClockContext;
}

function startClock(reached: unknown): SignedClock {
  try {
    return new SignedClock(reached as number | undefined);
  } catch {
    return new SignedClock();
  }
}

export class DaemonLink {
  readonly #keys: Keys;
  readonly #host: LinkHost;
  readonly #clock: Promise<SignedClock>;
  #port: NativePort | null = null;
  #grants: readonly VerifiedGrant[] = [];
  /** Settles when the daemon has answered, or will not. */
  #answered: Promise<void> = Promise.resolve();

  /** `null` unless an administrator set the keys that grants are checked with. */
  static forPolicy(policy: ExtensionPolicy | null, host: LinkHost): DaemonLink | null {
    if (!policy?.ally_public_key || !policy.server_public_key || !policy.device_id) {
      return null;
    }
    const keys = { ally: policy.ally_public_key, server: policy.server_public_key, device: policy.device_id };
    return new DaemonLink(keys, host);
  }

  private constructor(keys: Keys, host: LinkHost) {
    this.#keys = keys;
    this.#host = host;
    this.#clock = host.loadTime().then(startClock, () => startClock(undefined));
  }

  isFor(policy: ExtensionPolicy | null): boolean {
    const { ally, server, device } = this.#keys;
    return (
      policy?.ally_public_key === ally && policy.server_public_key === server && policy.device_id === device
    );
  }

  /** Connects, unless there is a connection. */
  connect(): void {
    if (this.#port) {
      return;
    }
    this.#answered = new Promise((resolve) => {
      setTimeout(resolve, ANSWER_TIMEOUT_MS);
      let port: NativePort;
      try {
        port = this.#host.connect(NATIVE_HOST);
      } catch {
        resolve();
        return;
      }
      this.#port = port;
      // One after the other, so that an old message never replaces a newer one.
      let work = Promise.resolve();
      port.onMessage.addListener((message) => {
        work = work.then(() => this.#take(port, message)).then(resolve, resolve);
      });
      port.onDisconnect.addListener(() => {
        this.#host.handleDisconnect();
        if (this.#port === port) this.#forget();
        resolve();
      });
    });
  }

  close(): void {
    this.#port?.disconnect();
    this.#forget();
  }

  /** What an ally allows now, or `null` if nothing. With `wait`, it gives the daemon time to answer after a start. */
  async exceptions(wait: boolean): Promise<Exceptions | null> {
    if (wait) await this.#answered;
    const trustedNow = (await this.#clock).now();
    return trustedNow === null || this.#grants.length === 0
      ? null
      : { grants: this.#grants, clock: { trustedNow } };
  }

  /** Grants count only while the daemon that sent them is there. */
  #forget(): void {
    this.#port = null;
    this.#grants = [];
  }

  async #take(port: NativePort, message: unknown): Promise<void> {
    const { time, grants } = (message ?? {}) as { time?: { age_secs?: unknown } | null; grants?: unknown };
    const { ally, server, device } = this.#keys;
    const signedTime = await verifyServerTime(time, server, device);
    const clock = await this.#clock;
    const envelopes: unknown[] = Array.isArray(grants) ? grants : [];
    const verified = await Promise.all(envelopes.map((envelope) => verifyGrant(envelope, ally, device)));
    if (this.#port !== port) {
      return;
    }
    this.#grants = verified.filter((grant) => grant !== null && isUsable(grant)) as VerifiedGrant[];
    if (signedTime !== null && clock.accept(signedTime, time?.age_secs)) {
      await this.saveTime();
    }
  }

  /** Saves the time that was reached, so that a restart does not go back behind it. */
  async saveTime(): Promise<void> {
    const reached = (await this.#clock).reached();
    if (reached > 0) {
      await this.#host.saveTime(reached).catch((error: unknown) => console.error("vigil: time not saved", error));
    }
  }
}

/** The kinds that open pages. The extension cannot tell when a single use is over, so it takes none of those. */
function isUsable({ scope, single_use }: VerifiedGrant): boolean {
  return !single_use && (scope.type === "allow_domain" || scope.type === "pause_filtering");
}
