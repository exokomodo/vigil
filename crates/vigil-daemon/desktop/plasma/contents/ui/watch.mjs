// Decides when the widget asks `vigil-daemon usage-today`, and what an answer is worth. This part needs nothing of
// Plasma, so that Node.js can test it. The times are those of the ring in GNOME.

import {optionsFor, reading} from "./picture.mjs";

const RENEW_SECS = 60;
/** A ring that is older says nothing about now. */
const OLD_SECS = 90;
/** The command gives up on the daemon after 2 seconds, and `timeout` ends the command after 10. */
const PATIENCE_SECS = 15;

/** What `timeout` returns if the command took too long, cannot be run, is not there or had to be killed. */
const DID_NOT_ANSWER = [124, 125, 126, 127, 137];

const command = (kind, look) =>
    ["timeout --kill-after=2 10 vigil-daemon usage-today --svg", kind, ...optionsFor(kind, look)].join(" ");

export class Watch {
    /**
     * @param {(command: string) => void} start runs a command beside the desktop, and calls `ended` afterwards
     * @param {(command: string) => void} stop forgets a command, so that `ended` is not called for it any more
     * @param {(kind: "ring"|"chart", read: {svg: string|null, text: string}) => void} show
     * @param {() => {isLight?: boolean, textScale?: number}} look how the desktop looks now
     */
    constructor(start, stop, show, look = () => ({})) {
        this._start = start;
        this._stop = stop;
        this._show = show;
        this._look = look;
        /** Each command that still runs, and when it was started. */
        this._running = {};
        this._askedAt = null;
    }

    /** Called every few seconds. After sleep the old ring is then gone soon. */
    look(now, isOpen) {
        for (const kind of Object.keys(this._running)) {
            const {command: running, since} = this._running[kind];
            const age = now - since;
            if (age < 0 || age >= PATIENCE_SECS) {
                this._stop(running);
                this._end(kind, null);
            }
        }
        const age = this._askedAt === null ? OLD_SECS : now - this._askedAt;
        // The clock may have been set back.
        if (age >= 0 && age < RENEW_SECS)
            return;
        if (age < 0 || age >= OLD_SECS)
            this._show("ring", reading(null));
        this._askedAt = now;
        this._ask("ring", now);
        if (isOpen)
            this._ask("chart", now);
    }

    /** The desktop looks different now, so the ring is asked for before it is due, also if an old one is on its way. */
    askForRing(now) {
        const running = this._running.ring;
        if (running && running.command !== command("ring", this._look())) {
            this._stop(running.command);
            delete this._running.ring;
        }
        this._ask("ring", now);
    }

    askForChart(now) {
        this._ask("chart", now);
    }

    /** One at a time of each kind. The one that runs ends in time. */
    _ask(kind, now) {
        if (kind in this._running)
            return;
        const asked = command(kind, this._look());
        this._running[kind] = {command: asked, since: now};
        this._start(asked);
    }

    ended(ended, exitCode, output) {
        const kind = Object.keys(this._running).find(running => this._running[running].command === ended);
        if (kind)
            this._end(kind, DID_NOT_ANSWER.includes(exitCode) ? null : {ok: exitCode === 0, svg: output});
    }

    _end(kind, answer) {
        delete this._running[kind];
        this._show(kind, reading(answer));
    }
}
