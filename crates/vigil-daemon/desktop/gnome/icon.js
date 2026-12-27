// Today's screen time as a ring in the top bar, with the numbers when the pointer is on it and the chart after a
// click. All of it comes from `vigil-daemon usage-today`, and the daemon decides which account gets numbers.
//
// extension.js loads this file after it has started to report the foreground, and works without it.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import {reading, squared} from './picture.js';
import {isOn, switchFile} from './switch.js';

/** How often to look whether the ring is due. After sleep the computer does not wait a whole minute then. */
const LOOK_SECS = 10;
const RENEW_SECS = 60;
/** A ring that is older says nothing about now. */
const OLD_SECS = 90;
/** The command gives up on the daemon after 2 seconds. */
const PATIENCE_SECS = 10;

const nowSecs = () => GLib.get_real_time() / 1e6;

/** Runs `vigil-daemon usage-today --svg <kind>` beside the shell, and hands over its answer once. */
class Question {
    constructor(kind, then) {
        this._then = then;
        this._cancellable = new Gio.Cancellable();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, PATIENCE_SECS, () => {
            this._timer = null;
            this._end(null);
            return GLib.SOURCE_REMOVE;
        });
        try {
            this._process = Gio.Subprocess.new(
                ['vigil-daemon', 'usage-today', '--svg', kind],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
            this._process.communicate_utf8_async(null, this._cancellable, (process, result) => {
                let answer = null;
                try {
                    const [, svg] = process.communicate_utf8_finish(result);
                    answer = {ok: process.get_successful(), svg};
                } catch {
                    // Cancelled, or not text. There are no numbers then.
                }
                this._end(answer);
            });
        } catch {
            // Not installed. Whoever asks gets the answer after this returns, as always.
            this._soon = GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                this._soon = null;
                this._end(null);
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    _end(answer) {
        const then = this._then;
        this.cancel();
        then?.(reading(answer));
    }

    cancel() {
        this._then = null;
        for (const source of [this._timer, this._soon]) {
            if (source)
                GLib.Source.remove(source);
        }
        this._timer = this._soon = null;
        this._cancellable.cancel();
        // Does nothing if it has ended.
        this._process?.force_exit();
    }
}

/** The button, from the moment that it is shown until it is taken away. */
class Ring {
    constructor(extension) {
        this._unknown = Gio.icon_new_for_string(`${extension.path}/unknown.svg`);
        this._questions = new Map();

        this._icon = new St.Icon({style: 'icon-size: 20px;', y_align: Clutter.ActorAlign.CENTER});
        this._button = new PanelMenu.Button(0.5, 'Screen time today');
        this._button.add_child(this._icon);
        this._hint = new St.Label({
            style_class: 'dash-label',
            style: 'border-radius: 12px; text-align: left;',
            visible: false,
        });
        Main.layoutManager.uiGroup.add_child(this._hint);
        this._button.connect('notify::hover', () => this._showHint());

        // Leaves what is in it at its own size and place.
        this._chart = new St.Widget({clip_to_allocation: true});
        const row = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        row.add_child(this._chart);
        this._button.menu.addMenuItem(row);
        this._button.menu.addAction('Settings', () => extension.openPreferences());
        this._button.menu.connect('open-state-changed', (_menu, isOpen) => {
            this._showHint();
            // The last chart is old by now.
            this._sayInChart(isOpen ? 'Loading…' : '');
            if (isOpen)
                this._askForChart();
        });

        this._show(reading(null));
        this._text = 'Loading…';
        this._ask();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, LOOK_SECS, () => {
            this._look();
            return GLib.SOURCE_CONTINUE;
        });
        Main.panel.addToStatusArea(extension.uuid, this._button);
    }

    destroy() {
        GLib.Source.remove(this._timer);
        for (const question of this._questions.values())
            question.cancel();
        this._questions.clear();
        this._hint.destroy();
        this._button.destroy();
    }

    _look() {
        const age = nowSecs() - this._askedAt;
        // The clock may have been set back.
        if (age >= 0 && age < RENEW_SECS)
            return;
        if (age < 0 || age >= OLD_SECS)
            this._show(reading(null));
        this._ask();
        if (this._button.menu.isOpen)
            this._askForChart();
    }

    _question(kind, then) {
        // One at a time. The one that runs ends in time.
        if (this._questions.has(kind))
            return;
        this._questions.set(kind, new Question(kind, read => {
            this._questions.delete(kind);
            then(read);
        }));
    }

    _ask() {
        this._askedAt = nowSecs();
        this._question('ring', read => this._show(read));
    }

    _show({svg, text}) {
        this._icon.gicon = svg === null ? this._unknown : pictureOf(svg);
        this._text = text;
        this._button.accessible_name = `Screen time today. ${text}`;
        this._showHint();
    }

    _showHint() {
        const isShown = this._button.hover && !this._button.menu.isOpen;
        this._hint.visible = isShown;
        if (!isShown)
            return;
        this._hint.text = this._text;
        const [x, y] = this._button.get_transformed_position();
        const [width, height] = this._button.get_transformed_size();
        const monitor = Main.layoutManager.primaryMonitor;
        const middle = x + (width - this._hint.width) / 2;
        const rightmost = monitor.x + monitor.width - this._hint.width;
        this._hint.set_position(Math.round(Math.max(monitor.x, Math.min(middle, rightmost))), Math.round(y + height));
    }

    _askForChart() {
        this._question('chart', ({svg, text}) => {
            if (!this._button.menu.isOpen)
                return;
            const square = svg === null ? null : squared(svg);
            if (square === null) {
                this._sayInChart(text);
                return;
            }
            // What the square has around the chart is cut off again.
            const {side, width, height} = square;
            const icon = new St.Icon({gicon: pictureOf(square.svg), icon_size: side, accessible_name: text});
            const {scaleFactor} = St.ThemeContext.get_for_stage(global.stage);
            icon.set_position((width - side) / 2 * scaleFactor, (height - side) / 2 * scaleFactor);
            this._putInChart(icon);
            this._chart.set_size(width * scaleFactor, height * scaleFactor);
        });
    }

    _sayInChart(text) {
        this._putInChart(new St.Label({text}));
        this._chart.set_size(-1, -1);
    }

    _putInChart(actor) {
        this._chart.destroy_all_children();
        this._chart.add_child(actor);
    }
}

function pictureOf(svg) {
    return Gio.BytesIcon.new(new GLib.Bytes(new TextEncoder().encode(svg)));
}

/** Shows the ring while the user wants it and the screen is not locked. */
export class ScreenTime {
    constructor(extension) {
        this._extension = extension;
        this._ring = null;
        this._monitor = switchFile().monitor_file(Gio.FileMonitorFlags.NONE, null);
        this._monitor.connect('changed', () => this._sync());
        this._mode = Main.sessionMode.connect('updated', () => this._sync());
        this._sync();
    }

    destroy() {
        Main.sessionMode.disconnect(this._mode);
        this._monitor.cancel();
        this._ring?.destroy();
        this._ring = null;
    }

    _sync() {
        const isShown = isOn() && !Main.sessionMode.isLocked;
        if (isShown && !this._ring) {
            this._ring = new Ring(this._extension);
        } else if (!isShown && this._ring) {
            this._ring.destroy();
            this._ring = null;
        }
    }
}
