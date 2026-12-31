// Today's screen time as a ring in the top bar, with the numbers when the pointer or the keyboard is on it and the chart
// after a click or Enter. All of it comes from `vigil-daemon usage-today`, and the daemon decides which account gets numbers.
//
// extension.js loads this file after it has started to report the foreground, and works without it.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import {isLightBehind, optionsFor, reading, squared} from './picture.js';
import {isOn, switchFile} from './switch.js';

/** How often to look whether the ring is due. After sleep the computer does not wait a whole minute then. */
const LOOK_SECS = 10;
const RENEW_SECS = 60;
/** A ring that is older says nothing about now. */
const OLD_SECS = 90;
/** The command gives up on the daemon after 2 seconds. */
const PATIENCE_SECS = 10;
/** How much of the screen the chart may take. The rest of it is reached by scrolling. */
const MAX_SHARE = 0.8;

const nowSecs = () => GLib.get_real_time() / 1e6;

/** Runs `vigil-daemon usage-today --svg <kind>` with `options` beside the shell, and hands over its answer once. */
class Question {
    constructor(kind, options, then) {
        this._then = then;
        this._cancellable = new Gio.Cancellable();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, PATIENCE_SECS, () => {
            this._timer = null;
            this._end(null);
            return GLib.SOURCE_REMOVE;
        });
        try {
            this._process = Gio.Subprocess.new(
                ['vigil-daemon', 'usage-today', '--svg', kind, ...options],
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
        this._unknown = ['unknown.svg', 'unknown-light.svg'].map(
            file => Gio.icon_new_for_string(`${extension.path}/${file}`));
        this._desktop = new Gio.Settings({schema_id: 'org.gnome.desktop.interface'});
        this._isLight = false;
        this._questions = new Map();

        this._icon = new St.Icon({style: 'icon-size: 20px;', y_align: Clutter.ActorAlign.CENTER});
        this._button = new PanelMenu.Button(0.5, 'Screen time today');
        this._button.add_child(this._icon);
        this._hint = new St.Label({
            style_class: 'dash-label',
            visible: false,
        });
        this._hint.clutter_text.line_wrap = true;
        Main.layoutManager.uiGroup.add_child(this._hint);
        for (const signal of ['notify::hover', 'key-focus-in', 'key-focus-out'])
            this._button.connect(signal, () => this._showHint());
        this._button.connect('style-changed', () => this._followStyle());

        // Leaves what is in it at its own size and place.
        this._chart = new St.Widget({clip_to_allocation: true});
        const row = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        this._scroll = scrolling(this._chart);
        row.add_child(this._scroll);
        this._button.menu.addMenuItem(row);
        this._button.menu.actor.connect('key-press-event', (_menu, event) => this._scrollBy(event.get_key_symbol()));
        this._button.menu.addAction('Settings', () => extension.openPreferences());
        this._button.menu.connect('open-state-changed', (_menu, isOpen) => {
            this._showHint();
            // The last chart is old by now.
            this._sayInChart(isOpen ? 'Loading…' : '');
            if (isOpen)
                this._askForChart();
        });

        // The colors of the bar are known only once the button is in it.
        Main.panel.addToStatusArea(extension.uuid, this._button);
        this._isLight = isOnLight(this._button);
        this._show(reading(null));
        this._text = 'Loading…';
        this._ask();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, LOOK_SECS, () => {
            this._look();
            return GLib.SOURCE_CONTINUE;
        });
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

    /** Called often, for example when the pointer comes. */
    _followStyle() {
        // Before that it is not in the bar yet.
        if (!this._timer)
            return;
        const isLight = isOnLight(this._button);
        if (isLight === this._isLight)
            return;
        this._isLight = isLight;
        if (!this._hasNumbers)
            this._icon.gicon = this._unknown[Number(isLight)];
        // The one that may be on its way has the old colors.
        this._questions.get('ring')?.cancel();
        this._questions.delete('ring');
        this._ask();
    }

    _question(kind, look, then) {
        // One at a time. The one that runs ends in time.
        if (this._questions.has(kind))
            return;
        this._questions.set(kind, new Question(kind, optionsFor(kind, look), read => {
            this._questions.delete(kind);
            then(read);
        }));
    }

    _ask() {
        this._askedAt = nowSecs();
        this._question('ring', {isLight: this._isLight}, read => this._show(read));
    }

    _show({svg, text}) {
        this._hasNumbers = svg !== null;
        this._icon.gicon = this._hasNumbers ? pictureOf(svg) : this._unknown[Number(this._isLight)];
        this._text = text;
        this._button.accessible_name = `Screen time today. ${text}`;
        this._showHint();
    }

    _showHint() {
        const isShown = (this._button.hover || this._button.has_key_focus()) && !this._button.menu.isOpen;
        this._hint.visible = isShown;
        if (!isShown)
            return;
        this._hint.text = this._text;
        const [x, y] = this._button.get_transformed_position();
        const [width, height] = this._button.get_transformed_size();
        const monitor = Main.layoutManager.primaryMonitor;
        // With large text a line can be longer than the screen is wide. The style is in units that Shell multiplies.
        const {scaleFactor} = St.ThemeContext.get_for_stage(global.stage);
        const most = Math.floor(monitor.width / scaleFactor);
        this._hint.style = `border-radius: 12px; text-align: left; max-width: ${most}px;`;
        const middle = x + (width - this._hint.width) / 2;
        const rightmost = monitor.x + monitor.width - this._hint.width;
        this._hint.set_position(Math.round(Math.max(monitor.x, Math.min(middle, rightmost))), Math.round(y + height));
    }

    _askForChart() {
        const look = {isLight: isOnLight(this._chart), textScale: this._desktop.get_double('text-scaling-factor')};
        this._question('chart', look, ({svg, text}) => {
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
            // The style is in units that Shell multiplies.
            const {width: across, height: down} = Main.layoutManager.primaryMonitor;
            const most = length => Math.floor(length * MAX_SHARE / scaleFactor);
            this._scroll.style = `max-width: ${most(across)}px; max-height: ${most(down)}px;`;
        });
    }

    /** Nothing in the chart takes the keyboard, so it would not scroll by itself. */
    _scrollBy(key) {
        const direction = {[Clutter.KEY_Page_Up]: -1, [Clutter.KEY_Page_Down]: 1}[key];
        if (!direction)
            return Clutter.EVENT_PROPAGATE;
        // GNOME 45 has only the second one.
        const adjustment = this._scroll.vadjustment ?? this._scroll.vscroll.adjustment;
        adjustment.value += direction * adjustment.page_size * 0.9;
        return Clutter.EVENT_STOP;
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

/** Whether `actor`, which is on the screen, stands on something light. */
function isOnLight(actor) {
    return isLightBehind(actor.get_theme_node().get_foreground_color());
}

/** `actor` with scroll bars when it does not fit. */
function scrolling(actor) {
    const box = new St.BoxLayout();
    box.add_child(actor);
    const scroll = new St.ScrollView();
    // GNOME 45 has only the first one, and later ones only the second.
    if (scroll.add_actor)
        scroll.add_actor(box);
    else
        scroll.add_child(box);
    return scroll;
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
