// Runs inside GNOME Shell and tells `vigil-daemon report-foreground` every few seconds which process has the input
// focus, and whether anybody is there. It reads no window titles. If the answer is "close", it does what the close
// button of that window does.
//
// It also runs while the screen is locked ("unlock-dialog" in metadata.json). It then says that no window is in front.
// Otherwise the time behind a locked screen could not be told from time that nobody measured.
//
// It also shows today's screen time in the top bar (icon.js). The user can turn that off by itself.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

import {front, IDLE_AFTER_MS} from './front.js';

const INTERVAL_SECS = 5;

/** The flag of `Inhibit` in org.gnome.SessionManager that keeps a session from being idle. */
const INHIBIT_IDLE = 8;

export default class VigilForeground extends Extension {
    enable() {
        this._cancellable = new Gio.Cancellable();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, INTERVAL_SECS, () => {
            this._look();
            return GLib.SOURCE_CONTINUE;
        });
        this._look();
        this._showScreenTime();
    }

    disable() {
        // The reports first, so that nothing that the icon does can keep them from stopping.
        GLib.Source.remove(this._timer);
        this._timer = null;
        this._cancellable.cancel();
        this._cancellable = null;
        try {
            this._screenTime?.destroy();
        } catch (error) {
            console.error('Vigil could not take away the icon of the screen time', error);
        }
        this._screenTime = null;
    }

    /** Loaded only here and not above, so that the reports go on if the icon does not work in this GNOME. */
    async _showScreenTime() {
        const cancellable = this._cancellable;
        try {
            const {ScreenTime} = await import('./icon.js');
            // The extension may have been turned off in the meantime.
            if (this._cancellable === cancellable)
                this._screenTime = new ScreenTime(this);
        } catch (error) {
            console.error('Vigil could not show the icon of the screen time', error);
        }
    }

    _look() {
        try {
            const idleMs = global.backend.get_core_idle_monitor().get_idletime();
            if (idleMs < IDLE_AFTER_MS)
                this._say(idleMs, false);
            else
                this._askWhatKeepsAwake(keptAwake => this._say(idleMs, keptAwake));
        } catch {
            this._send('unknown');
        }
    }

    _askWhatKeepsAwake(then) {
        Gio.DBus.session.call(
            'org.gnome.SessionManager', '/org/gnome/SessionManager', 'org.gnome.SessionManager', 'IsInhibited',
            new GLib.Variant('(u)', [INHIBIT_IDLE]), new GLib.VariantType('(b)'),
            Gio.DBusCallFlags.NO_AUTO_START, 1000, this._cancellable,
            (connection, result) => {
                let keptAwake = null;
                try {
                    [keptAwake] = connection.call_finish(result).deepUnpack();
                } catch {
                    // Not known. Without an answer nobody can say that the session is idle.
                }
                // The extension may have been turned off in the meantime.
                if (this._timer)
                    then(keptAwake);
            });
    }

    _say(idleMs, keptAwake) {
        let said = 'unknown';
        let focused = null;
        try {
            focused = global.display.focus_window;
            const window = focused ? {pid: focused.get_pid(), class: focused.get_wm_class()} : null;
            said = front({idleMs, keptAwake, locked: Main.sessionMode.isLocked, window});
        } catch {
            // Said as unknown, so that the window from before does not count any longer.
        }
        this._send(said, focused);
    }

    _send(said, focused = null) {
        Gio.DBus.session.call(
            'com.exokomodo.vigil.Foreground', '/com/exokomodo/vigil/Foreground', 'com.exokomodo.vigil.Foreground',
            'Report', new GLib.Variant('(s)', [JSON.stringify(said)]), null,
            Gio.DBusCallFlags.NO_AUTO_START, -1, this._cancellable, (connection, result) => {
                let answer = null;
                try {
                    [answer] = connection.call_finish(result).deepUnpack();
                } catch {
                    // Nobody listens, or the extension was turned off.
                }
                // Another window may be in front by now, and it is not the one that was meant.
                if (answer === 'close' && focused && global.display.focus_window === focused)
                    focused.delete(global.get_current_time());
            });
    }
}
