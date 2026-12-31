// Today's screen time as a ring in a panel of Cinnamon, with the numbers when the pointer is on it and the chart after
// a click. All of it comes from `vigil-daemon usage-today`, and the daemon decides which account gets numbers.
//
// picture.mjs and watch.mjs are the same files as in GNOME and KDE Plasma. Cinnamon loads applets as old scripts, which
// cannot import them at the top.

const Gio = imports.gi.Gio;
const GLib = imports.gi.GLib;
const St = imports.gi.St;

const Applet = imports.ui.applet;
const Main = imports.ui.main;
const PopupMenu = imports.ui.popupMenu;

/** How often to look whether the ring is due. After sleep the computer does not wait a whole minute then. */
const LOOK_SECS = 10;
/** How much of the screen the chart may take. The rest of it is reached by scrolling. */
const MAX_SHARE = 0.8;
const SIGTERM = 15;
/** What a shell says about a command that is not there, and about one that had to be killed. */
const NOT_FOUND = 127;
const KILLED = 137;

const nowSecs = () => GLib.get_real_time() / 1e6;
const pictureOf = svg => Gio.BytesIcon.new(new GLib.Bytes(new TextEncoder().encode(svg)));

class ScreenTime extends Applet.Applet {
    constructor(metadata, orientation, panelHeight, instanceId) {
        super(orientation, panelHeight, instanceId);
        this.setAllowedLayout(Applet.AllowedLayout.BOTH);
        /** The commands that still run. `Watch` allows one of each kind. */
        this._processes = new Map();

        this._unknown = ['unknown.svg', 'unknown-light.svg'].map(
            file => Gio.icon_new_for_string(`${metadata.path}/${file}`));
        this._desktop = new Gio.Settings({schema_id: 'org.cinnamon.desktop.interface'});
        this._isLight = false;
        this._icon = new St.Icon({icon_size: this.getPanelIconSize(St.IconType.FULLCOLOR)});
        this.actor.add_actor(this._icon);

        // Cinnamon centers it, and the categories could not be told from the rest. It has no public way to change that.
        this._applet_tooltip?._tooltip?.set_style('text-align: left;');

        this.menu = new Applet.AppletPopupMenu(this, orientation);
        this._menuManager.addMenu(this.menu);
        this._chart = new St.Widget({clip_to_allocation: true});
        // Without `reactive` Cinnamon would make the text gray.
        const row = new PopupMenu.PopupBaseMenuItem({activate: false, hover: false});
        const box = new St.BoxLayout();
        box.add_actor(this._chart);
        this._scroll = new St.ScrollView();
        this._scroll.add_actor(box);
        row.addActor(this._scroll);
        this.menu.addMenuItem(row);

        this._showRing({svg: null, text: 'Screen time today: unknown'});
        this._load(metadata.path).catch(error => {
            // The ring stays unknown.
            global.logError('Vigil could not show the screen time', error);
        });
    }

    async _load(path) {
        const [{isLightBehind, squared}, {Watch}] = await Promise.all(
            ['picture.mjs', 'watch.mjs'].map(file => import(GLib.filename_to_uri(`${path}/${file}`, null))));
        // It may have been removed in the meantime.
        if (this._isRemoved)
            return;
        this._squared = squared;
        const isOnLight = actor => isLightBehind(actor.get_theme_node().get_foreground_color());
        const followStyle = () => {
            const isLight = isOnLight(this.actor);
            if (isLight === this._isLight)
                return false;
            this._isLight = isLight;
            if (!this._hasNumbers)
                this._icon.gicon = this._unknown[Number(isLight)];
            return true;
        };
        // By now the applet is in the panel, which has the colors.
        followStyle();
        this._watch = new Watch(
            command => this._start(command),
            command => this._stop(command),
            (kind, read) => {
                if (kind === 'ring')
                    this._showRing(read);
                else if (this.menu.isOpen)
                    this._showChart(read);
            },
            () => ({
                // The menu may have other colors than the panel, but both come from one theme.
                isLight: this._isLight,
                textScale: this._desktop.get_double('text-scaling-factor'),
            }));
        this.actor.connect('style-changed', () => {
            // Called often, for example when the pointer comes.
            if (!this._isRemoved && followStyle())
                this._watch.askForRing(nowSecs());
        });
        this._watch.look(nowSecs(), false);
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, LOOK_SECS, () => {
            this._watch.look(nowSecs(), this.menu.isOpen);
            return GLib.SOURCE_CONTINUE;
        });
    }

    /** Runs a command beside the desktop. */
    _start(command) {
        const running = {};
        this._processes.set(command, running);
        const end = (exitCode, output) => {
            // Another one may have taken its place.
            if (this._processes.get(command) !== running)
                return;
            this._processes.delete(command);
            this._watch.ended(command, exitCode, output);
        };
        try {
            running.process = Gio.Subprocess.new(
                command.split(' '), Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
        } catch {
            // There is no `timeout`. `Watch` gets the answer after this returns, as always.
            GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                end(NOT_FOUND, null);
                return GLib.SOURCE_REMOVE;
            });
            return;
        }
        running.process.communicate_utf8_async(null, null, (process, result) => {
            let output = null;
            try {
                [, output] = process.communicate_utf8_finish(result);
            } catch {
                // Not text. There are no numbers then.
            }
            end(process.get_if_exited() ? process.get_exit_status() : KILLED, output);
        });
    }

    /** `timeout` passes the signal on to the command. */
    _stop(command) {
        const running = this._processes.get(command);
        this._processes.delete(command);
        running?.process?.send_signal(SIGTERM);
    }

    _showRing({svg, text}) {
        this._hasNumbers = svg !== null;
        this._icon.gicon = this._hasNumbers ? pictureOf(svg) : this._unknown[Number(this._isLight)];
        this.set_applet_tooltip(text);
        this.actor.accessible_name = `Screen time today. ${text}`;
    }

    _showChart({svg, text}) {
        const square = svg === null ? null : this._squared(svg);
        if (square === null) {
            this._sayInChart(text);
            return;
        }
        // Cinnamon draws every icon in a square. What the square has around the chart is cut off again.
        const {side, width, height} = square;
        const icon = new St.Icon({gicon: pictureOf(square.svg), icon_size: side, accessible_name: text});
        const scale = global.ui_scale;
        icon.set_position((width - side) / 2 * scale, (height - side) / 2 * scale);
        this._putInChart(icon);
        this._chart.set_size(width * scale, height * scale);
        // The style is in units that Cinnamon multiplies.
        const {width: across, height: down} = Main.layoutManager.primaryMonitor;
        const most = length => Math.floor(length * MAX_SHARE / scale);
        this._scroll.set_style(`max-width: ${most(across)}px; max-height: ${most(down)}px;`);
    }

    _sayInChart(text) {
        this._putInChart(new St.Label({text}));
        this._chart.set_size(-1, -1);
    }

    _putInChart(actor) {
        this._chart.destroy_all_children();
        this._chart.add_actor(actor);
    }

    on_applet_clicked() {
        if (!this.menu.isOpen) {
            // The last chart is old by now.
            this._sayInChart(this._watch ? 'Loading…' : 'Screen time today: unknown');
            this._watch?.askForChart(nowSecs());
        }
        this.menu.toggle();
    }

    on_panel_icon_size_changed() {
        this._icon.icon_size = this.getPanelIconSize(St.IconType.FULLCOLOR);
    }

    on_applet_removed_from_panel() {
        this._isRemoved = true;
        if (this._timer)
            GLib.Source.remove(this._timer);
        for (const command of [...this._processes.keys()])
            this._stop(command);
        this.menu.destroy();
    }
}

/** Cinnamon calls this for each time that the user adds the applet. */
function main(metadata, orientation, panelHeight, instanceId) {
    return new ScreenTime(metadata, orientation, panelHeight, instanceId);
}
