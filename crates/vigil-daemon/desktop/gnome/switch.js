// Whether the user wants the icon. It is on unless they turned it off in the settings of the extension.
//
// This is a file and not a GSettings key, because those need a schema that somebody has to compile first.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

const OFF = 'off\n';

export function switchFile() {
    return Gio.File.new_for_path(GLib.build_filenamev([GLib.get_user_config_dir(), 'vigil', 'screen-time-icon']));
}

export function isOn() {
    try {
        const [, contents] = switchFile().load_contents(null);
        return new TextDecoder().decode(contents).trim() !== OFF.trim();
    } catch {
        return true;
    }
}

export function turn(on) {
    const file = switchFile();
    GLib.mkdir_with_parents(file.get_parent().get_path(), 0o700);
    file.replace_contents(on ? 'on\n' : OFF, null, false, Gio.FileCreateFlags.NONE, null);
}
