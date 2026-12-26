// The settings of the extension. GNOME shows them in a process of its own.

import Adw from 'gi://Adw';

import {ExtensionPreferences} from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

import {isOn, turn} from './switch.js';

export default class VigilPreferences extends ExtensionPreferences {
    fillPreferencesWindow(window) {
        const row = new Adw.SwitchRow({
            title: 'Show today’s screen time',
            subtitle: 'A ring in the top bar. Only the account that an administrator named gets numbers.',
            active: isOn(),
        });
        row.connect('notify::active', () => turn(row.active));
        const group = new Adw.PreferencesGroup({
            description: 'Without the ring, screen time is still measured and reported. If you turn off the whole ' +
                'extension, Vigil no longer learns which app is in front, and reports that time as unknown.',
        });
        group.add(row);
        const page = new Adw.PreferencesPage();
        page.add(group);
        window.add(page);
    }
}
