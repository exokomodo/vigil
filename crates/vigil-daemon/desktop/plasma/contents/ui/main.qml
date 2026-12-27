// Today's screen time as a ring in a panel of KDE Plasma 6, with the numbers when the pointer is on it and the chart
// after a click. All of it comes from `vigil-daemon usage-today`, and the daemon decides which account gets numbers.
//
// It has nothing to do with kwin-foreground.js, which reports the foreground, so that goes on without this widget.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents
import org.kde.plasma.plasma5support as Plasma5Support
import org.kde.plasma.plasmoid

import "picture.mjs" as Picture
import "watch.mjs" as Watching

PlasmoidItem {
    id: root

    property var ring: Picture.reading(null)
    /** Null while it is on its way. */
    property var chart: null
    property var watch: null

    function now() {
        return Date.now() / 1000;
    }

    function pictureOf(svg) {
        return svg === null ? Qt.resolvedUrl("unknown.svg") : "data:image/svg+xml;utf8," + encodeURIComponent(svg);
    }

    // Plasma's own one ends after eight lines, and would leave out whether the firewall rules are in force.
    toolTipItem: Item {
        implicitHeight: numbers.implicitHeight + 2 * Kirigami.Units.largeSpacing
        implicitWidth: numbers.implicitWidth + 2 * Kirigami.Units.largeSpacing

        PlasmaComponents.Label {
            id: numbers

            anchors.centerIn: parent
            text: root.ring.text
            // An ally names the limits.
            textFormat: Text.PlainText
        }
    }

    preferredRepresentation: compactRepresentation

    onExpandedChanged: isOpen => {
        // The last chart is old by now.
        chart = null;
        if (isOpen)
            watch.askForChart(now());
    }

    Component.onCompleted: {
        watch = new Watching.Watch(
            command => commands.connectSource(command),
            command => commands.disconnectSource(command),
            (kind, read) => {
                if (kind === "ring")
                    ring = read;
                else if (expanded)
                    chart = read;
            });
        watch.look(now(), false);
    }

    Plasma5Support.DataSource {
        id: commands

        engine: "executable"
        onNewData: (command, data) => {
            // Otherwise the same command could not run again.
            disconnectSource(command);
            root.watch.ended(command, data["exit code"], data["stdout"]);
        }
    }

    Timer {
        interval: 10000
        repeat: true
        running: true
        onTriggered: root.watch.look(root.now(), root.expanded)
    }

    compactRepresentation: MouseArea {
        Accessible.name: "Screen time today. " + root.ring.text
        Accessible.role: Accessible.Button
        onClicked: root.expanded = !root.expanded

        Image {
            readonly property real side: Math.min(parent.width, parent.height)

            anchors.centerIn: parent
            height: side
            width: side
            source: root.pictureOf(root.ring.svg)
            sourceSize: Qt.size(side, side)
        }
    }

    fullRepresentation: Item {
        readonly property var size: root.chart?.svg ? Picture.squared(root.chart.svg) : null

        Layout.minimumWidth: size?.width ?? Kirigami.Units.gridUnit * 20
        Layout.minimumHeight: size?.height ?? Kirigami.Units.gridUnit * 5
        Layout.preferredWidth: Layout.minimumWidth
        Layout.preferredHeight: Layout.minimumHeight
        Layout.maximumWidth: Layout.minimumWidth
        Layout.maximumHeight: Layout.minimumHeight

        Image {
            Accessible.name: root.chart?.text ?? ""
            Accessible.role: Accessible.Graphic
            anchors.fill: parent
            fillMode: Image.PreserveAspectFit
            source: parent.size ? root.pictureOf(root.chart.svg) : ""
            sourceSize: Qt.size(width, height)
            visible: parent.size !== null
        }

        PlasmaComponents.Label {
            anchors.fill: parent
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            text: root.chart?.text ?? "Loading…"
            textFormat: Text.PlainText
            visible: parent.size === null
            wrapMode: Text.Wrap
        }
    }
}
