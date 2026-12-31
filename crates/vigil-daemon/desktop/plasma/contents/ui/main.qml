// Today's screen time as a ring in a panel of KDE Plasma 6, with the numbers when the pointer is on it and the chart
// after a click or Enter. All of it comes from `vigil-daemon usage-today`, and the daemon decides which account gets numbers.
//
// It has nothing to do with kwin-foreground.js, which reports the foreground, so that goes on without this widget.

import QtQuick
import QtQuick.Controls as Controls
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

    /** Plasma tells its widgets the color and the font of text. A line of it is 18 high when text has the ordinary size. */
    readonly property bool isLight: Kirigami.Theme.textColor.hslLightness < 0.5
    readonly property real textScale: Math.round(ordinary.height) / 18

    FontMetrics {
        id: ordinary

        font: Kirigami.Theme.defaultFont
    }

    function now() {
        return Date.now() / 1000;
    }

    function pictureOf(svg) {
        return svg === null ? Qt.resolvedUrl(isLight ? "unknown-light.svg" : "unknown.svg") : "data:image/svg+xml;utf8," + encodeURIComponent(svg);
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

    onIsLightChanged: watch?.askForRing(now())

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
            },
            () => ({isLight, textScale}));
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
        function toggle() {
            root.expanded = !root.expanded;
        }

        Accessible.name: "Screen time today. " + root.ring.text
        Accessible.role: Accessible.Button
        Accessible.onPressAction: toggle()
        Keys.onEnterPressed: toggle()
        Keys.onReturnPressed: toggle()
        Keys.onSpacePressed: toggle()
        activeFocusOnTab: true
        onClicked: toggle()

        Rectangle {
            anchors.fill: parent
            border.color: Kirigami.Theme.highlightColor
            border.width: 2
            color: "transparent"
            radius: Kirigami.Units.cornerRadius
            visible: parent.activeFocus
        }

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

        // A chart that is larger than most of the screen scrolls.
        Layout.minimumWidth: size ? Math.min(size.width, Screen.width * 0.8) : Kirigami.Units.gridUnit * 20
        Layout.minimumHeight: size ? Math.min(size.height, Screen.height * 0.8) : Kirigami.Units.gridUnit * 5
        Layout.preferredWidth: Layout.minimumWidth
        Layout.preferredHeight: Layout.minimumHeight
        Layout.maximumWidth: Layout.minimumWidth
        Layout.maximumHeight: Layout.minimumHeight

        function scrollBy(right, down) {
            const view = scroll.contentItem;
            view.contentX = Math.max(0, Math.min(view.contentX + right, view.contentWidth - view.width));
            view.contentY = Math.max(0, Math.min(view.contentY + down, view.contentHeight - view.height));
        }

        // Nothing in the chart takes the keyboard, so it would not scroll by itself.
        Keys.onDownPressed: scrollBy(0, Kirigami.Units.gridUnit * 3)
        Keys.onLeftPressed: scrollBy(-Kirigami.Units.gridUnit * 3, 0)
        Keys.onRightPressed: scrollBy(Kirigami.Units.gridUnit * 3, 0)
        Keys.onUpPressed: scrollBy(0, -Kirigami.Units.gridUnit * 3)
        focus: true

        PlasmaComponents.ScrollView {
            id: scroll

            readonly property var size: parent.size
            readonly property int bars: size && (size.width > width || size.height > height) ? Controls.ScrollBar.AsNeeded : Controls.ScrollBar.AlwaysOff

            // They take room, so once shown they would keep themselves necessary.
            Controls.ScrollBar.horizontal.policy: bars
            Controls.ScrollBar.vertical.policy: bars
            anchors.fill: parent
            contentHeight: size?.height ?? 0
            contentWidth: size?.width ?? 0
            visible: size !== null

            Image {
                readonly property var size: root.chart?.svg ? Picture.squared(root.chart.svg) : null

                Accessible.name: root.chart?.text ?? ""
                Accessible.role: Accessible.Graphic
                height: size?.height ?? 0
                source: size ? root.pictureOf(root.chart.svg) : ""
                sourceSize: Qt.size(width, height)
                width: size?.width ?? 0
            }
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
