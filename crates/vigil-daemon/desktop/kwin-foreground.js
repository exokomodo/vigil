// Runs inside KWin, the window manager of KDE Plasma 6. `vigil-daemon report-foreground` loads it, and it tells that
// program every few seconds which process has the input focus. It reads no window titles. If the answer is "close", it
// does what the close button of that window does.
//
// KWin runs this as a plain script, not as a module. Whether anybody is there is not its concern.

const INTERVAL_MS = 5000;

function front(active) {
    if (active === null) {
        return "nothing";
    }
    // Plasma 5 calls it something else, so `undefined` must not pass for an empty desktop.
    if (active === undefined || !(active.pid > 0)) {
        return "unknown";
    }
    return { window: { pid: active.pid, class: active.resourceClass ? String(active.resourceClass) : null } };
}

function report() {
    let said = "unknown";
    let active = null;
    try {
        active = workspace.activeWindow;
        said = front(active);
    } catch (error) {
        // Said as unknown, so that the window from before does not count any longer.
    }
    callDBus(
        "com.exokomodo.vigil.Foreground",
        "/com/exokomodo/vigil/Foreground",
        "com.exokomodo.vigil.Foreground",
        "Report",
        JSON.stringify(said),
        (answer) => {
            // Another window may be in front by now, and it is not the one that was meant.
            if (answer === "close" && active && workspace.activeWindow === active) {
                active.closeWindow();
            }
        }
    );
}

const timer = new QTimer();
timer.interval = INTERVAL_MS;
timer.timeout.connect(report);
timer.start();
report();
