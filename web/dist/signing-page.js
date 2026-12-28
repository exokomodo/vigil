// What every page that takes the signing key does with its form. Such a page may send nothing: what was signed leaves it
// as a file that the ally saves, and that the console takes.
export function byId(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing element #${id}`);
    return el;
}
/** Starts the page. Over an unencrypted connection it shows no field for the key. */
export function startSigningPage({ form, key, say, sign, start }) {
    let pending = false;
    form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (pending)
            return;
        pending = true;
        void sign().finally(() => {
            pending = false;
        });
    });
    window.addEventListener("pagehide", () => {
        key.value = "";
    });
    if (!window.isSecureContext) {
        say("Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.", true);
        return;
    }
    form.hidden = false;
    say("Nothing is signed until you press the button.");
    start();
}
