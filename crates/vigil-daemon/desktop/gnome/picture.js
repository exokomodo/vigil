// What an answer of `vigil-daemon usage-today --svg` is worth. This part needs nothing of GNOME, so that Node.js can
// test it.

const ENTITIES = {'&lt;': '<', '&gt;': '>', '&amp;': '&'};

/** What the picture says in words, or null if this is no picture of the daemon. */
function words(svg) {
    const [, desc] = /^<svg [^]*?<desc>([^<]+)<\/desc>[^]*<\/svg>\s*$/.exec(svg ?? '') ?? [];
    return desc?.replace(/&(?:lt|gt|amp);/g, entity => ENTITIES[entity]).trim() || null;
}

/**
 * @param {{ok: boolean, svg: string|null}|null} answer whether the command succeeded and what it printed, or null if
 *     it did not start or did not end in time
 * @returns {{svg: string|null, text: string}} the picture and its numbers in words. Without numbers there is no
 *     picture, and the text says that they are unknown.
 */
export function reading(answer) {
    const text = words(answer?.svg);
    if (answer?.ok === true && text !== null)
        return {svg: answer.svg, text};
    const failure = answer === null ? 'Vigil did not answer' : 'Vigil gave no numbers';
    const reason = text ?? `${failure}. If this stays, tell your ally.`;
    return {svg: null, text: `Screen time today: unknown\n${reason}`};
}

/** Whether something with text of this color is light. The desktop knows the color of its text, and not what is behind. */
export function isLightBehind({red, green, blue}) {
    return red * 0.299 + green * 0.587 + blue * 0.114 < 128;
}

/**
 * What to add to `vigil-daemon usage-today --svg <kind>`, so that the picture suits the desktop. Nothing is added for
 * what is not known.
 *
 * @param {'ring'|'chart'} kind
 * @param {{isLight?: boolean, textScale?: number}} look `textScale` is 1 for text of the ordinary size
 * @returns {string[]}
 */
export function optionsFor(kind, {isLight = false, textScale = 1} = {}) {
    const options = isLight ? ['--light'] : [];
    // The ring has no text, and the bar decides its size.
    if (kind === 'chart' && Number.isFinite(textScale)) {
        const scale = Math.min(Math.max(textScale, 0.5), 4).toFixed(2);
        if (scale !== '1.00')
            options.push('--text-scale', scale);
    }
    return options;
}

/**
 * The same picture in the middle of an empty square, because GNOME stretches every icon to a square.
 *
 * @returns {{svg: string, side: number, width: number, height: number}|null} null if it does not say how large it is
 */
export function squared(svg) {
    const size = /width="(\d+)" height="(\d+)" viewBox="0 0 \1 \2"/;
    const [, width, height] = size.exec(svg)?.map(Number) ?? [];
    if (!(width > 0 && height > 0))
        return null;
    const side = Math.max(width, height);
    const box = `${(width - side) / 2} ${(height - side) / 2} ${side} ${side}`;
    return {svg: svg.replace(size, `width="${side}" height="${side}" viewBox="${box}"`), side, width, height};
}
