"use strict";
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Hides the pictures of a document on an unknown site, for content.ts, which the browser runs after this in the same
// scope. Neither is a module. Nothing here reads a picture or a text.
/** For pictures.css. An SVG document has this too. */
const UNKNOWN_SITE = "data-vigil-unknown-site";
/** What pictures.css has for UNKNOWN_SITE, without that attribute: a style of a document ends at a shadow root. */
const PICTURE_RULES = `
*,
*::before,
*::after {
  background-image: none !important;
  border-image-source: none !important;
  list-style-image: none !important;
  object-fit: none !important;
  object-position: -999999px 0 !important;
  object-view-box: none !important;
}
:is(iframe, frame) {
  object-position: 50% 50% !important;
}
:is(img, video, canvas, input[type="image"]) {
  overflow: clip !important;
  outline: 1px dashed #808080 !important;
  outline-offset: -1px !important;
}
:is(object, embed) {
  overflow: clip !important;
}
:is(svg image, svg feImage, object[type^="image/"], embed[type^="image/"]) {
  opacity: 0 !important;
  transition: none !important;
}
`;
/** The elements of HTML that can have a shadow root, besides those that a page defines: https://dom.spec.whatwg.org/ */
const SHADOW_HOSTS = new Set("article aside blockquote body div footer h1 h2 h3 h4 h5 h6 header main nav p section span".split(" "));
/** How many of those elements are looked at before each frame is drawn. */
const LOOKS_IN_A_FRAME = 500;
/** As in page-reader.ts, which is a module. */
function shadowRootOf(element) {
    const ofFirefox = element.openOrClosedShadowRoot;
    if (ofFirefox !== undefined)
        return ofFirefox;
    const read = chrome.dom?.openOrClosedShadowRoot;
    // Chromium throws for an element that is not part of HTML.
    return read && element instanceof HTMLElement ? read(element) : element.shadowRoot;
}
/**
 * Hides the pictures of this document, also if a script of the page writes its root anew. What it returns shows them. A
 * page can make a part of itself visible while its root is hidden, and an SVG document has no such root.
 */
function hideUnknownPictures() {
    const styles = new Map();
    // No browser tells when an element gets a shadow root, so these are looked at again and again.
    const defined = new Set();
    const others = new Set();
    let nextOthers = others.values();
    let isOver = false;
    const observer = new MutationObserver((changes) => {
        mark();
        const added = new Set();
        for (const { target, addedNodes } of changes) {
            const style = styles.get(target);
            // A page often writes its shadow root anew.
            if (style && style.parentNode !== target)
                target.appendChild(style);
            for (const node of addedNodes)
                added.add(node);
        }
        // While a page loads, each of its elements is reported, and so is the one around it, which has it by now.
        for (const node of added) {
            if (node instanceof Element && !(node.parentNode && added.has(node.parentNode)))
                lookAt(node);
        }
    });
    const mark = () => {
        const { documentElement } = document;
        if (!documentElement || documentElement.hasAttribute(UNKNOWN_SITE))
            return;
        documentElement.toggleAttribute(UNKNOWN_SITE, true);
        observer.observe(documentElement, { attributes: true, attributeFilter: [UNKNOWN_SITE] });
    };
    const lookIn = (root) => root.querySelectorAll("*").forEach(lookAtOne);
    const lookAt = (element) => {
        lookAtOne(element);
        lookIn(element);
    };
    const lookAtOne = (element) => {
        const name = element.localName;
        const waiting = name.includes("-") ? defined : SHADOW_HOSTS.has(name) ? others : null;
        if (waiting && !cover(element))
            waiting.add(element);
    };
    /** Whether nothing is left to do for `element`, because its shadow root is covered or it left the page. */
    const cover = (element) => {
        if (!element.isConnected)
            return true;
        const shadow = shadowRootOf(element);
        if (!shadow)
            return false;
        if (styles.has(shadow))
            return true;
        const style = document.createElementNS("http://www.w3.org/1999/xhtml", "style");
        style.textContent = PICTURE_RULES;
        shadow.append(style);
        styles.set(shadow, style);
        observer.observe(shadow, { childList: true, subtree: true });
        lookIn(shadow);
        return true;
    };
    const lookAgain = () => {
        if (isOver)
            return;
        for (const element of defined)
            if (cover(element))
                defined.delete(element);
        for (let looks = 0; looks < LOOKS_IN_A_FRAME; looks += 1) {
            const { value: element, done } = nextOthers.next();
            if (done) {
                nextOthers = others.values();
                break;
            }
            if (cover(element))
                others.delete(element);
        }
        requestAnimationFrame(lookAgain);
    };
    mark();
    observer.observe(document, { childList: true, subtree: true });
    lookIn(document);
    lookAgain();
    return () => {
        isOver = true;
        observer.disconnect();
        for (const style of styles.values())
            style.remove();
        document.documentElement?.toggleAttribute(UNKNOWN_SITE, false);
    };
}
