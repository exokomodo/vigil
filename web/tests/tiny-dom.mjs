// As much of a page as the closed parts read, built from HTML. It knows the selectors that they use and no others.

const VOID = new Set(["input", "br", "hr", "img", "link", "meta"]);
const decode = (text) =>
  text.replace(/&(lt|gt|quot|#0?39|amp);/g, (_, name) => ({ lt: "<", gt: ">", quot: '"', amp: "&" })[name] ?? "'");

function matches(el, selector) {
  const [, tag, rest] = selector.match(/^([a-z][a-z\d]*)?(.*)$/);
  if (tag && el.tag !== tag) return false;
  return (rest.match(/\.[\w-]+|\[[^\]]+\]/g) ?? []).every((part) => {
    if (part.startsWith(".")) return el.className.split(" ").includes(part.slice(1));
    const [, name, , value] = part.match(/^\[([\w-]+)(\^="([^"]*)")?\]$/);
    return name in el.attributes && (value === undefined || el.attributes[name].startsWith(value));
  });
}

export class TinyElement {
  childNodes = [];
  parentElement = null;
  listeners = {};
  focused = false;

  constructor(tag, attributes = {}) {
    this.tag = tag;
    this.attributes = attributes;
    this.id = attributes.id ?? "";
    this.className = attributes.class ?? "";
    this.hidden = "hidden" in attributes;
    this.open = "open" in attributes;
    this.dataset = Object.fromEntries(
      Object.entries(attributes).flatMap(([name, value]) => (name.startsWith("data-") ? [[name.slice(5), value]] : []))
    );
  }
  get children() {
    return this.childNodes.filter((node) => node instanceof TinyElement);
  }
  get textContent() {
    return this.childNodes.map((node) => node.textContent).join("");
  }
  set textContent(text) {
    this.childNodes = [{ nodeType: 3, textContent: text }];
  }
  set innerHTML(html) {
    this.childNodes = [];
    parseInto(this, html);
  }
  get isConnected() {
    return true;
  }
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  contains(other) {
    for (let el = other; el; el = el.parentElement) if (el === this) return true;
    return false;
  }
  closest(selector) {
    for (let el = this; el; el = el.parentElement) if (matches(el, selector)) return el;
    return null;
  }
  querySelectorAll(selector) {
    const isChild = selector.startsWith(":scope > ");
    const wanted = selector.replace(":scope > ", "");
    return this.children.flatMap((el) => [...(matches(el, wanted) ? [el] : []), ...(isChild ? [] : el.querySelectorAll(wanted))]);
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  addEventListener(type, listener) {
    (this.listeners[type] ??= []).push(listener);
  }
  /** Tells this element and all around it, from the outside in. */
  fire(type) {
    const path = [];
    for (let el = this; el; el = el.parentElement) path.unshift(el);
    const event = { target: this, prevented: false, preventDefault: () => (event.prevented = true) };
    for (const el of path) for (const listener of el.listeners[type] ?? []) listener(event);
    return event;
  }
  scrollIntoView() {}
  focus() {
    this.focused = true;
  }
}

function parseInto(root, html) {
  let at = root;
  for (const [token, tag] of html.matchAll(/<!--.*?-->|<\/?([a-zA-Z][\w-]*)[^>]*>|[^<]+/gs)) {
    if (token.startsWith("<!--")) continue;
    if (!tag) {
      at.childNodes.push({ nodeType: 3, textContent: decode(token) });
    } else if (token.startsWith("</")) {
      if (at !== root) at = at.parentElement;
    } else {
      const names = token.slice(tag.length + 1).matchAll(/([\w-]+)(?:="([^"]*)")?/g);
      const el = new TinyElement(tag, Object.fromEntries(Array.from(names, ([, name, value = ""]) => [name, decode(value)])));
      el.parentElement = at;
      at.childNodes.push(el);
      if (!VOID.has(tag) && !token.endsWith("/>")) at = el;
    }
  }
}

export function parse(html) {
  const root = new TinyElement("body");
  parseInto(root, html);
  return root;
}
