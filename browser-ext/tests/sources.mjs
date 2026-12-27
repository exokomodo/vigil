// Lets the tests import a script in `src/` that imports others there by the names that they have in `dist/`.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import { registerHooks } from "node:module";

registerHooks({
  resolve: (name, context, next) =>
    next(context.parentURL?.endsWith(".ts") ? name.replace(/^(\.\/.+)\.js$/, "$1.ts") : name, context),
});

/** The module at `src/<name>`. */
export const importSource = (name) => import(new URL(`../src/${name}`, import.meta.url).href);
