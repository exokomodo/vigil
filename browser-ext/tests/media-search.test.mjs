// Zero-dependency Node.js unit tests for the image and video search switches (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distMedia from "../dist/media-search.js";
import { readPolicy } from "../dist/policy.js";
import { parseUrlComponents } from "../src/filter.ts";
import * as tsMedia from "../src/media-search.ts";

const IMAGES = { block_image_search: true };
const VIDEOS = { block_video_search: true };

/** For each engine, addresses of image search, of video search, and of anything else. */
const ADDRESSES = {
  Google: {
    images: [
      "https://www.google.com/search?q=lighthouse&udm=2",
      "https://www.google.com/search?q=lighthouse&tbm=isch",
      "https://www.google.com/search?q=lighthouse&%75dm=%32",
      "https://www.google.co.uk/search?udm=2&q=lighthouse",
      "https://google.de/imghp?hl=de",
      "https://www.google.com.br/images?q=lighthouse",
      "https://www.google.com/imgres?imgurl=x",
      "https://images.google.com/",
      "https://lens.google.com/search?p=x",
    ],
    videos: [
      "https://www.google.com/search?q=lighthouse&udm=7",
      "https://www.google.com/search?q=lighthouse&udm=vids",
      "https://www.google.fr/search?q=lighthouse&udm=short_vids",
      "https://www.google.com/search?q=lighthouse&tbm=vid",
      "https://video.google.com/",
    ],
    others: [
      "https://www.google.com/search?q=lighthouse",
      "https://www.google.com/search?q=images+udm%3D2",
      "https://www.google.com/search?q=lighthouse&udm=web",
      "https://www.google.com/search?q=lighthouse&tbm=nws",
    ],
  },
  DuckDuckGo: {
    images: [
      "https://duckduckgo.com/?q=lighthouse&ia=images&iax=images",
      "https://safe.duckduckgo.com/?q=lighthouse&iar=images",
      "https://duckduckgo.com/i.js?q=lighthouse",
    ],
    videos: ["https://duckduckgo.com/?q=lighthouse&ia=videos&iax=videos"],
    others: ["https://duckduckgo.com/?q=lighthouse&ia=web", "https://html.duckduckgo.com/html?q=lighthouse"],
  },
  Bing: {
    images: ["https://www.bing.com/images/search?q=lighthouse", "https://bing.com/images"],
    videos: ["https://www.bing.com/videos/search?q=lighthouse"],
    others: ["https://www.bing.com/search?q=lighthouse"],
  },
  "Brave Search": {
    images: ["https://search.brave.com/images?q=lighthouse"],
    videos: ["https://search.brave.com/videos?q=lighthouse"],
    others: ["https://search.brave.com/search?q=lighthouse"],
  },
  Yahoo: {
    images: [
      "https://search.yahoo.com/images/search;_ylt=A2;_ylu=Y2?p=lighthouse",
      "https://images.search.yahoo.com/search/images?p=lighthouse",
      "https://de.images.search.yahoo.com/search/images?p=lighthouse",
      "https://search.yahoo.co.jp/image/search?p=lighthouse",
    ],
    videos: ["https://search.yahoo.com/video/search?p=lighthouse", "https://video.search.yahoo.com/"],
    others: ["https://search.yahoo.com/search?p=lighthouse"],
  },
  Yandex: {
    images: ["https://yandex.com/images/search?text=lighthouse", "https://yandex.com.tr/images"],
    videos: ["https://ya.ru/video/search?text=lighthouse"],
    others: ["https://yandex.com/search/?text=lighthouse"],
  },
  Startpage: {
    images: ["https://www.startpage.com/sp/search?query=lighthouse&cat=images"],
    videos: ["https://www.startpage.com/sp/search?query=lighthouse&cat=video"],
    others: ["https://www.startpage.com/sp/search?query=lighthouse&cat=web"],
  },
  Ecosia: {
    images: ["https://www.ecosia.org/images?q=lighthouse"],
    videos: ["https://www.ecosia.org/videos?q=lighthouse"],
    others: ["https://www.ecosia.org/search?q=lighthouse"],
  },
};

for (const [label, mod] of [
  ["dist/media-search.js", distMedia],
  ["src/media-search.ts", tsMedia],
]) {
  const judge = (url, policy) => mod.judgeMediaSearch(parseUrlComponents(url), policy);
  const hides = (url, policy) => mod.hidesPictures(parseUrlComponents(url), policy);

  test(`[${label}] every engine has addresses to test`, () => {
    assert.deepEqual(mod.ENGINES.map(({ name }) => name), Object.keys(ADDRESSES));
  });

  for (const [detail, { images, videos, others }] of Object.entries(ADDRESSES)) {
    test(`[${label}] ${detail}: each switch blocks its own search, and text search stays open`, () => {
      for (const url of images) {
        assert.deepEqual(judge(url, IMAGES), { reason: "image_search_deny", detail }, url);
        assert.equal(judge(url, VIDEOS), null, url);
      }
      for (const url of videos) {
        assert.deepEqual(judge(url, VIDEOS), { reason: "video_search_deny", detail }, url);
        assert.equal(judge(url, IMAGES), null, url);
      }
      for (const url of others) {
        assert.equal(judge(url, { ...IMAGES, ...VIDEOS }), null, url);
        assert.equal(hides(url, IMAGES), true, url);
        assert.equal(hides(url, VIDEOS), false, url);
      }
      for (const url of [...images, ...videos, ...others]) {
        assert.equal(judge(url, {}), null, url);
        assert.equal(hides(url, {}), false, url);
      }
    });
  }

  test(`[${label}] websites that only look like an engine, and other services of one, are left alone`, () => {
    for (const url of [
      "https://example.com/images?q=lighthouse&udm=2&ia=images",
      "https://notgoogle.com/search?udm=2",
      "https://google.com.example.org/search?udm=2",
      "https://www.google.com/maps/search/lighthouse",
      "https://developers.google.com/search/docs",
      "https://blog.ecosia.org/",
      "https://www.yahoo.com/entertainment/videos/",
      "https://www.bing.com/maps?q=lighthouse",
    ]) {
      assert.equal(judge(url, { ...IMAGES, ...VIDEOS }), null, url);
      assert.equal(hides(url, IMAGES), false, url);
    }
  });
}

test("each switch is a managed setting, off by default, and refused with another type", () => {
  const schema = JSON.parse(fs.readFileSync(new URL("../managed_schema.json", import.meta.url), "utf8"));
  for (const key of ["block_image_search", "block_video_search", "block_unlisted_sites", "hide_unknown_site_images"]) {
    assert.equal(schema.properties[key].type, "boolean");
    assert.ok(!readPolicy({})[key]);
    assert.equal(readPolicy({ [key]: true })[key], true);
    assert.equal(readPolicy({ [key]: "true" }), null);
  }
});
