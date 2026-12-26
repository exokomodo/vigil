// Unit tests for recognising an image or video search by how the page is built (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";

import { areImageResults, areVideoResults } from "../dist/media-results.js";

const SEARCH = "https://finder.example/find?q=lighthouse";
const times = (count, hostsOf) => Array.from({ length: count }, (_, at) => hostsOf(at));
/** Pictures from `sites` other websites in turn. */
const from = (sites, count) => times(count, (at) => ["finder.example", `www.site${at % sites}.example`]);
const judge = (pictures, { url = SEARCH, searched = false } = {}) => areImageResults({ url, searched, pictures, videos: [] });

test("a grid of pictures from many other websites is an image search", () => {
  assert.equal(judge(from(20, 40)), true);
  assert.equal(judge(from(6, 10)), true, "the smallest that counts");
  assert.equal(judge([...from(10, 20), ...times(20, () => ["cdn.finder.example"])]), true, "half of the pictures");
});

test("it needs a search, in the address or in a search box", () => {
  const home = "https://finder.example/";
  assert.equal(judge(from(20, 40), { url: home }), false);
  assert.equal(judge(from(20, 40), { url: `${home}?q=` }), false);
  assert.equal(judge(from(20, 40), { url: home, searched: true }), true);
  for (const url of [`${home}images/search/lighthouse`, `${home}#q=lighthouse`]) {
    assert.equal(judge(from(20, 40), { url }), true, url);
  }
});

test("ordinary pages with many pictures are not one", () => {
  for (const [name, pictures] of Object.entries({
    "no pictures": [],
    "a shop with its own pictures": times(60, () => ["finder.example", "img.finder.example"]),
    "a photo library with one other host for pictures": times(60, () => ["finder.example", "cdn.pictures.example"]),
    "a publisher with a few hosts": from(5, 60),
    "a shop with advertisements": [...from(12, 12), ...times(30, () => ["finder.example"])],
    "ordinary results with a few pictures": from(9, 9),
    "pictures that say nothing": times(60, () => []),
  })) {
    assert.equal(judge(pictures), false, name);
  }
});

test("hosts of one website count once, also below a shared ending", () => {
  assert.equal(judge(times(40, (at) => [`cdn${at}.pictures.example`])), false);
  assert.equal(judge(times(40, (at) => [`cdn${at}.pictures.co.uk`])), false);
  assert.equal(judge(times(40, (at) => [`www.site${at}.co.uk`])), true);
  const own = times(40, (at) => [`cdn${at}.finder.co.uk`]);
  assert.equal(judge(own, { url: "https://www.finder.co.uk/find?q=lighthouse" }), false);
});

test("a picture counts for one website, whatever its caption links to", () => {
  const many = times(8, (at) => `www.site${at}.example`);
  assert.equal(judge(times(20, () => many)), false);
});

const judgeVideos = (videos, { url = SEARCH, searched = false } = {}) =>
  areVideoResults({ url, searched, pictures: videos, videos });
const elsewhere = () => ["finder.example", "www.videos.example"];
const here = () => ["www.finder.example"];

test("videos that are on other websites are a video search, also when one website has them all", () => {
  assert.equal(judgeVideos(times(5, elsewhere)), true, "the smallest that counts");
  assert.equal(judgeVideos([...times(10, elsewhere), ...times(10, here)]), true, "half of the videos");
  const home = "https://finder.example/";
  assert.equal(judgeVideos(times(20, elsewhere), { url: home }), false, "nobody searched");
  assert.equal(judgeVideos(times(20, elsewhere), { url: home, searched: true }), true);
});

test("ordinary pages with videos are not one", () => {
  for (const [name, videos] of Object.entries({
    "no videos": [],
    "a video site": times(40, here),
    "a video site that links to nothing else": times(40, () => []),
    "a video site with advertisements": [...times(5, elsewhere), ...times(40, here)],
    "ordinary results with a few videos": times(4, elsewhere),
  })) {
    assert.equal(judgeVideos(videos), false, name);
  }
});
