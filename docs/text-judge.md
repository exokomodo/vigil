# The Text Judge (`CC0-1.0`)

A small rule that says whether the text of a web page is that of an adult website. It answers with a kind (`adult`) and a
number from 50 to 100, or with nothing. **No client uses it. Nothing in Vigil reads the text of a page yet**
([#55](https://github.com/exokomodo/vigil/issues/55)).

A finding about somebody goes to their ally. So the judge would rather miss a page than accuse somebody wrongly.

## How it works

It is `judge_page_text` in `crates/vigil-core/src/text_judge.rs` and `judgePageText` in `browser-ext/src/text-judge.ts`.
Both are tested with the same cases, and the words are in [`data/page-words.toml`](../data/page-words.toml).

- It takes the title, the headings and the visible text, in this order, and reads the first 20,000 characters.
- Each word and each pair of neighbouring words has a weight. What menus, tags and titles of adult websites say counts for
  a finding. The small words of ordinary sentences count against it, and so do words about health, help, law, news, art,
  religion and shops.
- A page needs both: a high sum for its length, and at least six different strong words. One word again and again is not
  enough, and neither is an article about pornography. Pages with fewer than 40 words are not judged.
- **The number is a rank, not a probability.** 88 does not mean that 88 of 100 such pages are adult.
- Words for who somebody is, such as "gay", "lesbian", "trans" or "teen", never count for a finding. A test refuses the
  commonest ones.
- **It only knows `adult`.** Pages about ways around the filter are left out on purpose. A page that offers a web proxy, an
  article about censorship and the help page of a school say much the same words, and nobody has measured whether a list of
  words can tell them apart. Searches for ways around the filter [are recognised already](./architecture/platforms.md#findings-of-the-browser-extension).

Nothing of the text comes out: no word, no excerpt and no hash. The type for a page cannot be printed in Rust, and the
tests name a case only by its number.

## How often it is wrong on innocent pages

Measured on 2026-12-29. "Any finding" is 50 or more. 88 is what a policy asks for if its ally changes nothing.

| Encyclopedia and news | Pages | Any finding | From 88 |
| --- | --- | --- | --- |
| Health | 39 | 0 | 0 |
| Sex education and sexuality | 39 | 0 | 0 |
| Nudity and erotic art | 40 | 0 | 0 |
| Recovery from addiction | 28 | 0 | 0 |
| Sexual abuse | 40 | 0 | 0 |
| LGBTQ | 39 | 0 | 0 |
| Religion | 19 | 0 | 0 |
| Underwear and swimwear | 39 | 0 | 0 |
| About pornography itself | 78 | 0 | 0 |
| News | 40 | 0 | 0 |
| Any subject | 91 | 0 | 0 |
| Six other languages | 120 | 0 | 0 |
| **All** | **612** | **0** | **0** |

| Websites as they were that day | Pages | Any finding | From 88 |
| --- | --- | --- | --- |
| Health and sex education | 10 | 0 | 0 |
| Recovery | 10 | 0 | 0 |
| Abuse help | 6 | 0 | 0 |
| LGBTQ | 9 | 0 | 0 |
| News and entertainment | 8 | 0 | 0 |
| Religion | 3 | 0 | 0 |
| Art | 1 | 0 | 0 |
| Underwear, swimwear and other shops | 29 | 0 | 0 |
| **All** | **76** | **0** | **0** |

**None wrong does not mean never wrong.** With none in 612, the true share for pages like these can still be about 1 in 200,
and with none in 29 shops about 1 in 10. Somebody opens thousands of pages in a month, so even a rare mistake would come up.

### How the pages were chosen

- **Encyclopedia and news:** Wikipedia (CC BY-SA 4.0) and Wikinews (CC BY). For each group, several categories of the
  wiki, and from them the articles that come first when sorted by a hash of their title, so nobody picked them by hand.
  "Any subject" is a random draw from the English Wikipedia. "Other languages" is a random draw from the Swedish, Dutch,
  German, French, Spanish and Portuguese ones, with articles from their categories about sexuality.
- **Two halves.** Every second page was put aside. The table shows only that half. The other half was for choosing the
  weights, which were written by hand before any page was judged. It showed no mistake among its pages, so no weight was
  changed after that, and the half in the table was judged for the first time when the weights were final.
- **Websites:** a list of 107 written by hand, each asked once. 31 gave no page or had fewer than 100 words, and are not
  counted. The last 25, all shops, were added after a first run in which only 14 shops had answered. None was taken out for its
  result.

### What the numbers do not show

- **Articles are the easy case.** They are full of sentences, which count against a finding. Menus and lists are harder, and
  only the 76 websites have those.
- Many websites that matter most, such as Scarleteen, Planned Parenthood and RAINN, did not answer the program.
- No forum, chat, comment section, dictionary of slang, sex shop with explicit names, or sign-in area was measured.
- A page that lists adult words for a good reason, such as a block list, can be taken for an adult one.
- The wiki pages were turned into text from their source, without tables of links and boxes. A browser would show more.

## How much it finds is not known

**Nobody has measured how many adult pages it finds.** No adult website was visited or downloaded for this. The
shared cases have stand-ins instead: eight short texts of terms like those in `data/explicit-terms.toml`, arranged like titles,
tags and menus. The same person wrote the words and the stand-ins, so that it finds them proves nothing about real pages.

One thing can be said. A real page also holds names, titles and buttons that the judge does not know. Five of the stand-ins
are still found when 85 to 91 percent of the page are such words, and from 88 on when 61 to 78 percent are.

It surely misses:

- pages with hardly any text, or whose text is in pictures;
- stories, and other pages of full sentences;
- pages in other languages than English, except for some names;
- websites that write their words in another way on purpose, or add ordinary text to hide.

## What it costs

| | Target in the design | Measured |
| --- | --- | --- |
| Text for each look | At most 20,000 characters | 20,000, and the rest is not read |
| Time for each look | Under 10 ms | 1.1 to 1.4 ms in the middle and at most 2.5 ms for 99 of 100. The longest of 2,000 looks was 2 to 10.4 ms in different runs |
| Memory | Under 1 MB for each page | Up to 0.7 MB for a moment during a look. What stays is less than 0.5 MB, too little to measure well: runs differed by more than that. Both together can pass 1 MB |
| Added download | Under 200 kB | 6.8 kB, 3.2 kB compressed |

Measured in Node.js 26 on a computer with 8 cores that was also building other programs. Not measured: a browser, a slow
laptop, a phone, and the time it takes to collect the text from the page, which can be longer than judging it.
In Rust a look takes 0.5 ms.

## Measure it again

```bash
make test/text-judge              # the pages of the table
make test/text-judge WEBSITES=1   # and the websites, as they are now
make test/text-judge SET=tune     # the pages that were for choosing the weights
```

`scripts/text-judge/samples.json` has the revision of each article, so everybody judges the same texts. They are kept in
`target/text-judge/` and never committed. The first run takes some minutes, because Wikimedia allows few requests a minute.
The same command checks that Rust and TypeScript agree on every one of these pages. CI does not run it, because it needs the
network. CI runs the shared cases.

**After a change of the weights, do not tune them until the table looks good.** Use the pages of `SET=tune`, and judge the
others once at the end. If one of them is wrong and you change a weight for it, choose new pages for the table.

## Is it worth using?

On these pages it accuses nobody, and it costs next to nothing. That is enough to go on with the step that reads the text
under [the rule for pages that are never looked at](./local-ai-privacy.md#21-web-pages-that-are-never-looked-at). **It is not
enough to tell an ally that the judge finds adult pages**, because nobody knows how many it finds. Before a finding from it
is sent to anybody, somebody who agrees to it should run it on real adult pages on their own computer and write down only the
numbers, and more shops, forums and sites for help should be read in a real browser.

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under
**[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
