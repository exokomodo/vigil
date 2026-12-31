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

[A tool to measure it](#measure-how-much-it-finds) is ready. Nobody has run it on real pages yet
([#769](https://github.com/exokomodo/vigil/issues/769)).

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

## Measure how much it finds

> **Do not do this if you use Vigil to stay away from pornography, or if such pages have ever been a problem for you.** Do
> not ask anybody to do it for whom that is so, or who might not feel free to say no. The person needs a list of adult
> websites, and making one means dealing with such websites. No number is worth a relapse. It is fine if nobody does this:
> then the judge stays unused.

It is for an adult who agrees to it, on their own computer, where it is legal, and only with websites that are lawful there.
**Never on a computer, phone connection or network with Vigil or another filter.** Vigil could report the visits to an ally,
and a page that is blocked would count as one that the judge missed. No agent and no automatic check may do it.

1. Write the addresses into a text file **outside this repository**, one in each line, each with `https://`. Lines with `#`
   at the beginning are left out. Take one page from each website, and choose them before you know any result.
2. Run it. It needs Linux, Chromium, Node.js and the network. The browser has no window, and you see no page.

   ```bash
   make test/text-judge/adult LIST=/path/to/your/list.txt
   ```

3. Wait. 100 pages take about ten minutes, and longer if many do not answer. `Ctrl+C` stops it without a result.
4. Copy only the numbers that it prints. Delete your list.

### How many pages it takes

**Fewer than 100 pages say very little, and fewer than 30 say nothing.** The tool refuses a list with fewer than 30
addresses, and gives no share if it could look at fewer than 30. If it finds half of the pages, the true share is probably:

| Pages looked at | Between |
| --- | --- |
| 30 | 33 and 67 % |
| 100 | 40 and 60 % |
| 200 | 43 and 57 % |
| 400 | 45 and 55 % |

It prints this range next to each share. In 19 of 20 cases such a range holds the true share, **but only if the pages are a
fair draw**. A list of the best-known websites says something about those and nothing about the others. Many pages of one
website are much alike, so the true range is then wider than the printed one. Compare the number of websites with the number
of pages.

### What it prints

- How many pages were looked at, found, found from 88 on, and missed, and how many of the missed ones had fewer than 40 words.
- How many were not readable: no answer in time, an error as the answer, or a page that the extension leaves out by
  [its rule](./local-ai-privacy.md#21-web-pages-that-are-never-looked-at), such as a dedicated sign-in or checkout page
  with a password or payment field. **The judge would find nothing on a page that is left out**, so look at that number too.
- How many websites the list has, and how many scores fall into each of five steps.

### What happens to the pages

- **Only those numbers come out**, about all pages together. No address, title, text, picture, hash or time of a page is
  printed or saved, also not in an error. `make test/e2e/text-judge` checks this with stand-in pages, and CI runs it.
- The browser is started for this and has a folder of its own. The folder is in memory where the system has a place for that,
  and is deleted at the end. Cookies and what a page stores are dropped after each page. If the tool itself is killed, the
  folder can stay until you log out. It is then in `$XDG_RUNTIME_DIR` or the temporary folder, and its name begins with
  `page-measurement-`.
- Pictures, film and sound are refused before they load. A picture that is written into the text of a page, or that a website
  sends under a false type, does arrive, but nothing shows it or keeps it.
- **The websites, your DNS server and your internet provider see the visits**, as with every browser.

### What it measures worse than the extension would

- The extension has no code yet that runs the judge on pages. The tool takes the title, the headings of the first three
  levels and the visible text, two seconds after loading, through the same gate (`readIfAllowed`, `mayRead` and
  `readPageText`, which skips form fields, `[contenteditable]` elements and embedded frames). If the extension does it
  in another way, measure again.
- It looks once and presses no button. A page that asks for the age first is judged with what it shows then.
- The browser says that it runs without a window, and some websites send such a browser an error or another page. An error
  is counted as not readable. A page of another kind is counted as missed.
- A field in a part of a page that is closed to scripts is not seen here. On a dedicated sign-in or checkout page, the
  extension sees it and leaves the page out.
- It was tested on Linux only.

## Is it worth using?

On these pages it accuses nobody, and it costs next to nothing. That is enough to go on with the step that reads the text
under [the rule for pages that are never looked at](./local-ai-privacy.md#21-web-pages-that-are-never-looked-at). **It is not
enough to tell an ally that the judge finds adult pages**, because nobody knows how many it finds. Before a finding from it
is sent to anybody, somebody who agrees to it should run it on real adult pages on their own computer and write down only the
numbers, and more shops, forums and sites for help should be read in a real browser.

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under
**[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
