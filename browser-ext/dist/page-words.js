// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// A copy of data/page-words.toml, which says what belongs in it. Do not edit it: change that file, and
// tests/text-judge.test.mjs says what this one has to be.
export const CATEGORY = "adult";
export const RULES = {
    min_words: 40,
    strong_weight: 3,
    different_words: [6, 12],
    sum_per_thousand: [200, 600],
};
/** Weights, each with its words and pairs of words. */
// cspell:disable
export const TERMS = [
    [
        6,
        `
    2257 compliance, 2257 exemption, 2257 statement, amateur porn, anal porn, cam girls, free porn, free sex,
    fuck videos, hardcore porn, hd porn, hentai porn, homemade porn, live sex, nude cams, porn categories,
    porn channels, porn clips, porn gifs, porn movies, porn pics, porn tube, porn video, porn videos, sex cam,
    sex cams, sex chat, sex clips, sex movies, sex pics, sex tube, sex video, sex videos, watch porn, xxx movies,
    xxx porn, xxx tube, xxx video, xxx videos
    `,
    ],
    [
        4,
        `
    adult cams, adult videos, ahegao, blowjob, blowjobs, bukkake, camgirl, camgirls, creampie, creampies, cumshot,
    cumshots, deepthroat, futanari, gangbang, gangbangs, handjob, handjobs, hentai, milf, milfs, pussy, tits, xxx
    `,
    ],
    [
        3,
        `
    anal, boobs, brazzers, busty, chaturbate, cock, cum, fuck, fucked, fucking, fucks, horny, livecams, nsfw, nudes,
    onlyfans, porn, pornhub, porno, pornstar, pornstars, pov, redtube, sexcam, sexcams, stripchat, threesome,
    xhamster, xnxx, xvideos, youporn
    `,
    ],
    [
        1,
        `
    amateur, ass, babe, babes, bdsm, cams, erotic, fetish, hardcore, homemade, hot, naked, nude, sex, sexy,
    uncensored, webcam
    `,
    ],
    [
        -1,
        `
    a, als, also, an, and, are, as, at, att, aus, be, because, been, but, by, can, como, con, da, dans, das, de, del,
    den, der, des, det, die, do, du, een, ein, eine, el, em, en, er, est, et, ett, for, from, had, has, have, he, het,
    his, if, in, is, ist, it, its, la, las, le, les, los, med, mit, nao, not, och, of, om, on, op, or, os, para, por,
    que, som, su, that, the, their, they, this, to, um, una, und, une, van, von, was, were, when, which, who, will,
    with, would, zijn
    `,
    ],
    [
        -4,
        `
    abuse, according, addiction, article, artist, awards, basket, bible, birth, bra, bras, briefs, cancer, cart,
    century, chastity, christian, church, clinic, consent, contraception, cotton, counseling, counselling, court,
    delivery, diagnosis, disease, doctor, education, faith, god, health, history, hospital, infection, infections,
    journal, lace, law, laws, medical, medicine, museum, novel, painting, paintings, patients, police, pornographic,
    pornography, pregnancy, psychology, published, rape, recovery, religion, research, returns, sculpture, size,
    sizes, statue, studies, study, survivors, symptoms, therapist, therapy, trafficking, treatment, university,
    victim, victims, violence, virus, women
    `,
    ],
];
