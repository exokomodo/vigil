// The page on which a key holder signs the release of a device that the console opened it for. It takes the signing key, so
// it may send nothing: see signing-page.ts.
import { startCosignPage, time } from "./cosign-page.js";
import { textEl } from "./elements.js";
import { WAITING_PROBLEMS, checkWaiting, releaseEffects, releaseInAddress, releasePayload, } from "./sign-release.js";
import { RELEASE_PREFIX } from "./signing.js";
startCosignPage({
    prefix: "release-sign",
    domain: RELEASE_PREFIX,
    read: releaseInAddress,
    isNew: (asked) => asked.releaseId === null,
    describe: async (asked) => [
        textEl("p", `You sign the release of the device ${asked.deviceId}, which belongs to the person ${asked.userId}.`),
        ...releaseEffects(asked.holdersVersion).map((line, i) => {
            const paragraph = textEl("p", "");
            paragraph.append(i === 0 ? textEl("strong", line) : line);
            return paragraph;
        }),
    ],
    payload: releasePayload,
    check: async (text, asked, nowSecs) => {
        const checked = checkWaiting(text, asked, nowSecs);
        if ("problem" in checked)
            return { problem: WAITING_PROBLEMS[checked.problem] };
        const { envelope, message } = checked;
        const have = envelope.signatures.length;
        const missing = message.threshold - have - 1;
        return {
            envelope,
            lines: [
                `Reason: ${message.reason}`,
                `It can be signed until ${time(message.expiresAt)}.`,
                `Signatures in the file: ${have} of ${message.threshold}. ${missing > 0 ? `After yours, ${missing} more will be missing.` : "Yours would be the last one that is needed."} This page cannot check whether the others are genuine.`,
            ],
        };
    },
    words: {
        unknownAddress: "This page does not know which release to sign. In the console, go to Release a Device, and open this page from there.",
        compare: "Compare the reason and the device with what the console shows. Nothing is signed until you press the button.",
        chooseFirst: "Choose the file with the release that you saved in the console first.",
        signed: "The release is signed, and your key is no longer on this page. Now save or copy it",
        saveLabel: "Save the Signed Release",
        fileName: "vigil-release.signed.json",
        nextAfterNew: "Under Ask for a Release, choose the file or paste the text, and press Ask for This Release.",
        nextAfterWaiting: "Beside the release that waits, choose the file or paste the text, and press Sign This Release.",
        newCommand: "vigilctl sign-release",
    },
});
