// The page on which a key holder signs a change of the people who can release a device. It takes the signing key, so it may
// send nothing: see signing-page.ts.
import { startCosignPage, time } from "./cosign-page.js";
import { textEl } from "./elements.js";
import { keyIdOf } from "./key-text.js";
import { WAITING_CHANGE_PROBLEMS, changeInAddress, changePayload, checkWaitingChange, compareSets, effectsAtOnce, lockWarning, missingText, presentSet, } from "./sign-holders.js";
import { KEY_HOLDERS_PREFIX } from "./signing.js";
async function keyList(keys, ownKeyId, what) {
    const list = textEl("ul", "");
    for (const key of keys) {
        const id = await keyIdOf(key);
        const item = textEl("li", "");
        item.append(textEl("strong", what(key)), ` ${id}${id === ownKeyId ? ", your key" : ""}`, textEl("code", key, "key-text"));
        list.append(item);
    }
    return list;
}
async function describe({ deviceId, userId, keyId, present, next }) {
    const { added, removed } = compareSets(present.keys, next.keys);
    const warning = textEl("p", "");
    const lock = lockWarning(next);
    if (lock)
        warning.append(textEl("strong", lock[0]), ` ${lock[1]}`);
    const which = textEl("p", "");
    which.append(textEl("strong", `After the change, a release needs ${next.threshold} signatures of these ${next.keys.length} keys:`));
    return [
        textEl("p", `You sign who can release the device ${deviceId}, which belongs to the person ${userId}.`),
        textEl("h3", "Who can release it afterwards"),
        which,
        await keyList(next.keys, keyId, (key) => (added.includes(key) ? "Added" : "Stays")),
        ...(lock ? [warning] : []),
        ...(added.length === 0 ? [textEl("p", "Nobody is added.")] : []),
        ...(removed.length === 0
            ? [textEl("p", "Nobody is removed.")]
            : [textEl("p", "These keys are removed, and can no longer help to release it:"), await keyList(removed, keyId, () => "Removed")]),
        textEl("p", `${presentSet(present)} That is what the server says.`),
        textEl("h3", "What changes at once"),
        ...effectsAtOnce(present, next).map((line) => textEl("p", line)),
    ];
}
startCosignPage({
    prefix: "holders-sign",
    domain: KEY_HOLDERS_PREFIX,
    read: changeInAddress,
    isNew: (asked) => asked.isNew,
    describe,
    payload: changePayload,
    check: async (text, asked, nowSecs) => {
        const checked = await checkWaitingChange(text, asked, nowSecs);
        if ("problem" in checked)
            return { problem: WAITING_CHANGE_PROBLEMS[checked.problem] };
        const { envelope, message, missing } = checked;
        const signers = envelope.signatures.map((s) => s.moderator_key_id);
        return {
            envelope,
            lines: [
                `Reason: ${message.reason}`,
                `It can be signed until ${time(message.expiresAt)}.`,
                signers.length === 0
                    ? "No signature is in the file."
                    : `These keys signed it already, and their signatures are genuine: ${signers.join(", ")}.`,
                missingText(missing),
            ],
        };
    },
    words: {
        unknownAddress: "This page does not know which change to sign. In the console, go to Change Who Can Release a Device, and open this page from there.",
        compare: "Compare every key and the reason with what you know. Nothing is signed until you press the button.",
        chooseFirst: "Choose the file with the change that you saved in the console first.",
        signed: "The change is signed, and your key is no longer on this page. Now save or copy it",
        saveLabel: "Save the Signed Change",
        fileName: "vigil-key-holders.signed.json",
        nextAfterNew: "Under Ask for a Change, choose the file or paste the text, and press Ask for This Change.",
        nextAfterWaiting: "Beside the change that waits, choose the file or paste the text, and press Sign This Change.",
        newCommand: "vigilctl sign-key-holders",
    },
});
