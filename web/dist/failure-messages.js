// Turns a failed request into what the console says about it. The server's own text goes only to the
// browser console, because it is written for developers and can repeat what was sent.
export class HttpError extends Error {
    status;
    serverText;
    constructor(status, serverText) {
        super(`HTTP ${status}`);
        this.name = "HttpError";
        this.status = status;
        this.serverText = serverText;
    }
}
export class NoAnswerError extends Error {
    constructor(message = "the request got no answer") {
        super(message);
        this.name = "NoAnswerError";
    }
}
const TOO_LONG_OR_FILE = "Write something, keep it under 2000 characters, and do not paste a picture or a file.";
const WORDINGS = {
    load_profiles: { failed: "Could not load the starter profiles." },
    load_dashboard: {
        failed: "Could not load the dashboard.",
        view: "mod",
        byStatus: { 401: "Sign in to load the moderator console." },
    },
    load_check_ins: { failed: "Could not load the check-ins.", view: "mod" },
    mod_time_use: { failed: "Could not load the week of time use.", view: "mod" },
    user_time_use: { failed: "Could not load your week of time use.", view: "user" },
    mod_older_gaps: { failed: "Could not load older silent periods.", view: "mod" },
    user_older_gaps: { failed: "Could not load older silent periods.", view: "user" },
    sign_in: {
        failed: "Could not sign in.",
        secret: true,
        byStatus: {
            400: "Could not sign in. Check your email and password, then try again.",
            401: "That email or password is not right.",
            429: "Too many failed sign-ins for this email. Wait a few minutes, then try again.",
        },
    },
    change_password: {
        failed: "Your password was not changed.",
        view: "mod",
        unsure: "your password was changed",
        secret: true,
        byStatus: {
            400: "Your password was not changed. The new one needs at least 15 characters, and must not be your email address or the current password.",
            403: "Your password was not changed, because the current password is not right.",
            429: "Too many wrong passwords for this account. Wait a few minutes, then try again.",
        },
    },
    recovery_challenge: {
        failed: "Could not get a challenge.",
        byStatus: { 400: "Could not get a challenge. Check the email address." },
    },
    recover_with_key: {
        failed: "Your new password was not set.",
        unsure: "your new password was set",
        secret: true,
        byStatus: {
            400: "Your new password was not set. It needs at least 15 characters, and must not be your email address.",
            401: "Your new password was not set. The challenge is too old, or was not signed with the key of this account. Get a new challenge and sign it.",
            409: "Your new password was not set. This challenge was already used, or the password changed since. Get a new challenge.",
            429: "Too many failed attempts for this account. Wait a few minutes, then try again.",
        },
    },
    recover_with_code: {
        failed: "Your new password was not set.",
        unsure: "your new password was set",
        secret: true,
        byStatus: {
            400: "Your new password was not set. It needs at least 15 characters, and must not be your email address.",
            401: "Your new password was not set. The code is not right for this email address, has expired or was already used.",
            409: "This code does not work yet. It starts to once the server has told everybody concerned. Try again in a minute.",
            429: "Too many failed attempts for this account. Wait a few minutes, then try again.",
        },
    },
    sign_out: { failed: "Could not sign out, so you are still signed in." },
    user_sign_in: {
        failed: "Could not sign in.",
        secret: true,
        byStatus: {
            400: "That is not a sign-in code. Ask your ally for one. It starts with ulc_.",
            401: "That sign-in code is not right, has expired or was already used. Ask your ally for a new one.",
        },
    },
    create_sign_in_code: {
        failed: "Could not create a sign-in code.",
        view: "mod",
        secret: true,
        byStatus: { 404: "Could not create a sign-in code. Vigil does not know this person." },
    },
    offline_code: {
        failed: "Could not work out the response code.",
        view: "mod",
        secret: true,
        byStatus: {
            400: "That challenge does not fit this device. Check the device ID and the challenge that the device shows.",
            404: "Vigil does not know a device with that ID. Check it in the list of enrolled devices.",
        },
    },
    user_summary: {
        failed: "Could not load your summary.",
        view: "user",
        byStatus: {
            403: "That is not your user ID. You can only open your own summary.",
            404: "Vigil does not know that user ID. Check it, or ask your ally for a sign-in code.",
        },
    },
    send_ally_note: {
        failed: "Your note was not sent.",
        view: "mod",
        unsure: "your note was sent",
        byStatus: { 400: `Your note was not sent. ${TOO_LONG_OR_FILE}` },
    },
    save_check_in: {
        failed: "Your check-in was not saved.",
        view: "user",
        unsure: "your check-in was saved",
        byStatus: {
            400: `Your check-in was not saved. ${TOO_LONG_OR_FILE}`,
            403: "Your check-in was not saved. The user ID above is not yours.",
            429: "Your check-in was not saved, because there were too many in the last hour. Try again later.",
        },
    },
    ask_access: {
        failed: "Your request was not sent.",
        view: "user",
        unsure: "your request was sent",
        byStatus: {
            400: "Your request was not sent. Check the website address, and keep the reason under 2000 characters without a picture or a file.",
            404: "Your request was not sent, because that device is not one of yours. Press Refresh Summary, then choose again.",
            409: "Your request was not sent, because that device was released. Press Refresh Summary, then choose another one.",
            429: "Your request was not sent, because there were too many in the last hour. Try again later.",
        },
    },
    deny_request: {
        failed: "The request was not denied.",
        view: "mod",
        unsure: "the request was denied",
        byStatus: {
            404: "This request no longer exists. Press Refresh Dashboard to see the current list.",
            409: "This request was already answered. Press Refresh Dashboard to see the current list.",
        },
    },
    approve_request: {
        failed: "The request was not approved.",
        view: "mod",
        unsure: "the request was approved",
        byStatus: {
            400: "The request was not approved. The grant has to be signed with your own key, still be valid, and not last longer than Vigil allows. Sign a new one.",
            404: "This request no longer exists. Press Refresh Dashboard to see the current list.",
            409: "The request was not approved. It was already answered, this grant was used before, or the device only takes grants from another moderator. Press Refresh Dashboard to see if it is still open.",
        },
    },
    load_held_passcodes: { failed: "Could not load who holds passcodes.", view: "mod" },
    change_held_passcode: {
        failed: "The record was not changed.",
        view: "mod",
        unsure: "the record was changed",
        byStatus: { 404: "This record no longer exists." },
    },
    record_held_passcode: {
        failed: "Not recorded yet. Keep your saved passcode.",
        view: "mod",
        unsure: "it was recorded that you hold the passcode",
    },
};
export const ACTIONS = Object.keys(WORDINGS);
const SESSION_ENDED = {
    mod: "Your session has ended. Press Refresh Dashboard, then sign in again.",
    user: "You are not signed in, or your session has ended. Sign in with a code from your ally.",
};
const NOT_ALLOWED = {
    mod: "You are not allowed to do this for this person. Ask a moderator who can act for them.",
    user: "You can only do this for yourself.",
};
const TRY_LATER = "Wait a few minutes, then try again.";
function reason(status, view) {
    if (status === 401)
        return SESSION_ENDED[view];
    if (status === 403)
        return NOT_ALLOWED[view];
    if (status === 404)
        return "It was not found. Load the page again and check your choice.";
    if (status === 409)
        return "Something changed in the meantime. Load the page again to see it.";
    if (status === 429)
        return `There were too many requests. ${TRY_LATER}`;
    if (status >= 500) {
        return `The Vigil server had a problem. ${TRY_LATER} If it keeps happening, tell the person who runs it.`;
    }
    return "Check what you entered, then try again.";
}
export function failureMessage(action, err) {
    const wording = WORDINGS[action];
    if (err instanceof HttpError) {
        return (wording.byStatus?.[err.status] ??
            `${wording.failed} ${reason(err.status, wording.view ?? "mod")}`);
    }
    if (err instanceof NoAnswerError) {
        return wording.unsure
            ? `The Vigil server did not answer, so it is not known whether ${wording.unsure}. Check your internet connection, then load the page again to see.`
            : `${wording.failed} The Vigil server did not answer. Check your internet connection, then try again.`;
    }
    return `${wording.failed} Something went wrong on this page. Load it again.`;
}
const LONGEST_DETAIL = 300;
export function failureDetail(action, err) {
    const wording = WORDINGS[action];
    if (!(err instanceof HttpError))
        return String(err);
    if (wording.secret)
        return err.message;
    const text = err.serverText
        .replace(/[A-Za-z0-9_-]{32,}/g, "[removed]")
        .slice(0, LONGEST_DETAIL);
    return `${err.message}: ${text}`;
}
export function reportFailure(action, err) {
    console.error(`Vigil console, ${action}:`, failureDetail(action, err));
    return failureMessage(action, err);
}
