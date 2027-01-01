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
/** The answer came after the session that asked for it, so nobody may see it. */
export class LateAnswerError extends Error {
    constructor() {
        super("the session ended before the answer came");
        this.name = "LateAnswerError";
    }
}
const TOO_LONG_OR_FILE = "Write something, keep it under 2000 characters, and do not paste a picture or a file.";
const WORDINGS = {
    load_profiles: { failed: "Could not load the starter profiles." },
    load_block_choices: { failed: "Could not load what can be blocked." },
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
            403: "Whoever runs this server turned off your sign-in. Your alerts still arrive. Ask them why, and tell the people you help.",
            429: "Too many failed sign-ins for this email. Wait a few minutes, then try again.",
        },
    },
    operator_sign_in: {
        failed: "Could not sign in.",
        secret: true,
        byStatus: {
            400: "Could not sign in. Check your name and password, then try again.",
            401: "That name or password is not right. A moderator's account does not work here.",
            429: "Too many failed sign-ins for this name. Wait a few minutes, then try again.",
        },
    },
    load_server_status: {
        failed: "How the server is doing is unknown, because it could not be loaded.",
        byStatus: { 401: "Your session has ended. Sign in again." },
    },
    load_moderator_accounts: {
        failed: "The moderators could not be loaded.",
        byStatus: { 401: "Your session has ended. Sign in again." },
    },
    turn_sign_in_off: {
        failed: "The sign-in was not turned off.",
        noAnswer: "The Vigil server did not answer, so it is not known whether the sign-in was turned off. Check your internet connection, then press Check Again.",
        byStatus: {
            401: "The sign-in was not turned off, because your session has ended. Sign in again.",
            404: "The sign-in was not turned off, because this account does not exist any more. Press Check Again.",
            429: "The sign-in was not turned off. It was changed too often in the last hour. Wait, then try again.",
        },
    },
    turn_sign_in_on: {
        failed: "The sign-in was not turned on.",
        noAnswer: "The Vigil server did not answer, so it is not known whether the sign-in was turned on. Check your internet connection, then press Check Again.",
        byStatus: {
            401: "The sign-in was not turned on, because your session has ended. Sign in again.",
            404: "The sign-in was not turned on, because this account does not exist any more. Press Check Again.",
            429: "The sign-in was not turned on. It was changed too often in the last hour. Wait, then try again.",
        },
    },
    load_invitations: {
        failed: "The open invitations could not be loaded.",
        byStatus: { 401: "Your session has ended. Sign in again." },
    },
    invite_moderator: {
        failed: "No invitation was made.",
        secret: true,
        noAnswer: "The Vigil server did not answer, so there may be an invitation whose link nobody has. Nobody can use that one. Check your internet connection, press Check Again to take it back, then make another.",
        byStatus: {
            401: "No invitation was made, because your session has ended. Sign in again.",
            404: "No invitation was made, because no organization has this ID. Its moderators see the ID in the console.",
        },
    },
    take_back_invitation: {
        failed: "The invitation was not taken back.",
        noAnswer: "The Vigil server did not answer, so it is not known whether the invitation was taken back. Check your internet connection, then press Check Again.",
        byStatus: {
            401: "The invitation was not taken back, because your session has ended. Sign in again.",
            404: "The invitation was not taken back, because it is not open any more. If you did not expect that, press Check Again and see who has an account.",
        },
    },
    add_organization: {
        failed: "The organization was not added.",
        secret: true,
        noAnswer: "The Vigil server did not answer, so the organization may exist with a link that nobody has. Check your internet connection, press Check Again and take that invitation back, then try again.",
        byStatus: {
            400: "The organization was not added. Give it a name of at most 100 characters.",
            401: "The organization was not added, because your session has ended. Sign in again.",
        },
    },
    load_organization: {
        failed: "It is not known which organization you belong to, because it could not be loaded.",
        view: "mod",
    },
    rename_organization: {
        failed: "The name of your organization was not changed.",
        view: "mod",
        unsure: "the name of your organization was changed",
        byStatus: {
            400: "The name of your organization was not changed. Use at most 100 characters, and no picture or file.",
            403: "The name of your organization was not changed. A primary ally has to approve you first.",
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
            403: "Your new password was not set, because whoever runs this server turned off your sign-in. Ask them why, and tell the people you help.",
            409: "Your new password was not set. This challenge was already used, or your sign-in changed since. Get a new challenge.",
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
            401: "That sign-in code is not right, has expired or was already used, or it ended because the sign-in of your ally changed. Ask your ally for a new one.",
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
            403: "Your check-in was not saved. The user ID under Load a summary by user ID is not yours.",
            429: "Your check-in was not saved, because there were too many in the last hour. Try again later.",
        },
    },
    ask_access: {
        failed: "Your request was not sent.",
        view: "user",
        unsure: "your request was sent",
        byStatus: {
            400: "Your request was not sent. Check the website address, and keep the reason under 2000 characters without a signing key, a picture or a file.",
            404: "Your request was not sent, because that device is not one of yours. Press Refresh Summary, then choose again.",
            409: "Your request was not sent, because that device was released. Press Refresh Summary, then choose another one.",
            422: "Your request was not sent. Anybody can have a site under that name, so Vigil does not ask for all of them. The form now asks for only this exact name. Check it, then send it again.",
            429: "Your request was not sent, because there were too many in the last hour. Try again later.",
        },
    },
    ask_app_time: {
        failed: "Your request was not sent.",
        view: "user",
        unsure: "your request was sent",
        byStatus: {
            400: "Your request was not sent. Keep the reason under 2000 characters, without a signing key, a picture or a file.",
            404: "Your request was not sent, because that device is not one of yours. Press Refresh Summary, then choose again.",
            409: "Your request was not sent, because that device was released. Press Refresh Summary, then choose another one.",
            422: "Your request was not sent, because your rules do not limit that app on this device. They may have changed. Press Refresh Summary, then choose again.",
            429: "Your request was not sent, because there were too many in the last hour. Try again later.",
        },
    },
    mod_signed_rules: { failed: "Could not get the signed file.", view: "mod" },
    mod_rule_changes: {
        failed: "What changed in this person's rules is unknown, because it could not be loaded.",
    },
    mod_older_rule_changes: {
        failed: "The older versions of the rules could not be loaded, so what they changed is unknown.",
    },
    user_rule_changes: {
        failed: "What changed in your rules is unknown, because it could not be loaded.",
        view: "user",
    },
    user_older_rule_changes: {
        failed: "The older versions of your rules could not be loaded, so what they changed is unknown.",
        view: "user",
    },
    mod_weekly_reviews: {
        failed: "Which weeks you reviewed is unknown, because it could not be loaded.",
        view: "mod",
    },
    sign_weekly_review: {
        failed: "Your review was not saved.",
        view: "mod",
        unsure: "your review was saved",
        byStatus: {
            400: "Your review was not saved. Keep the note short, without a signing key, a picture or a file.",
            403: "Your review was not saved, because your role for this person can only read.",
            409: "Your review was not saved: you reviewed this week already, or a newer week is over. Press Refresh to see.",
        },
    },
    mod_holds: {
        failed: "Which holds there are is unknown, because they could not be loaded.",
        view: "mod",
    },
    mod_change_hold: {
        failed: "The hold was not changed.",
        view: "mod",
        unsure: "the hold was changed",
        byStatus: {
            403: "The hold was not changed. Only an ally who may act for this person can set one, and only whoever set it can change it.",
            409: "The hold was not changed. It has ended, or the allies used their three periods. Load the page again to see.",
        },
    },
    user_holds: {
        failed: "Which holds there are is unknown, because they could not be loaded.",
        view: "user",
    },
    user_set_hold: {
        failed: "The hold was not set.",
        view: "user",
        secret: true,
        noAnswer: "The Vigil server did not answer, so there may be a hold whose code nobody has. Set another one to be sure. Whoever runs the server can end the first.",
    },
    user_private_hold: {
        failed: "The hold was not opened or changed.",
        view: "user",
        secret: true,
        unsure: "the hold was changed",
        byStatus: {
            404: "No hold opens with this code. Check it for typing mistakes.",
            409: "The hold was not changed. It has ended, or was renewed twice already. A hold for a court case has no end date.",
        },
    },
    user_deletion: {
        failed: "Whether a deletion of your record waits is unknown, because it could not be loaded.",
        view: "user",
    },
    ask_deletion: {
        failed: "The deletion was not asked for.",
        view: "user",
        unsure: "the deletion was asked for",
        byStatus: {
            409: "The deletion was not asked for, because something stands in the way, or one waits already. The page shows what it knows.",
            429: "The deletion was not asked for, because you asked five times in the last day. Try again tomorrow.",
        },
    },
    cancel_deletion: {
        failed: "The deletion was not cancelled.",
        view: "user",
        unsure: "the deletion was cancelled",
        byStatus: { 404: "No deletion waits any more. The page shows how it stands." },
    },
    mod_deletion: {
        failed: "Whether a deletion of this record waits is unknown, because it could not be loaded.",
        view: "mod",
    },
    mod_deleted_records: {
        failed: "Whether records that you had access to were deleted is unknown, because it could not be loaded.",
        view: "mod",
    },
    account_deletion: {
        failed: "Whether a deletion of your account waits is unknown, because it could not be loaded.",
        view: "mod",
    },
    ask_account_deletion: {
        failed: "The deletion was not asked for.",
        view: "mod",
        unsure: "the deletion was asked for",
        secret: true,
        byStatus: {
            403: "The deletion was not asked for, because the password is not right.",
            409: "The deletion was not asked for, because others need your account, or one waits already. The page shows what it knows.",
            429: "The deletion was not asked for, because there were too many wrong passwords or requests. Try again later.",
        },
    },
    cancel_account_deletion: {
        failed: "The deletion was not cancelled.",
        view: "mod",
        unsure: "the deletion was cancelled",
        byStatus: { 404: "No deletion waits any more. The page shows how it stands." },
    },
    mod_leaving_allies: {
        failed: "Whether an ally leaves is unknown, because it could not be loaded.",
        view: "mod",
    },
    user_leaving_allies: {
        failed: "Whether an ally leaves is unknown, because it could not be loaded.",
        view: "user",
    },
    user_trends: {
        failed: "Your time by week and your goals are unknown, because they could not be loaded.",
        view: "user",
    },
    user_set_goal: { failed: "The goal was not saved.", view: "user", unsure: "the goal was saved" },
    user_remove_goal: {
        failed: "The goal was not removed.",
        view: "user",
        unsure: "the goal was removed",
        byStatus: { 404: "This goal was removed already. Press Refresh to see." },
    },
    user_weekly_reviews: {
        failed: "Who reviewed your week is unknown, because it could not be loaded.",
        view: "user",
    },
    start_record_copy: {
        failed: "The copy was not made.",
        view: "user",
        noAnswer: "The copy was not made, because the Vigil server did not answer. Check your internet connection, then try again.",
        byStatus: { 429: "The copy was not made, because you started ten in the last hour. Wait an hour, then try again." },
    },
    record_copy_part: { failed: "A part of the copy could not be loaded.", view: "user" },
    mod_excluded_sites: {
        failed: "What the rules say about reports and left-out sites could not be loaded, so it is unknown.",
        view: "mod",
    },
    user_excluded_sites: {
        failed: "What your rules say about reports and left-out sites could not be loaded, so it is unknown.",
        view: "user",
    },
    check_sites: { failed: "The sites could not be checked.", view: "mod" },
    load_own_suggestions: {
        failed: "The state of your suggestions is unknown, because they could not be loaded.",
        view: "user",
    },
    suggest_block: {
        failed: "Your suggestion was not sent.",
        view: "user",
        unsure: "your suggestion was sent",
        byStatus: {
            400: "Your suggestion was not sent. Choose something from the list, and keep the note to a few sentences without a picture or a file.",
            409: "Your suggestion was not sent. You already suggested this and it waits for an answer, or five others do. Your ally has to answer first.",
            429: "Your suggestion was not sent, because there were too many in the last hour. Try again later.",
        },
    },
    load_suggestions: {
        failed: "It is unknown whether this person suggested something, because it could not be loaded.",
        view: "mod",
    },
    answer_suggestion: {
        failed: "Your answer was not saved.",
        view: "mod",
        unsure: "your answer was saved",
        byStatus: {
            400: "Your answer was not saved. Keep the reason to a few sentences, and do not paste a picture or a file.",
            404: "This suggestion no longer exists. Press Refresh Dashboard to see the current list.",
            409: "This suggestion was already answered. Press Refresh Dashboard to see the current list.",
        },
    },
    close_setup: {
        failed: "The entry was not closed.",
        view: "mod",
        unsure: "the entry was closed",
        byStatus: {
            403: "The entry was not closed. Your role for this person can only read.",
            409: "The entry was not closed. Something arrived from this device, or somebody closed the entry already. Press Refresh Dashboard to see how it stands. A device that reported ends with a signed release.",
        },
    },
    set_up_again: {
        failed: "The device was not marked.",
        view: "mod",
        unsure: "the device was marked",
        byStatus: {
            403: "The device was not marked. Your role for this person can only read.",
            409: "The device was not marked. It is not missing, it was heard from after the new one was set up, one of them was released or closed, or it is marked already. Press Refresh Dashboard to see how it stands.",
        },
    },
    rename_device: {
        failed: "The device was not renamed.",
        view: "mod",
        unsure: "the device was renamed",
        byStatus: {
            400: "The device was not renamed. Enter a name of at most 100 characters.",
            403: "The device was not renamed. Your role for this person can only read.",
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
    load_request: {
        failed: "Could not load this request.",
        view: "mod",
        byStatus: {
            401: "Sign in to see this request.",
            404: "There is no request here that you can open. Check that the link is complete, and that you signed in with the right account.",
        },
    },
    deny_opened_request: {
        failed: "The request was not denied.",
        view: "mod",
        unsure: "the request was denied",
        byStatus: {
            401: "The request was not denied, because your session has ended. Sign in, then answer again.",
            404: "The request was not denied, because it no longer exists.",
            409: "Your answer was not saved, because this request was already answered.",
        },
    },
    approve_opened_request: {
        failed: "The request was not approved.",
        view: "mod",
        unsure: "the request was approved",
        byStatus: {
            400: "The request was not approved. The grant has to be signed with your own key, still be valid, and not last longer than Vigil allows. Sign a new one.",
            401: "The request was not approved, because your session has ended. Sign in, then paste the grant again.",
            404: "The request was not approved, because it no longer exists.",
            409: "The request was not approved. It was already answered, this grant was used before, or the device only takes grants from another moderator.",
        },
    },
    upload_list: {
        failed: "The list of sites was not uploaded, and the rules were not published.",
        view: "mod",
        unsure: "the list was uploaded. The rules were not published",
        byStatus: {
            400: "The list of sites was refused, and the rules were not published. The file may be damaged. Make it again with vigilctl.",
            413: "The list of sites is larger than this server takes, and the rules were not published. Tell the person who runs the server. The self-hosting guide says which nginx setting to raise.",
        },
    },
    compare_rules: { failed: "It is not known what these rules change.", view: "mod" },
    publish_rules: {
        failed: "The rules were not published.",
        view: "mod",
        unsure: "the rules were published",
        byStatus: {
            400: "The rules were not published. They have to be signed with your own key, and keep to what Vigil allows. Check them with vigilctl, then sign them again.",
            409: "The rules were not published. They need a higher version and a new ID, and devices that take rules from your key. To block unlisted sites, each device has to be able to. Change them and sign them again.",
        },
    },
    add_person: {
        failed: "This person was not added.",
        view: "mod",
        unsure: "this person was added",
        byStatus: {
            400: "This person was not added. Enter a name of at most 100 characters.",
            403: "This person was not added. A primary ally has to approve you first.",
        },
    },
    add_device: {
        failed: "No settings for a device were made.",
        view: "mod",
        unsure: "settings were made. They cannot be shown again, but you can make new ones",
        secret: true,
        byStatus: { 404: "No settings were made. Vigil does not know this person." },
    },
    load_moderators: {
        failed: "It is not known who is there for this person, because it could not be loaded.",
        view: "mod",
    },
    create_operator: {
        failed: "Your account was not created.",
        noAnswer: "The Vigil server did not answer, so your account may exist already. Check your internet connection, then try to sign in with the new password. If that does not work, create the account again.",
        secret: true,
        byStatus: {
            400: "Your account was not created. Check the name, and use a password of at least 15 characters.",
            401: "Your account was not created. The setup token is wrong, or was used already, or this server has an account. In that case, run vigil-server create-operator on the server.",
        },
    },
    accept_invitation: {
        failed: "Your account was not created.",
        noAnswer: "The Vigil server did not answer, so your account may exist already. Check your internet connection, then try to sign in to the console with the new password. If that does not work, open the link again.",
        secret: true,
        byStatus: {
            400: "Your account was not created. Check your name, the public key and the email address, and use a password of at least 15 characters.",
            401: "This invitation does not work. A link works once and for 7 days, and it can be taken back. If you have created your account already, sign in to the console. Otherwise ask whoever sent it to you for a new one.",
            409: "Your account was not created, because this email address or this public key cannot be used. If you have an account here, sign in with it. Otherwise use another address, or create a new key.",
            429: "Your account was not created. There were too many attempts with this link, or with others from the same person. Try again in a few minutes. If that does not help, try again tomorrow.",
        },
    },
    invite_ally: {
        failed: "No invitation was made.",
        view: "mod",
        secret: true,
        noAnswer: "The Vigil server did not answer, so there may be an invitation whose link nobody has. Nobody can use that one. Check your internet connection, load this page again to take it back, then make another.",
        byStatus: {
            400: "No invitation was made. Enter a name with at most 100 characters.",
            403: "No invitation was made. Only a primary ally can invite somebody to help this person.",
            409: "No invitation was made, because somebody asked to delete the record of this person.",
        },
    },
    invite_own_ally: {
        failed: "No invitation was made.",
        view: "user",
        secret: true,
        noAnswer: "The Vigil server did not answer, so there may be an invitation whose link nobody has. Nobody can use that one. Check your internet connection, load this page again to take it back, then make another.",
        byStatus: {
            400: "No invitation was made. Enter a name with at most 100 characters.",
            409: "No invitation was made. Three are open or wait for approval already, or your record is about to be deleted, or no primary ally of yours can sign in. Talk to your ally.",
            429: "No invitation was made, because you made too many. Try again tomorrow.",
        },
    },
    take_back_own_invitation: {
        failed: "The invitation was not taken back.",
        view: "user",
        noAnswer: "The Vigil server did not answer, so it is not known whether the invitation was taken back. Check your internet connection, then load this page again.",
        byStatus: {
            404: "The invitation was not taken back, because it is not open any more. If you did not expect that, load this page again and see who helps you.",
        },
    },
    load_ally_invitations: {
        failed: "It is not known which invitations are open, because they could not be loaded.",
        view: "mod",
    },
    take_back_ally_invitation: {
        failed: "The invitation was not taken back.",
        view: "mod",
        noAnswer: "The Vigil server did not answer, so it is not known whether the invitation was taken back. Check your internet connection, then load this page again.",
        byStatus: {
            403: "The invitation was not taken back. Only a primary ally of this person can do that.",
            404: "The invitation was not taken back, because it is not open any more. If you did not expect that, load this page again and see who has a role.",
        },
    },
    give_role: {
        failed: "The role was not changed.",
        view: "mod",
        unsure: "the role was changed",
        byStatus: {
            403: "The role was not changed. Only a primary ally can add or change a primary ally, or approve somebody whom the person invited. A read-only viewer cannot change roles.",
            404: "The role was not changed. There is no moderator with that ID. They see it when they sign in.",
            409: "The role was not changed, because nobody would be left who can act for this person.",
        },
    },
    load_readiness: {
        failed: "It is not known whether protection works, because it could not be loaded.",
        view: "mod",
    },
    load_alerts: {
        failed: "Could not load where your alerts go, so it is not known whether they reach you.",
        view: "mod",
    },
    add_alerts: {
        failed: "The alerts were not set up.",
        view: "mod",
        noAnswer: "The Vigil server did not answer, so the alerts may not be set up. Press Refresh Dashboard, but do not reload the page. If they are in the list, subscribe with the topic below. If not, set them up again.",
        secret: true,
        byStatus: {
            400: "The alerts were not set up. The server cannot send to that address. Check it, or ask the person who runs the server to allow it.",
        },
    },
    load_email_alerts: {
        failed: "It is not known whether this server can send email.",
        view: "mod",
    },
    send_email_code: {
        failed: "No code was sent.",
        view: "mod",
        unsure: "a code was sent",
        secret: true,
        byStatus: {
            400: "No code was sent. That is not an email address.",
            409: "No code was sent, because this server is not set up to send email.",
            429: "No code was sent, because there were too many to you or to this address. Try again later.",
        },
    },
    confirm_email: {
        failed: "The alerts were not set up.",
        view: "mod",
        unsure: "the alerts were set up",
        secret: true,
        byStatus: {
            400: "That code is not right, or it no longer works. Check it, or ask for a new one.",
        },
    },
    test_alerts: {
        failed: "No test was sent.",
        view: "mod",
        unsure: "a test was sent",
        byStatus: {
            404: "This way to alert you no longer exists. Press Refresh Dashboard to see the current list.",
            409: "No test was sent, because this was turned off. Press Refresh Dashboard to see the current list.",
            429: "No test was sent, because there were too many in the last hour. Try again later.",
        },
    },
    switch_alerts: {
        failed: "Nothing was changed.",
        view: "mod",
        unsure: "this was turned on or off",
        byStatus: {
            404: "This way to alert you no longer exists. Press Refresh Dashboard to see the current list.",
        },
    },
    load_key_check: {
        failed: "Could not load when you last proved your key.",
        view: "mod",
    },
    load_key_holders: {
        failed: "Could not load who still has their key.",
        view: "mod",
    },
    start_key_check: {
        failed: "The check-up was not started.",
        view: "mod",
        unsure: "a check-up was started",
        byStatus: {
            429: "The check-up was not started, because there were too many in the last hour. Try again later.",
        },
    },
    answer_key_check: {
        failed: "Your key was not proven.",
        view: "mod",
        unsure: "your key was proven",
        byStatus: {
            400: "Your key was not proven. The signature does not fit this check-up, or it was made with another key than the one of your account. Start a new check-up, and run the new command.",
            409: "Your key was not proven. This check-up has expired, was already answered, or was replaced by a newer one. Start a new one.",
        },
    },
    load_last_backup: {
        failed: "It is not known when the last backup was made, because it could not be loaded.",
        view: "mod",
    },
    load_releases: {
        failed: "It is not known whether a release waits for signatures, because it could not be loaded.",
        view: "mod",
    },
    give_pause: {
        failed: "The pause was not given.",
        view: "mod",
        unsure: "the pause was given",
        byStatus: {
            400: "The pause was not given. It has to be signed with your own key, still be valid, and last no longer than a day. Sign a new one.",
            403: "The pause was not given. Your role for this person can only read.",
            404: "The pause was not given, because Vigil does not know this device any more. Press Refresh Dashboard.",
            409: "The pause was not given. This one was sent already, or the device only takes grants from another moderator.",
        },
    },
    ask_release: {
        failed: "The release was not asked for.",
        view: "mod",
        unsure: "the release was asked for",
        byStatus: {
            400: "The release was not asked for. It has to be signed with your own key, for this device, and still be valid. Sign a new one.",
            404: "The release was not asked for, because Vigil does not know this device any more. Press Refresh Dashboard.",
            409: "The release was not asked for. The device was released already, or the people who can release it changed. Press Refresh Dashboard to see how it stands, then sign a new one if you still need it.",
        },
    },
    sign_release: {
        failed: "Your signature was not added.",
        view: "mod",
        unsure: "your signature was added",
        byStatus: {
            400: "Your signature was not added. It has to be made with your own key, over exactly this release, while it is valid. Save the message again and sign that one.",
            404: "Your signature was not added, because this release no longer exists. Press Refresh Dashboard.",
            409: "Your signature was not added. The release has expired, was already completed or signed by you, or the people who can release the device changed. Press Refresh Dashboard to see how it stands.",
        },
    },
    ask_holders: {
        failed: "The change was not asked for.",
        view: "mod",
        unsure: "the change was asked for",
        byStatus: {
            400: "The change was not asked for. It has to be signed with your own key, for this device, and still be valid. Sign a new one.",
            403: "The change was not asked for. Your role for this person can only read.",
            404: "The change was not asked for, because Vigil does not know this device any more. Press Refresh Dashboard.",
            409: "The change was not asked for. The device was released already, or the people who can release it changed. Press Refresh Dashboard to see how it stands, then sign a new one if you still need it.",
        },
    },
    sign_holders: {
        failed: "Your signature was not added.",
        view: "mod",
        unsure: "your signature was added",
        byStatus: {
            400: "Your signature was not added. It has to be made with your own key, over exactly this change, while it is valid. Save the message again and sign that one.",
            403: "Your signature was not added. Your role for this person can only read.",
            404: "Your signature was not added, because this change no longer exists. Press Refresh Dashboard.",
            409: "Your signature was not added. The change has expired, was already completed or signed by you, or the people who can release the device changed. Press Refresh Dashboard to see how it stands.",
        },
    },
    load_solo_exits: {
        failed: "It is not known whether somebody is leaving Vigil alone, because it could not be loaded.",
        view: "mod",
    },
    see_solo_exit: {
        failed: "It was not recorded that you have seen this.",
        view: "mod",
        unsure: "it was recorded",
        byStatus: { 404: "It was not recorded that you have seen this. Press Refresh Dashboard to see how it stands." },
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
    load_dns_profiles: {
        failed: "The DNS addresses of this device could not be loaded, so it is not known whether one is in use.",
        view: "mod",
    },
    create_dns_profile: {
        failed: "No DNS address was made.",
        view: "mod",
        unsure: "an address was made",
        byStatus: {
            403: "No DNS address was made. Your role for this person can only read.",
            404: "No DNS address was made, because Vigil does not know this device any more. Press Refresh Dashboard.",
            409: "No DNS address was made. The device has one in use already, or it was released. Choose the device again to see how it stands.",
        },
    },
    rotate_dns_profile: {
        failed: "The DNS address was not replaced.",
        view: "mod",
        unsure: "the address was replaced",
        byStatus: {
            403: "The DNS address was not replaced. Your role for this person can only read.",
            404: "The DNS address was not replaced, because Vigil does not know this device any more. Press Refresh Dashboard.",
            409: "The DNS address was not replaced. The device has none in use, or it was released. Choose the device again to see how it stands.",
        },
    },
    revoke_dns_profile: {
        failed: "The DNS address was not revoked.",
        view: "mod",
        unsure: "the address was revoked",
        byStatus: {
            403: "The DNS address was not revoked. Your role for this person can only read.",
            404: "The device has no DNS address in use, so there was nothing to revoke. Choose the device again to see how it stands.",
        },
    },
};
export const ACTIONS = Object.keys(WORDINGS);
const SESSION_ENDED = {
    mod: "Your session has ended. Sign in again.",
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
    if (err instanceof LateAnswerError) {
        const ended = SESSION_ENDED[wording.view ?? "mod"];
        return wording.unsure ? `${ended} It is not known whether ${wording.unsure}.` : `${wording.failed} ${ended}`;
    }
    if (err instanceof NoAnswerError) {
        if (wording.noAnswer)
            return wording.noAnswer;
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
