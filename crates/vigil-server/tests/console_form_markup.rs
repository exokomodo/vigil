//! Checks that password managers and screen readers can tell the console's controls apart, and that no form puts
//! its values in a URL.

const CONSOLE_PAGE: &str = include_str!("../../../web/dist/index.html");
const KEY_SETUP_PAGE: &str = include_str!("../../../web/dist/key-setup.html");
const REQUEST_PAGE: &str = include_str!("../../../web/dist/request.html");
const OPERATOR_PAGE: &str = include_str!("../../../web/dist/operator.html");
const INVITATION_PAGE: &str = include_str!("../../../web/dist/invitation.html");

fn opening_tags_in<'a>(page: &'a str, element: &str) -> Vec<&'a str> {
    page.split(&format!("<{element} "))
        .skip(1)
        .map(|rest| rest.split_once('>').expect("end of the tag").0)
        .collect()
}

fn opening_tags(element: &str) -> Vec<&'static str> {
    opening_tags_in(CONSOLE_PAGE, element)
}

fn attribute<'a>(tag: &'a str, name: &str) -> &'a str {
    format!(" {tag}")
        .find(&format!(" {name}=\""))
        .and_then(|start| tag[start..].split('"').nth(1))
        .unwrap_or_default()
}

/// The ID, name, type and `autocomplete` of every input of the console, in order.
const INPUTS: &[[&str; 4]] = &[
    ["login-email", "username", "email", "username"],
    ["login-password", "password", "password", "current-password"],
    ["recover-email", "username", "email", "username"],
    ["recover-account", "username", "email", "username"],
    ["recover-proof", "recovery_proof", "text", "off"],
    ["recover-new", "new_password", "password", "new-password"],
    [
        "recover-repeat",
        "new_password_again",
        "password",
        "new-password",
    ],
    ["person-name", "person_name", "text", "off"],
    ["device-name", "device_name", "text", "off"],
    ["device-own-key", "public_key", "text", "off"],
    ["pause-reason", "pause_reason", "text", "off"],
    ["pause-file", "signed_pause_file", "file", "off"],
    ["offline-device-id", "device_id", "text", "off"],
    ["offline-challenge", "challenge", "text", "off"],
    ["rules-file", "rules", "file", "off"],
    ["rules-list-file", "list", "file", "off"],
    ["rules-known-sites-file", "known-sites", "file", "off"],
    ["limits-file", "limits_rules", "file", "off"],
    ["limit-id", "limit_id", "text", "off"],
    ["limit-minutes", "limit_minutes", "text", "off"],
    ["limit-opens", "limit_opens", "text", "off"],
    ["limit-break", "limit_break", "text", "off"],
    ["prompts-file", "prompts_rules", "file", "off"],
    ["prompts-window", "prompts_window", "text", "off"],
    ["prompts-delay", "prompts_delay", "text", "off"],
    ["prompts-adult", "prompts_adult", "checkbox", ""],
    ["exit-wait-file", "exit_wait_rules", "file", "off"],
    ["exit-wait-enabled", "solo_exit_enabled", "checkbox", ""],
    ["exit-wait-days", "exit_wait_days", "text", "off"],
    [
        "exit-wait-without-server",
        "solo_exit_without_server",
        "checkbox",
        "",
    ],
    ["key-check-signature", "key_signature", "text", "off"],
    ["release-reason", "release_reason", "text", "off"],
    ["release-file", "signed_release_file", "file", "off"],
    ["holders-threshold", "release_threshold", "number", "off"],
    ["holders-reason", "change_reason", "text", "off"],
    ["holders-file", "signed_change_file", "file", "off"],
    ["invite-ally-name", "invited_name", "text", "off"],
    ["role-moderator", "role_moderator", "text", "off"],
    ["organization-name", "organization_name", "text", "off"],
    ["password-account", "username", "email", "username"],
    [
        "password-current",
        "password",
        "password",
        "current-password",
    ],
    ["password-new", "new_password", "password", "new-password"],
    [
        "password-repeat",
        "new_password_again",
        "password",
        "new-password",
    ],
    ["account-delete-account", "username", "email", "username"],
    ["account-delete-no-case", "no_court_case", "checkbox", ""],
    [
        "account-delete-password",
        "password",
        "password",
        "current-password",
    ],
    ["alerts-server", "ntfy_server", "url", "off"],
    ["alerts-email", "alert_email", "email", "email"],
    ["alerts-code", "email_code", "text", "one-time-code"],
    ["user-login-code", "login_code", "text", "one-time-code"],
    ["user-portal-id", "user_id", "text", "off"],
    ["user-ask-site", "site", "text", "off"],
    ["user-goal-minutes", "goal_minutes", "number", "off"],
    ["user-invite-name", "own_invited_name", "text", "off"],
    ["user-hold-code", "hold_code", "text", "off"],
    ["user-delete-word", "confirm_word", "text", "off"],
];

#[test]
fn every_input_says_what_it_holds() {
    let inputs: Vec<[&str; 4]> = opening_tags("input")
        .into_iter()
        .map(|tag| ["id", "name", "type", "autocomplete"].map(|name| attribute(tag, name)))
        .collect();
    assert_eq!(inputs, INPUTS);
}

#[test]
fn every_control_has_an_id_and_a_name() {
    for page in [CONSOLE_PAGE, REQUEST_PAGE, OPERATOR_PAGE, INVITATION_PAGE] {
        for element in ["input", "select", "textarea"] {
            for tag in opening_tags_in(page, element) {
                assert_ne!(attribute(tag, "id"), "", "<{element} {tag}>");
                assert_ne!(attribute(tag, "name"), "", "<{element} {tag}>");
            }
        }
    }
}

#[test]
fn only_a_password_or_a_key_is_marked_as_one() {
    let passwords = |page| -> Vec<[&str; 2]> {
        opening_tags_in(page, "input")
            .into_iter()
            .filter(|tag| attribute(tag, "type") == "password")
            .map(|tag| ["id", "autocomplete"].map(|name| attribute(tag, name)))
            .collect()
    };
    assert_eq!(
        passwords(KEY_SETUP_PAGE),
        [
            ["save-password", "new-password"],
            ["confirm-password", "current-password"],
        ]
    );
    assert_eq!(
        passwords(OPERATOR_PAGE),
        [
            ["operator-password", "current-password"],
            ["setup-password", "new-password"],
            ["setup-repeated", "new-password"]
        ]
    );
    assert_eq!(
        passwords(INVITATION_PAGE),
        [
            ["invitation-password", "new-password"],
            ["invitation-repeated", "new-password"],
        ]
    );
    for tag in opening_tags("input") {
        if attribute(tag, "autocomplete") == "one-time-code" {
            assert_eq!(attribute(tag, "type"), "text", "<input {tag}>");
        }
    }
}

/// Without it, a password manager can change the entry of the signing key, which is saved for the same site.
#[test]
fn every_form_with_a_password_of_an_account_names_that_account() {
    let mut read_only = Vec::new();
    let mut accounts = 0;
    for form in CONSOLE_PAGE.split("<form ").skip(1) {
        let form = form.split_once("</form>").expect("end of the form").0;
        let inputs = opening_tags_in(form, "input");
        let with = |value: &str| {
            let found = inputs
                .iter()
                .find(|tag| attribute(tag, "autocomplete") == value);
            found.copied()
        };
        if with("current-password").is_none() && with("new-password").is_none() {
            continue;
        }
        accounts += 1;
        let username = with("username").expect("a username field");
        if username.contains(" readonly") {
            read_only.push(attribute(username, "id"));
        }
    }
    assert_eq!(accounts, 4);
    assert_eq!(
        read_only,
        [
            "recover-account",
            "password-account",
            "account-delete-account"
        ]
    );
}

#[test]
fn sign_in_accepts_passwords_from_before_the_length_rule() {
    let password = opening_tags("input")
        .into_iter()
        .find(|tag| attribute(tag, "id") == "login-password")
        .expect("password input");
    assert_eq!(attribute(password, "minlength"), "");
    assert_eq!(attribute(password, "pattern"), "");
}

#[test]
fn no_form_can_put_its_values_in_the_url() {
    let forms = opening_tags("form");
    assert_eq!(forms.len(), 37);
    let operator_forms = opening_tags_in(OPERATOR_PAGE, "form");
    assert_eq!(operator_forms.len(), 4);
    let invitation_forms = opening_tags_in(INVITATION_PAGE, "form");
    assert_eq!(invitation_forms.len(), 1);
    for form in forms
        .into_iter()
        .chain(operator_forms)
        .chain(invitation_forms)
    {
        assert_eq!(attribute(form, "method"), "post", "<form {form}>");
    }
}

#[test]
fn every_control_has_a_visible_label() {
    let mut controls = 0;
    for element in ["input", "select", "textarea"] {
        for (at, _) in CONSOLE_PAGE.match_indices(&format!("<{element} ")) {
            controls += 1;
            let (before, control) = CONSOLE_PAGE.split_at(at);
            let label = before
                .rsplit_once("<label>")
                .map(|(_, label)| label)
                .filter(|label| !label.contains("</label>"))
                .unwrap_or_default();
            let tag = control.lines().next().unwrap_or_default();
            assert_ne!(label.trim(), "", "{tag}");
        }
    }
    assert!(controls > 0);
}

#[test]
fn tabs_and_panels_name_each_other_and_one_is_selected() {
    let lists: Vec<&str> = opening_tags("div")
        .into_iter()
        .filter(|tag| attribute(tag, "role") == "tablist")
        .collect();
    assert_eq!(lists.len(), 1);
    assert_ne!(attribute(lists[0], "aria-label"), "");

    let tabs: Vec<[&str; 5]> = opening_tags("button")
        .into_iter()
        .filter(|tag| attribute(tag, "role") == "tab")
        .map(|tag| {
            ["id", "aria-controls", "aria-selected", "tabindex", "type"]
                .map(|name| attribute(tag, name))
        })
        .collect();
    assert_eq!(
        tabs,
        [
            ["tab-mod", "panel-mod", "true", "", "button"],
            ["tab-user", "panel-user", "false", "-1", "button"],
        ]
    );

    let panels: Vec<([&str; 4], bool)> = opening_tags("section")
        .into_iter()
        .map(|tag| {
            let names = ["id", "aria-labelledby", "role", "tabindex"];
            (
                names.map(|name| attribute(tag, name)),
                tag.ends_with(" hidden"),
            )
        })
        .collect();
    assert_eq!(
        panels,
        [
            (["panel-mod", "tab-mod", "tabpanel", "0"], false),
            (["panel-user", "tab-user", "tabpanel", "0"], true),
        ]
    );
}

#[test]
fn each_view_has_its_own_status_with_a_region_for_news_and_one_for_errors() {
    let (outside, panels) = CONSOLE_PAGE.split_once("<section ").expect("panels");
    let (moderator, user) = panels.split_once("<section ").expect("two panels");
    for role in ["status", "alert"] {
        let region = format!("<div role=\"{role}\">");
        let counts = [outside, moderator, user].map(|part| part.matches(&region).count());
        assert_eq!(counts, [0, 1, 1], "{role}");
    }
    assert!(moderator.contains("id=\"mod-status\""));
    assert!(user.contains("id=\"user-status\""));
}

#[test]
fn both_views_pair_their_sign_in_controls_with_hidden_session_controls() {
    let (_, panels) = CONSOLE_PAGE.split_once("<section ").expect("panels");
    let (moderator, user) = panels.split_once("<section ").expect("two panels");

    assert!(moderator.contains("id=\"login-form\""));
    assert!(moderator.contains("<div id=\"mod-session\" hidden>"));
    assert!(moderator.contains("id=\"refresh-btn\""));

    assert!(user.contains("id=\"user-login-form\""));
    assert!(user.contains("<div id=\"user-session\" hidden>"));
    assert!(user.contains("id=\"user-refresh-btn\""));
    assert!(user.contains("id=\"user-id-box\""));
}

#[test]
fn kpi_groups_and_table_headers_expose_accessible_roles_and_scopes() {
    let groups: Vec<[&str; 2]> = opening_tags("div")
        .into_iter()
        .filter(|tag| attribute(tag, "role") == "group")
        .map(|tag| ["id", "aria-label"].map(|name| attribute(tag, name)))
        .collect();
    assert_eq!(
        groups,
        [
            ["mod-kpi-strip", "Moderator accountability overview"],
            ["user-kpi-strip", "Your accountability overview"],
        ]
    );

    let headers = opening_tags("th");
    assert_eq!(headers.len(), 12);
    for header in headers {
        assert_eq!(attribute(header, "scope"), "col", "<th {header}>");
    }
}

#[test]
fn key_setup_page_labels_controls_code_blocks_and_live_regions() {
    for form in opening_tags_in(KEY_SETUP_PAGE, "form") {
        assert_eq!(attribute(form, "method"), "post", "<form {form}>");
    }
    for (at, _) in KEY_SETUP_PAGE.match_indices("<input ") {
        let (before, control) = KEY_SETUP_PAGE.split_at(at);
        let label = before
            .rsplit_once("<label")
            .map(|(_, rest)| rest.split_once('>').map_or("", |(_, text)| text))
            .filter(|label| !label.contains("</label>"))
            .unwrap_or_default();
        let tag = control.lines().next().unwrap_or_default();
        if !tag.contains("type=\"checkbox\"") {
            assert_ne!(label.trim(), "", "{tag}");
        }
    }
    for code in opening_tags_in(KEY_SETUP_PAGE, "code") {
        if attribute(code, "class") == "key-text" {
            let label_id = attribute(code, "aria-labelledby");
            assert_ne!(label_id, "", "<code {code}>");
            assert!(
                KEY_SETUP_PAGE.contains(&format!("id=\"{label_id}\"")),
                "missing #{label_id}"
            );
        }
    }
    assert!(KEY_SETUP_PAGE.contains("<div role=\"status\">"));
    assert!(KEY_SETUP_PAGE.contains("<div role=\"alert\">"));
}

#[test]
fn the_page_for_one_request_has_the_sign_in_form_of_the_console() {
    let sign_in = |page| -> Vec<[&str; 4]> {
        opening_tags_in(page, "input")
            .into_iter()
            .map(|tag| ["id", "name", "type", "autocomplete"].map(|name| attribute(tag, name)))
            .collect()
    };
    let inputs = sign_in(REQUEST_PAGE);
    assert_eq!(inputs, sign_in(CONSOLE_PAGE)[..2]);
    assert_eq!(REQUEST_PAGE.matches("<label>").count(), inputs.len());
    for form in opening_tags_in(REQUEST_PAGE, "form") {
        assert_eq!(attribute(form, "method"), "post", "<form {form}>");
    }
    assert!(REQUEST_PAGE.contains("<div role=\"status\">"));
    assert!(REQUEST_PAGE.contains("<div role=\"alert\">"));
}
