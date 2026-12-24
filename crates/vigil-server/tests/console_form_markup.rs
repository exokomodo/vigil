//! Checks that password managers and screen readers can tell the console's controls apart, and that no form puts
//! its values in a URL.

const CONSOLE_PAGE: &str = include_str!("../../../web/dist/index.html");

fn opening_tags(element: &str) -> Vec<&'static str> {
    CONSOLE_PAGE
        .split(&format!("<{element} "))
        .skip(1)
        .map(|rest| rest.split_once('>').expect("end of the tag").0)
        .collect()
}

fn attribute<'a>(tag: &'a str, name: &str) -> &'a str {
    format!(" {tag}")
        .find(&format!(" {name}=\""))
        .and_then(|start| tag[start..].split('"').nth(1))
        .unwrap_or_default()
}

#[test]
fn every_input_says_what_it_holds() {
    let inputs: Vec<[&str; 4]> = opening_tags("input")
        .into_iter()
        .map(|tag| ["id", "name", "type", "autocomplete"].map(|name| attribute(tag, name)))
        .collect();
    assert_eq!(
        inputs,
        [
            ["login-email", "username", "email", "username"],
            ["login-password", "password", "password", "current-password"],
            ["offline-device-id", "device_id", "text", "off"],
            ["offline-challenge", "challenge", "text", "off"],
            ["user-login-code", "login_code", "text", "one-time-code"],
            ["user-portal-id", "user_id", "text", "off"],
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
    assert_eq!(forms.len(), 7);
    for form in forms {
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
