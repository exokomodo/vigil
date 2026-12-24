//! Checks that password managers can tell the console's inputs apart and that no form puts them in a URL.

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
    assert_eq!(forms.len(), 6);
    for form in forms {
        assert_eq!(attribute(form, "method"), "post", "<form {form}>");
    }
}
