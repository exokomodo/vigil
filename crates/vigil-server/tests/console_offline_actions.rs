//! Checks the offline-code form in the console against the actions that Vigil defines.

use vigil_core::OfflineAction;

const CONSOLE_PAGE: &str = include_str!("../../../web/dist/index.html");

fn offered_actions() -> Vec<&'static str> {
    let (_, form) = CONSOLE_PAGE
        .split_once(r#"<select id="offline-action" name="action">"#)
        .expect("offline action list");
    let (options, _) = form.split_once("</select>").expect("end of the list");
    options
        .split("<option")
        .skip(1)
        .map(|option| {
            let (value, _) = option
                .strip_prefix(r#" value=""#)
                .and_then(|rest| rest.split_once('"'))
                .expect("option value");
            value
        })
        .collect()
}

#[test]
fn every_offline_action_in_the_console_is_accepted() {
    let refused: Vec<&str> = offered_actions()
        .into_iter()
        .filter(|value| value.parse::<OfflineAction>().is_err())
        .collect();
    assert_eq!(refused, Vec::<&str>::new());
}

#[test]
fn the_console_offers_every_offline_action_once() {
    let defined: Vec<&str> = (0..=u8::MAX)
        .filter_map(|code| OfflineAction::from_code(code).ok())
        .map(OfflineAction::name)
        .collect();
    assert_eq!(offered_actions(), defined);
}
