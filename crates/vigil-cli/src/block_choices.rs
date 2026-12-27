//! `vigilctl block-choices`, `vigilctl block`, and `--block` and `--block-app` of `vigilctl init-policy`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use vigil_core::{
    BlockChoices, ListSources, PolicyBundle, block_app, block_app_category, check_close_denied,
    check_policy_limits, closed_with_contents, closes_any_denied_app,
};

use crate::fetch_lists::{describe_end, next_policy, read, to_json, write};
use crate::{parse_policy_file, policy_changes};

#[derive(Debug, clap::Args)]
pub struct Block {
    /// What to block, such as `gambling-apps`. `vigilctl block-choices` lists what there is.
    #[arg(value_name = "CHOICE", required_unless_present = "apps")]
    choices: Vec<String>,

    /// Block the app with this name as well, such as `com.example.bets`. For an Android app it is the part after
    /// `id=` in the address of its page in Google Play. The new rules also close denied apps on computers, so far only
    /// on Linux; `close_denied = false` under `[apps]` turns that off. May be repeated.
    #[arg(long = "app", value_name = "NAME")]
    apps: Vec<String>,

    /// The latest rules, from before they were signed (`.toml` or `.json`). They are not changed themselves.
    #[arg(long)]
    policy: PathBuf,

    /// Where to write the next version of the rules, as TOML if the name ends in `.toml` and otherwise as JSON.
    #[arg(long)]
    out: PathBuf,

    /// Let the new version end this many days from now (minimum `1`). Without this it ends when the old one does.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    ttl_days: Option<u32>,
}

/// Write the next version of a policy, which blocks more.
pub fn run(args: &Block, now: u64) -> Result<(), String> {
    let text = read(&args.policy)?;
    let old: PolicyBundle = parse_policy_file(&args.policy, &text)
        .map_err(|e| format!("{e}. Use the file from before you signed it, not the signed one"))?;
    if let Some(names) = policy_changes::parse(&args.policy, &text)?.unknown_names() {
        eprintln!(
            "warning: this vigilctl does not know these settings, and the new file will not have them: {names}"
        );
    }
    let mut policy = next_policy(old.clone(), args.ttl_days, now)?;
    add(&mut policy, &args.choices)?;
    add_apps(&mut policy, &args.apps)?;
    let blocks_same = policy.categories == old.categories
        && policy.apps == old.apps
        && policy.safesearch == old.safesearch;
    if blocks_same {
        return Err("the policy blocks all of this already. Nothing was written".to_owned());
    }
    check_policy_limits(&policy)
        .map_err(|e| format!("the server will not accept this policy: {e}"))?;
    ask_first(&policy)?;

    let is_toml = args
        .out
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
    let rendered = if is_toml {
        toml::to_string_pretty(&policy).map_err(|e| format!("failed to serialize: {e}"))?
    } else {
        to_json(&policy)?
    };
    write(&args.out, rendered.as_bytes())?;
    let out = args.out.display();
    eprintln!(
        "wrote version {} of the policy to {out}, with the new policy_id {}. {}",
        policy.policy_version,
        policy.policy_id,
        if policy.categories.deny == old.categories.deny {
            format!("Read it, then sign it with: vigilctl sign-policy --policy {out}")
        } else {
            format!(
                "It denies more kinds of websites, so get the list for them with: vigilctl fetch-lists --policy {out}"
            )
        }
    );
    eprintln!(
        "{}",
        describe_end(policy.expires_at, now, args.ttl_days.is_some())
    );
    Ok(())
}

/// Block each app of `names` in `policy`, close denied apps on computers, and say what that means.
///
/// # Errors
///
/// Returns why a name cannot be blocked, or cannot be closed by a policy that closes denied apps already.
pub fn add_apps(policy: &mut PolicyBundle, names: &[String]) -> Result<(), String> {
    for name in names {
        block_app(policy, name).map_err(|e| {
            format!("{e}. `vigilctl block-choices` lists what can be blocked without a name")
        })?;
        if !name.contains('.') {
            eprintln!(
                "warning: '{name}' blocks nothing on an Android phone, where the name of an app looks like \
                 com.example.bets"
            );
        }
    }
    if names.is_empty() {
        return Ok(());
    }
    turn_on_closing(policy)?;
    for warning in close_warnings(policy) {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

/// Let `policy` close the apps that it denies, unless one of them must not be closed.
fn turn_on_closing(policy: &mut PolicyBundle) -> Result<(), String> {
    let was_on = std::mem::replace(&mut policy.apps.close_denied, true);
    match check_close_denied(&policy.apps) {
        Ok(()) if was_on => {}
        Ok(()) => eprintln!(
            "these rules now also close every app in apps.deny on computers: {}. To deny them without closing them, set \
             close_denied = false under [apps] in the new file before you sign it",
            policy.apps.deny.join(", ").escape_debug()
        ),
        Err(e) if was_on => return Err(e.to_string()),
        Err(e) => {
            policy.apps.close_denied = false;
            eprintln!("warning: these rules do not close denied apps on computers: {e}");
        }
    }
    Ok(())
}

/// Block what each of `names` stands for in `policy`.
pub fn add(policy: &mut PolicyBundle, names: &[String]) -> Result<(), String> {
    let choices = bundled_choices()?;
    let sources = ListSources::bundled().map_err(|e| e.to_string())?;
    for name in names {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(
                "--block needs the name of a choice; see `vigilctl block-choices`".to_owned(),
            );
        }
        let choice = choices.choice(&name);
        if let Some(category) = choice.and_then(|choice| choice.app_category) {
            block_app_category(policy, category);
            eprintln!(
                "warning: only Android phones where Vigil is Device Owner block '{name}', and only the apps on Vigil's \
                 short list. Name others by their package name"
            );
            continue;
        }
        if let Some(switch) = choice.and_then(|choice| choice.switch) {
            switch.turn_on(&mut policy.safesearch);
            eprintln!(
                "warning: only browsers with Vigil's extension connected to Vigil block '{name}'"
            );
            continue;
        }
        let categories = choices.categories_for(&name).unwrap_or_else(|| {
            eprintln!(
                "warning: `vigilctl block-choices` has no '{name}', so the policy names it as you wrote it"
            );
            vec![name]
        });
        for category in categories {
            if sources
                .for_categories(&BTreeSet::from([category.clone()]))
                .is_empty()
            {
                eprintln!(
                    "warning: there is no recommended list for '{category}', so nothing blocks it until you compile a list of your own"
                );
            }
            if !policy.categories.deny.contains(&category) {
                policy.categories.deny.push(category);
            }
        }
    }
    Ok(())
}

/// Print what the ally and the user should settle before `policy` is signed.
pub fn ask_first(policy: &PolicyBundle) -> Result<(), String> {
    for (choice, question) in bundled_choices()?.to_ask_about(policy) {
        eprintln!(
            "ask first, because the policy blocks '{}': {question}",
            choice.name
        );
    }
    Ok(())
}

/// What closing denied apps means for the person.
pub fn close_warnings(policy: &PolicyBundle) -> Vec<String> {
    let apps = &policy.apps;
    if !apps.close_denied {
        return Vec::new();
    }
    if !closes_any_denied_app(apps) {
        return vec![
            "apps.deny names no app, so apps.close_denied closes none yet. An app that you name there later closes on \
             computers, so far only on Linux, and work that is not saved can be lost"
                .to_owned(),
        ];
    }
    let mut warnings = vec![
        "this policy is meant to close every app in apps.deny on computers, also one that runs already. Work that is \
         not saved can be lost. Tell the person whose devices these are before you sign it"
            .to_owned(),
        "only the Linux client closes denied apps so far".to_owned(),
    ];
    let with_contents = closed_with_contents(apps);
    if !with_contents.is_empty() {
        warnings.push(format!(
            "browsers and launchers close with everything that runs in them, such as every tab or game: {}",
            with_contents.join(", ").escape_debug()
        ));
    }
    warnings
}

fn bundled_choices() -> Result<BlockChoices, String> {
    BlockChoices::bundled().map_err(|e| format!("the bundled choices are invalid: {e}"))
}

/// Print the choices in plain words.
pub fn print() -> Result<(), String> {
    let sources = ListSources::bundled().map_err(|e| e.to_string())?;
    for choice in bundled_choices()?.choices {
        let list = if choice.switch.is_some() {
            "Not needed. Vigil's browser extension blocks it."
        } else if choice.app_category.is_some() {
            "Not needed. Vigil brings a short list of apps. Add others by name with `--app`."
        } else if choice.has_list(&sources) {
            "`vigilctl fetch-lists` gets a recommended one."
        } else {
            "None is recommended yet, so nothing blocks this until you compile one of your own."
        };
        println!(
            "{}: {}\n  Blocks:        {}\n  Leaves open:   {}\n  List of sites: {list}",
            choice.id, choice.name, choice.covers, choice.leaves_open
        );
        if let Some(question) = &choice.ask_first {
            println!("  Ask first:     {question}");
        }
        println!();
    }
    Ok(())
}
