//! `vigilctl block-choices`, and `--block` of `vigilctl init-policy`.

use std::collections::BTreeSet;

use vigil_core::{BlockChoices, ListSources, PolicyBundle};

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
        if let Some(switch) = choices.choice(&name).and_then(|choice| choice.switch) {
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
    for (choice, question) in bundled_choices()?.to_ask_about(&policy.categories.deny) {
        eprintln!(
            "ask first, because the policy blocks '{}': {question}",
            choice.name
        );
    }
    Ok(())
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
