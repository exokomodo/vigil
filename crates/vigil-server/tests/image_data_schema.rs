//! Every database column and serialized field that could hold image data has been reviewed.
//!
//! The columns are read from a new database and the fields from the source of every crate, so a new one
//! fails these tests until it is listed in `testdata/reviewed_fields.txt`. One that is named after media
//! or holds a frame fails even when it is listed.
//!
//! The list has every column, also those for numbers, and says for each whether the operator of the server may go on
//! reading it. `docs/architecture/private-data.md` explains the marks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use vigil_server::db::Database;

const REVIEWED: &str = include_str!("../testdata/reviewed_fields.txt");

/// What the list says about a column: whether it is to become unreadable for the operator (#38). It does not say that
/// anything is encrypted.
const MARKS: [&str; 3] = [" clear", " partly", " private"];

const MEDIA_WORDS: [&str; 24] = [
    "bitmap",
    "blur",
    "blurred",
    "camera",
    "capture",
    "frame",
    "gif",
    "image",
    "img",
    "jpeg",
    "jpg",
    "media",
    "photo",
    "picture",
    "pixel",
    "png",
    "preview",
    "recording",
    "screen",
    "screenshot",
    "snapshot",
    "thumb",
    "thumbnail",
    "video",
];

const FRAME_TYPES: [&str; 2] = ["VolatileFrame", "ScopedVolatileBuffer"];

/// Types of raw bytes. Fields of these have a list of their own.
const BYTE_TYPES: [&str; 6] = ["Vec<u8>", "Vec<i8>", "[u8", "[i8", "Bytes", "ByteBuf"];

const NUMBER_TYPES: [&str; 15] = [
    "bool", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
    "f32", "f64",
];

/// Wrappers of at most one value.
const WRAPPERS: [&str; 2] = ["Option", "Box"];

const COLLECTIONS: [&str; 6] = [
    "Vec", "VecDeque", "BTreeMap", "BTreeSet", "HashMap", "HashSet",
];

#[derive(Debug, PartialEq)]
struct Field {
    owner: String,
    name: String,
    aliases: Vec<String>,
    kind: String,
}

/// Split at commas that are not inside brackets.
fn split_items(text: &str) -> Vec<&str> {
    let (mut items, mut depth, mut start) = (Vec::new(), 0_i32, 0);
    for (i, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                items.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    items.push(&text[start..]);
    items.retain(|item| !item.trim().is_empty());
    items
}

/// The end of the bracket that opens at the start of `text`, ignoring brackets in string literals.
fn closing(text: &str) -> usize {
    let (mut depth, mut in_string, mut escaped) = (0_i32, false, false);
    for (i, c) in text.char_indices() {
        if in_string {
            in_string = escaped || c != '"';
            escaped = !escaped && c == '\\';
            continue;
        }
        match c {
            '"' => in_string = true,
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    panic!("no closing bracket in {text}");
}

/// Take the attributes off the front of `text`. Returns the string literals in them, which include every
/// serialized name, and the rest.
fn take_attributes(mut text: &str) -> (Vec<String>, &str) {
    let mut literals = Vec::new();
    loop {
        text = text.trim_start();
        let Some(attribute) = text.strip_prefix('#') else {
            return (literals, text);
        };
        let end = closing(attribute);
        let quoted = attribute[..end].split('"').skip(1).step_by(2);
        literals.extend(quoted.map(str::to_owned));
        text = &attribute[end + 1..];
    }
}

/// The fields in the body of a struct or enum, or in the parentheses of a tuple.
fn fields_in(owner: &str, body: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    for (i, item) in split_items(body).into_iter().enumerate() {
        let (aliases, item) = take_attributes(item);
        let item = item.trim();
        let item = item.strip_prefix("pub(crate)").unwrap_or(item);
        let item = item.strip_prefix("pub ").unwrap_or(item).trim();
        let named = item
            .split_once(':')
            .filter(|(name, rest)| is_identifier(name) && !rest.starts_with(':'));
        let (name, kind) = named.map_or((i.to_string(), item), |(n, k)| (n.to_owned(), k));
        fields.push(Field {
            owner: owner.to_owned(),
            name,
            aliases,
            kind: kind.split_whitespace().collect::<Vec<_>>().join(" "),
        });
    }
    fields
}

fn is_identifier(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

fn variants_in(owner: &str, body: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    for item in split_items(body) {
        let (aliases, item) = take_attributes(item);
        let item = item.trim();
        let Some(open) = item.find(['(', '{']) else {
            continue;
        };
        let variant = format!("{owner}::{}", item[..open].trim());
        let content = &item[open + 1..open + closing(&item[open..])];
        for mut field in fields_in(&variant, content) {
            field.aliases.extend(aliases.clone());
            fields.push(field);
        }
    }
    fields
}

/// `source` without comments and without `mod` blocks that are only compiled for tests.
fn shipped_code(source: &str) -> String {
    let mut code = String::new();
    let mut lines = source.lines().peekable();
    while let Some(line) = lines.next() {
        if line == "#[cfg(test)]" && lines.peek().is_some_and(|next| next.ends_with(" {")) {
            lines.by_ref().find(|line| *line == "}");
            continue;
        }
        let comment = if line.trim_start().starts_with("//") {
            Some(0)
        } else {
            line.find(", // ")
        };
        code.push_str(&line[..comment.map_or(line.len(), |at| at + usize::from(at > 0))]);
        code.push('\n');
    }
    code
}

/// The names of the types in `source` that derive `Serialize` or `Deserialize`, and their fields.
fn serialized_types(source: &str) -> (BTreeSet<String>, Vec<Field>) {
    let code = shipped_code(source);
    let (mut names, mut fields) = (BTreeSet::new(), Vec::new());
    for (at, _) in code.match_indices("#[derive(") {
        let derived = &code[at..at + 1 + closing(&code[at + 1..])];
        if !derived.contains("Serialize") && !derived.contains("Deserialize") {
            continue;
        }
        let (_, item) = take_attributes(&code[at..]);
        let (is_struct, item) = ["struct ", "enum "]
            .into_iter()
            .find_map(|keyword| {
                let (visibility, rest) = item.split_once(keyword)?;
                let is_item = visibility.is_empty() || visibility.starts_with("pub");
                (is_item && !visibility.contains('\n')).then_some((keyword == "struct ", rest))
            })
            .unwrap_or_else(|| panic!("cannot read the type after {derived}: {item:.80}"));
        let end = item.find(|c: char| !(c.is_alphanumeric() || c == '_'));
        let name = &item[..end.expect("body")];
        names.insert(name.to_owned());
        let open = item.find(['{', '(', ';']).expect("body");
        if item[open..].starts_with(';') {
            continue;
        }
        let body = &item[open + 1..open + closing(&item[open..])];
        if is_struct {
            fields.extend(fields_in(name, body));
        } else {
            fields.extend(variants_in(name, body));
        }
    }
    (names, fields)
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files.extend(rust_files(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The serialized types of every crate in the workspace.
fn workspace_types() -> (BTreeSet<String>, Vec<Field>) {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let (mut names, mut fields) = (BTreeSet::new(), Vec::new());
    for entry in fs::read_dir(crates).expect("crates") {
        for file in rust_files(&entry.expect("entry").path().join("src")) {
            let source = fs::read_to_string(&file).expect("source");
            assert_eq!(hidden_serialization(&source), None, "{}", file.display());
            let (more_names, more_fields) = serialized_types(&source);
            names.extend(more_names);
            fields.extend(more_fields);
        }
    }
    (names, fields)
}

/// A line that makes a type serializable in a way that [`serialized_types`] does not read.
fn hidden_serialization(source: &str) -> Option<String> {
    shipped_code(source)
        .lines()
        .find(|line| {
            let by_hand = line.trim_start().starts_with("impl")
                && line
                    .split_once(" for ")
                    .is_some_and(|(of, _)| of.contains("Serialize") || of.contains("Deserialize"));
            by_hand || (line.contains("cfg_attr") && line.contains("erialize"))
        })
        .map(str::to_owned)
}

fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    for c in name.chars() {
        if !c.is_alphanumeric() || c.is_uppercase() {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut().filter(|_| c.is_alphanumeric()) {
            word.extend(c.to_lowercase());
        }
    }
    words
}

fn names_media(name: &str) -> bool {
    let joined = name.to_ascii_lowercase();
    words(name).iter().chain([&joined]).any(|word| {
        let singular = word.strip_suffix('s').unwrap_or(word);
        MEDIA_WORDS.contains(&word.as_str()) || MEDIA_WORDS.contains(&singular)
    })
}

/// Whether a value of type `kind` can hold more than one number, apart from what is in the fields of
/// other `serialized` types.
fn can_hold_content(kind: &str, serialized: &BTreeSet<String>) -> bool {
    let words: Vec<_> = kind
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .collect();
    let is_number = |word: &&str| NUMBER_TYPES.contains(word);
    let is_collection = |word: &&str| COLLECTIONS.contains(word);
    let is_list = kind.contains('[') || words.iter().any(is_collection);
    (is_list && words.iter().any(is_number))
        || words.iter().any(|word| {
            !(is_number(word)
                || is_collection(word)
                || WRAPPERS.contains(word)
                || serialized.contains(*word))
        })
}

fn mentions(kind: &str, types: &[&str]) -> bool {
    let kind = kind.replace(' ', "");
    types.iter().any(|name| kind.contains(name))
}

fn is_media_field(field: &Field) -> bool {
    mentions(&field.kind, &FRAME_TYPES)
        || names_media(&field.name)
        || field.aliases.iter().any(|alias| names_media(alias))
}

/// A line of the reviewed list about a column without its mark, or `None` if it has none.
fn without_mark(line: &str) -> Option<&str> {
    MARKS.iter().find_map(|mark| line.strip_suffix(mark))
}

/// Compare what exists with the lines in the reviewed list that start with `prefix`, whatever their marks.
fn assert_reviewed(prefix: &str, found: &BTreeSet<String>) {
    let reviewed: BTreeSet<_> = REVIEWED
        .lines()
        .filter(|line| line.starts_with(prefix))
        .map(|line| without_mark(line).unwrap_or(line).to_owned())
        .collect();
    let new: Vec<_> = found.difference(&reviewed).cloned().collect();
    let gone: Vec<_> = reviewed.difference(found).cloned().collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "Vigil never stores or sends image data.\n\
         These have not been reviewed. If they cannot carry an image, and the server checks what a \
         device or user writes there, add them to crates/vigil-server/testdata/reviewed_fields.txt. \
         A column needs a mark after it, as docs/architecture/private-data.md says:\n{}\n\n\
         These no longer exist and must be removed from it:\n{}\n",
        new.join("\n"),
        gone.join("\n"),
    );
}

#[test]
fn every_serialized_field_that_can_hold_content_is_reviewed() {
    let (names, fields) = workspace_types();
    for expected in [
        "TelemetryEvent",
        "HeartbeatPayload",
        "ContentFinding",
        "EnrollReq",
    ] {
        assert!(names.contains(expected), "{expected} was not read");
    }
    let content: Vec<_> = fields
        .iter()
        .filter(|field| can_hold_content(&field.kind, &names))
        .collect();
    let media: Vec<_> = content.iter().filter(|f| is_media_field(f)).collect();
    assert!(media.is_empty(), "fields for media: {media:#?}");
    let (bytes, text): (Vec<_>, Vec<_>) = content
        .iter()
        .partition(|field| mentions(&field.kind, &BYTE_TYPES));
    let lines = |prefix: &str, fields: &[&&Field]| {
        let line = |f: &&&Field| format!("{prefix}{}.{}: {}", f.owner, f.name, f.kind);
        fields.iter().map(line).collect()
    };
    assert_reviewed("bytes ", &lines("bytes ", &bytes));
    assert_reviewed("field ", &lines("field ", &text));
}

#[test]
fn every_database_column_is_reviewed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    Database::open(&path, [0; 32]).expect("create");
    let conn = Connection::open(&path).expect("open");
    let mut stmt = conn
        .prepare(
            "SELECT m.name, c.name, c.type FROM sqlite_master m, pragma_table_xinfo(m.name) c
             WHERE m.type IN ('table', 'view') AND m.name NOT LIKE 'sqlite_%'",
        )
        .expect("columns");
    let columns: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("columns")
        .collect::<Result<_, _>>()
        .expect("columns");
    assert!(columns.iter().any(|(table, ..)| table == "tamper_events"));

    let found = columns
        .iter()
        .inspect(|(table, column, kind)| {
            assert!(
                kind == "INTEGER" || (!names_media(table) && !names_media(column)),
                "{table}.{column}"
            );
        })
        .map(|(table, column, kind)| format!("column {table}.{column} {kind}"))
        .collect();
    assert_reviewed("column ", &found);
}

#[test]
fn every_database_column_is_marked_clear_or_private() {
    let unmarked: Vec<_> = REVIEWED
        .lines()
        .filter(|line| line.starts_with("column ") && without_mark(line).is_none())
        .collect();
    assert!(
        unmarked.is_empty(),
        "Say whether the operator of the server may read these. Add `clear`, `partly` or `private` to the line in \
         crates/vigil-server/testdata/reviewed_fields.txt, as docs/architecture/private-data.md explains:\n{}\n",
        unmarked.join("\n"),
    );
}

#[test]
fn the_source_reader_finds_every_form_of_field() {
    let source = r#"
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase", bound(serialize = "T: Copy"))]
pub(crate) struct Report<T> {
    /// A comment, with a comma.
    #[serde(default, rename = "screenshot")]
    pub body: String,
    pub(crate) sizes: BTreeMap<String, Vec<u64>>, // sizes, in bytes
    count: Option<u32>,
    inner: Vec<Kind>,
}

#[derive(
    Clone, serde::Deserialize,
)]
enum Kind {
    Plain,
    One(String),
    #[serde(rename = "photo")]
    Two { raw: [u8; 4], at: u64 },
}

#[derive(Serialize)]
struct Tuple(pub Vec<u8>);

#[derive(Serialize)]
struct Unit;

#[derive(Debug)]
struct Private {
    pixels: Vec<u8>,
}

#[cfg(test)]
mod tests {
    #[derive(Serialize)]
    struct OnlyInTests {
        text: String,
    }
}

    #[derive(Deserialize)]
    struct AfterTests<'a> {
        text: &'a str,
    }
"#;
    let (names, fields) = serialized_types(source);
    assert_eq!(
        names.iter().map(String::as_str).collect::<Vec<_>>(),
        ["AfterTests", "Kind", "Report", "Tuple", "Unit"]
    );
    let read: Vec<_> = fields
        .iter()
        .map(|f| {
            let flags = (can_hold_content(&f.kind, &names), is_media_field(f));
            (format!("{}.{}: {}", f.owner, f.name, f.kind), flags)
        })
        .collect();
    let expected = [
        ("Report.body: String", (true, true)),
        ("Report.sizes: BTreeMap<String, Vec<u64>>", (true, false)),
        ("Report.count: Option<u32>", (false, false)),
        ("Report.inner: Vec<Kind>", (false, false)),
        ("Kind::One.0: String", (true, false)),
        ("Kind::Two.raw: [u8; 4]", (true, true)),
        ("Kind::Two.at: u64", (false, true)),
        ("Tuple.0: Vec<u8>", (true, false)),
        ("AfterTests.text: &'a str", (true, false)),
    ];
    assert_eq!(
        read,
        expected.map(|(field, flags)| (field.to_owned(), flags))
    );

    for line in [
        "impl Serialize for Frame {",
        "impl<'de> serde::Deserialize<'de> for Frame {",
        "#[cfg_attr(feature = \"x\", derive(Serialize))]",
    ] {
        assert_eq!(hidden_serialization(line).as_deref(), Some(line));
    }
    assert_eq!(
        hidden_serialization("impl<T: Copy> Clone for Frame<T> {"),
        None
    );
}

#[test]
fn a_name_that_says_media_is_recognized() {
    for name in [
        "screenshot_b64",
        "blurredThumbnail",
        "image",
        "lastFrames",
        "ScreenShot",
        "photos",
    ] {
        assert!(names_media(name), "{name}");
    }
    for name in [
        "immediately",
        "requested_scope",
        "body",
        "framework",
        "imagination",
    ] {
        assert!(!names_media(name), "{name}");
    }
}
