//! The server's master key and signing key, created once and loaded on every later start.

use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::ServerKeypair;

use crate::db::{Database, DbError, KeyReplacement, ServerKeyStatus};
use crate::generate_master_key;

/// Environment variable that can hold the contents of a key file.
pub const SERVER_KEYS_ENV: &str = "VIGIL_SERVER_KEYS";

const FORMAT_VERSION: u32 = 1;
const MAX_KEY_FILE_LEN: u64 = 4096;

/// Why the server's keys could not be used. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Both the environment variable and the file were given.
    #[error("set {SERVER_KEYS_ENV} or --key-file, not both")]
    TwoSources,

    /// The key file could not be read.
    #[error("cannot read the {origin}: {source}")]
    Read {
        /// Where the keys were expected.
        origin: KeySource,
        /// Underlying error.
        source: std::io::Error,
    },

    /// The key file could not be created.
    #[error("cannot create the {origin}: {source}")]
    Create {
        /// Where the keys were to be stored.
        origin: KeySource,
        /// Underlying error.
        source: std::io::Error,
    },

    /// Accounts other than the owner can access the key file.
    #[error(
        "the {origin} has mode {mode:04o}, so other accounts can access it; restrict it with `chmod 600`"
    )]
    Exposed {
        /// Which file it is.
        origin: KeySource,
        /// Permission bits found.
        mode: u32,
    },

    /// The contents are not a complete set of server keys.
    #[error("the {origin} does not hold valid server keys; restore it from a backup")]
    Malformed {
        /// Where the contents came from.
        origin: KeySource,
    },

    /// The database belongs to keys that are not there.
    #[error(
        "the {origin} does not exist, but this database was created with server keys; restore the file, or see \"Lost keys\" in docs/architecture/trust-and-keys.md"
    )]
    Missing {
        /// Where the keys were expected.
        origin: KeySource,
    },

    /// The database belongs to other keys.
    #[error(
        "the {origin} does not match this database; use the keys it was created with, or see \"Lost keys\" in docs/architecture/trust-and-keys.md"
    )]
    Mismatch {
        /// Where the keys came from.
        origin: KeySource,
    },

    /// The database is in use but was written by a version that did not keep its keys.
    #[error(
        "this database was written by a version of vigil-server that did not store its keys, so its encrypted settings cannot be recovered; see \"Lost keys\" in docs/architecture/trust-and-keys.md"
    )]
    Unrecorded,

    /// A command that needs an existing database was given one that no server has used.
    #[error("no server has used the database {}; check --db", path.display())]
    NewDatabase {
        /// The database that was named.
        path: PathBuf,
    },

    /// Database failure.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// Where the server's keys are kept.
#[derive(Clone)]
pub enum KeySource {
    /// The value of [`SERVER_KEYS_ENV`].
    Env(OsString),
    /// A file that the server creates for a new database.
    File(PathBuf),
}

impl fmt::Display for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env(_) => write!(f, "{SERVER_KEYS_ENV} environment variable"),
            Self::File(path) => write!(f, "key file {}", path.display()),
        }
    }
}

impl fmt::Debug for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl KeySource {
    /// Choose between the value of [`SERVER_KEYS_ENV`] and a file. With neither, the file is the
    /// database path followed by `.keys`.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::TwoSources`] if both were given.
    pub fn from_operator(
        env: Option<OsString>,
        file: Option<PathBuf>,
        db_path: &Path,
    ) -> Result<Self, KeyError> {
        match (env, file) {
            (Some(_), Some(_)) => Err(KeyError::TwoSources),
            (Some(value), None) => Ok(Self::Env(value)),
            (None, Some(path)) => Ok(Self::File(path)),
            (None, None) => {
                let mut path = db_path.as_os_str().to_owned();
                path.push(".keys");
                Ok(Self::File(path.into()))
            }
        }
    }

    fn load(&self) -> Result<Option<ServerKeys>, KeyError> {
        let text = match self {
            Self::Env(value) => value.to_str().map(str::to_owned),
            Self::File(path) => match self.read_file(path)? {
                Some(text) => Some(text),
                None => return Ok(None),
            },
        };
        text.as_deref()
            .and_then(ServerKeys::decode)
            .map(Some)
            .ok_or_else(|| KeyError::Malformed {
                origin: self.clone(),
            })
    }

    fn read_file(&self, path: &Path) -> Result<Option<String>, KeyError> {
        let read_error = |source| KeyError::Read {
            origin: self.clone(),
            source,
        };
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(read_error(err)),
        };
        if let Some(mode) = exposed_mode(&file).map_err(read_error)? {
            return Err(KeyError::Exposed {
                origin: self.clone(),
                mode,
            });
        }
        let mut text = String::new();
        file.take(MAX_KEY_FILE_LEN)
            .read_to_string(&mut text)
            .map_err(read_error)?;
        Ok(Some(text))
    }

    fn create(&self, keys: &ServerKeys) -> Result<(), KeyError> {
        match self {
            Self::Env(_) => Ok(()),
            Self::File(path) => {
                create_private_file(path, &keys.encode()).map_err(|source| KeyError::Create {
                    origin: self.clone(),
                    source,
                })
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredKeys {
    version: u32,
    master_key: String,
    signing_key: String,
}

struct ServerKeys {
    master_key: [u8; 32],
    signing: ServerKeypair,
}

impl ServerKeys {
    fn generate() -> Self {
        Self {
            master_key: generate_master_key(),
            signing: ServerKeypair::generate(),
        }
    }

    fn decode(text: &str) -> Option<Self> {
        let stored: StoredKeys = serde_json::from_str(text).ok()?;
        if stored.version != FORMAT_VERSION {
            return None;
        }
        Some(Self {
            master_key: decode_key(&stored.master_key)?,
            signing: ServerKeypair::from_secret_bytes(&decode_key(&stored.signing_key)?),
        })
    }

    fn encode(&self) -> String {
        let stored = serde_json::json!(StoredKeys {
            version: FORMAT_VERSION,
            master_key: URL_SAFE_NO_PAD.encode(self.master_key),
            signing_key: self.signing.secret_base64url(),
        });
        format!("{stored}\n")
    }

    fn signing_pk_b64(&self) -> String {
        self.signing.public_key().to_base64url()
    }
}

fn decode_key(text: &str) -> Option<[u8; 32]> {
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

/// Open the database at `db_path` with the keys in `source`, and return the signing key.
///
/// Keys are created only for a database that nothing has used yet, and never replace a file.
///
/// # Errors
///
/// Returns [`KeyError`] if the keys are absent, unusable or not the ones the database was created
/// with, or if the database cannot be opened.
pub fn open_database(
    db_path: &Path,
    source: &KeySource,
    now: u64,
) -> Result<(Database, ServerKeypair), KeyError> {
    let opened = Opened::new(db_path, source)?;
    if opened.status == ServerKeyStatus::Unused {
        opened.store_new_keys(source)?;
        opened
            .db
            .record_server_keys(&opened.keys.signing_pk_b64(), now)?;
    } else {
        opened.check(source)?;
    }
    Ok((opened.db, opened.keys.signing))
}

/// Open a database that a server has used, with the keys in `source`. Never creates a database or keys.
///
/// # Errors
///
/// Returns [`KeyError::NewDatabase`] if no server has used the database, or another [`KeyError`] as
/// [`open_database`] does.
pub fn open_used_database(db_path: &Path, source: &KeySource) -> Result<Database, KeyError> {
    let opened = Opened::used(db_path, source)?;
    opened.check(source)?;
    Ok(opened.db)
}

/// Tie the database at `db_path` to the keys in `source`, creating them if the file is absent.
/// Returns `None` if the keys already match.
///
/// # Errors
///
/// Returns [`KeyError::NewDatabase`] if no server has used the database, or another [`KeyError`] if
/// the keys or the database cannot be used.
pub fn replace_lost_keys(
    db_path: &Path,
    source: &KeySource,
    now: u64,
) -> Result<Option<KeyReplacement>, KeyError> {
    let opened = Opened::used(db_path, source)?;
    if opened.status == ServerKeyStatus::Match {
        return Ok(None);
    }
    opened.store_new_keys(source)?;
    let signing_pk_b64 = opened.keys.signing_pk_b64();
    Ok(Some(opened.db.replace_server_keys(&signing_pk_b64, now)?))
}

struct Opened {
    db: Database,
    keys: ServerKeys,
    keys_are_stored: bool,
    status: ServerKeyStatus,
}

impl Opened {
    fn new(db_path: &Path, source: &KeySource) -> Result<Self, KeyError> {
        let stored = source.load()?;
        let keys_are_stored = stored.is_some();
        let keys = stored.unwrap_or_else(ServerKeys::generate);
        let db = Database::open(db_path, keys.master_key)?;
        let status = db.server_key_status(&keys.signing_pk_b64())?;
        Ok(Self {
            db,
            keys,
            keys_are_stored,
            status,
        })
    }

    fn used(db_path: &Path, source: &KeySource) -> Result<Self, KeyError> {
        let new_database = || KeyError::NewDatabase {
            path: db_path.to_owned(),
        };
        if !db_path.exists() {
            return Err(new_database());
        }
        let opened = Self::new(db_path, source)?;
        if opened.status == ServerKeyStatus::Unused {
            return Err(new_database());
        }
        Ok(opened)
    }

    fn check(&self, source: &KeySource) -> Result<(), KeyError> {
        let origin = source.clone();
        match self.status {
            ServerKeyStatus::Match => Ok(()),
            ServerKeyStatus::Unused | ServerKeyStatus::Unrecorded => Err(KeyError::Unrecorded),
            ServerKeyStatus::Mismatch if self.keys_are_stored => Err(KeyError::Mismatch { origin }),
            ServerKeyStatus::Mismatch => Err(KeyError::Missing { origin }),
        }
    }

    fn store_new_keys(&self, source: &KeySource) -> Result<(), KeyError> {
        if !self.keys_are_stored {
            source.create(&self.keys)?;
            tracing::info!("created the {source}; back it up, the database needs it");
        }
        Ok(())
    }
}

/// Create a file that only its owner can read. Fails if there is something at `path`, and leaves that as it is.
pub(crate) fn create_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    write_beside(path, contents, |temporary| {
        let linked = std::fs::hard_link(temporary, path);
        let removed = std::fs::remove_file(temporary);
        linked.and(removed)
    })
}

/// Write a file that only its owner can read, in place of the one that may be there. Whoever reads it gets the old or the
/// new contents, also after a power failure.
pub(crate) fn replace_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    write_beside(path, contents, |temporary| std::fs::rename(temporary, path))
}

/// Write `contents` to a temporary file beside `path`, which `put_in_place` then moves there.
fn write_beside(
    path: &Path,
    contents: &str,
    put_in_place: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidInput))?;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut temporary_name = OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(format!(".{}.tmp", Uuid::new_v4().simple()));
    let temporary = dir.join(temporary_name);

    let mut file = private_options().open(&temporary)?;
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written.and_then(|()| put_in_place(&temporary)) {
        // It is gone already if it was put in place.
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }
    sync_directory(dir)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_directory(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn exposed_mode(file: &File) -> std::io::Result<Option<u32>> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = file.metadata()?.permissions().mode() & 0o777;
    Ok((mode & 0o077 != 0).then_some(mode))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn exposed_mode(_file: &File) -> std::io::Result<Option<u32>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_keys_decode_to_the_same_keys() {
        let keys = ServerKeys::generate();
        let decoded = ServerKeys::decode(&keys.encode()).expect("decode");
        assert_eq!(decoded.master_key, keys.master_key);
        assert_eq!(
            decoded.signing.secret_base64url(),
            keys.signing.secret_base64url()
        );
    }

    #[test]
    fn malformed_keys_are_refused_without_being_repeated() {
        let good = ServerKeys::generate().encode();
        let master = good.split('"').nth(3).expect("master key").to_owned();
        let cases = [
            String::new(),
            good[..good.len() / 2].to_owned(),
            good.replace(&master, &master[1..]),
            good.replace(&master, ""),
            good.replace(&master, &format!("{master}AAAA")),
            good.replace("\"version\":1", "\"version\":2"),
            good.replace("\"version\":1", &format!("\"version\":\"{master}\"")),
            good.replace("master_key", "other_key"),
            good.replace('}', ",\"extra\":1}"),
        ];
        for text in cases {
            assert_ne!(text, good);
            let source = KeySource::Env(text.into());
            let Err(err) = source.load() else {
                panic!("malformed keys were accepted");
            };
            assert!(matches!(err, KeyError::Malformed { .. }));
            for shown in [err.to_string(), format!("{err:?} {source:?}")] {
                assert!(!shown.contains(&master[1..]));
            }
        }
    }

    #[test]
    fn source_defaults_to_a_file_beside_the_database() {
        let db = Path::new("data/vigil.db");
        let source = KeySource::from_operator(None, None, db).expect("default");
        assert!(matches!(source, KeySource::File(path) if path == Path::new("data/vigil.db.keys")));
        let source = KeySource::from_operator(None, Some("k".into()), db).expect("file");
        assert!(matches!(source, KeySource::File(path) if path == Path::new("k")));
        let source = KeySource::from_operator(Some("v".into()), None, db).expect("variable");
        assert!(matches!(source, KeySource::Env(value) if value == "v"));
        assert!(matches!(
            KeySource::from_operator(Some("v".into()), Some("k".into()), db),
            Err(KeyError::TwoSources)
        ));
    }

    #[test]
    fn creating_a_file_never_replaces_one_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("keys");
        create_private_file(&path, "first").expect("create");
        let err = create_private_file(&path, "second").expect_err("exists");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "first");
        assert_eq!(std::fs::read_dir(dir.path()).expect("list").count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_private_and_exposed_ones_are_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("keys");
        let source = KeySource::File(path.clone());
        source.create(&ServerKeys::generate()).expect("create");
        let set_mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        };
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        for mode in [0o640, 0o604, 0o620, 0o644] {
            set_mode(mode);
            assert!(matches!(
                source.load(),
                Err(KeyError::Exposed { mode: found, .. }) if found == mode
            ));
        }
        set_mode(0o400);
        assert!(source.load().expect("load").is_some());
    }
}
