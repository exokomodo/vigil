//! `vigilctl organization`: add an organization to a server, and show or rename one's own.
//!
//! Each command signs in, does one thing and forgets the session. Nothing is kept on this computer.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use reqwest::{Client, Method, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use vigil_core::validate_web_url;
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Subcommand)]
pub enum Organization {
    /// Add an organization, for whoever runs the server. Its people and records are kept apart from all others.
    ///
    /// Signs in with an operator account, which `vigil-server create-operator` makes. Writes the link of an
    /// invitation to a new file. With it, the first moderator of the organization creates their account within 7 days.
    Create {
        #[command(flatten)]
        server: Server,

        /// Name of the operator account.
        #[arg(long)]
        operator: String,

        /// What to call the organization: 1 to 100 characters on one line.
        #[arg(long)]
        name: String,

        /// New file for the link, which only you can read. Send the link to the first moderator, then delete the file.
        #[arg(long)]
        invitation_file: PathBuf,
    },

    /// Show which organization your moderator account belongs to.
    Show {
        #[command(flatten)]
        server: Server,

        /// Email address of your moderator account.
        #[arg(long)]
        email: String,
    },

    /// Give the organization of your moderator account another name. All its moderators see the name.
    Rename {
        #[command(flatten)]
        server: Server,

        /// Email address of your moderator account.
        #[arg(long)]
        email: String,

        /// The new name: 1 to 100 characters on one line.
        #[arg(long)]
        name: String,
    },
}

/// The server, and the password for it. There is no option for the password itself, because others on the computer
/// can read command lines.
#[derive(Debug, Args)]
pub struct Server {
    /// Address of the server, such as `https://vigil.example.org`. Without https only on this computer.
    #[arg(long, value_name = "URL")]
    server: String,

    /// File with the password of the account, or `-` to read it from standard input.
    #[arg(long, value_name = "PATH")]
    password_file: PathBuf,
}

#[derive(Deserialize)]
struct Session {
    token: String,
}

#[derive(Deserialize)]
struct Created {
    id: String,
    invitation: Invitation,
}

#[derive(Deserialize)]
struct Invitation {
    secret: String,
    public_address: Option<String>,
}

impl Invitation {
    /// The link, as `invitationLink` in `web/src/accept-invitation.ts` makes it.
    fn link(&self, server: &str) -> String {
        let origin = self.public_address.as_deref().unwrap_or(server);
        format!("{origin}/invitation#invitation={}", self.secret)
    }
}

#[derive(Deserialize)]
struct Own {
    id: String,
    display_name: Option<String>,
}

pub fn run(command: &Organization) -> Result<(), String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the connection: {e}"))?
        .block_on(async {
            match command {
                Organization::Create {
                    server,
                    operator,
                    name,
                    invitation_file,
                } => create(server, operator, name, invitation_file).await,
                Organization::Show { server, email } => {
                    let own = as_moderator(server, email, Method::GET, None).await?;
                    print_own(&own);
                    Ok(())
                }
                Organization::Rename {
                    server,
                    email,
                    name,
                } => {
                    let body = json!({ "display_name": name });
                    let own = as_moderator(server, email, Method::PATCH, Some(body)).await?;
                    print_own(&own);
                    Ok(())
                }
            }
        })
}

async fn create(
    server: &Server,
    operator: &str,
    name: &str,
    invitation_file: &Path,
) -> Result<(), String> {
    let api = Api::new(&server.server)?;
    let password = read_password(&server.password_file)?;
    let body = json!({ "name": operator, "password": password.as_str() });
    let session: Session = api
        .send(Method::POST, "operator/login", None, Some(body))
        .await?;
    // Before the organization, so that there is never one whose invitation nobody has.
    let mut file = new_private_file(invitation_file)?;
    let created = api
        .send::<Created>(
            Method::POST,
            "operator/organizations",
            Some(&session.token),
            Some(json!({ "display_name": name })),
        )
        .await
        .and_then(|created| {
            writeln!(file, "{}", created.invitation.link(&api.base))
                .and_then(|()| file.sync_all())
                .map_err(|e| {
                    format!(
                        "{} was added, but its invitation could not be saved: {e}. Make another one for this ID at /operator",
                        created.id
                    )
                })?;
            Ok(created)
        })
        .inspect_err(|_| {
            let _ = fs::remove_file(invitation_file);
        })?;
    // The session is left to expire. Ending it would also sign the operator out of the page in their browser.
    println!("{}", created.id);
    eprintln!(
        "Added the organization. The link for its first moderator is in {}, and works once, within 7 days. Send it to \
         them in a message that nobody else can read, and delete the file. You need the ID to invite more moderators.",
        invitation_file.display()
    );
    Ok(())
}

/// Sign in, send one request about the moderator's own organization, and end the session.
async fn as_moderator(
    server: &Server,
    email: &str,
    method: Method,
    body: Option<Value>,
) -> Result<Own, String> {
    let api = Api::new(&server.server)?;
    let password = read_password(&server.password_file)?;
    let credentials = json!({ "email": email, "password": password.as_str() });
    let session: Session = api
        .send(Method::POST, "mod/login", None, Some(credentials))
        .await?;
    let answer = api
        .send(method, "mod/organization", Some(&session.token), body)
        .await;
    if let Err(err) = api
        .send::<Value>(Method::POST, "mod/logout", Some(&session.token), None)
        .await
    {
        eprintln!("warning: the session was not ended, and expires by itself within a day: {err}");
    }
    answer
}

fn print_own(own: &Own) {
    // Escaped, because another moderator may have written it and it is shown in a terminal.
    let name = own.display_name.as_ref().map_or_else(
        || "(no name yet)".to_owned(),
        |name| name.escape_debug().to_string(),
    );
    println!("{name}\t{}", own.id);
}

struct Api {
    base: String,
    http: Client,
}

impl Api {
    fn new(address: &str) -> Result<Self, String> {
        let invalid = |reason: &str| {
            format!(
                "--server {reason}. Give the address of the console, such as https://vigil.example.org"
            )
        };
        validate_web_url(address).map_err(|e| invalid(&format!("cannot be used: {e}")))?;
        let url = Url::parse(address).map_err(|e| invalid(&format!("cannot be used: {e}")))?;
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid("must not have anything after the host and port"));
        }
        let is_local = matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
        );
        if url.scheme() != "https" && !is_local {
            return Err(invalid(
                "must start with https, because the password is sent to it",
            ));
        }
        // A redirect could lead the password somewhere else.
        let http = Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("cannot start the connection: {e}"))?;
        Ok(Self {
            base: address.trim_end_matches('/').to_owned(),
            http,
        })
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Result<T, String> {
        let mut request = self
            .http
            .request(method, format!("{}/api/v1/{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(|e| {
            format!("the server did not answer: {e}. Check --server and your connection")
        })?;
        let status = response.status();
        if status.is_success() {
            return response
                .json()
                .await
                .map_err(|_| "the answer of the server could not be read. Check that --server is a Vigil server of this version".to_owned());
        }
        let answer: Option<Value> = response.json().await.ok();
        let reason = answer.as_ref().and_then(|answer| answer["error"].as_str());
        Err(match reason {
            Some(reason) => format!("the server refused: {}", reason.escape_debug()),
            None => format!(
                "the server answered {status}. Check that --server is a Vigil server of this version"
            ),
        })
    }
}

fn read_password(path: &Path) -> Result<Zeroizing<String>, String> {
    let text = if path == Path::new("-") {
        let mut text = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read the password from standard input: {e}"))?;
        text
    } else {
        Zeroizing::new(
            fs::read_to_string(path)
                .map_err(|e| format!("cannot read the password file {}: {e}", path.display()))?,
        )
    };
    // Only the end of the line. A password may begin or end with a space.
    let password = text.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err("there is no password in --password-file".to_owned());
    }
    Ok(Zeroizing::new(password.to_owned()))
}

/// A file that did not exist and that nobody else can read. On Windows it has the permissions of its folder.
fn new_private_file(path: &Path) -> Result<fs::File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path).map_err(|e| {
        format!(
            "nothing was added, because {} cannot be created: {e}. Name a new file with --invitation-file",
            path.display()
        )
    })
}
