use std::path::PathBuf;

use clap::builder::PossibleValue;
use clap::{Args, Parser, Subcommand, ValueEnum};
use secrets_core::generate::{Encoding, KeyFormat, Kind, Options};
use secrets_core::value::SecretType;

use crate::export::Format;

const IMPORT_HELP: &str = "Write all keys of a file, or the secrets of AWS Secrets Manager.

A JSON object unpacks: {\"db\":{\"host\":\"h\",\"port\":5432}} gives DB__HOST and DB__PORT from AWS, from the
source aws:NAME.db.host. AWS names and keys become upper case. A file keeps its keys as written: db__host from
FILE:db.host; a file key that is not a valid name is refused, and --rename FILE:KEY=NEW fixes it. In a source, a key
outside [A-Za-z0-9_-] and an AWS name outside [A-Za-z0-9_/-] are JSON strings: aws:\"a.b\".port is the key port of the
secret a.b. A number or a boolean keeps its JSON text. An array of strings, numbers and
booleans is one list secret with its compact JSON text, and an object kept with --whole is one json secret. null, an empty object, and an array that holds an object, an array
or null are refused. At most 8 levels and 1000 secrets. A refusal writes nothing.";

#[derive(Parser)]
#[command(name = "secrets-chad", version, about = "End-to-end encrypted secrets")]
pub struct Cli {
    /// Server host
    #[arg(long, global = true)]
    pub host: Option<String>,
    /// Project ID or name
    #[arg(long, short, global = true)]
    pub project: Option<String>,
    /// Environment ID or name, or project/environment
    #[arg(long, short, global = true)]
    pub env: Option<String>,
    /// Answer yes to every question
    #[arg(long, global = true)]
    pub yes: bool,
    /// JSON output, for ls, get, check, project ls, env ls and --dry-run plans
    #[arg(long, global = true)]
    pub json: bool,
    /// Check everything and print the changes, without making them
    #[arg(long, global = true)]
    pub dry_run: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum RoleArg {
    Owner,
    Writer,
    Reader,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum AccessArg {
    Read,
    ReadWrite,
}

macro_rules! value_enum {
    ($arg:ident, $inner:ty, $help:expr) => {
        #[derive(Clone, Copy)]
        pub struct $arg(pub $inner);

        impl ValueEnum for $arg {
            fn value_variants<'a>() -> &'a [Self] {
                static ALL: std::sync::LazyLock<Vec<$arg>> =
                    std::sync::LazyLock::new(|| <$inner>::ALL.into_iter().map($arg).collect());
                &ALL
            }

            fn to_possible_value(&self) -> Option<PossibleValue> {
                let help: fn($inner) -> Option<&'static str> = $help;
                let value = PossibleValue::new(self.0.id());
                Some(match help(self.0) {
                    Some(h) => value.help(h),
                    None => value,
                })
            }
        }
    };
}

value_enum!(KindArg, Kind, |k| Some(k.label()));
value_enum!(EncodingArg, Encoding, |_| None);
value_enum!(FormatArg, KeyFormat, |_| None);
value_enum!(TypeArg, SecretType, |t| Some(match t {
    SecretType::String => "any text, from a prompt or stdin",
    SecretType::List => "one item per line from stdin, stored as a JSON array of strings",
    SecretType::Json => "a JSON value from stdin, checked and stored as written",
}));

#[derive(Args)]
pub struct Select {
    /// Only these names, separated by commas
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Prefix for every key in the output
    #[arg(long, default_value = "")]
    pub prefix: String,
}

#[derive(Subcommand)]
pub enum Command {
    /// Log this device in
    Login {
        #[arg(long)]
        name: Option<String>,
        /// Do not open a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Revoke this device and delete its keys
    Logout {
        /// Only delete the local keys; the server keeps trusting them
        #[arg(long)]
        local: bool,
    },
    /// Show who is logged in
    Whoami,
    /// Print the default host, or set it to a host that this computer is logged in to
    DefaultHost { host: Option<String> },
    /// Show logins, device and passkey changes of your account
    Activity {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Write .secrets.toml for a project and environment
    Init,
    /// Manage projects
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Manage environments
    #[command(subcommand)]
    Env(EnvCommand),
    /// List secrets
    Ls,
    /// Print one value. With --json: {"name","type","value"}, a list or a json value as JSON
    Get { name: String },
    /// Set one value from a prompt or stdin
    Set {
        name: String,
        /// The type of the value
        #[arg(long = "type", value_name = "TYPE", default_value = "string")]
        kind: TypeArg,
    },
    /// Create a random value or key pair and store it, without showing it
    ///
    /// A key pair stores the private key as `NAME` and the public key as `NAME_PUBLIC`.
    Generate {
        name: String,
        #[arg(long, default_value = "password")]
        kind: KindArg,
        #[command(flatten)]
        options: GenerateOptions,
        /// Replace an existing value
        #[arg(long)]
        overwrite: bool,
    },
    /// Ask a person to enter values in the web app, and wait for them
    Request {
        #[arg(required = true)]
        names: Vec<String>,
        /// Only print the link
        #[arg(long)]
        no_wait: bool,
        /// Seconds to wait
        #[arg(long, default_value_t = 900)]
        timeout: u64,
    },
    /// Check that secrets exist: these names, or `required` in .secrets.toml
    Check { names: Vec<String> },
    /// Show how a coding agent works with secrets
    Agent,
    /// List the wiki pages and recipes, print one, or open the wiki in a browser
    Docs {
        page: Option<String>,
        /// Open the wiki in a browser
        #[arg(long, conflicts_with = "page")]
        open: bool,
    },
    /// Delete a secret
    Rm { name: String },
    /// Write all keys of a file, or the secrets of AWS Secrets Manager
    #[command(long_about = IMPORT_HELP)]
    Import {
        #[arg(required_unless_present = "from", conflicts_with = "from")]
        file: Option<PathBuf>,
        #[arg(long, default_value = "env")]
        format: Format,
        /// aws:NAME or aws:"NAME" for one secret, aws:PREFIX/* for every secret with this prefix. Needs the aws CLI
        #[arg(long, value_name = "SOURCE")]
        from: Option<String>,
        #[arg(long)]
        overwrite: bool,
        /// Store the secret that would be OLD as NEW. OLD is a name or a source as the mapping prints it
        #[arg(long, value_name = "OLD=NEW")]
        rename: Vec<String>,
        /// Join the parts of a nested JSON key with SEP: one or more of A-Z, a-z, 0-9 and _ [default: __]
        #[arg(long, value_name = "SEP")]
        separator: Option<String>,
        /// Keep the JSON object at this source path as one json secret with its compact JSON text
        #[arg(long, value_name = "PATH")]
        whole: Vec<String>,
        /// For aws
        #[arg(long)]
        region: Option<String>,
        /// For aws
        #[arg(long)]
        profile: Option<String>,
    },
    /// Write secrets to stdout or a file
    Export {
        #[arg(long)]
        format: Format,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, requires = "out")]
        merge: bool,
        #[command(flatten)]
        select: Select,
    },
    /// Run a command with secrets in its environment
    Run {
        #[command(flatten)]
        select: Select,
        #[arg(long)]
        no_override: bool,
        /// Replace values in the output with their names. Always on for agents
        #[arg(long)]
        mask: bool,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Serve the secrets of one environment to programs on this host, over a Unix socket
    Serve {
        /// The socket to create. Its directory must exist
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
        /// Seconds before a request fetches the secrets again: 5 to 3600
        #[arg(long, value_name = "SECONDS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(5..=3600))]
        ttl: u64,
        /// Let the members of this group connect: a name or a numeric ID. The socket gets mode 0660
        #[arg(long, value_name = "GROUP")]
        group: Option<String>,
    },
    /// Add a member to the project, by the exact email address of their account
    Share {
        email: String,
        #[arg(long)]
        role: RoleArg,
    },
    /// Remove a member from the project, by email address, and rotate keys
    Unshare {
        email: String,
        /// Revoke these machines too: a name or an ID
        #[arg(long, value_name = "MACHINE", value_delimiter = ',')]
        revoke: Vec<String>,
        /// Let every machine keep its access
        #[arg(long, conflicts_with = "revoke")]
        keep_machines: bool,
    },
    /// Rotate the keys of an environment
    Rotate {
        #[arg(long)]
        all: bool,
    },
    /// Seal the keys of earlier epochs again with X-Wing, for each member and machine that has an X-Wing key
    Rewrap,
    /// Show where a person approves a device
    Approve { user_code: String },
    /// Manage machines: servers and CI jobs, each with its own key
    #[command(subcommand)]
    Machine(MachineCommand),
    /// Manage your own devices
    #[command(subcommand)]
    Device(DeviceCommand),
    /// Export the data of your account, or delete the account
    #[command(subcommand)]
    Account(AccountCommand),
    /// Check this computer: server, login, project and the GitHub CLI
    Doctor,
    /// Show who read and changed a project (owners)
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Verify the project log and every secret
    Verify,
}

#[derive(Subcommand)]
pub enum ProjectCommand {
    /// Create a project with one environment: NAME, or NAME/ENVIRONMENT
    Create { name: String },
    /// List projects
    Ls,
    /// Delete a project for every member and machine. It checks that you own it and the typed name, then you confirm
    /// with your passkey in the browser
    Delete { name: String },
}

#[derive(Subcommand)]
pub enum AccountCommand {
    /// Write the data of your account to a JSON file: profile, devices, passkeys, projects with roles, and account
    /// events. Secret values are not in it: use `export` for the values of an environment
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    /// Delete your account. It checks your projects and the typed address, then you confirm with your passkey in the
    /// browser
    Delete,
}

#[derive(Subcommand)]
pub enum EnvCommand {
    /// Create an environment
    Create { name: String },
    /// List environments
    Ls,
}

#[derive(Subcommand)]
pub enum MachineCommand {
    /// Make a key for a machine and wait for an owner to approve it. Without a project, the approver chooses one
    Create {
        name: String,
        /// Only with a project [default: read]
        #[arg(long)]
        access: Option<AccessArg>,
        /// Do not open a browser
        #[arg(long)]
        no_browser: bool,
        /// Write the key to this file instead of stdout
        #[arg(long, conflicts_with = "github")]
        out: Option<PathBuf>,
        /// Store the key as the secret `SECRETS_DEVICE` of a GitHub repository [default: the one of this folder]
        #[arg(long, value_name = "OWNER/REPO", num_args = 0..=1, require_equals = true, default_missing_value = "")]
        github: Option<String>,
        /// Store it in this GitHub environment
        #[arg(long, value_name = "NAME", conflicts_with = "out")]
        github_env: Option<String>,
    },
    /// List the machines of a project (owners)
    Ls,
    /// Revoke a machine, and rotate: in one environment with --env, or in the whole project
    Revoke {
        /// A name or an ID
        machine: String,
    },
    /// Give a machine of the project a new name (owners)
    Rename {
        /// A name or an ID
        machine: String,
        /// At most 64 characters
        name: String,
    },
}

#[derive(Subcommand)]
pub enum DeviceCommand {
    /// List your own devices
    Ls,
    /// Revoke one of your devices, and rotate
    Revoke { device: String },
    /// Give one of your devices a new name
    Rename {
        /// An ID or the current name
        device: String,
        /// At most 64 characters
        name: String,
    },
    /// Move this device's identity key to a post-quantum (X-Wing) envelope: you approve it again in the browser
    Upgrade {
        /// Do not open a browser
        #[arg(long)]
        no_browser: bool,
    },
}

#[derive(Args)]
pub struct GenerateOptions {
    /// Characters for password and url (default 32), bytes for token (32) and signing (64)
    #[arg(long)]
    length: Option<u16>,
    /// For token, signing and key
    #[arg(long)]
    encoding: Option<EncodingArg>,
    /// For ed25519 and p256 (default pem)
    #[arg(long)]
    format: Option<FormatArg>,
    /// For url: the connection string without a password, such as `postgres://app@db.example.com/app`
    #[arg(long)]
    url: Option<String>,
}

impl GenerateOptions {
    pub fn get(&self) -> Options<'_> {
        Options {
            length: self.length,
            encoding: self.encoding.map(|e| e.0),
            format: self.format.map(|f| f.0),
            url: self.url.as_deref(),
        }
    }
}
