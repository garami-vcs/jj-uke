// Copyright 2026 The Jujutsu Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::File;
use std::io::Read as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Subcommand;
use garami::protocol::convert::{ref_update_to_wire, reference_from_wire};
use garami::protocol::v1;
use garami::{
    CommitId as NativeCommitId, RefKind, RefName as NativeRefName, RefTarget as NativeRefTarget,
    RefUpdate as NativeRefUpdate,
};
use jj_lib::backend::{Backend, CommitId};
use jj_lib::config::{ConfigFile, ConfigGetResultExt as _, ConfigSource};
use jj_lib::file_util;
use jj_lib::merge::Merge;
use jj_lib::object_id::ObjectId as _;
use jj_lib::op_store::{RefTarget, RemoteRef, RemoteRefState};
use jj_lib::ref_name::{RefName, RefNameBuf, RemoteName as JjRemoteName};
use jj_lib::repo::{BackendInitializer, Repo as _};
use jj_lib::signing::Signer;
use jj_lib::workspace::Workspace;
use ukemi::auth::{CredentialCommand, CredentialRequest, NativeAuth};
use ukemi::lease::PublicationSelection;
use ukemi::transport::{AshiClient, TransferLimits, TransportError};
use ukemi::{Remote, RemoteEndpoint, RemoteName, RepositoryId, UkemiBackend};

use crate::cli_util::{CommandHelper, RevisionArg};
use crate::command_error::{CommandError, cli_error, user_error, user_error_with_message};
use crate::config::ConfigEnv;
use crate::revset_util::parse_bookmark_name;
use crate::ui::Ui;

const DEFAULT_REMOTE_NAME: &str = "origin";
const CREDENTIAL_COMMAND_ENV: &str = "JJ_UKE_CREDENTIAL_COMMAND";
const EXTRA_CA_ENV: &str = "JJ_UKE_EXTRA_CA";
const MAX_EXTRA_CA_BYTES: u64 = 1024 * 1024;

/// Work with native Ukemi repositories and Ashi remotes.
///
/// HTTPS uses the platform trust store. For private deployments, set
/// `JJ_UKE_EXTRA_CA=/absolute/path/ca.pem` to add a PEM-encoded CA certificate. The file is limited
/// to 1 MiB and augments native roots without disabling certificate, hostname, or HTTPS
/// verification.
#[derive(Subcommand, Clone, Debug)]
pub enum UkeCommand {
    /// Create an offline-capable native Jujutsu repository.
    Init(UkeInitArgs),
    /// Clone a public native repository over HTTPS.
    Clone(UkeCloneArgs),
    /// Fetch published refs and their reachable objects.
    Fetch(UkeFetchArgs),
    /// Atomically publish selected refs with force-with-lease checks.
    Push(UkePushArgs),
    /// Manage native repository remotes.
    #[command(subcommand)]
    Remote(UkeRemoteCommand),
    /// Manage AT Protocol authentication in the OS credential store.
    #[command(subcommand)]
    Auth(UkeAuthCommand),
}

/// Arguments for `jj uke init`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeInitArgs {
    /// The destination directory for the new repository.
    #[arg(default_value = ".", value_hint = clap::ValueHint::DirPath)]
    destination: String,
}

/// Arguments for `jj uke clone`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeCloneArgs {
    /// Public HTTPS repository URL, ending in the repository DID.
    #[arg(value_hint = clap::ValueHint::Url)]
    source: String,

    /// Destination directory. Defaults to the final URL path component.
    #[arg(value_hint = clap::ValueHint::DirPath)]
    destination: Option<String>,
}

/// Arguments for `jj uke fetch`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeFetchArgs {
    /// Remote to fetch. Defaults to the sole configured remote or `origin`.
    remote: Option<RemoteName>,
}

/// Arguments for `jj uke push`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkePushArgs {
    /// Remote to push. Defaults to the sole configured remote or `origin`.
    #[arg(long)]
    remote: Option<RemoteName>,

    /// Push the named bookmark.
    #[arg(long, short = 'b')]
    bookmark: Vec<String>,

    /// Push the named tag.
    #[arg(long, short = 't')]
    tag: Vec<String>,

    /// Select bookmarks and tags pointing to revisions in the revset.
    #[arg(long, short = 'r')]
    revision: Vec<String>,

    /// Create and push a bookmark for the change ID.
    #[arg(long, short = 'c')]
    change: Vec<String>,

    /// Create and push a bookmark for the named revision.
    #[arg(long)]
    named: Vec<String>,

    /// Push all local bookmarks and tags.
    #[arg(long)]
    all: bool,

    /// Push all tracked bookmarks and tags.
    #[arg(long)]
    tracked: bool,

    /// Publish local deletions of tracked bookmarks and tags.
    #[arg(long)]
    deleted: bool,

    /// Validate and display selection without contacting Ashi.
    #[arg(long)]
    dry_run: bool,
}

/// Native remote management commands.
#[derive(Subcommand, Clone, Debug)]
pub enum UkeRemoteCommand {
    /// Add a native HTTPS remote.
    Add(UkeRemoteAddArgs),
    /// List native remotes.
    List(UkeRemoteListArgs),
    /// Rename a native remote.
    Rename(UkeRemoteRenameArgs),
    /// Remove a native remote.
    Remove(UkeRemoteRemoveArgs),
    /// Change a native remote's HTTPS endpoint.
    SetUrl(UkeRemoteSetUrlArgs),
    /// Change the account used for authenticated writes.
    SetAccount(UkeRemoteSetAccountArgs),
}

/// Arguments for `jj uke remote add`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeRemoteAddArgs {
    /// Local remote name.
    name: RemoteName,

    /// Ashi HTTPS endpoint.
    #[arg(value_hint = clap::ValueHint::Url)]
    endpoint: RemoteEndpoint,

    /// Stable hosted repository DID.
    #[arg(value_name = "REPOSITORY_DID")]
    repository_id: String,

    /// Preferred account DID for authenticated writes.
    #[arg(long)]
    account: Option<String>,
}

/// Arguments for `jj uke remote list`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeRemoteListArgs {}

/// Arguments for `jj uke remote rename`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeRemoteRenameArgs {
    /// Existing remote name.
    old: RemoteName,

    /// New remote name.
    new: RemoteName,
}

/// Arguments for `jj uke remote remove`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeRemoteRemoveArgs {
    /// Remote to remove.
    name: RemoteName,
}

/// Arguments for `jj uke remote set-url`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeRemoteSetUrlArgs {
    /// Remote to update.
    name: RemoteName,

    /// New Ashi HTTPS endpoint.
    #[arg(value_hint = clap::ValueHint::Url)]
    endpoint: RemoteEndpoint,
}

/// Arguments for `jj uke remote set-account`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeRemoteSetAccountArgs {
    /// Remote to update.
    name: RemoteName,

    /// Account DID used to authorize writes.
    #[arg(value_name = "ACCOUNT_DID")]
    account: String,
}

/// Authentication commands.
#[derive(Subcommand, Clone, Debug)]
pub enum UkeAuthCommand {
    /// Run the native AT Protocol CLI OAuth flow.
    Login(UkeAuthLoginArgs),
    /// List accounts stored in the OS credential store.
    List(UkeAuthListArgs),
    /// Check whether an account has a stored OAuth session.
    Status(UkeAuthStatusArgs),
    /// Remove an account from the OS credential store.
    Logout(UkeAuthLogoutArgs),
}

/// Arguments for `jj uke auth login`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeAuthLoginArgs {
    /// AT Protocol handle to authenticate.
    handle: String,
}

/// Arguments for `jj uke auth list`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeAuthListArgs {}

/// Arguments for `jj uke auth status`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeAuthStatusArgs {
    /// Account DID to check.
    account: String,
}

/// Arguments for `jj uke auth logout`.
#[derive(clap::Args, Clone, Debug)]
pub struct UkeAuthLogoutArgs {
    /// Account DID to remove.
    account: String,
}

pub fn cmd_uke(
    ui: &mut Ui,
    command: &CommandHelper,
    subcommand: &UkeCommand,
) -> Result<(), CommandError> {
    let runtime = create_uke_runtime()?;
    runtime.block_on(cmd_uke_async(ui, command, subcommand))
}

fn create_uke_runtime() -> Result<tokio::runtime::Runtime, CommandError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| user_error_with_message("Failed to initialize Ukemi runtime", error))
}

async fn cmd_uke_async(
    ui: &mut Ui,
    command: &CommandHelper,
    subcommand: &UkeCommand,
) -> Result<(), CommandError> {
    match subcommand {
        UkeCommand::Init(args) => cmd_uke_init(ui, command, args).await,
        UkeCommand::Clone(args) => cmd_uke_clone(ui, command, args).await,
        UkeCommand::Fetch(args) => cmd_uke_fetch(ui, command, args).await,
        UkeCommand::Push(args) => cmd_uke_push(ui, command, args).await,
        UkeCommand::Remote(args) => cmd_uke_remote(ui, command, args).await,
        UkeCommand::Auth(args) => cmd_uke_auth(ui, args).await,
    }
}

async fn cmd_uke_init(
    ui: &mut Ui,
    command: &CommandHelper,
    args: &UkeInitArgs,
) -> Result<(), CommandError> {
    reject_unsupported_global_init_options(command)?;
    let cwd = command.cwd();
    let workspace_root = cwd.join(&args.destination);
    let workspace_root = file_util::create_or_reuse_dir(&workspace_root)
        .and_then(|()| dunce::canonicalize(&workspace_root))
        .map_err(|error| user_error_with_message("Failed to create workspace", error))?;
    let (settings, _) = command.settings_for_new_workspace(ui, &workspace_root)?;
    let backend_initializer: &BackendInitializer = &|_settings, store_path| {
        let backend = UkemiBackend::init(store_path)?;
        Ok(Box::new(backend) as Box<dyn Backend>)
    };
    let signer = Signer::from_settings(&settings)
        .map_err(|error| user_error_with_message("Failed to initialize commit signing", error))?;
    Workspace::init_with_backend(&settings, &workspace_root, backend_initializer, signer).await?;

    let relative_path = file_util::relative_path(cwd, &workspace_root);
    writeln!(
        ui.status(),
        r#"Initialized native repo in "{}""#,
        relative_path.display()
    )?;
    Ok(())
}

async fn cmd_uke_clone(
    ui: &mut Ui,
    command: &CommandHelper,
    args: &UkeCloneArgs,
) -> Result<(), CommandError> {
    reject_unsupported_global_init_options(command)?;
    let (endpoint, repository) = remote_from_clone_url(&args.source)?;
    let mut client = connect_ashi(&endpoint).await?;
    let negotiation = client
        .negotiate(&repository)
        .await
        .map_err(|error| user_error_with_message("Failed to negotiate with Ashi", error))?;
    let destination = args
        .destination
        .as_deref()
        .unwrap_or_else(|| repository.as_str());
    let workspace_root = command.cwd().join(destination);
    let workspace_root = file_util::create_or_reuse_dir(&workspace_root)
        .and_then(|()| dunce::canonicalize(&workspace_root))
        .map_err(|error| user_error_with_message("Failed to create workspace", error))?;
    let (settings, config_env) = command.settings_for_new_workspace(ui, &workspace_root)?;
    let backend_initializer: &BackendInitializer = &|_settings, store_path| {
        let backend = UkemiBackend::init(store_path)?;
        Ok(Box::new(backend) as Box<dyn Backend>)
    };
    let signer = Signer::from_settings(&settings)
        .map_err(|error| user_error_with_message("Failed to initialize commit signing", error))?;
    let (workspace, repo) =
        Workspace::init_with_backend(&settings, &workspace_root, backend_initializer, signer)
            .await?;

    let remote_name = RemoteName::new(DEFAULT_REMOTE_NAME).expect("default remote name is valid");
    let remote = Remote::new(remote_name, endpoint, repository);
    let mut file = load_repo_config(ui, &config_env)?;
    write_remote(&mut file, &remote)?;
    file.save()?;

    let mut workspace_command = command.for_workable_repo(ui, workspace, repo)?;
    fetch_remote(
        ui,
        &mut workspace_command,
        &remote,
        &mut client,
        negotiation,
        true,
    )
    .await?;
    let relative_path = file_util::relative_path(command.cwd(), &workspace_root);
    writeln!(
        ui.status(),
        r#"Cloned native repo into "{}""#,
        relative_path.display()
    )?;
    Ok(())
}

async fn cmd_uke_fetch(
    ui: &mut Ui,
    command: &CommandHelper,
    args: &UkeFetchArgs,
) -> Result<(), CommandError> {
    let mut workspace_command = command.workspace_helper(ui).await?;
    require_ukemi_backend(&workspace_command)?;
    let remote = resolve_remote(command, args.remote.as_ref())?;
    let mut client = connect_ashi(remote.endpoint()).await?;
    let negotiation = client
        .negotiate(remote.repository())
        .await
        .map_err(|error| user_error_with_message("Failed to negotiate with Ashi", error))?;
    fetch_remote(
        ui,
        &mut workspace_command,
        &remote,
        &mut client,
        negotiation,
        false,
    )
    .await
}

async fn cmd_uke_push(
    ui: &mut Ui,
    command: &CommandHelper,
    args: &UkePushArgs,
) -> Result<(), CommandError> {
    let mut workspace_command = command.workspace_helper(ui).await?;
    require_ukemi_backend(&workspace_command)?;
    ensure_push_selection(args)?;
    let remote = resolve_remote(command, args.remote.as_ref())?;
    let revision_ids = resolve_push_revisions(ui, &workspace_command, &args.revision).await?;
    let generated = resolve_generated_bookmarks(ui, &workspace_command, &remote, args).await?;
    let mut tx = workspace_command.start_transaction();
    install_generated_bookmarks(tx.repo_mut(), &generated);
    let updates = select_push_updates(tx.repo().view(), &remote, args, &revision_ids, &generated)?;
    if updates.is_empty() {
        writeln!(ui.status(), "Nothing changed.")?;
        return Ok(());
    }
    if args.dry_run {
        writeln!(
            ui.status(),
            "Would push {} native reference update(s) to {}.",
            updates.len(),
            remote.name()
        )?;
        return Ok(());
    }
    let mut client = connect_ashi(remote.endpoint()).await?;
    let negotiation = client
        .negotiate(remote.repository())
        .await
        .map_err(|error| user_error_with_message("Failed to negotiate with Ashi", error))?;
    let token = service_auth_for_push(&remote, &negotiation.service_did).await?;
    let start = v1::PushStart {
        repository_id: remote.repository().as_str().to_owned(),
        request_id: rand::random::<[u8; 32]>().to_vec(),
        expected_state_id: negotiation.state_id.clone(),
        updates: updates.iter().map(ref_update_to_wire).collect(),
    };
    let limits = TransferLimits::from_negotiation(&negotiation);
    let backend = Arc::new(
        UkemiBackend::load(&tx.base_workspace_helper().repo_path().join("store")).map_err(
            |error| user_error_with_message("Failed to open native object store", error),
        )?,
    );
    let complete = ukemi::push_from_backend(&mut client, backend, start, &token, limits)
        .await
        .map_err(|error| user_error_with_message("Failed to push to Ashi", error))?;
    if !complete.committed {
        return Err(stale_push_error(&complete.actual_refs));
    }
    set_pushed_refs(tx.repo_mut(), &remote, &updates);
    tx.finish(
        ui,
        format!("push to native remote {}", remote.name().as_str()),
    )
    .await?;
    writeln!(
        ui.status(),
        "Pushed {} native reference update(s) to {}.",
        updates.len(),
        remote.name()
    )?;
    Ok(())
}

async fn cmd_uke_remote(
    ui: &mut Ui,
    command: &CommandHelper,
    subcommand: &UkeRemoteCommand,
) -> Result<(), CommandError> {
    command.workspace_helper_no_snapshot(ui).await?;
    match subcommand {
        UkeRemoteCommand::Add(args) => {
            if remote_exists(command, &args.name) {
                return Err(user_error(format!(
                    "Native remote {} already exists",
                    args.name
                )));
            }
            let repository = RepositoryId::new(args.repository_id.clone())
                .map_err(|error| user_error_with_message("Invalid repository DID", error))?;
            let mut remote = Remote::new(args.name.clone(), args.endpoint.clone(), repository);
            if let Some(account) = &args.account {
                remote = remote.with_account(account);
            }
            let mut file = load_repo_config(ui, command.config_env())?;
            write_remote(&mut file, &remote)?;
            file.save()?;
        }
        UkeRemoteCommand::List(_) => {
            for name in configured_remote_names(command) {
                let remote = load_remote(command, &name)?;
                if let Some(account) = remote.account() {
                    writeln!(
                        ui.stdout(),
                        "{} {} {} (account: {account})",
                        remote.name(),
                        remote.endpoint(),
                        remote.repository()
                    )?;
                } else {
                    writeln!(
                        ui.stdout(),
                        "{} {} {}",
                        remote.name(),
                        remote.endpoint(),
                        remote.repository()
                    )?;
                }
            }
        }
        UkeRemoteCommand::Rename(args) => {
            if remote_exists(command, &args.new) {
                return Err(user_error(format!(
                    "Native remote {} already exists",
                    args.new
                )));
            }
            let old_remote = load_remote(command, &args.old)?;
            let mut new_remote = Remote::new(
                args.new.clone(),
                old_remote.endpoint().clone(),
                old_remote.repository().clone(),
            );
            if let Some(account) = old_remote.account() {
                new_remote = new_remote.with_account(account);
            }
            let mut file = load_repo_config(ui, command.config_env())?;
            write_remote(&mut file, &new_remote)?;
            remove_remote(&mut file, &args.old)?;
            file.save()?;
        }
        UkeRemoteCommand::Remove(args) => {
            load_remote(command, &args.name)?;
            let mut file = load_repo_config(ui, command.config_env())?;
            remove_remote(&mut file, &args.name)?;
            file.save()?;
        }
        UkeRemoteCommand::SetUrl(args) => {
            load_remote(command, &args.name)?;
            let mut file = load_repo_config(ui, command.config_env())?;
            file.set_value(remote_key(&args.name, "endpoint"), args.endpoint.as_str())
                .map_err(|error| {
                    user_error_with_message("Failed to update native remote", error)
                })?;
            file.save()?;
        }
        UkeRemoteCommand::SetAccount(args) => {
            load_remote(command, &args.name)?;
            let mut file = load_repo_config(ui, command.config_env())?;
            file.set_value(remote_key(&args.name, "account"), &args.account)
                .map_err(|error| {
                    user_error_with_message("Failed to update native remote", error)
                })?;
            file.save()?;
        }
    }
    Ok(())
}

async fn cmd_uke_auth(ui: &mut Ui, subcommand: &UkeAuthCommand) -> Result<(), CommandError> {
    if let Some(helper) = credential_command()? {
        return cmd_uke_auth_with_helper(ui, subcommand, &helper);
    }
    cmd_uke_auth_native(ui, subcommand).await
}

fn cmd_uke_auth_with_helper(
    ui: &mut Ui,
    subcommand: &UkeAuthCommand,
    helper: &CredentialCommand,
) -> Result<(), CommandError> {
    match subcommand {
        UkeAuthCommand::Login(args) => {
            let response = helper
                .execute(&CredentialRequest::Login {
                    handle: args.handle.clone(),
                })
                .map_err(|error| user_error_with_message("Ukemi login failed", error))?;
            if response.accounts.is_empty() {
                writeln!(ui.status(), "Credential helper completed login.")?;
            } else {
                writeln!(
                    ui.status(),
                    "Authenticated {}.",
                    response.accounts.join(", ")
                )?;
            }
        }
        UkeAuthCommand::List(_) => {
            let response = helper
                .execute(&CredentialRequest::List)
                .map_err(|error| user_error_with_message("Failed to list Ukemi accounts", error))?;
            for account in response.accounts {
                writeln!(ui.stdout(), "{account}")?;
            }
        }
        UkeAuthCommand::Status(args) => {
            let response = helper
                .execute(&CredentialRequest::Get {
                    account_did: args.account.clone(),
                })
                .map_err(|error| user_error_with_message("Failed to read Ukemi account", error))?;
            if response.token().is_none() {
                return Err(user_error(format!(
                    "Credential helper has no usable session for {}",
                    args.account
                )));
            }
            writeln!(ui.stdout(), "{} authenticated", args.account)?;
        }
        UkeAuthCommand::Logout(args) => {
            helper
                .execute(&CredentialRequest::Delete {
                    account_did: args.account.clone(),
                })
                .map_err(|error| user_error_with_message("Ukemi logout failed", error))?;
            writeln!(ui.status(), "Removed credentials for {}.", args.account)?;
        }
    }
    Ok(())
}

async fn cmd_uke_auth_native(ui: &mut Ui, subcommand: &UkeAuthCommand) -> Result<(), CommandError> {
    let auth = NativeAuth::new().map_err(|error| {
        user_error_with_message("Native Ukemi authentication is unavailable", error)
    })?;
    match subcommand {
        UkeAuthCommand::Login(args) => {
            let account = auth
                .login(&args.handle, |authorization_url| {
                    writeln!(
                        ui.status(),
                        "Open this URL to authenticate:\n{authorization_url}"
                    )
                    .map_err(|error| {
                        ukemi::auth::NativeAuthError::PresentAuthorization(error.to_string())
                    })
                })
                .await
                .map_err(|error| user_error_with_message("Ukemi login failed", error))?;
            writeln!(ui.status(), "Authenticated {account}.")?;
        }
        UkeAuthCommand::List(_) => {
            let accounts = auth
                .accounts()
                .await
                .map_err(|error| user_error_with_message("Failed to list Ukemi accounts", error))?;
            for account in accounts {
                writeln!(ui.stdout(), "{account}")?;
            }
        }
        UkeAuthCommand::Status(args) => {
            let has_session = auth
                .has_session(&args.account)
                .await
                .map_err(|error| user_error_with_message("Failed to read Ukemi account", error))?;
            if !has_session {
                return Err(user_error(format!(
                    "No OAuth session is stored for {}",
                    args.account
                )));
            }
            writeln!(ui.stdout(), "{} authenticated", args.account)?;
        }
        UkeAuthCommand::Logout(args) => {
            auth.logout(&args.account)
                .await
                .map_err(|error| user_error_with_message("Ukemi logout failed", error))?;
            writeln!(ui.status(), "Removed credentials for {}.", args.account)?;
        }
    }
    Ok(())
}

fn reject_unsupported_global_init_options(command: &CommandHelper) -> Result<(), CommandError> {
    if command.global_args().no_integrate_operation {
        return Err(cli_error("--no-integrate-operation is not respected"));
    }
    if command.global_args().ignore_working_copy {
        return Err(cli_error("--ignore-working-copy is not respected"));
    }
    if command.global_args().at_operation.is_some() {
        return Err(cli_error("--at-op is not respected"));
    }
    Ok(())
}

fn remote_from_clone_url(source: &str) -> Result<(RemoteEndpoint, RepositoryId), CommandError> {
    let source = source.trim_end_matches('/');
    let (endpoint, repository) = source
        .rsplit_once('/')
        .filter(|(endpoint, repository)| !endpoint.is_empty() && !repository.is_empty())
        .ok_or_else(|| user_error("Native repository URL must end in a repository DID"))?;
    let endpoint = RemoteEndpoint::new(endpoint.to_owned())
        .map_err(|error| user_error_with_message("Invalid native repository URL", error))?;
    let repository = RepositoryId::new(repository)
        .map_err(|error| user_error_with_message("Invalid repository DID in URL", error))?;
    Ok((endpoint, repository))
}

async fn fetch_remote(
    ui: &mut Ui,
    workspace_command: &mut crate::cli_util::WorkspaceCommandHelper,
    remote: &Remote,
    client: &mut AshiClient,
    negotiation: v1::NegotiateResponse,
    clone: bool,
) -> Result<(), CommandError> {
    let limits = TransferLimits::from_negotiation(&negotiation);
    let start = v1::FetchStart {
        repository_id: remote.repository().as_str().to_owned(),
        expected_state_id: negotiation.state_id,
        refs: negotiation.refs,
        known_roots: Vec::new(),
    };
    let backend = Arc::new(
        UkemiBackend::load(&workspace_command.repo_path().join("store")).map_err(|error| {
            user_error_with_message("Failed to open native object store", error)
        })?,
    );
    let complete = ukemi::fetch_into_backend(client, backend, start, limits)
        .await
        .map_err(|error| user_error_with_message("Failed to fetch from Ashi", error))?;
    apply_fetched_refs(
        ui,
        workspace_command,
        remote,
        &complete.refs,
        clone.then_some(negotiation.default_bookmark.as_str()),
    )
    .await
}

async fn apply_fetched_refs(
    ui: &mut Ui,
    workspace_command: &mut crate::cli_util::WorkspaceCommandHelper,
    remote: &Remote,
    references: &[v1::Ref],
    checkout_bookmark: Option<&str>,
) -> Result<(), CommandError> {
    let incoming = parse_fetched_refs(references)?;
    let remote_name = JjRemoteName::new(remote.name().as_str());
    let mut keys = incoming.keys().cloned().collect::<BTreeSet<_>>();
    keys.extend(
        workspace_command
            .repo()
            .view()
            .remote_bookmarks(remote_name)
            .map(|(name, _)| (RefKind::Bookmark, name.as_str().to_owned())),
    );
    keys.extend(
        workspace_command
            .repo()
            .view()
            .remote_tags(remote_name)
            .map(|(name, _)| (RefKind::Tag, name.as_str().to_owned())),
    );

    let mut tx = workspace_command.start_transaction();
    let mut head_ids = BTreeSet::new();
    for target in incoming.values() {
        head_ids.extend(target.added_ids().cloned());
    }
    let mut head_commits = Vec::with_capacity(head_ids.len());
    for id in head_ids {
        head_commits.push(tx.repo().store().get_commit_async(&id).await?);
    }
    tx.repo_mut().index_commits(&head_commits).await?;
    tx.repo_mut().add_heads(&head_commits).await?;

    for (kind, name) in keys {
        let name = RefName::new(&name);
        let target = incoming
            .get(&(kind, name.as_str().to_owned()))
            .cloned()
            .unwrap_or_else(RefTarget::absent);
        match kind {
            RefKind::Bookmark => {
                update_remote_bookmark(tx.repo_mut(), name, remote_name, target)?;
            }
            RefKind::Tag => {
                update_remote_tag(tx.repo_mut(), name, remote_name, target)?;
            }
        }
    }

    if let Some(name) = checkout_bookmark.filter(|name| !name.is_empty()) {
        let symbol = RefName::new(name).to_remote_symbol(remote_name);
        if tx.repo().view().get_remote_bookmark(symbol).is_present() {
            tx.repo_mut().track_remote_bookmark(symbol)?;
            if let Some(commit_id) = tx
                .repo()
                .view()
                .get_remote_bookmark(symbol)
                .target
                .as_normal()
                .cloned()
            {
                let commit = tx.repo().store().get_commit_async(&commit_id).await?;
                tx.check_out(&commit)?;
            }
        }
    }

    tx.finish(
        ui,
        format!("fetch from native remote {}", remote.name().as_str()),
    )
    .await?;
    writeln!(
        ui.status(),
        "Fetched {} native reference(s) from {}.",
        references.len(),
        remote.name()
    )?;
    Ok(())
}

fn parse_fetched_refs(
    references: &[v1::Ref],
) -> Result<BTreeMap<(RefKind, String), RefTarget>, CommandError> {
    let mut parsed = BTreeMap::new();
    for reference in references {
        let (kind, name, target) = reference_from_wire(reference).map_err(|error| {
            user_error_with_message("Ashi returned an invalid reference", error)
        })?;
        let key = (kind, name.as_str().to_owned());
        if parsed.insert(key, native_ref_target(&target)).is_some() {
            return Err(user_error(format!(
                "Ashi returned duplicate {:?} reference {:?}",
                kind,
                name.as_str()
            )));
        }
    }
    Ok(parsed)
}

fn native_ref_target(target: &NativeRefTarget) -> RefTarget {
    let terms = target
        .terms()
        .iter()
        .map(|term| {
            term.as_ref()
                .map(|commit| CommitId::from_bytes(commit.as_bytes()))
        })
        .collect::<Vec<_>>();
    RefTarget::from_merge(Merge::from_vec(terms))
}

fn update_remote_bookmark(
    repo: &mut jj_lib::repo::MutableRepo,
    name: &RefName,
    remote_name: &JjRemoteName,
    target: RefTarget,
) -> Result<(), CommandError> {
    let symbol = name.to_remote_symbol(remote_name);
    let old = repo.get_remote_bookmark(symbol);
    let base_target = old.tracked_target().clone();
    let state = if old == *RemoteRef::absent_ref() {
        RemoteRefState::New
    } else {
        old.state
    };
    if state == RemoteRefState::Tracked {
        repo.merge_local_bookmark(name, &base_target, &target)?;
    }
    repo.set_remote_bookmark(symbol, RemoteRef { target, state });
    Ok(())
}

fn update_remote_tag(
    repo: &mut jj_lib::repo::MutableRepo,
    name: &RefName,
    remote_name: &JjRemoteName,
    target: RefTarget,
) -> Result<(), CommandError> {
    let symbol = name.to_remote_symbol(remote_name);
    let old = repo.get_remote_tag(symbol);
    let base_target = old.tracked_target().clone();
    let state = if old == *RemoteRef::absent_ref() {
        RemoteRefState::Tracked
    } else {
        old.state
    };
    if state == RemoteRefState::Tracked {
        repo.merge_local_tag(name, &base_target, &target)?;
    }
    repo.set_remote_tag(symbol, RemoteRef { target, state });
    Ok(())
}

#[derive(Clone, Debug)]
struct GeneratedBookmark {
    name: RefNameBuf,
    target: CommitId,
}

async fn resolve_push_revisions(
    ui: &Ui,
    workspace_command: &crate::cli_util::WorkspaceCommandHelper,
    revisions: &[String],
) -> Result<BTreeSet<CommitId>, CommandError> {
    let revisions = revisions
        .iter()
        .cloned()
        .map(RevisionArg::from)
        .collect::<Vec<_>>();
    Ok(workspace_command
        .resolve_revsets_ordered(ui, &revisions)
        .await?
        .into_iter()
        .collect())
}

async fn resolve_generated_bookmarks(
    ui: &Ui,
    workspace_command: &crate::cli_util::WorkspaceCommandHelper,
    remote: &Remote,
    args: &UkePushArgs,
) -> Result<Vec<GeneratedBookmark>, CommandError> {
    let mut generated = BTreeMap::<RefNameBuf, (CommitId, bool)>::new();
    let changes = args
        .change
        .iter()
        .cloned()
        .map(RevisionArg::from)
        .collect::<Vec<_>>();
    if !changes.is_empty() {
        let commit_ids = workspace_command.resolve_some_revsets(ui, &changes).await?;
        let mut commits = Vec::with_capacity(commit_ids.len());
        for id in commit_ids {
            commits.push(
                workspace_command
                    .repo()
                    .store()
                    .get_commit_async(&id)
                    .await?,
            );
        }
        let template_text = workspace_command
            .settings()
            .get_string("templates.git_push_bookmark")?;
        let template = workspace_command.parse_commit_template(ui, &template_text)?;
        for commit in commits {
            let output = template.format_plain_text(&commit);
            let name = String::from_utf8(output).map_err(|error| {
                user_error_with_message(
                    "Invalid character in generated bookmark name",
                    error.utf8_error(),
                )
            })?;
            if name.is_empty() {
                return Err(user_error("Empty bookmark name generated for --change"));
            }
            insert_generated_bookmark(
                &mut generated,
                RefNameBuf::from(name),
                commit.id().clone(),
                false,
            )?;
        }
    }

    for definition in &args.named {
        let (name, revision) = parse_named_push_bookmark(definition)?;
        let commit = workspace_command.resolve_single_rev(ui, &revision).await?;
        insert_generated_bookmark(&mut generated, name, commit.id().clone(), true)?;
    }

    let remote_name = JjRemoteName::new(remote.name().as_str());
    let view = workspace_command.repo().view();
    for (name, (target, require_new)) in &generated {
        let local = view.get_local_bookmark(name);
        if *require_new && local.is_present() {
            return Err(user_error(format!(
                "Bookmark already exists: {}",
                name.as_symbol()
            )));
        }
        if !*require_new && local.is_present() && local.as_normal() != Some(target) {
            return Err(user_error(format!(
                "Generated bookmark already points elsewhere: {}",
                name.as_symbol()
            )));
        }
        let observed = view.get_remote_bookmark(name.to_remote_symbol(remote_name));
        if *require_new && (observed.is_present() || observed.is_tracked()) {
            return Err(user_error(format!(
                "Remote bookmark already exists: {}@{}",
                name.as_symbol(),
                remote.name()
            )));
        }
    }

    Ok(generated
        .into_iter()
        .map(|(name, (target, _))| GeneratedBookmark { name, target })
        .collect())
}

fn insert_generated_bookmark(
    generated: &mut BTreeMap<RefNameBuf, (CommitId, bool)>,
    name: RefNameBuf,
    target: CommitId,
    require_new: bool,
) -> Result<(), CommandError> {
    if let Some((existing_target, existing_require_new)) = generated.get_mut(&name) {
        if *existing_target != target {
            return Err(user_error(format!(
                "Generated bookmark name {} resolves to multiple revisions",
                name.as_symbol()
            )));
        }
        *existing_require_new |= require_new;
    } else {
        generated.insert(name, (target, require_new));
    }
    Ok(())
}

fn parse_named_push_bookmark(definition: &str) -> Result<(RefNameBuf, RevisionArg), CommandError> {
    let Some((name, revision)) = definition.split_once('=') else {
        return Err(cli_error(format!(
            "Named native push target {definition:?} must use NAME=REVISION"
        )));
    };
    if name.is_empty() || revision.is_empty() {
        return Err(cli_error(format!(
            "Named native push target {definition:?} must have a non-empty name and revision"
        )));
    }
    let name = parse_bookmark_name(name)
        .map_err(|error| cli_error(format!("Invalid named bookmark: {error}")))?;
    Ok((name, RevisionArg::from(revision.to_owned())))
}

fn install_generated_bookmarks(
    repo: &mut jj_lib::repo::MutableRepo,
    generated: &[GeneratedBookmark],
) {
    for bookmark in generated {
        repo.set_local_bookmark_target(&bookmark.name, RefTarget::normal(bookmark.target.clone()));
    }
}

fn select_push_updates(
    view: &jj_lib::view::View,
    remote: &Remote,
    args: &UkePushArgs,
    revision_ids: &BTreeSet<CommitId>,
    generated: &[GeneratedBookmark],
) -> Result<Vec<NativeRefUpdate>, CommandError> {
    let remote_name = JjRemoteName::new(remote.name().as_str());
    let mut keys = BTreeSet::new();

    keys.extend(
        generated
            .iter()
            .map(|bookmark| (RefKind::Bookmark, bookmark.name.as_str().to_owned())),
    );
    for name in &args.bookmark {
        keys.insert((RefKind::Bookmark, name.clone()));
    }
    for name in &args.tag {
        keys.insert((RefKind::Tag, name.clone()));
    }
    if args.all {
        keys.extend(
            view.local_bookmarks()
                .map(|(name, _)| (RefKind::Bookmark, name.as_str().to_owned())),
        );
        keys.extend(
            view.local_tags()
                .map(|(name, _)| (RefKind::Tag, name.as_str().to_owned())),
        );
    }
    if !revision_ids.is_empty() {
        keys.extend(
            view.local_bookmarks()
                .filter(|(_, target)| target.added_ids().any(|id| revision_ids.contains(id)))
                .map(|(name, _)| (RefKind::Bookmark, name.as_str().to_owned())),
        );
        keys.extend(
            view.local_tags()
                .filter(|(_, target)| target.added_ids().any(|id| revision_ids.contains(id)))
                .map(|(name, _)| (RefKind::Tag, name.as_str().to_owned())),
        );
    }
    if args.tracked || args.deleted {
        for (name, remote_ref) in view.remote_bookmarks(remote_name) {
            let local = view.get_local_bookmark(name);
            if remote_ref.is_tracked()
                && ((args.tracked && local.is_present()) || (args.deleted && local.is_absent()))
            {
                keys.insert((RefKind::Bookmark, name.as_str().to_owned()));
            }
        }
        for (name, remote_ref) in view.remote_tags(remote_name) {
            let local = view.get_local_tag(name);
            if remote_ref.is_tracked()
                && ((args.tracked && local.is_present()) || (args.deleted && local.is_absent()))
            {
                keys.insert((RefKind::Tag, name.as_str().to_owned()));
            }
        }
    }

    let mut updates = Vec::new();
    for (kind, name) in keys {
        let jj_name = RefName::new(&name);
        let (local, observed) = match kind {
            RefKind::Bookmark => {
                let symbol = jj_name.to_remote_symbol(remote_name);
                (
                    view.get_local_bookmark(jj_name),
                    &view.get_remote_bookmark(symbol).target,
                )
            }
            RefKind::Tag => {
                let symbol = jj_name.to_remote_symbol(remote_name);
                (
                    view.get_local_tag(jj_name),
                    &view.get_remote_tag(symbol).target,
                )
            }
        };
        if local.is_absent() && observed.is_absent() {
            return Err(user_error(format!(
                "No local or observed remote {kind:?} named {name:?}"
            )));
        }
        if local == observed {
            continue;
        }
        updates.push(NativeRefUpdate {
            kind,
            name: NativeRefName::new(name)
                .map_err(|error| user_error_with_message("Invalid native reference name", error))?,
            expected: native_push_target(observed, "observed remote")?,
            target: native_push_target(local, "local")?,
        });
    }
    Ok(updates)
}

fn native_push_target(
    target: &RefTarget,
    description: &str,
) -> Result<NativeRefTarget, CommandError> {
    if target.is_absent() {
        return Ok(NativeRefTarget::absent());
    }
    let Some(commit_id) = target.as_normal() else {
        return Err(user_error(format!(
            "Cannot push conflicted {description} reference target"
        )));
    };
    let commit_id = NativeCommitId::from_bytes(commit_id.as_bytes()).map_err(|error| {
        user_error_with_message("Native reference has an invalid commit ID", error)
    })?;
    Ok(NativeRefTarget::normal(commit_id))
}

async fn connect_ashi(endpoint: &RemoteEndpoint) -> Result<AshiClient, CommandError> {
    let Some(path) = extra_ca_path()? else {
        return AshiClient::connect(endpoint)
            .await
            .map_err(|error| user_error_with_message("Failed to connect to Ashi", error));
    };
    let pem = read_extra_ca(&path)?;
    match AshiClient::connect_with_extra_ca(endpoint, &pem).await {
        Ok(client) => Ok(client),
        Err(error @ TransportError::InvalidExtraCa { .. }) => Err(user_error_with_message(
            "Invalid additional Ashi CA certificate",
            error,
        )),
        Err(error) => Err(user_error_with_message("Failed to connect to Ashi", error)),
    }
}

fn extra_ca_path() -> Result<Option<PathBuf>, CommandError> {
    let Some(value) = env::var_os(EXTRA_CA_ENV) else {
        return Ok(None);
    };
    let value = value
        .into_string()
        .map_err(|_| user_error(format!("{EXTRA_CA_ENV} contains non-Unicode characters")))?;
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(user_error(format!(
            "{EXTRA_CA_ENV} must be an absolute path"
        )));
    }
    Ok(Some(path))
}

fn read_extra_ca(path: &Path) -> Result<Vec<u8>, CommandError> {
    let mut file = File::open(path).map_err(|error| {
        user_error_with_message(
            format!(
                "Failed to read additional Ashi CA certificate {}",
                path.display()
            ),
            error,
        )
    })?;
    if file
        .metadata()
        .is_ok_and(|metadata| metadata.len() > MAX_EXTRA_CA_BYTES)
    {
        return Err(extra_ca_too_large(path));
    }
    let mut pem = Vec::new();
    std::io::Read::take(&mut file, MAX_EXTRA_CA_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|error| {
            user_error_with_message(
                format!(
                    "Failed to read additional Ashi CA certificate {}",
                    path.display()
                ),
                error,
            )
        })?;
    if pem.len() as u64 > MAX_EXTRA_CA_BYTES {
        return Err(extra_ca_too_large(path));
    }
    Ok(pem)
}

fn extra_ca_too_large(path: &Path) -> CommandError {
    user_error(format!(
        "Additional Ashi CA certificate {} exceeds the 1 MiB limit",
        path.display()
    ))
}

async fn service_auth_for_push(remote: &Remote, service_did: &str) -> Result<String, CommandError> {
    let account = remote.account().ok_or_else(|| {
        user_error(format!(
            "Native remote {} has no account; configure one with `jj uke remote add --account`",
            remote.name()
        ))
    })?;
    if let Some(helper) = credential_command()? {
        let response = helper
            .execute(&CredentialRequest::ServiceAuth {
                account_did: account.to_owned(),
                audience: service_did.to_owned(),
                method: ukemi::auth::SERVICE_AUTH_METHOD.to_owned(),
            })
            .map_err(|error| {
                user_error_with_message("Credential helper failed to authorize native push", error)
            })?;
        return response
            .token()
            .map(str::to_owned)
            .ok_or_else(|| user_error("Credential helper returned no native service-auth token"));
    }
    let auth = NativeAuth::new().map_err(|error| {
        user_error_with_message("Native Ukemi authentication is unavailable", error)
    })?;
    auth.service_auth_for_push(account, service_did)
        .await
        .map(|token| token.expose_secret().to_owned())
        .map_err(|error| user_error_with_message("Failed to authorize native push", error))
}

fn stale_push_error(actual_refs: &[v1::Ref]) -> CommandError {
    let actual = actual_refs
        .iter()
        .filter_map(|reference| {
            reference_from_wire(reference)
                .ok()
                .map(|(kind, name, target)| format!("{kind:?} {}={target:?}", name.as_str()))
        })
        .collect::<Vec<_>>();
    if actual.is_empty() {
        user_error("Ashi rejected the push because its reference leases are stale")
    } else {
        user_error(format!(
            "Ashi rejected stale reference leases; actual refs: {}",
            actual.join(", ")
        ))
    }
}

fn set_pushed_refs(
    repo: &mut jj_lib::repo::MutableRepo,
    remote: &Remote,
    updates: &[NativeRefUpdate],
) {
    let remote_name = JjRemoteName::new(remote.name().as_str());
    for update in updates {
        let name = RefName::new(update.name.as_str());
        let target = native_ref_target(&update.target);
        let remote_ref = RemoteRef {
            target,
            state: RemoteRefState::Tracked,
        };
        match update.kind {
            RefKind::Bookmark => {
                repo.set_remote_bookmark(name.to_remote_symbol(remote_name), remote_ref);
            }
            RefKind::Tag => {
                repo.set_remote_tag(name.to_remote_symbol(remote_name), remote_ref);
            }
        }
    }
}

fn require_ukemi_backend(
    workspace_command: &crate::cli_util::WorkspaceCommandHelper,
) -> Result<(), CommandError> {
    let backend_name = workspace_command.repo().store().backend().name();
    if backend_name != UkemiBackend::name() {
        return Err(user_error(format!(
            "`jj uke` requires an Ukemi-backed repository; this repository uses {backend_name:?}"
        )));
    }
    Ok(())
}

fn ensure_push_selection(args: &UkePushArgs) -> Result<(), CommandError> {
    let selection = publication_selection(args)?;
    if selection.is_empty() {
        return Err(user_error(
            "Nothing selected for native push; use --bookmark, --tag, --revision, --change, \
             --named, --all, --tracked, or --deleted",
        ));
    }
    Ok(())
}

fn publication_selection(args: &UkePushArgs) -> Result<PublicationSelection, CommandError> {
    for definition in &args.named {
        let Some((name, revision)) = definition.split_once('=') else {
            return Err(user_error(format!(
                "Named native push target {definition:?} must use NAME=REVISION"
            )));
        };
        if name.is_empty() || revision.is_empty() {
            return Err(user_error(format!(
                "Named native push target {definition:?} must have a non-empty name and revision"
            )));
        }
    }
    Ok(PublicationSelection {
        bookmarks: args.bookmark.iter().cloned().collect::<BTreeSet<_>>(),
        tags: args.tag.iter().cloned().collect::<BTreeSet<_>>(),
        revisions: args.revision.clone(),
        changes: args.change.clone(),
        named: args.named.clone(),
        all: args.all,
        tracked: args.tracked,
        deleted: args.deleted,
    })
}

fn resolve_remote(
    command: &CommandHelper,
    requested: Option<&RemoteName>,
) -> Result<Remote, CommandError> {
    if let Some(name) = requested {
        return load_remote(command, name);
    }
    let names = configured_remote_names(command);
    match names.as_slice() {
        [] => Err(user_error(
            "No native remotes are configured; use `jj uke remote add`",
        )),
        [name] => load_remote(command, name),
        _ => {
            let origin =
                RemoteName::new(DEFAULT_REMOTE_NAME).expect("default remote name is valid");
            if names.contains(&origin) {
                load_remote(command, &origin)
            } else {
                Err(user_error(
                    "Multiple native remotes are configured; specify one explicitly",
                ))
            }
        }
    }
}

fn configured_remote_names(command: &CommandHelper) -> Vec<RemoteName> {
    command
        .settings()
        .table_keys("uke.remotes")
        .filter_map(|name| RemoteName::new(name).ok())
        .collect()
}

fn remote_exists(command: &CommandHelper, name: &RemoteName) -> bool {
    configured_remote_names(command).contains(name)
}

fn load_remote(command: &CommandHelper, name: &RemoteName) -> Result<Remote, CommandError> {
    let endpoint = command
        .settings()
        .get_string(remote_key(name, "endpoint"))
        .optional()?
        .ok_or_else(|| user_error(format!("Native remote {name} does not exist")))?;
    let endpoint = RemoteEndpoint::new(endpoint)
        .map_err(|error| user_error_with_message("Invalid native remote endpoint", error))?;
    let repository = command
        .settings()
        .get_string(remote_key(name, "repository"))?;
    let repository = RepositoryId::new(repository)
        .map_err(|error| user_error_with_message("Invalid native repository DID", error))?;
    let account = command
        .settings()
        .get_string(remote_key(name, "account"))
        .optional()?;
    let mut remote = Remote::new(name.clone(), endpoint, repository);
    if let Some(account) = account {
        remote = remote.with_account(account);
    }
    Ok(remote)
}

fn remote_key<'a>(name: &'a RemoteName, field: &'a str) -> [&'a str; 4] {
    ["uke", "remotes", name.as_str(), field]
}

fn load_repo_config(ui: &Ui, config_env: &ConfigEnv) -> Result<ConfigFile, CommandError> {
    let path = config_env
        .repo_config_path(ui)?
        .ok_or_else(|| user_error("No repository configuration path is available"))?;
    Ok(ConfigFile::load_or_empty(ConfigSource::Repo, path)?)
}

fn write_remote(file: &mut ConfigFile, remote: &Remote) -> Result<(), CommandError> {
    file.set_value(
        remote_key(remote.name(), "endpoint"),
        remote.endpoint().as_str(),
    )
    .map_err(|error| user_error_with_message("Failed to write native remote", error))?;
    file.set_value(
        remote_key(remote.name(), "repository"),
        remote.repository().as_str(),
    )
    .map_err(|error| user_error_with_message("Failed to write native remote", error))?;
    if let Some(account) = remote.account() {
        file.set_value(remote_key(remote.name(), "account"), account)
            .map_err(|error| user_error_with_message("Failed to write native remote", error))?;
    }
    Ok(())
}

fn remove_remote(file: &mut ConfigFile, name: &RemoteName) -> Result<(), CommandError> {
    let root = file.data_mut().as_table_mut();
    let removed = root
        .get_mut("uke")
        .and_then(toml_edit::Item::as_table_like_mut)
        .and_then(|uke| uke.get_mut("remotes"))
        .and_then(toml_edit::Item::as_table_like_mut)
        .and_then(|remotes| remotes.remove(name.as_str()));
    if removed.is_none() {
        return Err(user_error(format!("Native remote {name} does not exist")));
    }
    Ok(())
}

fn credential_command() -> Result<Option<CredentialCommand>, CommandError> {
    let Some(value) = env::var_os(CREDENTIAL_COMMAND_ENV) else {
        return Ok(None);
    };
    let value = value.into_string().map_err(|_| {
        user_error(format!(
            "{CREDENTIAL_COMMAND_ENV} contains non-Unicode characters"
        ))
    })?;
    let words = shlex::split(&value)
        .filter(|words| !words.is_empty())
        .ok_or_else(|| user_error(format!("{CREDENTIAL_COMMAND_ENV} is empty or invalid")))?;
    Ok(Some(CredentialCommand::new(
        words[0].clone(),
        words.into_iter().skip(1),
    )))
}

#[cfg(test)]
mod tests {
    use garami::protocol::convert::reference_to_wire;
    use garami::{
        CommitId as NativeCommitId, RefKind, RefName as NativeRefName, RefTarget as NativeRefTarget,
    };
    use jj_lib::backend::CommitId;

    use super::{
        UkePushArgs, create_uke_runtime, ensure_push_selection, parse_fetched_refs,
        remote_from_clone_url,
    };

    #[test]
    fn uke_runtime_provides_tokio_io_and_time_drivers() {
        let runtime = create_uke_runtime().unwrap();
        runtime.block_on(async {
            assert!(tokio::runtime::Handle::try_current().is_ok());
            assert!(
                tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>(),)
                    .await
                    .is_err()
            );
            let _error = tokio::net::TcpStream::connect("127.0.0.1:0")
                .await
                .unwrap_err();
        });
    }

    #[test]
    fn command_tree_accepts_the_complete_native_push_surface() {
        let app = super::super::default_app();
        app.clone().debug_assert();
        let matches = app
            .try_get_matches_from([
                "jj",
                "uke",
                "push",
                "--bookmark",
                "main",
                "--tag",
                "v1",
                "--revision",
                "trunk()..@",
                "--change",
                "zzzz",
                "--named",
                "release=@",
                "--all",
                "--tracked",
                "--deleted",
                "--dry-run",
            ])
            .unwrap();

        assert_eq!(matches.subcommand_name(), Some("uke"));
    }

    #[test]
    fn push_requires_an_explicit_publication_selection() {
        let args = UkePushArgs {
            remote: None,
            bookmark: Vec::new(),
            tag: Vec::new(),
            revision: Vec::new(),
            change: Vec::new(),
            named: Vec::new(),
            all: false,
            tracked: false,
            deleted: false,
            dry_run: true,
        };

        assert!(ensure_push_selection(&args).is_err());
    }

    #[test]
    fn clone_urls_separate_the_ashi_endpoint_and_repository_identity() {
        let (endpoint, repository) =
            remote_from_clone_url("https://knot.example/did:plc:repo").unwrap();

        assert_eq!(endpoint.as_str(), "https://knot.example");
        assert_eq!(repository.as_str(), "did:plc:repo");
    }

    #[test]
    fn fetched_refs_preserve_native_commit_ids() {
        let native_id = NativeCommitId::from_digest([7; 64]);
        let name = NativeRefName::new("main").unwrap();
        let reference = reference_to_wire(
            RefKind::Bookmark,
            &name,
            &NativeRefTarget::normal(native_id),
        );

        let parsed = parse_fetched_refs(&[reference]).unwrap();

        assert_eq!(
            parsed[&(RefKind::Bookmark, "main".to_owned())].as_normal(),
            Some(&CommitId::new(vec![7; 64]))
        );
    }

    #[test]
    fn fetched_refs_reject_duplicate_names_in_one_namespace() {
        let name = NativeRefName::new("main").unwrap();
        let reference = reference_to_wire(RefKind::Bookmark, &name, &NativeRefTarget::absent());

        assert!(parse_fetched_refs(&[reference.clone(), reference]).is_err());
    }
}
