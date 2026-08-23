mod cli;
mod client;
mod config;
mod error;
mod protocol;
mod server;

use crate::client::Delivery;
use crate::config::mutation::Mutation;
use crate::error::RauthyError;
use crate::server::start;
use config::Config;
use env_logger::Env;

#[tokio::main]
async fn main() -> Result<(), RauthyError> {
    // Before the logger, so RUST_LOG works from .env too. Config::new() calls this again; it's a no-op.
    dotenvy::dotenv().ok();
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    let matches = cli::command().get_matches();

    let mut config = Config::from_env().await?;
    if cli::is_healthcheck(&matches) {
        return client::healthcheck(config.health_listen).await;
    }
    match cli::mutation_from(&matches) {
        Some(mutation) => deliver(&mut config, mutation).await,
        None => {
            config.load().await?;
            // Before the server is up, so that the endpoints which change state are never served
            // without a secret in front of them.
            config.ensure_admin_token().await?;
            start(config).await
        }
    }
}

/// Hands the change to a running server when there is one, so that the server remains the only
/// writer of the auth file. With nothing listening there is no in-memory state to contradict, so
/// editing the file directly is safe.
async fn deliver(config: &mut Config, mutation: Mutation) -> Result<(), RauthyError> {
    // Asked here as well as by the server, so that the answer is the same whether or not
    // something is listening - a change refused by one is not a change accepted by the other.
    mutation.validate().map_err(RauthyError::Config)?;
    match client::send(config.listen, config.admin_token.as_deref(), &mutation).await? {
        Delivery::Applied => log::info!("Server applied: {}", mutation),
        Delivery::NothingListening => {
            // Only now is the file ours to read: with a server up it owns both the file and the
            // state, and we never touched either.
            config.load().await?;
            log::info!("No server running, editing the auth file: {}", mutation);
            config.apply([mutation]).await?;
        }
    }
    Ok(())
}
