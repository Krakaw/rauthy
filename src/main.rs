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

    let mut config = Config::new().await?;
    match cli::mutation_from(&matches)? {
        Some(mutation) => deliver(&mut config, mutation).await,
        None => start(config).await,
    }
}

/// Hands the change to a running server when there is one, so that the server remains the only
/// writer of the auth file. With nothing listening there is no in-memory state to contradict, so
/// editing the file directly is safe.
async fn deliver(config: &mut Config, mutation: Mutation) -> Result<(), RauthyError> {
    match client::send(config.listen, config.admin_token.as_deref(), &mutation).await? {
        Delivery::Applied => log::info!("Server applied: {}", mutation),
        Delivery::NothingListening => {
            log::info!("No server running, editing the auth file: {}", mutation);
            config.apply([mutation]).await?;
        }
    }
    Ok(())
}
