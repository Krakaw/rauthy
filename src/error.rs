use std::error::Error;
use std::fmt::{Display, Formatter, Result};

#[derive(Debug)]
pub enum RauthyError {
    Command(String),
    Config(String),
    Client(String),
    Database(String),
}

impl Error for RauthyError {}

impl Display for RauthyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            RauthyError::Command(s) => write!(f, "Command Execution Error: {}", s),
            RauthyError::Config(s) => write!(f, "Config Error: {}", s),
            RauthyError::Database(s) => write!(f, "Database Error: {}", s),
            RauthyError::Client(s) => write!(f, "Client Error: {}", s),
        }
    }
}

impl From<std::io::Error> for RauthyError {
    fn from(e: std::io::Error) -> Self {
        Self::Config(e.to_string())
    }
}

impl From<rusqlite::Error> for RauthyError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e.to_string())
    }
}

impl From<serde_json::Error> for RauthyError {
    fn from(e: serde_json::Error) -> Self {
        Self::Config(e.to_string())
    }
}

// warp provides a blanket `impl<T: Reject> From<T> for Rejection`, so `?` on a RauthyError
// inside a handler already converts.
impl warp::reject::Reject for RauthyError {}
