use crate::error::RauthyError::ConfigError;
use std::error::Error;
use std::fmt::{Display, Formatter, Result};

#[derive(Debug)]
pub enum RauthyError {
    CommandError(String),
    ConfigError(String),
    RegexError(String),
}

impl Error for RauthyError {}

impl Display for RauthyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            RauthyError::CommandError(s) => write!(f, "Command Execution Error: {}", s),
            RauthyError::ConfigError(s) => write!(f, "Config Error: {}", s),
            RauthyError::RegexError(s) => write!(f, "Regex Error: {}", s),
        }
    }
}

impl From<std::io::Error> for RauthyError {
    fn from(e: std::io::Error) -> Self {
        ConfigError(e.to_string())
    }
}

impl From<serde_json::Error> for RauthyError {
    fn from(e: serde_json::Error) -> Self {
        ConfigError(e.to_string())
    }
}

impl From<regex::Error> for RauthyError {
    fn from(e: regex::Error) -> Self {
        Self::RegexError(e.to_string())
    }
}
// warp provides a blanket `impl<T: Reject> From<T> for Rejection`, so `?` on a RauthyError
// inside a handler already converts.
impl warp::reject::Reject for RauthyError {}
