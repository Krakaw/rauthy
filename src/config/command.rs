use crate::config::auth_options::Username;
use crate::error::RauthyError;
use serde::{Deserialize, Serialize};
use std::fmt::Formatter;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// How long a command may run before it is killed. Nothing waits on the result, so the only
/// purpose of a bound is to stop a command that will never finish from holding a slot forever.
const TIMEOUT: Duration = Duration::from_secs(30);

/// How many commands may be running at once, across every user.
///
/// Commands are started and not waited for, which is what keeps them off the auth path - but it
/// also means nothing else limits how many pile up. A caller who can authenticate repeatedly
/// would otherwise be able to ask for an unbounded number of processes.
const CONCURRENCY: usize = 32;

fn slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| Semaphore::new(CONCURRENCY))
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct UserCommand {
    pub name: Option<String>,
    pub path: Option<String>,
    pub command: String,
}

impl UserCommand {
    /// Starts the command and stops caring about it.
    ///
    /// Detached deliberately. The auth decision does not depend on what the command does, and
    /// nginx is waiting on that decision: run to completion here and a command that takes five
    /// seconds takes every auth check on the site with it, because it blocked the runtime thread
    /// while the config lock was still held.
    pub fn spawn(&self, user: &Username) {
        let command = self.clone();
        let user = user.clone();
        tokio::spawn(async move {
            let Ok(_slot) = slots().try_acquire() else {
                log::warn!(
                    "Not running `{}` for {}: {} commands are already running",
                    command,
                    user,
                    CONCURRENCY
                );
                return;
            };
            log::debug!("Running `{}` for {}", command, user);
            if let Err(e) = command.run().await {
                // Loud, because nothing else notices. The result reaches no response and no
                // caller, so a command that silently fails looks exactly like one that worked.
                log::error!("Command `{}` for {} failed: {}", command, user, e);
            }
        });
    }

    async fn run(&self) -> Result<(), RauthyError> {
        // Through a shell, so a command means what it says and what `Display` prints: with its
        // arguments, its quoting, its redirections. Passing the whole string to `Command::new`
        // looked for a program whose *name* contained the spaces and the arguments, which is why
        // every example in the readme did nothing at all.
        let mut command = Command::new("sh");
        command.arg("-c").arg(&self.command);
        if let Some(current_dir) = &self.path {
            command.current_dir(current_dir);
        }
        // So that a command still running when the timeout fires is killed rather than orphaned.
        command.kill_on_drop(true);

        let output = timeout(TIMEOUT, command.output())
            .await
            .map_err(|_| RauthyError::Command(format!("it was still running after {TIMEOUT:?}")))?
            .map_err(|e| RauthyError::Command(e.to_string()))?;

        if !output.status.success() {
            return Err(RauthyError::Command(format!(
                "it exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        log::trace!(
            "`{}` wrote {:?}",
            self,
            String::from_utf8_lossy(&output.stdout)
        );
        Ok(())
    }
}

impl std::fmt::Display for UserCommand {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cd {} && {}",
            self.path.as_ref().unwrap_or(&".".to_string()),
            self.command
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn command(script: &str) -> UserCommand {
        UserCommand {
            name: None,
            path: None,
            command: script.to_string(),
        }
    }

    /// Every documented example has arguments, and none of them ran.
    #[tokio::test]
    async fn a_command_runs_with_its_arguments() {
        let dir = std::env::temp_dir().join("rauthy-command-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran.txt");

        command(&format!("echo \"my command\" > {}", marker.display()))
            .run()
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "my command");

        // and `path` is where it runs
        let mut relative = command("echo here > relative.txt");
        relative.path = Some(dir.display().to_string());
        relative.run().await.unwrap();
        assert!(dir.join("relative.txt").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    /// The result reaches nobody, so a failure that is not logged is a failure nobody sees.
    #[tokio::test]
    async fn a_command_that_fails_says_why() {
        let refused = command("exit 3").run().await.unwrap_err().to_string();
        assert!(refused.contains("exit"), "{}", refused);

        let complained = command("echo the reason >&2; exit 1")
            .run()
            .await
            .unwrap_err()
            .to_string();
        assert!(complained.contains("the reason"), "{}", complained);
    }
}
