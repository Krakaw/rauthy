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

/// The environment a command is given, beyond what it is told about the user.
///
/// Everything else is cleared. Rauthy's own environment holds ADMIN_TOKEN, and whatever else is
/// in a .env or a systemd EnvironmentFile, and the command runs as the user who can read the auth
/// file - so a command handed the whole environment is a way to read every secret rauthy has. A
/// command that needs something else can be given it in the command string, where the operator
/// writing it can see what they are handing over.
const INHERITED: [&str; 4] = ["PATH", "HOME", "LANG", "TZ"];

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
            if let Err(e) = command.run(&user).await {
                // Loud, because nothing else notices. The result reaches no response and no
                // caller, so a command that silently fails looks exactly like one that worked.
                log::error!("Command `{}` for {} failed: {}", command, user, e);
            }
        });
    }

    async fn run(&self, user: &Username) -> Result<(), RauthyError> {
        // Through a shell, so a command means what it says and what `Display` prints: with its
        // arguments, its quoting, its redirections. Passing the whole string to `Command::new`
        // looked for a program whose *name* contained the spaces and the arguments, which is why
        // every example in the readme did nothing at all.
        let mut command = Command::new("sh");
        command.arg("-c").arg(&self.command);
        command.env_clear();
        for name in INHERITED {
            if let Ok(value) = std::env::var(name) {
                command.env(name, value);
            }
        }
        // Who authenticated, which until now a command could only know if the operator had baked
        // it into the string - and could not know at all for a command shared by several users.
        // An environment variable rather than an argument, so it is never part of what `sh -c`
        // parses.
        command.env("RAUTHY_USER", user.to_string());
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
            .run(&"alice".into())
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "my command");

        // and `path` is where it runs
        let mut relative = command("echo here > relative.txt");
        relative.path = Some(dir.display().to_string());
        relative.run(&"alice".into()).await.unwrap();
        assert!(dir.join("relative.txt").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    /// A command runs as the user who can read the auth file, so handing it rauthy's environment
    /// hands it every secret rauthy was started with.
    #[tokio::test]
    async fn a_command_is_not_given_rauthys_environment() {
        let dir = std::env::temp_dir().join("rauthy-command-env-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("env.txt");

        // SAFETY: single-threaded section of a test that owns this variable name.
        unsafe { std::env::set_var("ADMIN_TOKEN", "the-secret-nobody-should-see") };

        command(&format!(
            "echo \"admin=[$ADMIN_TOKEN] user=[$RAUTHY_USER] path=[${{PATH:+set}}]\" > {}",
            out.display()
        ))
        .run(&"alice".into())
        .await
        .unwrap();

        let written = fs::read_to_string(&out).unwrap();
        assert!(
            written.contains("admin=[]"),
            "the command could read ADMIN_TOKEN: {}",
            written
        );
        assert!(written.contains("user=[alice]"), "{}", written);
        assert!(
            written.contains("path=[set]"),
            "a command still needs to be able to find programs: {}",
            written
        );

        unsafe { std::env::remove_var("ADMIN_TOKEN") };
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The result reaches nobody, so a failure that is not logged is a failure nobody sees.
    #[tokio::test]
    async fn a_command_that_fails_says_why() {
        let refused = command("exit 3")
            .run(&"alice".into())
            .await
            .unwrap_err()
            .to_string();
        assert!(refused.contains("exit"), "{}", refused);

        let complained = command("echo the reason >&2; exit 1")
            .run(&"alice".into())
            .await
            .unwrap_err()
            .to_string();
        assert!(complained.contains("the reason"), "{}", complained);
    }
}
