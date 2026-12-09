use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
const ZSH: &str = "/bin/zsh";

#[derive(Debug, Serialize, Deserialize)]
struct Config {
    version: u32,
    hashes: Vec<String>,
}

struct Gate {
    config: Config,
    position: usize,
}

impl Gate {
    fn new(config: Config) -> Result<Self, &'static str> {
        if config.version != 1 || config.hashes.len() < 2 {
            return Err("unsupported or incomplete config");
        }
        Ok(Self {
            config,
            position: 0,
        })
    }

    fn submit(&mut self, input: &str) -> bool {
        let expected = &self.config.hashes[self.position];
        let valid_hash = PasswordHash::new(expected).ok();
        let matched = valid_hash.as_ref().is_some_and(|hash| {
            Argon2::default()
                .verify_password(input.as_bytes(), hash)
                .is_ok()
        });
        if matched {
            self.position += 1;
            self.position == self.config.hashes.len()
        } else {
            self.position = 0;
            false
        }
    }

    fn remaining(&self) -> usize {
        self.config.hashes.len() - self.position
    }
}

fn config_path() -> Result<PathBuf, String> {
    if let Some(path) = env::var_os("GATESHELL_CONFIG") {
        return Ok(PathBuf::from(path));
    }
    let home = env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config/gateshell/config.json"))
}

fn audit_path() -> Result<PathBuf, String> {
    if let Some(path) = env::var_os("GATESHELL_AUDIT") {
        return Ok(PathBuf::from(path));
    }
    let home = env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(".local/share/gateshell/audit.log"))
}

fn load_config(path: &PathBuf) -> Result<Config, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("cannot read config: {e}"))?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("config must be a regular file with permissions 0600 or stricter".into());
    }
    let bytes = fs::read(path).map_err(|e| format!("cannot read config: {e}"))?;
    let config: Config =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid config: {e}"))?;
    if config.version != 1 || config.hashes.len() < 2 {
        return Err("config is incomplete or unsupported".into());
    }
    for hash in &config.hashes {
        PasswordHash::new(hash).map_err(|_| "config contains an invalid password hash")?;
    }
    Ok(config)
}

fn save_new_config(path: &PathBuf, config: &Config) -> Result<(), String> {
    let parent = path.parent().ok_or("config path has no parent directory")?;
    fs::create_dir_all(parent).map_err(|e| format!("cannot create config directory: {e}"))?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot secure config directory: {e}"))?;
    let data = serde_json::to_vec_pretty(config).map_err(|e| e.to_string())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create config (it may already exist): {e}"))?;
    if let Err(error) = file.write_all(&data).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("cannot write config: {error}"));
    }
    Ok(())
}

fn hash_input(input: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(input.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| format!("cannot hash sequence item: {e}"))
}

fn setup(path: &PathBuf) -> Result<(), String> {
    println!("GateShell setup: choose at least 2 secret command lines (3–5 recommended). Input is hidden.");
    println!("Each line is one exact command token. Do not reuse an important password.");
    let count: usize = loop {
        let raw =
            rpassword::prompt_password("Number of steps (2–8): ").map_err(|e| e.to_string())?;
        match raw.trim().parse() {
            Ok(n @ 2..=8) => break n,
            _ => eprintln!("Enter a number from 2 to 8."),
        }
    };
    let mut hashes = Vec::with_capacity(count);
    for index in 1..=count {
        let secret = Zeroizing::new(
            rpassword::prompt_password(format!("Secret command {index}: "))
                .map_err(|e| e.to_string())?,
        );
        if secret.is_empty() || secret.contains('\n') || secret.contains('\r') {
            return Err("secret command cannot be empty or contain a newline".into());
        }
        hashes.push(hash_input(&secret)?);
    }
    save_new_config(path, &Config { version: 1, hashes })?;
    println!("Config created at {} with mode 0600.", path.display());
    Ok(())
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            on_interrupt as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGTSTP, libc::SIG_IGN);
        libc::signal(
            libc::SIGQUIT,
            on_interrupt as *const () as libc::sighandler_t,
        );
    }
}

extern "C" fn on_interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

fn append_audit(path: &PathBuf, outcome: &str) {
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
    {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let _ = writeln!(file, "{seconds} {outcome}");
    }
}

fn authorize(config: Config, audit: &PathBuf) -> Result<(), String> {
    let mut gate = Gate::new(config).map_err(str::to_string)?;
    install_signal_handlers();
    println!("GateShell locked. Enter the secret command sequence; Ctrl+D exits.");
    loop {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let prompt = format!("gate [{} remaining]> ", gate.remaining());
        let input = match rpassword::prompt_password(prompt) {
            Ok(value) => Zeroizing::new(value),
            Err(_error) if INTERRUPTED.swap(false, Ordering::SeqCst) => {
                append_audit(audit, "interrupted");
                eprintln!("\nInterrupted. Authorization state reset.");
                gate.position = 0;
                continue;
            }
            Err(error) => {
                append_audit(audit, "input-error");
                return Err(format!("input failed; access remains locked: {error}"));
            }
        };
        if gate.submit(&input) {
            append_audit(audit, "authorized");
            exec_zsh();
            return Err("exec /bin/zsh failed; access remains locked".into());
        }
        append_audit(audit, "denied");
        eprintln!("Denied. Sequence reset.");
    }
}

fn exec_zsh() {
    let mut command = Command::new(ZSH);
    command.arg("-l");
    let error = command.exec();
    eprintln!("Cannot start /bin/zsh: {error}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let path = match config_path() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("GateShell: {e}");
            std::process::exit(2);
        }
    };
    if args.as_slice() == ["setup"] {
        if let Err(error) = setup(&path) {
            eprintln!("GateShell setup: {error}");
            std::process::exit(2);
        }
        return;
    }
    if !args.is_empty() {
        eprintln!("Usage: gateshell [setup]");
        std::process::exit(2);
    }
    let config = match load_config(&path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("GateShell locked: {error}. Run `gateshell setup` in a trusted terminal.");
            std::process::exit(2);
        }
    };
    let audit = audit_path().unwrap_or_else(|_| PathBuf::from("/dev/null"));
    if let Err(error) = authorize(config, &audit) {
        eprintln!("GateShell: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashed(items: &[&str]) -> Config {
        Config {
            version: 1,
            hashes: items.iter().map(|item| hash_input(item).unwrap()).collect(),
        }
    }

    #[test]
    fn unlocks_only_after_full_ordered_sequence() {
        let mut gate = Gate::new(hashed(&["open", "sesame", "now"])).unwrap();
        assert!(!gate.submit("open"));
        assert!(!gate.submit("sesame"));
        assert!(gate.submit("now"));
    }

    #[test]
    fn wrong_or_reordered_input_resets_sequence() {
        let mut gate = Gate::new(hashed(&["one", "two", "three"])).unwrap();
        assert!(!gate.submit("one"));
        assert!(!gate.submit("three"));
        assert_eq!(gate.remaining(), 3);
        assert!(!gate.submit("two"));
        assert_eq!(gate.remaining(), 3);
    }

    #[test]
    fn config_must_be_private_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, serde_json::to_vec(&hashed(&["a", "b"])).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_config(&path).unwrap_err().contains("permissions"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_config(&path).is_ok());
    }

    #[test]
    fn config_creation_never_overwrites_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/config.json");
        let config = hashed(&["a", "b"]);
        save_new_config(&path, &config).unwrap();
        assert!(save_new_config(&path, &config).is_err());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
