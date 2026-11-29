//! Separate web-panel accounts with Argon2id and atomic file replacement.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::auth::{self, Argon2Verifier, PasswordVerifier};
use crate::tls::effective_uid;

/// Maximum accounts file size.
const MAX_ACCOUNTS_BYTES: u64 = 256 * 1024;
/// Maximum accounts.
const MAX_ACCOUNTS: usize = 64;
/// Lock wait.
const LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// Safe account error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// File cannot be read.
    Read,
    /// TOML/schema is invalid.
    Parse,
    /// Field/username/role is invalid.
    InvalidField,
    /// Duplicate username.
    Duplicate,
    /// Account not found.
    NotFound,
    /// File operation failed.
    Io,
    /// Lock failed.
    Lock,
    /// Password hashing/verification failed.
    Hash,
}

impl AccountError {
    /// Safe message.
    pub fn message(self) -> &'static str {
        match self {
            Self::Read => "cannot read web accounts",
            Self::Parse => "web accounts file is invalid",
            Self::InvalidField => "web account field is invalid",
            Self::Duplicate => "web account already exists",
            Self::NotFound => "web account does not exist",
            Self::Io => "cannot write web accounts",
            Self::Lock => "cannot lock web accounts",
            Self::Hash => "cannot hash or verify the web password",
        }
    }
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for AccountError {}

/// Web role.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Read-only diagnostics (projection is server-side).
    Observer,
    /// Full M11 operations.
    Admin,
}

impl Role {
    /// Role as a safe string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observer => "observer",
            Self::Admin => "admin",
        }
    }

    /// Parses the fixed role names.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "observer" => Some(Self::Observer),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountsDocument {
    version: u32,
    #[serde(default)]
    accounts: Vec<FileAccount>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAccount {
    username: String,
    password_hash: String,
    role: Role,
}

/// One loaded account. The PHC is zeroized on drop.
#[derive(Clone)]
pub struct Account {
    username: String,
    password_hash: Zeroizing<String>,
    role: Role,
}

impl Account {
    /// Login name.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Current role.
    pub fn role(&self) -> Role {
        self.role
    }
}

/// Immutable loaded account set plus a dummy PHC for unknown-login timing.
#[derive(Clone)]
pub struct AccountSet {
    accounts: BTreeMap<String, Account>,
    dummy_phc: Zeroizing<String>,
}

impl AccountSet {
    /// Loads accounts. A missing or empty file is a valid empty store.
    pub fn load(path: &Path) -> Result<Self, AccountError> {
        let dummy_phc = build_dummy_phc()?;
        if !path.exists() {
            return Ok(Self::empty(dummy_phc));
        }
        check_file(path)?;
        let text = std::fs::read_to_string(path).map_err(|_| AccountError::Read)?;
        if text.trim().is_empty() {
            return Ok(Self::empty(dummy_phc));
        }
        let document: AccountsDocument = toml::from_str(&text).map_err(|_| AccountError::Parse)?;
        if document.version != 1 || document.accounts.len() > MAX_ACCOUNTS {
            return Err(AccountError::InvalidField);
        }
        let mut accounts = BTreeMap::new();
        for account in document.accounts {
            if !is_valid_username(&account.username) || !auth::is_valid_phc(&account.password_hash)
            {
                return Err(AccountError::InvalidField);
            }
            if accounts.contains_key(&account.username) {
                return Err(AccountError::Duplicate);
            }
            accounts.insert(
                account.username.clone(),
                Account {
                    username: account.username,
                    password_hash: Zeroizing::new(account.password_hash),
                    role: account.role,
                },
            );
        }
        Ok(Self {
            accounts,
            dummy_phc,
        })
    }

    fn empty(dummy_phc: Zeroizing<String>) -> Self {
        Self {
            accounts: BTreeMap::new(),
            dummy_phc,
        }
    }

    /// Number of accounts.
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// Account by login.
    pub fn get(&self, username: &str) -> Option<&Account> {
        self.accounts.get(username)
    }

    /// Verifies a password. Unknown users use a fixed dummy PHC to keep the
    /// timing profile close; callers must additionally run this in a bounded
    /// blocking worker.
    pub fn verify(&self, username: &str, password: &str) -> Result<bool, AccountError> {
        let phc = self
            .accounts
            .get(username)
            .map(|account| account.password_hash.as_str())
            .unwrap_or_else(|| self.dummy_phc.as_str());
        Argon2Verifier
            .verify(phc, password)
            .map_err(|_| AccountError::Hash)
    }

    /// Verifies a password and returns the role only on success.
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<Role>, AccountError> {
        let Some(account) = self.accounts.get(username) else {
            // Run the same expensive dummy verification as `verify`.
            let _ = self.verify(username, password)?;
            return Ok(None);
        };
        let matches = self.verify(username, password)?;
        Ok(matches.then_some(account.role))
    }

    /// Role lookup after successful verification.
    pub fn role(&self, username: &str) -> Option<Role> {
        self.accounts.get(username).map(Account::role)
    }

    /// Usernames whose password hash or role differs from `old`, plus removed
    /// accounts. Their sessions and SSE streams must be revoked.
    pub fn requires_revoke(&self, old: &AccountSet) -> Vec<String> {
        let mut revoked = Vec::new();
        for (username, previous) in &old.accounts {
            match self.accounts.get(username) {
                Some(current)
                    if current.role == previous.role
                        && current.password_hash.as_str() == previous.password_hash.as_str() => {}
                _ => revoked.push(username.clone()),
            }
        }
        revoked
    }

    /// Usernames and roles for `web user list`.
    pub fn list(&self) -> Vec<(String, Role)> {
        self.accounts
            .values()
            .map(|account| (account.username.clone(), account.role))
            .collect()
    }
}

fn build_dummy_phc() -> Result<Zeroizing<String>, AccountError> {
    let mut salt = auth::generate_salt().map_err(|_| AccountError::Hash)?;
    let phc = auth::hash_password("web-dummy-password", &salt).map_err(|_| AccountError::Hash)?;
    salt.fill(0);
    Ok(Zeroizing::new(phc))
}

/// Adds/changes/removes accounts in one locked atomic replacement.
pub struct AccountEditor {
    path: PathBuf,
    document: AccountsDocument,
}

impl AccountEditor {
    /// Opens the account file for a root CLI edit.
    pub fn open(path: &Path) -> Result<Self, AccountError> {
        let document = if path.exists() {
            check_file(path)?;
            let text = std::fs::read_to_string(path).map_err(|_| AccountError::Read)?;
            if text.trim().is_empty() {
                AccountsDocument {
                    version: 1,
                    accounts: Vec::new(),
                }
            } else {
                toml::from_str(&text).map_err(|_| AccountError::Parse)?
            }
        } else {
            AccountsDocument {
                version: 1,
                accounts: Vec::new(),
            }
        };
        if document.version != 1 || document.accounts.len() > MAX_ACCOUNTS {
            return Err(AccountError::InvalidField);
        }
        for account in &document.accounts {
            if !is_valid_username(&account.username) || !auth::is_valid_phc(&account.password_hash)
            {
                return Err(AccountError::InvalidField);
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            document,
        })
    }

    /// Adds one account.
    pub fn add(&mut self, username: &str, role: Role, phc: &str) -> Result<(), AccountError> {
        if !is_valid_username(username) || !auth::is_valid_phc(phc) {
            return Err(AccountError::InvalidField);
        }
        if self
            .document
            .accounts
            .iter()
            .any(|account| account.username == username)
        {
            return Err(AccountError::Duplicate);
        }
        if self.document.accounts.len() >= MAX_ACCOUNTS {
            return Err(AccountError::InvalidField);
        }
        self.document.accounts.push(FileAccount {
            username: username.to_owned(),
            password_hash: phc.to_owned(),
            role,
        });
        self.document
            .accounts
            .sort_by(|left, right| left.username.cmp(&right.username));
        self.write()
    }

    /// Changes a password hash.
    pub fn set_password(&mut self, username: &str, phc: &str) -> Result<(), AccountError> {
        if !auth::is_valid_phc(phc) {
            return Err(AccountError::InvalidField);
        }
        let account = self
            .document
            .accounts
            .iter_mut()
            .find(|account| account.username == username)
            .ok_or(AccountError::NotFound)?;
        account.password_hash = phc.to_owned();
        self.write()
    }

    /// Changes a role.
    pub fn set_role(&mut self, username: &str, role: Role) -> Result<(), AccountError> {
        let account = self
            .document
            .accounts
            .iter_mut()
            .find(|account| account.username == username)
            .ok_or(AccountError::NotFound)?;
        account.role = role;
        self.write()
    }

    /// Removes an account.
    pub fn revoke(&mut self, username: &str) -> Result<(), AccountError> {
        let before = self.document.accounts.len();
        self.document
            .accounts
            .retain(|account| account.username != username);
        if self.document.accounts.len() == before {
            return Err(AccountError::NotFound);
        }
        self.write()
    }

    fn write(&self) -> Result<(), AccountError> {
        let mut text = String::from("version = 1\n");
        for account in &self.document.accounts {
            text.push_str("\n[[accounts]]\nusername = \"");
            text.push_str(&toml_escape(&account.username));
            text.push_str("\"\npassword_hash = \"");
            text.push_str(&toml_escape(&account.password_hash));
            text.push_str("\"\nrole = \"");
            text.push_str(account.role.as_str());
            text.push_str("\"\n");
        }
        write_atomic(&self.path, text.as_bytes())
    }
}

fn is_valid_username(username: &str) -> bool {
    let bytes = username.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn check_file(path: &Path) -> Result<(), AccountError> {
    let metadata = std::fs::metadata(path).map_err(|_| AccountError::Read)?;
    if !metadata.is_file() || metadata.len() > MAX_ACCOUNTS_BYTES {
        return Err(AccountError::Read);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o037 != 0 {
            return Err(AccountError::Read);
        }
        let owner = metadata.uid();
        if owner != 0 {
            let effective = effective_uid().ok_or(AccountError::Read)?;
            if owner != effective {
                return Err(AccountError::Read);
            }
        }
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AccountError> {
    let parent = path.parent().ok_or(AccountError::InvalidField)?;
    let name = path
        .file_name()
        .ok_or(AccountError::InvalidField)?
        .to_string_lossy()
        .into_owned();
    let lock_path = parent.join(format!(".{name}.lock"));
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| AccountError::Lock)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = lock.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match lock.try_lock_exclusive() {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(AccountError::Lock);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return Err(AccountError::Lock),
        }
    }

    let original = std::fs::metadata(path).ok();
    let temp = parent.join(format!(".{name}.angara-web-tmp-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| AccountError::Io)?;
    if file.write_all(bytes).is_err() || file.sync_all().is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(AccountError::Io);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (uid, gid, mode) = match &original {
            Some(metadata) => (metadata.uid(), metadata.gid(), metadata.mode() & 0o777),
            None => {
                let parent_metadata = std::fs::metadata(parent).map_err(|_| AccountError::Io)?;
                (parent_metadata.uid(), parent_metadata.gid(), 0o640)
            }
        };
        if std::os::unix::fs::chown(&temp, Some(uid), Some(gid)).is_err()
            || std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode)).is_err()
        {
            let _ = std::fs::remove_file(&temp);
            return Err(AccountError::Io);
        }
    }
    if std::fs::rename(&temp, path).is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(AccountError::Io);
    }
    if let Ok(directory) = std::fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    let _ = lock.unlock();
    Ok(())
}

fn toml_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            control if control.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(output, "\\u{:04x}", control as u32);
            }
            other => output.push(other),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "angara-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        path
    }

    fn hash(password: &str) -> String {
        let salt = auth::generate_salt().expect("salt");
        auth::hash_password(password, &salt).expect("hash")
    }

    #[test]
    fn account_editor_add_change_and_revoke() {
        let dir = temp_dir("web-accounts");
        let path = dir.join("accounts.toml");
        let mut editor = AccountEditor::open(&path).expect("editor");
        let alice = hash("alice-password");
        editor.add("alice", Role::Observer, &alice).expect("add");
        assert_eq!(
            editor
                .add("alice", Role::Admin, &hash("other"))
                .unwrap_err(),
            AccountError::Duplicate
        );
        let loaded = AccountSet::load(&path).expect("load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.role("alice"), Some(Role::Observer));
        assert!(
            loaded
                .authenticate("alice", "alice-password")
                .unwrap()
                .is_some()
        );
        assert!(loaded.authenticate("alice", "wrong").unwrap().is_none());
        assert!(
            loaded
                .authenticate("unknown", "alice-password")
                .unwrap()
                .is_none()
        );

        let mut editor = AccountEditor::open(&path).expect("editor");
        editor.set_role("alice", Role::Admin).expect("role");
        editor
            .set_password("alice", &hash("new-password"))
            .expect("password");
        let loaded = AccountSet::load(&path).expect("load");
        assert_eq!(loaded.role("alice"), Some(Role::Admin));
        assert!(
            loaded
                .authenticate("alice", "new-password")
                .unwrap()
                .is_some()
        );
        assert!(
            loaded
                .authenticate("alice", "alice-password")
                .unwrap()
                .is_none()
        );

        let mut editor = AccountEditor::open(&path).expect("editor");
        editor.revoke("alice").expect("revoke");
        assert_eq!(editor.revoke("alice").unwrap_err(), AccountError::NotFound);
        assert!(AccountSet::load(&path).expect("load").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_reload_reports_changed_accounts() {
        let dir = temp_dir("web-accounts-reload");
        let path = dir.join("accounts.toml");
        let mut editor = AccountEditor::open(&path).expect("editor");
        editor
            .add("alice", Role::Admin, &hash("alice-password"))
            .expect("add");
        editor
            .add("bob", Role::Observer, &hash("bob-password"))
            .expect("add");
        let old = AccountSet::load(&path).expect("load");
        let mut editor = AccountEditor::open(&path).expect("editor");
        editor.set_role("alice", Role::Observer).expect("role");
        editor.revoke("bob").expect("revoke");
        let new = AccountSet::load(&path).expect("load");
        let revoked = new.requires_revoke(&old);
        assert_eq!(revoked, vec!["alice".to_owned(), "bob".to_owned()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn username_and_role_validation() {
        assert!(is_valid_username("alice"));
        assert!(is_valid_username(".alice-1"));
        assert!(!is_valid_username(""));
        assert!(!is_valid_username("alice/bob"));
        assert!(!is_valid_username("алиса"));
        assert_eq!(Role::parse("admin"), Some(Role::Admin));
        assert_eq!(Role::parse("observer"), Some(Role::Observer));
        assert_eq!(Role::parse("root"), None);
    }
}
