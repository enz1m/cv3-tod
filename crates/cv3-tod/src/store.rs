//! Where the plugin keeps the host's record of the sensor ([`HostState`]) between sessions.
//!
//! The record lives next to `fprintd`'s own prints, in a directory only root can read, and is
//! replaced atomically: a new file is written, synced and renamed over the old one, then the
//! directory is synced. A missing record is an empty one; a damaged record is an error, because
//! guessing would either forget the pinned chip or forget which templates this host owns.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use cv3_core::host_state::{HostState, MAX_RECORD_LEN};

/// The directory `fprintd` keeps prints in; its unit makes it writable for the daemon.
pub const DEFAULT_DIR: &str = "/var/lib/fprint/.cv3-tod";
/// The record's file name inside that directory.
pub const FILE_NAME: &str = "host-state";

/// Reads and writes the host state at one path.
#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
}

impl Default for StateStore {
    #[cfg(not(test))]
    fn default() -> Self {
        Self::at(DEFAULT_DIR)
    }

    /// Unit tests never touch the system record: every plugin they build gets its own directory.
    #[cfg(test)]
    fn default() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self::at(std::env::temp_dir().join(format!(
            "cv3-tod-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl StateStore {
    /// A store in `dir`. Test support; the plugin uses [`DEFAULT_DIR`].
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// Reads the record; a missing file is an empty record.
    pub fn load(&self) -> Result<HostState, String> {
        let path = self.path();
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(HostState::default()),
            Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
        };
        let mut bytes = Vec::new();
        // One byte over the limit is enough to tell a record that is too large.
        file.take(MAX_RECORD_LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        HostState::parse(&bytes).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Replaces the record atomically.
    pub fn save(&self, state: &HostState) -> Result<(), String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(|error| format!("cannot create {}: {error}", self.dir.display()))?;
        let path = self.path();
        let temporary = self.dir.join(format!("{FILE_NAME}.new"));
        let write = |target: &Path| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(target)?;
            file.write_all(state.render().as_bytes())?;
            file.sync_all()
        };
        write(&temporary)
            .and_then(|()| fs::rename(&temporary, &path))
            .and_then(|()| File::open(&self.dir)?.sync_all())
            .map_err(|error| format!("cannot write {}: {error}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cv3-tod-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_missing_record_is_empty_and_a_saved_one_reads_back() {
        let dir = scratch("roundtrip");
        let store = StateStore::at(&dir);
        assert_eq!(store.load(), Ok(HostState::default()));

        let mut state = HostState {
            device: Some([3; 32]),
            ..HostState::default()
        };
        state.owned.insert(0x1234);
        store.save(&state).expect("the record is written");
        assert_eq!(store.load(), Ok(state));

        let mode = fs::metadata(dir.join(FILE_NAME))
            .expect("written")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the record is private");
        let mode = fs::metadata(&dir).expect("created").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "the directory is private");
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_damaged_record_is_an_error_not_an_empty_one() {
        let dir = scratch("damaged");
        fs::create_dir_all(&dir).expect("created");
        fs::write(dir.join(FILE_NAME), b"cv3-host-state 1\nowned zz\n").expect("written");
        let error = StateStore::at(&dir)
            .load()
            .expect_err("a damaged record is refused");
        assert!(error.contains("line 2"), "{error}");
        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
