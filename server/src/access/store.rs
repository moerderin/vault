//! Persistence of the access request books (`<data>/access/`, directory 0700, files 0600).
//!
//! `requests.json` (S2, received) and `outgoing.json` (S1, sent). Every write is atomic (temp
//! file 0600, fsync, rename, directory fsync). Mutations run under `access.lock` (flock): load,
//! change, save, all while the lock is held, so two answers or an answer and the sweeper never
//! interleave. A missing file is an empty book; a damaged or oversized file is an error and
//! every caller fails closed (nothing is granted from a book that cannot be read).
//!
//! The lock is not re-entrant: code that already holds an `AccessLock` uses the `load_*` and
//! `save_*` methods; `update_*` take the lock themselves.

use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde::{de::DeserializeOwned, Serialize};

use crate::{
    access::model::{Incoming, Outgoing},
    error::{Result, ShelfError},
    util,
};

/// A book file larger than this is refused (it is not ours, or something is badly wrong).
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn storage_err(path: &Path, e: impl std::fmt::Display) -> ShelfError {
    eprintln!("shelf: access store {}: {e}", path.display());
    ShelfError::internal("storage error")
}

/// Held while a book is changed; releases on drop.
#[derive(Debug)]
pub struct AccessLock(fs::File);

impl Drop for AccessLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[derive(Debug, Clone)]
pub struct AccessStore {
    dir: PathBuf,
}

impl AccessStore {
    /// `<data>/access/`, created with mode 0700 when missing (and tightened when it exists).
    pub fn open(data_dir: &Path) -> Result<AccessStore> {
        let dir = data_dir.join("access");
        (|| -> std::io::Result<()> {
            if !dir.is_dir() {
                fs::create_dir_all(&dir)?;
            }
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        })()
        .map_err(|e| storage_err(&dir, e))?;
        Ok(AccessStore { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Take the exclusive lock (blocks until it is free).
    pub fn lock(&self) -> Result<AccessLock> {
        let path = self.dir.join("access.lock");
        let f = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path).map_err(|e| storage_err(&path, e))?;
        f.lock().map_err(|e| storage_err(&path, e))?;
        Ok(AccessLock(f))
    }

    pub(crate) fn load<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T> {
        let path = self.dir.join(name);
        let mut f = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
            Err(e) => return Err(storage_err(&path, e)),
        };
        let mut text = String::new();
        (&mut f).take(MAX_FILE_BYTES + 1).read_to_string(&mut text).map_err(|e| storage_err(&path, e))?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(storage_err(&path, "file is too large"));
        }
        if text.trim().is_empty() {
            return Ok(T::default());
        }
        serde_json::from_str(&text).map_err(|e| storage_err(&path, e))
    }

    pub(crate) fn save<T: Serialize>(&self, name: &str, book: &T) -> Result<()> {
        let path = self.dir.join(name);
        let text = serde_json::to_vec_pretty(book).map_err(|e| storage_err(&path, e))?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(ShelfError::too_large("the access request book is full"));
        }
        let tmp = self.dir.join(format!(".{name}.{}.tmp", util::b64url(&util::random_bytes::<6>())));
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(&text)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &path)?;
            fs::File::open(&self.dir)?.sync_all()
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(storage_err(&path, e));
        }
        Ok(())
    }

    pub fn load_incoming(&self) -> Result<Incoming> {
        self.load("requests.json")
    }

    pub fn save_incoming(&self, book: &Incoming) -> Result<()> {
        self.save("requests.json", book)
    }

    /// `silent.json`: requests that were answered `202 pending` but not shown to anyone (unknown,
    /// disabled or blocking target, full queue). Same shape as `requests.json`; it only exists so
    /// `status`, `withdraw` and `release` answer the same as for a delivered request.
    pub fn load_silent(&self) -> Result<Incoming> {
        self.load("silent.json")
    }

    pub fn save_silent(&self, book: &Incoming) -> Result<()> {
        self.save("silent.json", book)
    }

    pub fn update_silent<R>(&self, f: impl FnOnce(&mut Incoming) -> Result<R>) -> Result<R> {
        let _g = self.lock()?;
        let mut book = self.load_silent()?;
        let r = f(&mut book)?;
        self.save_silent(&book)?;
        Ok(r)
    }

    pub fn load_outgoing(&self) -> Result<Outgoing> {
        self.load("outgoing.json")
    }

    pub fn save_outgoing(&self, book: &Outgoing) -> Result<()> {
        self.save("outgoing.json", book)
    }

    /// Lock, load, run `f`, save when `f` succeeded. An error from `f` writes nothing.
    pub fn update_incoming<R>(&self, f: impl FnOnce(&mut Incoming) -> Result<R>) -> Result<R> {
        let _g = self.lock()?;
        let mut book = self.load_incoming()?;
        let r = f(&mut book)?;
        self.save_incoming(&book)?;
        Ok(r)
    }

    pub fn update_outgoing<R>(&self, f: impl FnOnce(&mut Outgoing) -> Result<R>) -> Result<R> {
        let _g = self.lock()?;
        let mut book = self.load_outgoing()?;
        let r = f(&mut book)?;
        self.save_outgoing(&book)?;
        Ok(r)
    }
}
