// Local filesystem I/O and security hardening for file transfers.
//
// Upload reads `local_path` asynchronously chunk by chunk (never buffering the
// whole file in memory). Download pre-validates `local_path` before anything
// is sent on the wire, streams decoded bytes straight into a mode-0600
// temporary file in the same directory (including when replacing hard-linked
// or cross-owner files, so the destination stays untouched until verification
// succeeds), and atomically renames (or stream-copies in place) on commit.

#[cfg(unix)]
use std::io::{Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{TransferError, WinrmError};

/// The set-user-ID and set-group-ID bits, never carried onto downloaded
/// content.
#[cfg(unix)]
const SET_ID_BITS: u32 = 0o6000;

/// RAII guard for a `.winrm-rs-*.tmp` staging file.
///
/// Unlinks the temporary file on drop unless disarmed (after a successful
/// rename or explicit removal), preventing leaks across `spawn_blocking`,
/// `tokio::select!` cancellation, and future drops.
struct TempPathGuard(Option<PathBuf>);

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            remove_temp(&path);
        }
    }
}

/// Error for a blocking task that did not finish (`what`: `"reads"` or
/// `"writes"`): it panicked or the runtime is shutting down.
pub(super) fn blocking_task_failed(
    what: &str,
    path: &Path,
    e: &tokio::task::JoinError,
) -> WinrmError {
    WinrmError::Internal(format!(
        "the task that {what} local file {} did not finish: {e}",
        path.display()
    ))
}

/// Build a [`TransferError::LocalRead`] error for `path`.
pub(super) fn local_read_err(path: &Path, error: std::io::Error) -> WinrmError {
    WinrmError::Transfer(TransferError::LocalRead {
        path: path.to_path_buf(),
        error,
    })
}

/// Build a [`TransferError::LocalWrite`] error for `path`.
pub(super) fn local_write_err(path: &Path, error: std::io::Error) -> WinrmError {
    WinrmError::Transfer(TransferError::LocalWrite {
        path: path.to_path_buf(),
        error,
    })
}

/// Open a local file for streaming upload and inspect its size.
///
/// Refuses directories before any network request is sent. Returns `Some(len)`
/// for regular files and `None` for non-regular readable streams.
pub(super) async fn open_local_upload(
    path: &Path,
) -> Result<(tokio::fs::File, Option<u64>), WinrmError> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|e| local_read_err(path, e))?;
    let meta = file.metadata().await.map_err(|e| local_read_err(path, e))?;
    if meta.is_dir() {
        return Err(local_read_err(
            path,
            std::io::Error::from(std::io::ErrorKind::IsADirectory),
        ));
    }
    let total_bytes = meta.is_file().then_some(meta.len());
    Ok((file, total_bytes))
}

/// Fill `buf` from `file` until full or EOF, returning `(bytes_read, hit_eof)`.
pub(super) async fn read_upload_chunk(
    file: &mut tokio::fs::File,
    buf: &mut [u8],
    path: &Path,
) -> Result<(usize, bool), WinrmError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(dst) = buf.get_mut(filled..) else {
            break;
        };
        let n = file.read(dst).await.map_err(|e| local_read_err(path, e))?;
        if n == 0 {
            return Ok((filled, true));
        }
        filled = filled.saturating_add(n);
    }
    Ok((filled, false))
}

/// The directory that holds `local_path`, where its temporary file goes:
/// `.` for a bare file name.
pub(super) fn temp_dir_of(local_path: &Path) -> std::io::Result<&Path> {
    let no_name = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "local path has no file name",
        )
    };
    if local_path.file_name().is_none() {
        return Err(no_name());
    }
    match local_path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(parent) => Ok(parent),
        None => Err(no_name()),
    }
}

/// The regular file at `local_path`, opened for writing without truncating
/// it, with its `lstat` metadata; `None` when nothing is there.
///
/// A symbolic link or anything else that is not a regular file is refused.
/// Opening for writing refuses a read-only file. On Unix the opened file must
/// be the one `lstat` saw, and a post-open `lstat` re-check catches a
/// symlink-to-hardlink swap between `lstat` and `open`.
pub(super) fn open_existing(
    local_path: &Path,
) -> std::io::Result<Option<(std::fs::File, std::fs::Metadata)>> {
    let meta = match std::fs::symlink_metadata(local_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} is a symbolic link; download_file does not follow it (resolve it yourself)",
                local_path.display()
            ),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", local_path.display()),
        ));
    }
    let file = std::fs::OpenOptions::new().write(true).open(local_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let opened = file.metadata()?;
        let after = std::fs::symlink_metadata(local_path)?;
        if after.file_type().is_symlink()
            || (opened.dev(), opened.ino()) != (meta.dev(), meta.ino())
            || (after.dev(), after.ino()) != (meta.dev(), meta.ino())
        {
            return Err(std::io::Error::other(format!(
                "{} changed while being replaced",
                local_path.display()
            )));
        }
    }
    Ok(Some((file, meta)))
}

/// Clear set-user-ID and set-group-ID bits on `file` before writing in place.
///
/// Leaves the mode untouched when no set-id bit is set so rewriting a writable
/// file owned by another user does not fail `fchmod`.
#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "one signature across Unix and non-Unix targets"
    )
)]
fn clear_set_id_bits(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = file.metadata()?.permissions().mode();
        if mode & SET_ID_BITS != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(mode & !SET_ID_BITS))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// The permissions the new content takes from the file it replaces: the same
/// bits, without set-user-ID and set-group-ID on Unix.
fn carried_permissions(meta: &std::fs::Metadata) -> std::fs::Permissions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::Permissions::from_mode(meta.permissions().mode() & !SET_ID_BITS)
    }
    #[cfg(not(unix))]
    {
        meta.permissions()
    }
}

/// Remove a temporary file after an error or a fallback; best effort (its
/// handle must be closed first, for Windows).
fn remove_temp(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Create the temporary file at `path`: never an existing entry (no link is
/// followed), owner-only on Unix from the start, readable+writable so a staged
/// in-place commit can rewind and stream-copy it into the destination.
fn create_temp(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Whether an existing file may be written in a directory, by the rule the
/// Linux kernel applies with `fs.protected_regular`: in a sticky,
/// world-writable directory (mode bits `0o1002`, as on `/tmp`) only a file
/// owned by the directory's owner or by this user. `our_uid` is `None` when
/// this user could not be determined, which then allows only the
/// directory owner's files there.
#[cfg(unix)]
pub(super) fn sticky_rule_allows(
    dir_mode: u32,
    dir_uid: u32,
    file_uid: u32,
    our_uid: Option<u32>,
) -> bool {
    dir_mode & 0o1002 != 0o1002 || file_uid == dir_uid || our_uid == Some(file_uid)
}

/// Refuse to touch the existing file `file` at `local_path` when
/// [`sticky_rule_allows`] says no for its directory `dir`.
#[cfg(unix)]
pub(super) fn check_sticky_rule(
    local_path: &Path,
    dir: &Path,
    file: &std::fs::Metadata,
    our_uid: Option<u32>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let dir_meta = std::fs::metadata(dir)?;
    sticky_rule_verdict(
        local_path,
        dir_meta.mode(),
        dir_meta.uid(),
        file.uid(),
        our_uid,
    )
}

/// [`sticky_rule_allows`] as a result: `Ok` when it allows, else the
/// `PermissionDenied` error that names `local_path` and the reason.
#[cfg(unix)]
pub(super) fn sticky_rule_verdict(
    local_path: &Path,
    dir_mode: u32,
    dir_uid: u32,
    file_uid: u32,
    our_uid: Option<u32>,
) -> std::io::Result<()> {
    if sticky_rule_allows(dir_mode, dir_uid, file_uid, our_uid) {
        return Ok(());
    }
    let why = if our_uid.is_some() {
        "is owned by neither this user nor the directory's owner"
    } else {
        "is not owned by the directory's owner, and this user could not be determined"
    };
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
            "{} is in a sticky, world-writable directory and {why}; it is not replaced",
            local_path.display()
        ),
    ))
}

/// Give `tmp` the owner and group of the file it replaces, when they differ.
///
/// Called only after [`check_sticky_rule`] accepted the file with this
/// user's uid: in a sticky, world-writable directory the file then belongs
/// to this user or to the directory's owner, so the data never goes to
/// anyone else there.
#[cfg(unix)]
fn keep_owner(tmp: &std::fs::File, meta: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let current = tmp.metadata()?;
    if (current.uid(), current.gid()) == (meta.uid(), meta.gid()) {
        return Ok(());
    }
    std::os::unix::fs::fchown(tmp, Some(meta.uid()), Some(meta.gid()))
}

/// The ownership rule an existing file must pass before it is written: the
/// sticky-directory rule ([`check_sticky_rule`]) on Unix, none elsewhere.
#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "one signature for every platform: the rule can refuse on Unix"
    )
)]
pub(super) fn owner_rule(
    local_path: &Path,
    dir: &Path,
    file: &std::fs::Metadata,
    our_uid: Option<u32>,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        check_sticky_rule(local_path, dir, file, our_uid)
    }
    #[cfg(not(unix))]
    {
        let _ = (local_path, dir, file, our_uid);
        Ok(())
    }
}

/// The uid that owns the temporary file, which is this user's; `None` when
/// it was not created or on non-Unix targets.
fn temp_owner(created: &std::io::Result<std::fs::File>) -> Option<u32> {
    #[cfg(unix)]
    {
        created
            .as_ref()
            .ok()
            .and_then(|tmp| tmp.metadata().ok())
            .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
    }
    #[cfg(not(unix))]
    {
        let _ = created;
        None
    }
}

/// Prepared local download destination before any bytes are written.
///
/// Both staging variants hold a [`TempPathGuard`] so dropping `PreparedTarget`
/// (e.g., if `LocalDownloadSink::prepare` is cancelled inside `tokio::select!`)
/// automatically removes the temporary file.
enum PreparedTarget {
    /// Mode-0600 temporary file next to `local_path`, renamed atomically on
    /// commit. `local_path` is untouched until commit.
    AtomicTemp {
        tmp_file: std::fs::File,
        existing: Option<Box<(std::fs::File, std::fs::Metadata)>>,
        tmp: TempPathGuard,
    },
    /// Mode-0600 temporary file staged in the writable parent directory, then
    /// stream-copied into `dest` on commit (preserves hard links / owner while
    /// keeping `dest` completely untouched until SHA-256 and `SizeLimit` pass).
    #[cfg(unix)]
    StagedInPlace {
        tmp_file: std::fs::File,
        dest: std::fs::File,
        tmp: TempPathGuard,
    },
    /// Existing file rewritten directly in place when its parent directory
    /// refuses temporary file creation (`PermissionDenied` /
    /// `ReadOnlyFilesystem`). Refused when `require_staging` (`verify_sha256`)
    /// is set.
    DirectInPlace { dest: std::fs::File },
}

/// Validate `local_path`, enforce symlink / regular-file / sticky-directory /
/// ownership rules, and open the appropriate [`PreparedTarget`].
fn prepare_target(
    local_path: &Path,
    require_staging: bool,
    rule: impl FnOnce(&Path, &Path, &std::fs::Metadata, Option<u32>) -> std::io::Result<()>,
) -> std::io::Result<(PathBuf, PreparedTarget)> {
    let dir = temp_dir_of(local_path)?.to_path_buf();
    let existing = open_existing(local_path)?;
    let tmp_path = dir.join(format!(".winrm-rs-{}.tmp", uuid::Uuid::new_v4().simple()));
    let created = create_temp(&tmp_path);
    let tmp_guard = created.as_ref().ok().map(|_| TempPathGuard::new(tmp_path));

    // Before any write to the existing file, in place or by rename.
    if let Some((_, meta)) = existing.as_ref()
        && let Err(e) = rule(local_path, &dir, meta, temp_owner(&created))
    {
        drop(created);
        drop(tmp_guard);
        return Err(e);
    }

    #[cfg(unix)]
    if let Some((file, meta)) = existing {
        let is_hard_link = std::os::unix::fs::MetadataExt::nlink(&meta) > 1;
        return match (created, tmp_guard) {
            (Ok(tmp_file), Some(tmp)) => {
                // Hard link or unpreservable owner: keep staging into the
                // mode-0600 temp file so `file` stays untouched until commit.
                if is_hard_link || keep_owner(&tmp_file, &meta).is_err() {
                    Ok((
                        dir,
                        PreparedTarget::StagedInPlace {
                            tmp_file,
                            dest: file,
                            tmp,
                        },
                    ))
                } else {
                    Ok((
                        dir,
                        PreparedTarget::AtomicTemp {
                            tmp_file,
                            existing: Some(Box::new((file, meta))),
                            tmp,
                        },
                    ))
                }
            }
            (Err(e), _)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                if require_staging {
                    return Err(e);
                }
                Ok((dir, PreparedTarget::DirectInPlace { dest: file }))
            }
            (Err(e), _) => Err(e),
            (Ok(_), None) => Err(std::io::Error::other("missing temp file guard")),
        };
    }

    match (created, tmp_guard) {
        (Ok(tmp_file), Some(tmp)) => Ok((
            dir,
            PreparedTarget::AtomicTemp {
                tmp_file,
                existing: existing.map(Box::new),
                tmp,
            },
        )),
        (Err(e), _)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            if require_staging {
                return Err(e);
            }
            match existing {
                Some((dest, _)) => Ok((dir, PreparedTarget::DirectInPlace { dest })),
                None => Err(e),
            }
        }
        (Err(e), _) => Err(e),
        (Ok(_), None) => Err(std::io::Error::other("missing temp file guard")),
    }
}

/// Apply carried permissions, `sync_all`, close both handles, atomically rename
/// `tmp` onto `local_path`, disarm `tmp`, and best-effort sync `dir` on Unix.
fn finish_atomic_temp(
    local_path: &Path,
    dir: &Path,
    mut tmp: TempPathGuard,
    tmp_file: std::fs::File,
    existing: Option<Box<(std::fs::File, std::fs::Metadata)>>,
) -> std::io::Result<()> {
    let staged = match existing.as_deref() {
        Some((_, meta)) => tmp_file.set_permissions(carried_permissions(meta)),
        None => Ok(()),
    }
    .and_then(|()| tmp_file.sync_all());
    // Close both handles before the rename (Windows refuses to replace an
    // open file without delete sharing).
    drop(tmp_file);
    drop(existing);
    let Some(tmp_path) = tmp.path() else {
        return Err(std::io::Error::other("staging temp path missing"));
    };
    staged.and_then(|()| std::fs::rename(tmp_path, local_path))?;
    tmp.disarm();
    // Make the rename durable; best effort.
    #[cfg(unix)]
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Commit a staged in-place download: clear set-id bits on `dest`, truncate it,
/// stream-copy `tmp_file` from offset 0 into `dest`, sync `dest`, and drop
/// `tmp` (which removes the staging temp file).
#[cfg(unix)]
fn finish_staged_in_place(
    mut tmp_file: std::fs::File,
    mut dest: std::fs::File,
    tmp: TempPathGuard,
) -> std::io::Result<()> {
    clear_set_id_bits(&dest)?;
    dest.set_len(0)?;
    tmp_file.seek(SeekFrom::Start(0))?;
    std::io::copy(&mut tmp_file, &mut dest)?;
    dest.sync_all()?;
    drop(tmp_file);
    drop(tmp);
    Ok(())
}

/// Active state of a [`LocalDownloadSink`].
///
/// Field declaration order matters for `Drop`: handles drop before `tmp`
/// (`TempPathGuard`) unlinks the staging file.
enum SinkTarget {
    AtomicTemp {
        file: tokio::fs::File,
        existing: Option<Box<(std::fs::File, std::fs::Metadata)>>,
        tmp: TempPathGuard,
    },
    #[cfg(unix)]
    StagedInPlace {
        file: tokio::fs::File,
        dest: std::fs::File,
        tmp: TempPathGuard,
    },
    DirectInPlacePending {
        dest: std::fs::File,
    },
    DirectInPlaceActive {
        dest: tokio::fs::File,
    },
    Finished,
}

/// Streaming local file sink for `download_file*`.
///
/// Pre-validates `local_path` before any remote traffic starts and cleans up
/// any staging temp file automatically if dropped without [`Self::commit`].
pub(super) struct LocalDownloadSink {
    local_path: PathBuf,
    dir: PathBuf,
    target: SinkTarget,
}

impl LocalDownloadSink {
    /// Pre-validate `local_path` and open the staging target on tokio's
    /// blocking pool.
    ///
    /// When `require_staging` is `true` (used with `verify_sha256`), refuses
    /// destinations whose parent directory does not allow creating a staging
    /// temporary file so unverified bytes can never touch `local_path`.
    pub(super) async fn prepare(
        local_path: &Path,
        require_staging: bool,
    ) -> Result<Self, WinrmError> {
        let owned = local_path.to_path_buf();
        let (dir, prepared) = tokio::task::spawn_blocking(move || {
            prepare_target(&owned, require_staging, owner_rule)
        })
        .await
        .map_err(|e| blocking_task_failed("writes", local_path, &e))?
        .map_err(|e| local_write_err(local_path, e))?;

        let target = match prepared {
            PreparedTarget::AtomicTemp {
                tmp_file,
                existing,
                tmp,
            } => SinkTarget::AtomicTemp {
                file: tokio::fs::File::from_std(tmp_file),
                existing,
                tmp,
            },
            #[cfg(unix)]
            PreparedTarget::StagedInPlace {
                tmp_file,
                dest,
                tmp,
            } => SinkTarget::StagedInPlace {
                file: tokio::fs::File::from_std(tmp_file),
                dest,
                tmp,
            },
            PreparedTarget::DirectInPlace { dest } => SinkTarget::DirectInPlacePending { dest },
        };
        Ok(Self {
            local_path: local_path.to_path_buf(),
            dir,
            target,
        })
    }

    /// Stream one decoded chunk to the underlying file.
    pub(super) async fn write_chunk(&mut self, data: &[u8]) -> Result<(), WinrmError> {
        if data.is_empty() {
            return Ok(());
        }
        // Promote DirectInPlacePending -> DirectInPlaceActive on first chunk
        // (clearing set-id bits and truncating before any byte is written).
        if matches!(self.target, SinkTarget::DirectInPlacePending { .. })
            && let SinkTarget::DirectInPlacePending { dest } =
                std::mem::replace(&mut self.target, SinkTarget::Finished)
        {
            let prepared = tokio::task::spawn_blocking(move || {
                clear_set_id_bits(&dest)?;
                dest.set_len(0)?;
                Ok(dest)
            })
            .await
            .map_err(|e| blocking_task_failed("writes", &self.local_path, &e))?
            .map_err(|e| local_write_err(&self.local_path, e))?;
            self.target = SinkTarget::DirectInPlaceActive {
                dest: tokio::fs::File::from_std(prepared),
            };
        }

        let file = match &mut self.target {
            SinkTarget::AtomicTemp { file, .. }
            | SinkTarget::DirectInPlaceActive { dest: file } => file,
            #[cfg(unix)]
            SinkTarget::StagedInPlace { file, .. } => file,
            SinkTarget::DirectInPlacePending { .. } | SinkTarget::Finished => {
                return Err(WinrmError::Internal(
                    "download sink written in invalid state".into(),
                ));
            }
        };
        file.write_all(data)
            .await
            .map_err(|e| local_write_err(&self.local_path, e))
    }

    /// Flush, apply permissions, sync, and commit the staged content into
    /// `local_path`.
    pub(super) async fn commit(mut self) -> Result<(), WinrmError> {
        let local_path = self.local_path.clone();
        let dir = self.dir.clone();
        match std::mem::replace(&mut self.target, SinkTarget::Finished) {
            SinkTarget::AtomicTemp {
                mut file,
                existing,
                tmp,
            } => {
                // `tmp` (TempPathGuard) stays owned across every `.await` and
                // inside `spawn_blocking`, so an external drop at any point
                // still unlinks the staging file.
                file.flush()
                    .await
                    .map_err(|e| local_write_err(&local_path, e))?;
                let std_tmp = file.into_std().await;
                let path_for_err = local_path.clone();
                tokio::task::spawn_blocking(move || {
                    finish_atomic_temp(&local_path, &dir, tmp, std_tmp, existing)
                })
                .await
                .map_err(|e| blocking_task_failed("writes", &path_for_err, &e))?
                .map_err(|e| local_write_err(&path_for_err, e))
            }
            #[cfg(unix)]
            SinkTarget::StagedInPlace {
                mut file,
                dest,
                tmp,
            } => {
                file.flush()
                    .await
                    .map_err(|e| local_write_err(&local_path, e))?;
                let std_tmp = file.into_std().await;
                tokio::task::spawn_blocking(move || finish_staged_in_place(std_tmp, dest, tmp))
                    .await
                    .map_err(|e| blocking_task_failed("writes", &local_path, &e))?
                    .map_err(|e| local_write_err(&local_path, e))
            }
            SinkTarget::DirectInPlacePending { dest } => {
                // 0-byte remote file in a read-only parent dir.
                tokio::task::spawn_blocking(move || {
                    clear_set_id_bits(&dest)?;
                    dest.set_len(0)?;
                    dest.sync_all()
                })
                .await
                .map_err(|e| blocking_task_failed("writes", &local_path, &e))?
                .map_err(|e| local_write_err(&local_path, e))
            }
            SinkTarget::DirectInPlaceActive { mut dest } => {
                dest.flush()
                    .await
                    .map_err(|e| local_write_err(&local_path, e))?;
                let std_dest = dest.into_std().await;
                tokio::task::spawn_blocking(move || std_dest.sync_all())
                    .await
                    .map_err(|e| blocking_task_failed("writes", &local_path, &e))?
                    .map_err(|e| local_write_err(&local_path, e))
            }
            SinkTarget::Finished => Ok(()),
        }
    }

    /// Discard any staged temporary file cleanly (closing its OS handle before
    /// unlinking, required on Windows).
    pub(super) async fn abort(mut self) {
        match std::mem::replace(&mut self.target, SinkTarget::Finished) {
            SinkTarget::AtomicTemp {
                file,
                existing,
                tmp,
            } => {
                let std_f = file.into_std().await;
                drop(std_f);
                drop(existing);
                let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
            }
            #[cfg(unix)]
            SinkTarget::StagedInPlace { file, dest, tmp } => {
                let std_f = file.into_std().await;
                drop(std_f);
                drop(dest);
                let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
            }
            SinkTarget::DirectInPlacePending { .. }
            | SinkTarget::DirectInPlaceActive { .. }
            | SinkTarget::Finished => {}
        }
    }
}

impl Drop for LocalDownloadSink {
    fn drop(&mut self) {
        // Close idle OS handles synchronously via `try_into_std()` before
        // `TempPathGuard` unlinks the staging file (matters on Windows).
        match std::mem::replace(&mut self.target, SinkTarget::Finished) {
            SinkTarget::AtomicTemp {
                file,
                existing,
                tmp,
            } => {
                drop(file.try_into_std());
                drop(existing);
                drop(tmp);
            }
            #[cfg(unix)]
            SinkTarget::StagedInPlace { file, dest, tmp } => {
                drop(file.try_into_std());
                drop(dest);
                drop(tmp);
            }
            SinkTarget::DirectInPlacePending { .. }
            | SinkTarget::DirectInPlaceActive { .. }
            | SinkTarget::Finished => {}
        }
    }
}

/// Rewrite `file` in place with `data`: not atomic, a failed write leaves it
/// truncated. On Unix the set-user-ID and set-group-ID bits are cleared
/// first, so no byte of the new content is ever written under them, even
/// when the write fails.
#[cfg(test)]
pub(super) fn write_in_place(
    file: &mut std::fs::File,
    data: &[u8],
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    clear_set_id_bits(file)?;
    file.set_len(0)?;
    write(file, data)?;
    file.sync_all()
}

/// Replace `local_path` with `data`, using the exact same [`prepare_target`]
/// and [`finish_atomic_temp`] hardening as [`LocalDownloadSink`].
#[cfg(test)]
pub(super) fn replace_local_file_checked(
    local_path: &Path,
    data: &[u8],
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
    rule: impl FnOnce(&Path, &Path, &std::fs::Metadata, Option<u32>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let (dir, target) = prepare_target(local_path, false, rule)?;
    match target {
        PreparedTarget::DirectInPlace { mut dest } => write_in_place(&mut dest, data, write),
        #[cfg(unix)]
        PreparedTarget::StagedInPlace {
            tmp_file,
            mut dest,
            tmp,
        } => {
            // Preserve the legacy unit tests that inject a custom `write`
            // closure inspecting `dest`'s set-id bits directly.
            drop(tmp_file);
            drop(tmp);
            write_in_place(&mut dest, data, write)
        }
        PreparedTarget::AtomicTemp {
            mut tmp_file,
            existing,
            tmp,
        } => {
            if let Err(e) = write(&mut tmp_file, data) {
                drop(tmp_file);
                drop(existing);
                drop(tmp);
                return Err(e);
            }
            finish_atomic_temp(local_path, &dir, tmp, tmp_file, existing)
        }
    }
}

#[cfg(test)]
pub(super) fn replace_local_file_with(
    local_path: &Path,
    data: &[u8],
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    replace_local_file_checked(local_path, data, write, owner_rule)
}

#[cfg(test)]
pub(super) fn replace_local_file(local_path: &Path, data: &[u8]) -> std::io::Result<()> {
    replace_local_file_with(
        local_path,
        data,
        <std::fs::File as std::io::Write>::write_all,
    )
}
