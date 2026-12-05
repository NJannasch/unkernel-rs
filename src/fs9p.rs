//! Scoped host directory **9P2000.L** server over virtio-vsock port `564`.
//!
//! Exports host directories to the Linux guest via `/usr/bin/kwbox 9p <export> <guest_path> [ro]`
//! using directory-relative operations rooted at an open export handle. Read-only mounts enforce `EROFS`.

use crate::kwtty::{ExecOptions, exec_subprocess};
use crate::limits::{WorkerPermit, Workers};
use crate::monitor::{ApprovalKind, AuditEvent, Monitor, is_sensitive_path, now_unix_ms};
use crate::vsock::{VsockHost, VsockStream};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_tempfile::cap_std::fs::{Dir, Metadata, OpenOptions};
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use wasmtime::{Result, bail, format_err};

mod cow_file;
use crate::oci::metadata::{ImageMetadata, LINK_MODE};
use cow_file::{CowFile, WORKSPACE_BLOCK_LIMIT, WORKSPACE_DATA_LIMIT};

pub const P9_VSOCK_PORT: u32 = 564;
const P9_VERSION: &str = "9P2000.L";
const DEFAULT_MSIZE: u32 = 131_072;
const HDR_LEN: usize = 7;
const MAX_OPEN_FILES: usize = 128;

// 9P2000.L message types
const RLERROR: u8 = 7;
const TSTATFS: u8 = 8;
const TLOPEN: u8 = 12;
const TLCREATE: u8 = 14;
const TSYMLINK: u8 = 16;
const TMKNOD: u8 = 18;
const TRENAME: u8 = 20;
const TREADLINK: u8 = 22;
const TGETATTR: u8 = 24;
const TSETATTR: u8 = 26;
const TXATTRWALK: u8 = 30;
const TXATTRCREATE: u8 = 32;
const TREADDIR: u8 = 40;
const TFSYNC: u8 = 50;
const TLOCK: u8 = 52;
const TGETLOCK: u8 = 54;
const TLINK: u8 = 70;
const TMKDIR: u8 = 72;
const TRENAMEAT: u8 = 74;
const TUNLINKAT: u8 = 76;
const TVERSION: u8 = 100;
const TAUTH: u8 = 102;
const TATTACH: u8 = 104;
const TFLUSH: u8 = 108;
const TWALK: u8 = 110;
const TREAD: u8 = 116;
const TWRITE: u8 = 118;
const TCLUNK: u8 = 120;
const TREMOVE: u8 = 122;

const QTDIR: u8 = 0x80;
const QTSYMLINK: u8 = 0x02;
const QTFILE: u8 = 0x00;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

const AT_REMOVEDIR: u32 = 0x200;
const O_ACCMODE: u32 = 0x3;
const O_EXCL: u32 = 0x80;
const O_TRUNC: u32 = 0x200;
const O_APPEND: u32 = 0x400;

const P9_STATS_BASIC: u64 = 0x07ff;
const V9FS_MAGIC: u32 = 0x0102_1997;

// Linux errno values
const EPERM: u32 = 1;
const ENOENT: u32 = 2;
const EIO: u32 = 5;
const EBADF: u32 = 9;
const EACCES: u32 = 13;
const EBUSY: u32 = 16;
const EEXIST: u32 = 17;
const ENOTDIR: u32 = 20;
const EISDIR: u32 = 21;
const EINVAL: u32 = 22;
const EFBIG: u32 = 27;
const ENOSPC: u32 = 28;
const EROFS: u32 = 30;
const ENOTEMPTY: u32 = 39;
const EPROTO: u32 = 71;
const EOPNOTSUPP: u32 = 95;

/// Structured summary of mutations staged inside a copy-on-write (`:cow`) 9P workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub guest_path: String,
    pub created: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

impl WorkspaceDiff {
    pub fn is_empty(&self) -> bool {
        self.created.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }
}

/// Cloneable in-memory snapshot of a `:cow` 9P workspace overlay anchored to `host_root`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    #[serde(skip_deserializing)]
    pub host_root: PathBuf,
    #[serde(skip)]
    root: Option<Arc<Dir>>,
    pub guest_path: String,
    layer: CowLayer,
}

impl WorkspaceSnapshot {
    pub(crate) fn bind_local_root(&mut self) -> io::Result<()> {
        self.root = if self.host_root.as_os_str().is_empty() {
            None
        } else {
            Some(Arc::new(Dir::open_ambient_dir(
                &self.host_root,
                cap_tempfile::ambient_authority(),
            )?))
        };
        Ok(())
    }

    pub fn diff(&self) -> WorkspaceDiff {
        self.layer.diff(self.root.as_ref(), &self.guest_path)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum CowEntry {
    File {
        data: CowFile,
        mode: u32,
        mtime: u64,
    },
    Dir {
        mode: u32,
        mtime: u64,
    },
    Symlink {
        target: String,
        mtime: u64,
    },
    Whiteout,
}

impl CowEntry {
    fn block_count(&self) -> usize {
        match self {
            Self::File { data, .. } => data.block_count(),
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CowLayer {
    // Supplied only by an explicitly mounted OCI image, never by a snapshot.
    #[serde(skip)]
    image_metadata: Option<ImageMetadata>,
    #[serde(deserialize_with = "deserialize_cow_entries")]
    entries: BTreeMap<String, CowEntry>,
    #[serde(deserialize_with = "deserialize_opaque_dirs")]
    opaque_dirs: HashSet<String>,
    /// Incremented on `discard_workspace` so Linux `v9fs` allocates fresh inodes with exact
    /// reverted `i_size` instead of reusing stale cached `struct inode` entries.
    discard_gen: u64,
}

const MAX_ENTRIES: usize = 2048;
const MAX_PATH_BYTES: usize = 1024;
const MAX_LINK_BYTES: usize = 4096;

fn valid_overlay_path(key: &str) -> bool {
    key.len() <= MAX_PATH_BYTES
        && key.split('/').count() <= 64
        && (key.is_empty() || key.split('/').all(|c| validate_component(c).is_ok()))
}

fn deserialize_opaque_dirs<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<HashSet<String>, D::Error> {
    struct OpaqueDirs;
    impl<'de> Visitor<'de> for OpaqueDirs {
        type Value = HashSet<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bounded workspace directories")
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut paths = HashSet::new();
            while let Some(path) = seq.next_element::<String>()? {
                if paths.len() >= MAX_ENTRIES
                    || path.is_empty()
                    || !valid_overlay_path(&path)
                    || !paths.insert(path)
                {
                    return Err(A::Error::custom("invalid or excessive opaque directories"));
                }
            }
            Ok(paths)
        }
    }
    d.deserialize_seq(OpaqueDirs)
}

fn deserialize_cow_entries<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, CowEntry>, D::Error> {
    struct EntriesVisitor;

    impl<'de> Visitor<'de> for EntriesVisitor {
        type Value = BTreeMap<String, CowEntry>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("workspace overlay entries")
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            let mut remaining = WORKSPACE_BLOCK_LIMIT;
            while let Some(key) = map.next_key::<String>()? {
                if entries.len() >= MAX_ENTRIES
                    || !valid_overlay_path(&key)
                    || entries.contains_key(&key)
                {
                    return Err(A::Error::custom("invalid or duplicate workspace path"));
                }
                let entry = map.next_value::<CowEntry>()?;
                if matches!(&entry, CowEntry::Symlink {target,..} if target.len() > MAX_LINK_BYTES)
                {
                    return Err(A::Error::custom("excessive workspace link target"));
                }
                remaining = remaining
                    .checked_sub(entry.block_count())
                    .ok_or_else(|| A::Error::custom("snapshot workspace exceeds its data limit"))?;
                entries.insert(key, entry);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(EntriesVisitor)
}

const ARCHIVE_WORKSPACE_BLOCK_LIMIT: usize = 2 * WORKSPACE_BLOCK_LIMIT;
const MAX_WORKSPACES: usize = 64;
const ARCHIVE_WORKSPACE_METADATA_LIMIT: usize = 4 * MAX_ENTRIES;

pub(crate) fn serialize_workspace_snapshots<S: serde::Serializer>(
    workspaces: &[WorkspaceSnapshot],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let blocks: usize = workspaces
        .iter()
        .map(|workspace| workspace.layer.block_count())
        .sum();
    let metadata: usize = workspaces
        .iter()
        .map(|w| w.layer.entries.len() + w.layer.opaque_dirs.len())
        .sum();
    if workspaces.len() > MAX_WORKSPACES
        || metadata > ARCHIVE_WORKSPACE_METADATA_LIMIT
        || blocks > ARCHIVE_WORKSPACE_BLOCK_LIMIT
    {
        return Err(serde::ser::Error::custom(
            "snapshot workspaces exceed their archive budget",
        ));
    }
    workspaces.serialize(serializer)
}

pub(crate) fn deserialize_workspace_snapshots<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<WorkspaceSnapshot>, D::Error> {
    struct WorkspacesVisitor;

    impl<'de> Visitor<'de> for WorkspacesVisitor {
        type Value = Vec<WorkspaceSnapshot>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("workspace snapshots")
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut workspaces = Vec::new();
            let mut remaining = ARCHIVE_WORKSPACE_BLOCK_LIMIT;
            let mut metadata_left = ARCHIVE_WORKSPACE_METADATA_LIMIT;
            while let Some(workspace) = seq.next_element::<WorkspaceSnapshot>()? {
                remaining = remaining
                    .checked_sub(workspace.layer.block_count())
                    .ok_or_else(|| {
                        A::Error::custom("snapshot workspaces exceed their archive budget")
                    })?;
                if workspaces.len() >= MAX_WORKSPACES {
                    return Err(A::Error::custom("too many workspaces"));
                }
                metadata_left = metadata_left
                    .checked_sub(workspace.layer.entries.len() + workspace.layer.opaque_dirs.len())
                    .ok_or_else(|| A::Error::custom("workspace metadata exceeds archive limit"))?;
                workspaces.push(workspace);
            }
            Ok(workspaces)
        }
    }

    deserializer.deserialize_seq(WorkspacesVisitor)
}

struct CowStat {
    qtype: u8,
    fmt: u32,
    perm: u32,
    len: u64,
    nlink: u64,
    mtime: u64,
    is_dir: bool,
    is_file: bool,
    ino: u64,
    epoch: u64,
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn norm_rel_key(rel: &Path) -> String {
    rel.to_string_lossy()
        .replace('\\', "/")
        .trim_matches('/')
        .to_string()
}

fn rel_from_key(key: &str) -> PathBuf {
    let mut p = PathBuf::new();
    for seg in key.split('/').filter(|s| !s.is_empty()) {
        p.push(seg);
    }
    p
}

fn parent_key(key: &str) -> &str {
    match key.rfind('/') {
        Some(idx) => &key[..idx],
        None => "",
    }
}

fn synthetic_ino_with_epoch(rel: &Path, epoch: u64) -> u64 {
    let norm = norm_rel_key(rel);
    if norm.is_empty() {
        return 1;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for b in norm.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h | 2
}

impl CowLayer {
    fn reserve_entry(&self, key: &str) -> std::result::Result<(), u32> {
        if !valid_overlay_path(key)
            || (self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(key))
        {
            return Err(ENOSPC);
        }
        Ok(())
    }

    fn backing_mode(&self, rel: &Path, meta: &Metadata) -> std::result::Result<u32, u32> {
        if let Some(image) = &self.image_metadata
            && let Some(mode) = image.mode(rel).map_err(io_to_errno)?
        {
            return Ok(mode);
        }
        Ok(meta_perm(meta))
    }

    fn read_link(&self, root: &Arc<Dir>, rel: &Path) -> std::result::Result<String, u32> {
        let key = norm_rel_key(rel);
        if let Some(entry) = self.entries.get(&key) {
            return match entry {
                CowEntry::Symlink { target, .. } => Ok(target.clone()),
                CowEntry::Whiteout => Err(ENOENT),
                _ => Err(EINVAL),
            };
        }
        if self.is_host_hidden(&key) {
            return Err(ENOENT);
        }
        let path = export_entry(root, rel)?;
        if let Some(image) = &self.image_metadata
            && image.mode(rel).map_err(io_to_errno)? == Some(LINK_MODE)
        {
            let (file, meta) = open_backing_file(&path)?;
            if meta.len() > u16::MAX as u64 {
                return Err(EINVAL);
            }
            let mut target = Vec::new();
            file.take(u16::MAX as u64)
                .read_to_end(&mut target)
                .map_err(io_to_errno)?;
            return Ok(String::from_utf8_lossy(&target).into_owned());
        }
        Ok(path
            .root
            .read_link_contents(&path.rel)
            .map_err(io_to_errno)?
            .to_string_lossy()
            .into_owned())
    }

    fn ino_for(&self, rel: &Path) -> u64 {
        synthetic_ino_with_epoch(rel, self.discard_gen)
    }

    fn is_host_hidden(&self, key: &str) -> bool {
        if matches!(self.entries.get(key), Some(CowEntry::Whiteout)) {
            return true;
        }
        let mut cur = key;
        while let Some(idx) = cur.rfind('/') {
            cur = &cur[..idx];
            if matches!(self.entries.get(cur), Some(CowEntry::Whiteout))
                || self.opaque_dirs.contains(cur)
            {
                return true;
            }
        }
        false
    }

    fn stat_entry(&self, host_root: &Arc<Dir>, rel: &Path) -> std::result::Result<CowStat, u32> {
        let key = norm_rel_key(rel);
        let ino = self.ino_for(rel);
        let epoch = self.discard_gen;
        if let Some(entry) = self.entries.get(&key) {
            return match entry {
                CowEntry::Whiteout => Err(ENOENT),
                CowEntry::File { data, mode, mtime } => Ok(CowStat {
                    qtype: QTFILE,
                    fmt: S_IFREG,
                    perm: *mode & 0o7777,
                    len: data.len,
                    nlink: 1,
                    mtime: *mtime,
                    is_dir: false,
                    is_file: true,
                    ino,
                    epoch,
                }),
                CowEntry::Dir { mode, mtime } => Ok(CowStat {
                    qtype: QTDIR,
                    fmt: S_IFDIR,
                    perm: *mode & 0o7777,
                    len: 0,
                    nlink: 2,
                    mtime: *mtime,
                    is_dir: true,
                    is_file: false,
                    ino,
                    epoch,
                }),
                CowEntry::Symlink { target, mtime } => Ok(CowStat {
                    qtype: QTSYMLINK,
                    fmt: S_IFLNK,
                    perm: 0o777,
                    len: target.len() as u64,
                    nlink: 1,
                    mtime: *mtime,
                    is_dir: false,
                    is_file: false,
                    ino,
                    epoch,
                }),
            };
        }
        if self.is_host_hidden(&key) {
            return Err(ENOENT);
        }
        let host_path = export_entry(host_root, rel)?;
        let meta = host_path.metadata().map_err(io_to_errno)?;
        let ft = meta.file_type();
        let mode = self.backing_mode(rel, &meta)?;
        let (qtype, fmt) = if ft.is_dir() {
            (QTDIR, S_IFDIR)
        } else if ft.is_symlink() || mode == LINK_MODE {
            (QTSYMLINK, S_IFLNK)
        } else {
            (QTFILE, S_IFREG)
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(CowStat {
            qtype,
            fmt,
            perm: mode & 0o7777,
            len: meta.len(),
            nlink: meta_nlink(&meta),
            mtime,
            is_dir: ft.is_dir(),
            is_file: fmt == S_IFREG && ft.is_file(),
            ino,
            epoch,
        })
    }

    fn block_count(&self) -> usize {
        self.entries.values().map(CowEntry::block_count).sum()
    }

    fn edit_file(
        &mut self,
        host_root: &Arc<Dir>,
        rel: &Path,
        retain: Option<u64>,
        edit: impl FnOnce(&mut CowFile, &mut u32, &mut u64, usize) -> std::result::Result<(), u32>,
    ) -> std::result::Result<(), u32> {
        let key = norm_rel_key(rel);
        self.reserve_entry(&key)?;
        let budget = WORKSPACE_BLOCK_LIMIT - self.block_count();
        if let Some(entry) = self.entries.get_mut(&key) {
            return match entry {
                CowEntry::File { data, mode, mtime } => edit(data, mode, mtime, budget),
                CowEntry::Dir { .. } => Err(EISDIR),
                CowEntry::Symlink { .. } => Err(EACCES),
                CowEntry::Whiteout => Err(ENOENT),
            };
        }
        if self.is_host_hidden(&key) {
            return Err(ENOENT);
        }
        let (file, meta) = open_backing_file(&export_entry(host_root, rel)?)?;
        let mut mode = self.backing_mode(rel, &meta)?;
        if mode == LINK_MODE {
            return Err(EACCES);
        }
        let len = retain.unwrap_or(meta.len()).min(meta.len());
        let mut data = CowFile::from_backing(&file, len, budget)?;
        let budget = budget - data.block_count();
        let mut mtime = now_sec();
        edit(&mut data, &mut mode, &mut mtime, budget)?;
        self.entries
            .insert(key, CowEntry::File { data, mode, mtime });
        Ok(())
    }

    fn merged_children(
        &self,
        host_root: &Arc<Dir>,
        dir_rel: &Path,
    ) -> std::result::Result<Vec<DirCacheEntry>, u32> {
        let dir_key = norm_rel_key(dir_rel);
        let mut by_name: BTreeMap<String, DirCacheEntry> = BTreeMap::new();

        if !self.is_host_hidden(&dir_key)
            && !self.opaque_dirs.contains(&dir_key)
            && let Ok(host_path) = export_entry(host_root, dir_rel)
            && let Ok(rd) = host_path.root.read_dir(&host_path.rel)
        {
            for dent in rd.flatten() {
                if by_name.len() >= MAX_ENTRIES {
                    return Err(ENOSPC);
                }
                let Ok(meta) = dent.metadata() else { continue };
                let name = dent.file_name().to_string_lossy().into_owned();
                let child_rel = dir_rel.join(&name);
                let ft = meta.file_type();
                let (qtype, dtype) = if ft.is_dir() {
                    (QTDIR, DT_DIR)
                } else if ft.is_symlink() || self.backing_mode(&child_rel, &meta)? == LINK_MODE {
                    (QTSYMLINK, DT_LNK)
                } else {
                    (QTFILE, DT_REG)
                };
                by_name.insert(
                    name.clone(),
                    DirCacheEntry {
                        ino: self.ino_for(&child_rel),
                        rel_path: child_rel,
                        name,
                        qtype,
                        dtype,
                    },
                );
            }
        }

        for (k, entry) in &self.entries {
            if k.is_empty() || parent_key(k) != dir_key {
                continue;
            }
            let name = k.rsplit('/').next().unwrap_or(k).to_string();
            match entry {
                CowEntry::Whiteout => {
                    by_name.remove(&name);
                }
                CowEntry::File { .. } => {
                    let child_rel = dir_rel.join(&name);
                    by_name.insert(
                        name.clone(),
                        DirCacheEntry {
                            ino: self.ino_for(&child_rel),
                            rel_path: child_rel,
                            name,
                            qtype: QTFILE,
                            dtype: DT_REG,
                        },
                    );
                }
                CowEntry::Dir { .. } => {
                    let child_rel = dir_rel.join(&name);
                    by_name.insert(
                        name.clone(),
                        DirCacheEntry {
                            ino: self.ino_for(&child_rel),
                            rel_path: child_rel,
                            name,
                            qtype: QTDIR,
                            dtype: DT_DIR,
                        },
                    );
                }
                CowEntry::Symlink { .. } => {
                    let child_rel = dir_rel.join(&name);
                    by_name.insert(
                        name.clone(),
                        DirCacheEntry {
                            ino: self.ino_for(&child_rel),
                            rel_path: child_rel,
                            name,
                            qtype: QTSYMLINK,
                            dtype: DT_LNK,
                        },
                    );
                }
            }
        }
        Ok(by_name.into_values().collect())
    }

    fn purge_subtree(&mut self, key: &str) {
        let prefix = format!("{key}/");
        self.entries.retain(|k, _| !k.starts_with(&prefix));
        self.opaque_dirs
            .retain(|k| k != key && !k.starts_with(&prefix));
    }

    fn remove_entry(
        &mut self,
        host_root: &Arc<Dir>,
        rel: &Path,
        expect_dir: bool,
    ) -> std::result::Result<(), u32> {
        let key = norm_rel_key(rel);
        if key.is_empty() {
            return Err(EBUSY);
        }
        let st = self.stat_entry(host_root, rel)?;
        if expect_dir && !st.is_dir {
            return Err(ENOTDIR);
        }
        if !expect_dir && st.is_dir {
            return Err(EISDIR);
        }
        if st.is_dir && !self.merged_children(host_root, rel)?.is_empty() {
            return Err(ENOTEMPTY);
        }
        self.reserve_entry(&key)?;
        self.purge_subtree(&key);
        self.entries.insert(key, CowEntry::Whiteout);
        Ok(())
    }

    fn stage_rename(
        &self,
        host_root: &Arc<Dir>,
        src_rel: &Path,
        dst_rel: &Path,
        staged: &mut CowLayer,
        budget: &mut usize,
    ) -> std::result::Result<(), u32> {
        let src_key = norm_rel_key(src_rel);
        let dst_key = norm_rel_key(dst_rel);
        staged.reserve_entry(&dst_key)?;
        let st = self.stat_entry(host_root, src_rel)?;
        if st.is_dir {
            let children = self.merged_children(host_root, src_rel)?;
            staged.opaque_dirs.insert(dst_key.clone());
            staged.entries.insert(
                dst_key,
                CowEntry::Dir {
                    mode: st.perm,
                    mtime: now_sec(),
                },
            );
            for child in children {
                let c_src = src_rel.join(&child.name);
                let c_dst = dst_rel.join(&child.name);
                self.stage_rename(host_root, &c_src, &c_dst, staged, budget)?;
            }
        } else if st.is_file {
            let data = if let Some(CowEntry::File { data, .. }) = self.entries.get(&src_key) {
                data.clone()
            } else {
                let (file, meta) = open_backing_file(&export_entry(host_root, src_rel)?)?;
                CowFile::from_backing(&file, meta.len(), *budget)?
            };
            *budget = budget.checked_sub(data.block_count()).ok_or(ENOSPC)?;
            staged.entries.insert(
                dst_key,
                CowEntry::File {
                    data,
                    mode: st.perm,
                    mtime: now_sec(),
                },
            );
        } else {
            let target = self.read_link(host_root, src_rel)?;
            if target.len() > MAX_LINK_BYTES {
                return Err(ENOSPC);
            }
            staged.entries.insert(
                dst_key,
                CowEntry::Symlink {
                    target,
                    mtime: now_sec(),
                },
            );
        }
        Ok(())
    }

    fn rename_entry(
        &mut self,
        host_root: &Arc<Dir>,
        from_rel: &Path,
        to_rel: &Path,
    ) -> std::result::Result<(), u32> {
        let from_key = norm_rel_key(from_rel);
        let to_key = norm_rel_key(to_rel);
        if from_key == to_key {
            return Ok(());
        }
        if from_key.is_empty() {
            return Err(EBUSY);
        }
        let from_prefix = format!("{from_key}/");
        let to_prefix = format!("{to_key}/");
        if to_key.starts_with(&from_prefix) || from_key.starts_with(&to_prefix) {
            return Err(EINVAL);
        }
        let kept: usize = self
            .entries
            .iter()
            .filter(|(key, _)| {
                **key != from_key
                    && **key != to_key
                    && !key.starts_with(&from_prefix)
                    && !key.starts_with(&to_prefix)
            })
            .map(|(_, entry)| entry.block_count())
            .sum();
        let mut budget = WORKSPACE_BLOCK_LIMIT - kept;
        let mut staged = CowLayer::default();
        self.stage_rename(host_root, from_rel, to_rel, &mut staged, &mut budget)?;
        let keep = |key: &&String| {
            *key != &from_key
                && *key != &to_key
                && !key.starts_with(&from_prefix)
                && !key.starts_with(&to_prefix)
        };
        if self.entries.keys().filter(keep).count() + 1 + staged.entries.len() > MAX_ENTRIES
            || self.opaque_dirs.iter().filter(keep).count() + staged.opaque_dirs.len() > MAX_ENTRIES
        {
            return Err(ENOSPC);
        }
        self.purge_subtree(&from_key);
        self.purge_subtree(&to_key);
        self.entries.insert(from_key, CowEntry::Whiteout);
        self.entries.extend(staged.entries);
        self.opaque_dirs.extend(staged.opaque_dirs);
        Ok(())
    }

    fn read_at(
        &self,
        host_root: &Arc<Dir>,
        rel: &Path,
        offset: u64,
        dst: &mut [u8],
    ) -> std::result::Result<usize, u32> {
        let key = norm_rel_key(rel);
        if let Some(entry) = self.entries.get(&key) {
            return match entry {
                CowEntry::File { data, .. } => Ok(data.read_at(offset, dst)),
                CowEntry::Whiteout => Err(ENOENT),
                _ => Err(EISDIR),
            };
        }
        if self.is_host_hidden(&key) {
            return Err(ENOENT);
        }
        let (file, meta) = open_backing_file(&export_entry(host_root, rel)?)?;
        if self.image_metadata.is_some() && self.backing_mode(rel, &meta)? == LINK_MODE {
            return Err(EACCES);
        }
        if offset >= meta.len() {
            return Ok(0);
        }
        file_read_at(&file, dst, offset).map_err(io_to_errno)
    }

    fn read_file(
        &self,
        host_root: &Arc<Dir>,
        rel: &Path,
    ) -> std::result::Result<Option<Vec<u8>>, u32> {
        let key = norm_rel_key(rel);
        if let Some(entry) = self.entries.get(&key) {
            return match entry {
                CowEntry::File { data, .. } => data.read_all().map(Some),
                CowEntry::Whiteout => Ok(None),
                _ => Err(EISDIR),
            };
        }
        if self.is_host_hidden(&key) {
            return Ok(None);
        }
        let (mut file, meta) =
            match export_entry(host_root, rel).and_then(|path| open_backing_file(&path)) {
                Ok(backing) => backing,
                Err(ENOENT) => return Ok(None),
                Err(errno) => return Err(errno),
            };
        if self.image_metadata.is_some() && self.backing_mode(rel, &meta)? == LINK_MODE {
            return Err(EACCES);
        }
        if meta.len() > WORKSPACE_DATA_LIMIT as u64 {
            return Err(EFBIG);
        }
        let mut data = Vec::new();
        (&mut file)
            .take(WORKSPACE_DATA_LIMIT as u64)
            .read_to_end(&mut data)
            .map_err(io_to_errno)?;
        if data.len() == WORKSPACE_DATA_LIMIT && file.read(&mut [0]).map_err(io_to_errno)? != 0 {
            return Err(EFBIG);
        }
        Ok(Some(data))
    }

    fn diff(&self, host_root: Option<&Arc<Dir>>, guest_path: &str) -> WorkspaceDiff {
        let mut created = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for (k, entry) in &self.entries {
            if k.is_empty() {
                continue;
            }
            let rel = rel_from_key(k);
            let host_exists = host_root
                .and_then(|root| export_entry(root, &rel).ok())
                .and_then(|hp| hp.metadata().ok());
            match entry {
                CowEntry::Whiteout => {
                    if host_exists.is_some() {
                        deleted.push(k.clone());
                    }
                }
                CowEntry::File { data, mode, .. } => match host_exists {
                    None => created.push(k.clone()),
                    Some(meta) => {
                        let same = meta.is_file()
                            && (self.image_metadata.is_none()
                                || self.backing_mode(&rel, &meta) == Ok(*mode))
                            && host_root
                                .and_then(|root| export_entry(root, &rel).ok())
                                .and_then(|hp| open_backing_file(&hp).ok())
                                .is_some_and(|(file, _)| {
                                    data.matches_backing(file).unwrap_or(false)
                                });
                        if !same {
                            modified.push(k.clone());
                        }
                    }
                },
                CowEntry::Dir { mode, .. } => {
                    if host_exists.is_none() {
                        created.push(k.clone());
                    } else if host_exists.as_ref().is_some_and(|m| {
                        !m.is_dir()
                            || (self.image_metadata.is_some()
                                && self.backing_mode(&rel, m) != Ok(*mode))
                    }) {
                        modified.push(k.clone());
                    }
                }
                CowEntry::Symlink { .. } => {
                    if host_exists.is_none() {
                        created.push(k.clone());
                    } else {
                        modified.push(k.clone());
                    }
                }
            }
        }

        created.sort();
        modified.sort();
        deleted.sort();
        WorkspaceDiff {
            guest_path: guest_path.to_string(),
            created,
            modified,
            deleted,
        }
    }

    fn commit(&mut self, host_root: &Arc<Dir>, guest_path: &str) -> Result<WorkspaceDiff> {
        let _image_lock = self
            .image_metadata
            .as_ref()
            .map(ImageMetadata::lock)
            .transpose()?;
        let diff = self.diff(Some(host_root), guest_path);
        if self.entries.is_empty() && self.opaque_dirs.is_empty() {
            return Ok(diff);
        }

        let scratch = cap_tempfile::tempdir_in(host_root)?;
        let mut commit = WorkspaceCommit {
            undo: Vec::new(),
            staging: Arc::new(scratch.try_clone()?),
            scratch,
        };
        if let Err(error) = self.apply_commit(host_root, &mut commit) {
            return Err(commit.rollback(error));
        }
        self.entries.clear();
        self.opaque_dirs.clear();
        Ok(diff)
    }

    fn apply_commit(&self, host_root: &Arc<Dir>, commit: &mut WorkspaceCommit) -> Result<()> {
        let mut staged = Vec::new();
        for (key, entry) in &self.entries {
            if key.is_empty() {
                continue;
            }
            let path = EntryPath::new(&commit.staging, format!("new-{}", staged.len()));
            match entry {
                CowEntry::File { data, mode, .. } => {
                    let file = path
                        .root
                        .open_with(&path.rel, OpenOptions::new().write(true).create_new(true))?
                        .into_std();
                    data.write_to(&file)?;
                    set_handle_mode(&file, *mode)?;
                }
                CowEntry::Symlink { target, .. } => {
                    if self.image_metadata.is_some() {
                        path.root
                            .open_with(&path.rel, OpenOptions::new().write(true).create_new(true))?
                            .write_all(target.as_bytes())?;
                    } else {
                        create_symlink(target, &path)
                            .map_err(|errno| format_err!("stage symlink {key}: errno {errno}"))?;
                    }
                }
                CowEntry::Dir { .. } | CowEntry::Whiteout => continue,
            }
            staged.push((key, path));
        }

        let mut whiteouts: Vec<&String> = self
            .entries
            .iter()
            .filter(|(_, e)| matches!(e, CowEntry::Whiteout))
            .map(|(k, _)| k)
            .collect();
        whiteouts.sort_by_key(|k| std::cmp::Reverse(k.len()));
        for k in whiteouts {
            commit.remove(host_root, k, false)?;
        }

        let mut opaques: Vec<&String> = self.opaque_dirs.iter().collect();
        opaques.sort_by_key(|k| k.len());
        for k in opaques {
            commit.remove(host_root, k, true)?;
        }

        let mut dirs: Vec<(&String, u32)> = self
            .entries
            .iter()
            .filter_map(|(k, e)| match e {
                CowEntry::Dir { mode, .. } => Some((k, *mode)),
                _ => None,
            })
            .collect();
        dirs.sort_by_key(|(k, _)| k.len());
        for (k, _) in &dirs {
            let hp = export_entry(host_root, &rel_from_key(k))
                .map_err(|e| format_err!("commit mkdir {k}: errno {e}"))?;
            match hp.root.create_dir(&hp.rel) {
                Ok(()) => commit.undo.push(WorkspaceUndo::RemoveDir(hp)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && hp.metadata()?.is_dir() => {}
                Err(e) => return Err(e.into()),
            }
        }

        for (key, source) in staged {
            let path = export_entry(host_root, &rel_from_key(key))
                .map_err(|errno| format_err!("commit {key}: errno {errno}"))?;
            match path.metadata() {
                Ok(meta) if meta.is_dir() => {
                    bail!("commit {key}: destination is a directory");
                }
                Ok(_) => commit.back_up(&path)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            source.rename(&path)?;
            commit.undo.push(WorkspaceUndo::RemoveFile(path));
        }

        // Defer final directory modes until children are in place.
        #[cfg(unix)]
        for (key, mode) in dirs.into_iter().rev() {
            let path = export_entry(host_root, &rel_from_key(key))
                .map_err(|errno| format_err!("commit directory {key}: errno {errno}"))?;
            let (dir, _) = open_cow_path(&path, OpenOptions::new().read(true), None)
                .map_err(|errno| format_err!("commit open directory {key}: errno {errno}"))?;
            let permissions = dir.metadata()?.permissions();
            set_handle_mode(&dir, mode)?;
            commit
                .undo
                .push(WorkspaceUndo::RestoreMode(dir, permissions));
        }
        if let Some(image) = &self.image_metadata {
            let metadata_root = Arc::new(Dir::open_ambient_dir(
                image.root(),
                cap_tempfile::ambient_authority(),
            )?);
            let record = |path: PathBuf| -> Result<EntryPath> {
                Ok(EntryPath::new(
                    &metadata_root,
                    path.strip_prefix(image.root())?,
                ))
            };
            for key in &self.opaque_dirs {
                commit.back_up_if_present(&record(image.children_path(&rel_from_key(key))?)?)?;
            }
            for (key, entry) in &self.entries {
                let rel = rel_from_key(key);
                let path = record(image.record_path(&rel)?)?;
                commit.back_up_if_present(&path)?;
                let mode = match entry {
                    CowEntry::File { mode, .. } | CowEntry::Dir { mode, .. } => *mode,
                    CowEntry::Symlink { .. } => LINK_MODE,
                    CowEntry::Whiteout => {
                        commit.back_up_if_present(&record(image.children_path(&rel)?)?)?;
                        continue;
                    }
                };
                let staged = EntryPath::new(&commit.staging, "mode");
                staged
                    .root
                    .open_with(&staged.rel, OpenOptions::new().write(true).create_new(true))?
                    .write_all(&mode.to_le_bytes())?;
                path.root.create_dir_all(path.rel.parent().unwrap())?;
                staged.rename(&path)?;
                commit.undo.push(WorkspaceUndo::RemoveFile(path));
            }
        }
        Ok(())
    }
}

enum WorkspaceUndo {
    Restore {
        backup: EntryPath,
        path: EntryPath,
    },
    RemoveFile(EntryPath),
    RemoveDir(EntryPath),
    #[cfg(unix)]
    RestoreMode(File, fs::Permissions),
}

struct WorkspaceCommit {
    undo: Vec<WorkspaceUndo>,
    staging: Arc<Dir>,
    // Drop the backup and staging handles before TempDir removes the directory on Windows.
    scratch: cap_tempfile::TempDir,
}

impl WorkspaceCommit {
    fn back_up_if_present(&mut self, path: &EntryPath) -> io::Result<()> {
        match path.metadata() {
            Ok(_) => self.back_up(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn remove(&mut self, root: &Arc<Dir>, key: &str, directory_only: bool) -> Result<()> {
        if key.is_empty() {
            bail!("cannot remove the workspace root");
        }
        let path = match export_entry(root, &rel_from_key(key)) {
            Ok(path) => path,
            Err(ENOENT) => return Ok(()),
            Err(errno) => bail!("commit remove {key}: errno {errno}"),
        };
        match path.metadata() {
            Ok(meta) if !directory_only || meta.is_dir() => self.back_up(&path)?,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn back_up(&mut self, path: &EntryPath) -> io::Result<()> {
        let backup = EntryPath::new(&self.staging, format!("backup-{}", self.undo.len()));
        path.rename(&backup)?;
        self.undo.push(WorkspaceUndo::Restore {
            backup,
            path: path.clone(),
        });
        Ok(())
    }

    fn rollback(self, cause: wasmtime::Error) -> wasmtime::Error {
        let mut failures = Vec::new();
        for action in self.undo.into_iter().rev() {
            let result = match action {
                WorkspaceUndo::Restore { backup, path } => backup.rename(&path),
                WorkspaceUndo::RemoveFile(path) => path.root.remove_file(&path.rel),
                WorkspaceUndo::RemoveDir(path) => path.root.remove_dir(&path.rel),
                #[cfg(unix)]
                WorkspaceUndo::RestoreMode(file, mode) => file.set_permissions(mode),
            };
            if let Err(error) = result {
                failures.push(error.to_string());
            }
        }
        if failures.is_empty() {
            return cause;
        }
        let _ = self.scratch.into_dir();
        format_err!(
            "{cause:#}: workspace rollback failed ({}). Backup directory retained in the export",
            failures.join(", ")
        )
    }
}

/// Host directory export registered with the 9P server.
#[derive(Clone)]
pub struct ExportSpec {
    pub name: String,
    pub guest_path: String,
    pub host_root: PathBuf,
    pub read_only: bool,
    cow: Option<Arc<Mutex<CowLayer>>>,
    root: Arc<Dir>,
}

impl std::fmt::Debug for ExportSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportSpec")
            .field("name", &self.name)
            .field("guest_path", &self.guest_path)
            .field("host_root", &self.host_root)
            .field("read_only", &self.read_only)
            .field("copy_on_write", &self.cow.is_some())
            .finish()
    }
}

/// Manages the port-564 9P2000.L listener and active exports.
pub struct P9Server {
    open_files: Arc<Workers>,
    exports: Mutex<HashMap<String, Arc<ExportSpec>>>,
    next_id: Mutex<u32>,
    monitor: Option<Arc<Monitor>>,
}

impl P9Server {
    pub fn attach(vsock: &Arc<VsockHost>, monitor: Option<Arc<Monitor>>) -> Arc<Self> {
        let server = Arc::new(Self {
            open_files: Arc::default(),
            exports: Mutex::new(HashMap::new()),
            next_id: Mutex::new(0),
            monitor,
        });
        let srv = server.clone();
        vsock.listen(P9_VSOCK_PORT, move |stream| {
            srv.serve_connection(stream);
        });
        server
    }

    pub fn add_export(
        &self,
        host_dir: &Path,
        guest_path: &str,
        read_only: bool,
    ) -> Result<Arc<ExportSpec>> {
        self.add_export_with_cow(host_dir, guest_path, read_only, None)
    }

    fn add_export_with_cow(
        &self,
        host_dir: &Path,
        guest_path: &str,
        read_only: bool,
        cow_layer: Option<CowLayer>,
    ) -> Result<Arc<ExportSpec>> {
        let canonical = fs::canonicalize(host_dir)
            .map_err(|e| format_err!("mount host dir {}: {e}", host_dir.display()))?;
        if !canonical.is_dir() {
            bail!("mount host path {} is not a directory", canonical.display());
        }
        let root = Arc::new(Dir::open_ambient_dir(
            host_dir,
            cap_tempfile::ambient_authority(),
        )?);
        let mut id = self.next_id.lock().unwrap();
        let name = format!("m{}", *id);
        *id += 1;
        let spec = Arc::new(ExportSpec {
            name: name.clone(),
            guest_path: guest_path.to_string(),
            host_root: canonical,
            read_only: read_only && cow_layer.is_none(),
            cow: cow_layer.map(|l| Arc::new(Mutex::new(l))),
            root,
        });
        self.exports.lock().unwrap().insert(name, spec.clone());
        Ok(spec)
    }

    /// Mount `host_dir` inside the guest at `guest_path` by registering the 9p export and
    /// running `/usr/bin/kwbox 9p <export> <guest_path> [ro]` as root via `kwtty`.
    pub fn mount_in_guest(
        &self,
        vsock: &Arc<VsockHost>,
        host_dir: &Path,
        guest_path: &str,
        read_only: bool,
        timeout_ms: u64,
    ) -> Result<()> {
        self.mount_in_guest_ext(
            vsock, host_dir, guest_path, read_only, false, None, timeout_ms,
        )
    }

    /// Mount `host_dir` in copy-on-write (`:cow`) mode, optionally seeded from a [`WorkspaceSnapshot`].
    #[allow(clippy::too_many_arguments)]
    pub fn mount_in_guest_ext(
        &self,
        vsock: &Arc<VsockHost>,
        host_dir: &Path,
        guest_path: &str,
        read_only: bool,
        copy_on_write: bool,
        initial_snapshot: Option<&WorkspaceSnapshot>,
        timeout_ms: u64,
    ) -> Result<()> {
        self.mount_with_image_metadata(
            vsock,
            host_dir,
            guest_path,
            read_only,
            copy_on_write,
            initial_snapshot,
            None,
            timeout_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mount_with_image_metadata(
        &self,
        vsock: &Arc<VsockHost>,
        host_dir: &Path,
        guest_path: &str,
        read_only: bool,
        copy_on_write: bool,
        initial_snapshot: Option<&WorkspaceSnapshot>,
        image_metadata: Option<ImageMetadata>,
        timeout_ms: u64,
    ) -> Result<()> {
        if !guest_path.starts_with('/') || guest_path == "/" || guest_path.contains('\0') {
            bail!("invalid guest mount path {guest_path:?}");
        }
        let mut cow_layer = if let Some(snap) = initial_snapshot {
            Some(snap.layer.clone())
        } else if copy_on_write {
            Some(CowLayer::default())
        } else {
            None
        };
        if let Some(layer) = &mut cow_layer {
            layer.image_metadata = image_metadata;
        }
        let eff_ro = read_only && cow_layer.is_none();
        let exp = self.add_export_with_cow(host_dir, guest_path, eff_ro, cow_layer)?;
        let mut args = vec!["9p".to_string(), exp.name.clone(), guest_path.to_string()];
        if eff_ro {
            args.push("ro".to_string());
        }
        let mut opts = ExecOptions::new("/usr/bin/kwbox", args);
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(timeout_ms);

        let res = exec_subprocess(vsock, &opts)?;
        if res.exit_code != Some(0) {
            let msg = format!(
                "{} {}",
                res.stderr_lossy().trim(),
                res.stdout_lossy().trim()
            );
            bail!(
                "mount {guest_path} failed (exit {:?}): {}",
                res.exit_code,
                msg.trim()
            );
        }
        Ok(())
    }

    fn find_cow_export(&self, guest_path: &str) -> Result<(Arc<ExportSpec>, Arc<Mutex<CowLayer>>)> {
        let want = guest_path.trim_end_matches('/');
        let exports = self.exports.lock().unwrap();
        for exp in exports.values() {
            if exp.guest_path.trim_end_matches('/') == want {
                let Some(cow) = &exp.cow else {
                    bail!("mount {guest_path:?} is not a copy-on-write (:cow) workspace");
                };
                return Ok((exp.clone(), cow.clone()));
            }
        }
        bail!("no 9P mount found at {guest_path:?}")
    }

    pub fn diff_workspace(&self, guest_path: &str) -> Result<WorkspaceDiff> {
        let (exp, cow) = self.find_cow_export(guest_path)?;
        let guard = cow.lock().unwrap();
        Ok(guard.diff(Some(&exp.root), &exp.guest_path))
    }

    pub fn diff_all_cow_workspaces(&self) -> Vec<WorkspaceDiff> {
        let exports: Vec<Arc<ExportSpec>> =
            self.exports.lock().unwrap().values().cloned().collect();
        let mut out = Vec::new();
        for exp in exports {
            if let Some(cow) = &exp.cow {
                out.push(cow.lock().unwrap().diff(Some(&exp.root), &exp.guest_path));
            }
        }
        out.sort_by(|a, b| a.guest_path.cmp(&b.guest_path));
        out
    }

    pub fn snapshot_workspace(&self, guest_path: &str) -> Result<WorkspaceSnapshot> {
        let (exp, cow) = self.find_cow_export(guest_path)?;
        Ok(WorkspaceSnapshot {
            host_root: exp.host_root.clone(),
            root: Some(exp.root.clone()),
            guest_path: exp.guest_path.clone(),
            layer: cow.lock().unwrap().clone(),
        })
    }

    pub fn snapshot_all_workspaces(&self) -> Vec<WorkspaceSnapshot> {
        let exports: Vec<Arc<ExportSpec>> =
            self.exports.lock().unwrap().values().cloned().collect();
        let mut out = Vec::new();
        for exp in exports {
            if let Some(cow) = &exp.cow {
                out.push(WorkspaceSnapshot {
                    host_root: exp.host_root.clone(),
                    root: Some(exp.root.clone()),
                    guest_path: exp.guest_path.clone(),
                    layer: cow.lock().unwrap().clone(),
                });
            }
        }
        out.sort_by(|a, b| a.guest_path.cmp(&b.guest_path));
        out
    }

    pub fn read_workspace_file(&self, guest_path: &str, rel_path: &str) -> Result<Option<Vec<u8>>> {
        let (exp, cow) = self.find_cow_export(guest_path)?;
        let rel = rel_from_key(rel_path);
        cow.lock()
            .unwrap()
            .read_file(&exp.root, &rel)
            .map_err(|e| format_err!("read workspace file {rel_path:?}: errno {e}"))
    }

    pub fn commit_workspace(&self, guest_path: &str) -> Result<WorkspaceDiff> {
        let (exp, cow) = self.find_cow_export(guest_path)?;
        cow.lock().unwrap().commit(&exp.root, &exp.guest_path)
    }

    pub fn discard_workspace(&self, guest_path: &str) -> Result<()> {
        let (_exp, cow) = self.find_cow_export(guest_path)?;
        let mut g = cow.lock().unwrap();
        g.entries.clear();
        g.opaque_dirs.clear();
        g.discard_gen = g.discard_gen.wrapping_add(1);
        Ok(())
    }

    fn serve_connection(&self, stream: VsockStream) {
        let mut session = P9ConnSession {
            open_files: self.open_files.clone(),
            msize: DEFAULT_MSIZE,
            export: None,
            fids: HashMap::new(),
            monitor: self.monitor.clone(),
        };

        loop {
            let mut len_buf = [0u8; 4];
            let deadline = Some(
                std::time::Instant::now()
                    + std::time::Duration::from_secs(if session.export.is_some() {
                        3600
                    } else {
                        15
                    }),
            );
            if stream.read_exact_deadline(&mut len_buf, deadline).is_err() {
                break;
            }
            let size = u32::from_le_bytes(len_buf) as usize;
            if size < HDR_LEN || size > session.msize as usize {
                break;
            }
            let mut frame = vec![0u8; size];
            frame[0..4].copy_from_slice(&len_buf);
            if stream
                .read_exact_deadline(
                    &mut frame[4..],
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(30)),
                )
                .is_err()
            {
                break;
            }
            let mtype = frame[4];
            let tag = u16::from_le_bytes([frame[5], frame[6]]);

            let reply = match session.handle(&self.exports, mtype, tag, &frame[HDR_LEN..]) {
                Ok(w) => w.finish(mtype + 1, tag),
                Err(errno) => {
                    let mut w = Writer::new(16);
                    w.u32(errno);
                    w.finish(RLERROR, tag)
                }
            };
            if stream
                .write_all_deadline(
                    &reply,
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(30)),
                )
                .is_err()
            {
                break;
            }
        }
        stream.close();
    }
}

struct DirCacheEntry {
    name: String,
    rel_path: PathBuf,
    qtype: u8,
    dtype: u8,
    ino: u64,
}

struct OpenFidFile {
    file: File,
    _permit: WorkerPermit,
}

impl std::ops::Deref for OpenFidFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

struct FidState {
    rel_path: PathBuf, // relative to export.host_root ("" = root)
    is_dir: bool,
    file: Option<OpenFidFile>,
    cow_open: bool,
    dir_entries: Option<Vec<DirCacheEntry>>,
    write_approved: bool,
}

struct P9ConnSession {
    open_files: Arc<Workers>,
    msize: u32,
    export: Option<Arc<ExportSpec>>,
    fids: HashMap<u32, FidState>,
    monitor: Option<Arc<Monitor>>,
}

impl P9ConnSession {
    fn open_fid_file(
        &self,
        options: &OpenOptions,
        path: &EntryPath,
    ) -> std::result::Result<OpenFidFile, u32> {
        let permit = self.open_files.acquire(MAX_OPEN_FILES).ok_or(24u32)?; // Linux EMFILE
        Ok(OpenFidFile {
            file: open_nofollow(options, path)?,
            _permit: permit,
        })
    }

    fn audit_fs(
        &self,
        exp: &ExportSpec,
        op: &str,
        rel_path: &Path,
        target_rel: Option<&Path>,
        bytes: Option<usize>,
        decision: &str,
    ) {
        let Some(mon) = &self.monitor else { return };
        let path_str = format_guest_rel(&exp.guest_path, rel_path);
        let target_str = target_rel.map(|t| format_guest_rel(&exp.guest_path, t));
        let sensitive = is_sensitive_path(&rel_path.to_string_lossy())
            || target_rel.is_some_and(|t| is_sensitive_path(&t.to_string_lossy()));
        mon.emit(AuditEvent::FsOp {
            ts_ms: now_unix_ms(),
            mount: exp.guest_path.clone(),
            op: op.to_string(),
            path: path_str,
            target_path: target_str,
            bytes,
            sensitive,
            decision: decision.to_string(),
            proc: mon.p9_proc(),
        });
    }

    fn gate_fs_write(
        &self,
        exp: &ExportSpec,
        op: &str,
        rel_path: &Path,
        target_rel: Option<&Path>,
    ) -> std::result::Result<(), u32> {
        let Some(mon) = &self.monitor else {
            return Ok(());
        };
        if !mon.ask_fs_write() {
            return Ok(());
        }
        let target_path = format_guest_rel(&exp.guest_path, rel_path);
        let detail = target_rel
            .map(|t| format!("{op} -> {}", format_guest_rel(&exp.guest_path, t)))
            .or_else(|| Some(op.to_string()));
        let dec = mon.request_approval(
            ApprovalKind::FsWrite,
            &target_path,
            target_path.clone(),
            detail,
        );
        if !dec.is_allowed() {
            self.audit_fs(exp, op, rel_path, target_rel, None, "deny_user");
            return Err(EACCES);
        }
        Ok(())
    }

    fn gate_sensitive_read(
        &self,
        exp: &ExportSpec,
        rel_path: &Path,
    ) -> std::result::Result<(), u32> {
        let Some(mon) = &self.monitor else {
            return Ok(());
        };
        if !mon.ask_sensitive_read() || !is_sensitive_path(&rel_path.to_string_lossy()) {
            return Ok(());
        }
        let target_path = format_guest_rel(&exp.guest_path, rel_path);
        let dec = mon.request_approval(
            ApprovalKind::FsSensitiveRead,
            &target_path,
            target_path.clone(),
            Some("sensitive_read".to_string()),
        );
        if !dec.is_allowed() {
            self.audit_fs(exp, "open_read", rel_path, None, None, "deny_user");
            return Err(EACCES);
        }
        Ok(())
    }
    fn handle(
        &mut self,
        exports: &Mutex<HashMap<String, Arc<ExportSpec>>>,
        mtype: u8,
        _tag: u16,
        body: &[u8],
    ) -> std::result::Result<Writer, u32> {
        let mut r = Reader::new(body);

        if mtype == TFLUSH {
            return Ok(Writer::new(HDR_LEN));
        }
        if mtype == TVERSION {
            let req_msize = r.u32()?;
            let ver = r.str()?;
            self.msize = req_msize.clamp(4096, DEFAULT_MSIZE);
            self.fids.clear();
            let mut w = Writer::new(32);
            w.u32(self.msize);
            w.str(if ver.starts_with(P9_VERSION) {
                P9_VERSION
            } else {
                "unknown"
            });
            return Ok(w);
        }
        if mtype == TAUTH {
            return Err(EOPNOTSUPP);
        }
        if mtype == TATTACH {
            let fid = r.u32()?;
            if self.fids.len() >= 512 || self.fids.contains_key(&fid) {
                return Err(ENOSPC);
            }
            let _afid = r.u32()?;
            let _uname = r.str()?;
            let aname = r.str()?;
            let exp = exports.lock().unwrap().get(aname).cloned().ok_or(ENOENT)?;
            if self
                .export
                .as_ref()
                .is_some_and(|current| !Arc::ptr_eq(current, &exp))
                && !self.fids.is_empty()
            {
                return Err(EACCES);
            }
            let meta = exp.root.dir_metadata().map_err(io_to_errno)?;
            if !meta.is_dir() {
                return Err(ENOTDIR);
            }
            let is_cow = exp.cow.is_some();
            self.export = Some(exp);
            self.fids.insert(
                fid,
                FidState {
                    rel_path: PathBuf::new(),
                    is_dir: true,
                    file: None,
                    cow_open: false,
                    dir_entries: None,
                    write_approved: false,
                },
            );
            let mut w = Writer::new(24);
            if is_cow {
                w.u8(QTDIR);
                w.u32(0);
                w.u64(1);
            } else {
                w.qid(&meta, Path::new(""));
            }
            return Ok(w);
        }

        let exp = self.export.clone().ok_or(EBADF)?;

        if exp.read_only {
            let mutating = matches!(
                mtype,
                TLCREATE
                    | TSYMLINK
                    | TMKNOD
                    | TRENAME
                    | TSETATTR
                    | TLINK
                    | TMKDIR
                    | TRENAMEAT
                    | TUNLINKAT
                    | TWRITE
            );
            if mutating {
                return Err(EROFS);
            }
            if mtype == TLOPEN && body.len() >= 8 {
                let flags = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                if (flags & O_ACCMODE) != 0 || (flags & O_TRUNC) != 0 {
                    return Err(EROFS);
                }
            }
            if mtype == TREMOVE {
                let fid = r.u32()?;
                self.fids.remove(&fid);
                return Err(EROFS);
            }
        }

        match mtype {
            TWALK => {
                let fid = r.u32()?;
                let newfid = r.u32()?;
                let nwname = r.u16()? as usize;
                if nwname > 16
                    || (fid != newfid
                        && (self.fids.len() >= 512 || self.fids.contains_key(&newfid)))
                {
                    return Err(EINVAL);
                }
                let base = self.fids.get(&fid).ok_or(EBADF)?;
                let mut cur_rel = base.rel_path.clone();
                let mut cur_is_dir = base.is_dir;
                let mut qids: Vec<(u8, u32, u64)> = Vec::with_capacity(nwname);

                for i in 0..nwname {
                    let name = r.str()?;
                    if !cur_is_dir {
                        if i == 0 {
                            return Err(ENOTDIR);
                        }
                        break;
                    }
                    let next_rel = match step_rel(&cur_rel, name) {
                        Ok(p) => p,
                        Err(e) => {
                            if i == 0 {
                                return Err(e);
                            }
                            break;
                        }
                    };
                    if let Some(cow) = &exp.cow {
                        match cow.lock().unwrap().stat_entry(&exp.root, &next_rel) {
                            Ok(st) => {
                                qids.push((
                                    st.qtype,
                                    (st.mtime as u32).wrapping_add(st.epoch as u32),
                                    st.ino,
                                ));
                                cur_is_dir = st.is_dir;
                                cur_rel = next_rel;
                            }
                            Err(e) => {
                                if i == 0 {
                                    return Err(e);
                                }
                                break;
                            }
                        }
                    } else {
                        let host_path = match export_entry(&exp.root, &next_rel) {
                            Ok(p) => p,
                            Err(e) => {
                                if i == 0 {
                                    return Err(e);
                                }
                                break;
                            }
                        };
                        match host_path.metadata() {
                            Ok(meta) => {
                                qids.push(meta_to_qid(&meta, &next_rel));
                                cur_is_dir = meta.is_dir();
                                cur_rel = next_rel;
                            }
                            Err(e) => {
                                if i == 0 {
                                    return Err(io_to_errno(e));
                                }
                                break;
                            }
                        }
                    }
                }

                if qids.len() == nwname {
                    self.fids.insert(
                        newfid,
                        FidState {
                            rel_path: cur_rel,
                            is_dir: cur_is_dir,
                            file: None,
                            cow_open: false,
                            dir_entries: None,
                            write_approved: false,
                        },
                    );
                }
                let mut w = Writer::new(HDR_LEN + 2 + 13 * qids.len());
                w.u16(qids.len() as u16);
                for (qt, ver, path) in qids {
                    w.u8(qt);
                    w.u32(ver);
                    w.u64(path);
                }
                Ok(w)
            }
            TCLUNK => {
                let fid = r.u32()?;
                self.fids.remove(&fid).ok_or(EBADF)?;
                Ok(Writer::new(HDR_LEN))
            }
            TREMOVE => {
                let fid = r.u32()?;
                let f = self.fids.remove(&fid).ok_or(EBADF)?;
                if f.rel_path.as_os_str().is_empty() {
                    return Err(EBUSY);
                }
                self.gate_fs_write(&exp, "remove", &f.rel_path, None)?;
                if let Some(cow) = &exp.cow {
                    cow.lock()
                        .unwrap()
                        .remove_entry(&exp.root, &f.rel_path, f.is_dir)?;
                } else {
                    let host_path = export_entry(&exp.root, &f.rel_path)?;
                    if f.is_dir {
                        host_path
                            .root
                            .remove_dir(&host_path.rel)
                            .map_err(io_to_errno)?;
                    } else {
                        host_path
                            .root
                            .remove_file(&host_path.rel)
                            .map_err(io_to_errno)?;
                    }
                }
                self.audit_fs(&exp, "remove", &f.rel_path, None, None, "allow");
                Ok(Writer::new(HDR_LEN))
            }
            TSTATFS => {
                let fid = r.u32()?;
                if !self.fids.contains_key(&fid) {
                    return Err(EBADF);
                }
                let mut w = Writer::new(72);
                w.u32(V9FS_MAGIC);
                w.u32(4096);
                w.u64(1024 * 1024); // blocks
                w.u64(512 * 1024); // bfree
                w.u64(512 * 1024); // bavail
                w.u64(100_000); // files
                w.u64(50_000); // ffree
                w.u64(0); // fsid
                w.u32(255); // namelen
                Ok(w)
            }
            TLOPEN => {
                let fid = r.u32()?;
                let flags = r.u32()?;
                let rel_path = self.fids.get(&fid).ok_or(EBADF)?.rel_path.clone();
                if let Some(cow) = &exp.cow {
                    let st = cow.lock().unwrap().stat_entry(&exp.root, &rel_path)?;
                    if st.is_file {
                        let acc = flags & O_ACCMODE;
                        let read = acc != 1;
                        let write = acc != 0;
                        let truncate = (flags & O_TRUNC) != 0;
                        if read {
                            self.gate_sensitive_read(&exp, &rel_path)?;
                        }
                        if write || truncate {
                            self.gate_fs_write(&exp, "open_write", &rel_path, None)?;
                        }
                        let st2 = if write || truncate {
                            let mut g = cow.lock().unwrap();
                            g.edit_file(
                                &exp.root,
                                &rel_path,
                                truncate.then_some(0),
                                |data, _, mtime, _| {
                                    if truncate {
                                        data.truncate(0)?;
                                        *mtime = now_sec();
                                    }
                                    Ok(())
                                },
                            )?;
                            g.stat_entry(&exp.root, &rel_path)?
                        } else {
                            st
                        };
                        let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                        f.is_dir = false;
                        f.dir_entries = None;
                        f.file = None;
                        f.cow_open = true;
                        f.write_approved = write || truncate;
                        self.audit_fs(
                            &exp,
                            if write || truncate {
                                "open_write"
                            } else {
                                "open_read"
                            },
                            &rel_path,
                            None,
                            None,
                            "allow",
                        );
                        let mut w = Writer::new(32);
                        w.cow_qid(&st2);
                        w.u32(0);
                        return Ok(w);
                    }
                    let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                    f.is_dir = st.is_dir;
                    f.dir_entries = None;
                    f.file = None;
                    f.cow_open = false;
                    let mut w = Writer::new(32);
                    w.cow_qid(&st);
                    w.u32(0);
                    return Ok(w);
                }
                let host_path = export_entry(&exp.root, &rel_path)?;
                let meta = host_path.metadata().map_err(io_to_errno)?;

                if meta.is_file() {
                    let acc = flags & O_ACCMODE;
                    let read = acc != 1;
                    let write = acc != 0;
                    let truncate = (flags & O_TRUNC) != 0;
                    let append = (flags & O_APPEND) != 0;
                    if read {
                        self.gate_sensitive_read(&exp, &rel_path)?;
                    }
                    if write || truncate {
                        self.gate_fs_write(&exp, "open_write", &rel_path, None)?;
                    }
                    let mut oo = OpenOptions::new();
                    oo.read(read).write(write).truncate(truncate).append(append);
                    configure_open_options(&mut oo, None);
                    let file = self.open_fid_file(&oo, &host_path)?;
                    let m2 = Metadata::from_file(&file).map_err(io_to_errno)?;
                    let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                    f.is_dir = false;
                    f.dir_entries = None;
                    f.file = Some(file);
                    f.cow_open = false;
                    f.write_approved = write || truncate;
                    self.audit_fs(
                        &exp,
                        if write || truncate {
                            "open_write"
                        } else {
                            "open_read"
                        },
                        &rel_path,
                        None,
                        None,
                        "allow",
                    );
                    let mut w = Writer::new(32);
                    w.qid(&m2, &rel_path);
                    w.u32(0);
                    return Ok(w);
                }
                let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                f.is_dir = meta.is_dir();
                f.dir_entries = None;
                let mut w = Writer::new(32);
                w.qid(&meta, &rel_path);
                w.u32(0);
                Ok(w)
            }
            TLCREATE => {
                let fid = r.u32()?;
                let name = r.str()?;
                let flags = r.u32()?;
                let mode = r.u32()?;
                validate_component(name)?;

                let parent_rel = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let new_rel = parent_rel.join(name);
                if let Some(cow) = &exp.cow {
                    let existing = cow.lock().unwrap().stat_entry(&exp.root, &new_rel).ok();
                    if (flags & O_ACCMODE) != 1 && existing.is_some() {
                        self.gate_sensitive_read(&exp, &new_rel)?;
                    }
                    self.gate_fs_write(&exp, "create", &new_rel, None)?;
                    let st = {
                        let mut g = cow.lock().unwrap();
                        g.reserve_entry(&norm_rel_key(&new_rel))?;
                        if existing.is_some() {
                            if (flags & O_EXCL) != 0 {
                                return Err(EEXIST);
                            }
                            if (flags & O_TRUNC) != 0 {
                                g.entries.insert(
                                    norm_rel_key(&new_rel),
                                    CowEntry::File {
                                        data: CowFile::default(),
                                        mode: mode & 0o7777,
                                        mtime: now_sec(),
                                    },
                                );
                            } else {
                                g.edit_file(&exp.root, &new_rel, None, |_, _, _, _| Ok(()))?;
                            }
                        } else {
                            g.entries.insert(
                                norm_rel_key(&new_rel),
                                CowEntry::File {
                                    data: CowFile::default(),
                                    mode: mode & 0o7777,
                                    mtime: now_sec(),
                                },
                            );
                        }
                        g.stat_entry(&exp.root, &new_rel)?
                    };
                    self.audit_fs(&exp, "create", &new_rel, None, None, "allow");
                    let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                    f.rel_path = new_rel;
                    f.is_dir = false;
                    f.file = None;
                    f.cow_open = true;
                    f.dir_entries = None;
                    f.write_approved = true;
                    let mut w = Writer::new(32);
                    w.cow_qid(&st);
                    w.u32(0);
                    return Ok(w);
                }

                let host_path = export_entry(&exp.root, &new_rel)?;
                if (flags & O_ACCMODE) != 1 {
                    self.gate_sensitive_read(&exp, &new_rel)?;
                }
                self.gate_fs_write(&exp, "create", &new_rel, None)?;

                let mut oo = OpenOptions::new();
                oo.read((flags & O_ACCMODE) != 1)
                    .write(true)
                    .append((flags & O_APPEND) != 0)
                    .truncate((flags & O_TRUNC) != 0);
                configure_open_options(&mut oo, Some(mode & 0o7777));
                if (flags & O_EXCL) != 0 {
                    oo.create_new(true);
                } else {
                    oo.create(true);
                }
                let file = self.open_fid_file(&oo, &host_path)?;
                let meta = Metadata::from_file(&file).map_err(io_to_errno)?;

                self.audit_fs(&exp, "create", &new_rel, None, None, "allow");
                let qid_rel = new_rel.clone();
                let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                f.rel_path = new_rel;
                f.is_dir = false;
                f.file = Some(file);
                f.cow_open = false;
                f.dir_entries = None;
                f.write_approved = true;

                let mut w = Writer::new(32);
                w.qid(&meta, &qid_rel);
                w.u32(0);
                Ok(w)
            }
            TMKDIR => {
                let fid = r.u32()?;
                let name = r.str()?;
                let mode = r.u32()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let new_rel = parent_rel.join(name);
                self.gate_fs_write(&exp, "mkdir", &new_rel, None)?;
                if let Some(cow) = &exp.cow {
                    let st = {
                        let mut g = cow.lock().unwrap();
                        g.reserve_entry(&norm_rel_key(&new_rel))?;
                        if g.stat_entry(&exp.root, &new_rel).is_ok() {
                            return Err(EEXIST);
                        }
                        let key = norm_rel_key(&new_rel);
                        if matches!(g.entries.get(&key), Some(CowEntry::Whiteout))
                            || export_entry(&exp.root, &new_rel)
                                .ok()
                                .and_then(|hp| hp.metadata().ok())
                                .is_some()
                        {
                            if g.opaque_dirs.len() >= MAX_ENTRIES && !g.opaque_dirs.contains(&key) {
                                return Err(ENOSPC);
                            }
                            g.opaque_dirs.insert(key.clone());
                        }
                        g.entries.insert(
                            key,
                            CowEntry::Dir {
                                mode: mode & 0o7777,
                                mtime: now_sec(),
                            },
                        );
                        g.stat_entry(&exp.root, &new_rel)?
                    };
                    self.audit_fs(&exp, "mkdir", &new_rel, None, None, "allow");
                    let mut w = Writer::new(24);
                    w.cow_qid(&st);
                    return Ok(w);
                }
                let host_path = export_entry(&exp.root, &new_rel)?;
                host_path
                    .root
                    .create_dir(&host_path.rel)
                    .map_err(io_to_errno)?;
                let _ = set_unix_mode(&host_path, mode & 0o7777);
                let meta = host_path.metadata().map_err(io_to_errno)?;
                self.audit_fs(&exp, "mkdir", &new_rel, None, None, "allow");
                let mut w = Writer::new(24);
                w.qid(&meta, &new_rel);
                Ok(w)
            }
            TSYMLINK => {
                let fid = r.u32()?;
                let name = r.str()?;
                let target = r.str()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let new_rel = parent_rel.join(name);
                if target.len() > MAX_LINK_BYTES {
                    return Err(ENOSPC);
                }
                self.gate_fs_write(&exp, "symlink", &new_rel, None)?;
                if let Some(cow) = &exp.cow {
                    let st = {
                        let mut g = cow.lock().unwrap();
                        g.reserve_entry(&norm_rel_key(&new_rel))?;
                        if g.stat_entry(&exp.root, &new_rel).is_ok() {
                            return Err(EEXIST);
                        }
                        g.entries.insert(
                            norm_rel_key(&new_rel),
                            CowEntry::Symlink {
                                target: target.to_string(),
                                mtime: now_sec(),
                            },
                        );
                        g.stat_entry(&exp.root, &new_rel)?
                    };
                    self.audit_fs(&exp, "symlink", &new_rel, None, None, "allow");
                    let mut w = Writer::new(24);
                    w.cow_qid(&st);
                    return Ok(w);
                }
                let host_path = export_entry(&exp.root, &new_rel)?;
                create_symlink(target, &host_path)?;
                let meta = host_path.metadata().map_err(io_to_errno)?;
                self.audit_fs(&exp, "symlink", &new_rel, None, None, "allow");
                let mut w = Writer::new(24);
                w.qid(&meta, &new_rel);
                Ok(w)
            }
            TLINK => Err(EPERM),
            TMKNOD | TXATTRWALK | TXATTRCREATE => Err(EOPNOTSUPP),
            TUNLINKAT => {
                let dfid = r.u32()?;
                let name = r.str()?;
                let flags = r.u32()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.fids.get(&dfid).ok_or(EBADF)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let target_rel = parent_rel.join(name);
                let op = if (flags & AT_REMOVEDIR) != 0 {
                    "rmdir"
                } else {
                    "unlink"
                };
                self.gate_fs_write(&exp, op, &target_rel, None)?;
                if let Some(cow) = &exp.cow {
                    cow.lock().unwrap().remove_entry(
                        &exp.root,
                        &target_rel,
                        (flags & AT_REMOVEDIR) != 0,
                    )?;
                } else {
                    let host_path = export_entry(&exp.root, &target_rel)?;
                    if (flags & AT_REMOVEDIR) != 0 {
                        host_path
                            .root
                            .remove_dir(&host_path.rel)
                            .map_err(io_to_errno)?;
                    } else {
                        host_path
                            .root
                            .remove_file(&host_path.rel)
                            .map_err(io_to_errno)?;
                    }
                }
                self.audit_fs(&exp, op, &target_rel, None, None, "allow");
                Ok(Writer::new(HDR_LEN))
            }
            TRENAMEAT | TRENAME => {
                let (from_rel, to_rel) = if mtype == TRENAMEAT {
                    let odfid = r.u32()?;
                    let oname = r.str()?;
                    let ndfid = r.u32()?;
                    let nname = r.str()?;
                    validate_component(oname)?;
                    validate_component(nname)?;
                    let od = self.fids.get(&odfid).ok_or(EBADF)?;
                    let nd = self.fids.get(&ndfid).ok_or(EBADF)?;
                    if !od.is_dir || !nd.is_dir {
                        return Err(ENOTDIR);
                    }
                    (od.rel_path.join(oname), nd.rel_path.join(nname))
                } else {
                    let fid = r.u32()?;
                    let dfid = r.u32()?;
                    let name = r.str()?;
                    validate_component(name)?;
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    let d = self.fids.get(&dfid).ok_or(EBADF)?;
                    if !d.is_dir {
                        return Err(ENOTDIR);
                    }
                    (f.rel_path.clone(), d.rel_path.join(name))
                };
                if from_rel.as_os_str().is_empty() {
                    return Err(EBUSY);
                }
                self.gate_sensitive_read(&exp, &from_rel)?;
                self.gate_fs_write(&exp, "rename", &from_rel, Some(&to_rel))?;
                if let Some(cow) = &exp.cow {
                    cow.lock()
                        .unwrap()
                        .rename_entry(&exp.root, &from_rel, &to_rel)?;
                    for f in self.fids.values_mut() {
                        if let Ok(rest) = f.rel_path.strip_prefix(&from_rel) {
                            f.rel_path = to_rel.join(rest);
                        }
                    }
                } else {
                    let from_host = export_entry(&exp.root, &from_rel)?;
                    let to_host = export_entry(&exp.root, &to_rel)?;
                    if from_rel != to_rel {
                        #[cfg(windows)]
                        if to_host.metadata().is_ok_and(|m| m.is_file()) {
                            let _ = to_host.root.remove_file(&to_host.rel);
                        }
                        from_host.rename(&to_host).map_err(io_to_errno)?;
                        for f in self.fids.values_mut() {
                            if let Ok(rest) = f.rel_path.strip_prefix(&from_rel) {
                                f.rel_path = to_rel.join(rest);
                            }
                        }
                    }
                }
                self.audit_fs(&exp, "rename", &from_rel, Some(&to_rel), None, "allow");
                Ok(Writer::new(HDR_LEN))
            }
            TREADLINK => {
                let fid = r.u32()?;
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                let target = if let Some(cow) = &exp.cow {
                    cow.lock().unwrap().read_link(&exp.root, &f.rel_path)?
                } else {
                    let host_path = export_entry(&exp.root, &f.rel_path)?;
                    host_path
                        .root
                        .read_link_contents(&host_path.rel)
                        .map_err(io_to_errno)?
                        .to_string_lossy()
                        .into_owned()
                };
                let mut w = Writer::new(64);
                w.str(&target);
                Ok(w)
            }
            TGETATTR => {
                let fid = r.u32()?;
                let _mask = r.u64()?;
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                if let Some(cow) = &exp.cow {
                    let st = cow.lock().unwrap().stat_entry(&exp.root, &f.rel_path)?;
                    let mut w = Writer::new(160);
                    w.u64(P9_STATS_BASIC);
                    w.cow_qid(&st);
                    w.u32(st.fmt | st.perm);
                    w.u32(1000); // uid mapped to guest default user
                    w.u32(1000); // gid
                    w.u64(st.nlink);
                    w.u64(0); // rdev
                    w.u64(st.len);
                    w.u64(4096);
                    w.u64(st.len.div_ceil(512));
                    w.u64(st.mtime);
                    w.u64(0);
                    w.u64(st.mtime);
                    w.u64(0);
                    w.u64(st.mtime);
                    w.u64(0);
                    w.u64(0);
                    w.u64(0);
                    w.u64(st.epoch); // gen
                    w.u64(st.epoch); // data_version
                    return Ok(w);
                }
                let meta = if let Some(file) = &f.file {
                    Metadata::from_file(file).map_err(io_to_errno)?
                } else {
                    let host_path = export_entry(&exp.root, &f.rel_path)?;
                    host_path.metadata().map_err(io_to_errno)?
                };
                let ft = meta.file_type();
                let fmt = if ft.is_dir() {
                    S_IFDIR
                } else if ft.is_symlink() {
                    S_IFLNK
                } else {
                    S_IFREG
                };
                let perm = meta_perm(&meta);
                let size = meta.len();
                let (atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns) = meta_times(&meta);
                let mut w = Writer::new(160);
                w.u64(P9_STATS_BASIC);
                w.qid(&meta, &f.rel_path);
                w.u32(fmt | perm);
                w.u32(1000); // uid mapped to guest default user
                w.u32(1000); // gid
                w.u64(meta_nlink(&meta));
                w.u64(0); // rdev
                w.u64(size);
                w.u64(4096);
                w.u64(size.div_ceil(512));
                w.u64(atime_s);
                w.u64(atime_ns);
                w.u64(mtime_s);
                w.u64(mtime_ns);
                w.u64(ctime_s);
                w.u64(ctime_ns);
                w.u64(0);
                w.u64(0);
                w.u64(0); // gen
                w.u64(0); // data_version
                Ok(w)
            }
            TSETATTR => {
                let fid = r.u32()?;
                let valid = r.u32()?;
                let mode = r.u32()?;
                let _uid = r.u32()?;
                let _gid = r.u32()?;
                let size = r.u64()?;
                let _as = r.u64()?;
                let _an = r.u64()?;
                let _ms = r.u64()?;
                let _mn = r.u64()?;
                let (rel_path, already_approved) = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    (f.rel_path.clone(), f.write_approved)
                };
                if (valid & 9) != 0 && !already_approved {
                    let op = if (valid & 8) != 0 {
                        "truncate"
                    } else {
                        "chmod"
                    };
                    self.gate_fs_write(&exp, op, &rel_path, None)?;
                }
                if let Some(cow) = &exp.cow {
                    let mut g = cow.lock().unwrap();
                    let new_size = ((valid & 8) != 0).then_some(size);
                    let new_mode = ((valid & 1) != 0).then_some(mode & 0o7777);
                    if new_size.is_some() || new_mode.is_some() {
                        let stat = g.stat_entry(&exp.root, &rel_path)?;
                        if new_size.is_some() || stat.is_file {
                            g.edit_file(&exp.root, &rel_path, new_size, |data, mode, mtime, _| {
                                if let Some(size) = new_size {
                                    data.truncate(size)?;
                                }
                                if let Some(new_mode) = new_mode {
                                    *mode = new_mode;
                                }
                                *mtime = now_sec();
                                Ok(())
                            })?;
                        } else if stat.is_dir
                            && let Some(mode) = new_mode
                        {
                            g.reserve_entry(&norm_rel_key(&rel_path))?;
                            g.entries.insert(
                                norm_rel_key(&rel_path),
                                CowEntry::Dir {
                                    mode,
                                    mtime: now_sec(),
                                },
                            );
                        }
                    }
                } else {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    let host_path = export_entry(&exp.root, &f.rel_path)?;
                    if (valid & 1) != 0 {
                        set_unix_mode(&host_path, mode & 0o7777)?;
                    }
                    if (valid & 8) != 0 {
                        if let Some(file) = &f.file {
                            file.set_len(size).map_err(io_to_errno)?;
                        } else {
                            let mut oo = OpenOptions::new();
                            oo.write(true);
                            configure_open_options(&mut oo, None);
                            let file = open_nofollow(&oo, &host_path)?;
                            file.set_len(size).map_err(io_to_errno)?;
                        }
                    }
                }
                if (valid & 9) != 0 {
                    let op = if (valid & 8) != 0 {
                        "truncate"
                    } else {
                        "chmod"
                    };
                    self.audit_fs(&exp, op, &rel_path, None, None, "allow");
                }
                Ok(Writer::new(HDR_LEN))
            }
            TREADDIR => {
                let fid = r.u32()?;
                let offset = r.u64()? as usize;
                let count = r.u32()? as usize;
                for (other, state) in &mut self.fids {
                    if *other != fid {
                        state.dir_entries = None;
                    }
                }
                let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                if !f.is_dir {
                    return Err(ENOTDIR);
                }
                if offset == 0 || f.dir_entries.is_none() {
                    let parent_rel = f.rel_path.parent().unwrap_or(Path::new("")).to_path_buf();
                    if let Some(cow) = &exp.cow {
                        let g = cow.lock().unwrap();
                        let self_ino = g.ino_for(&f.rel_path);
                        let parent_ino = g.ino_for(&parent_rel);
                        let mut entries = vec![
                            DirCacheEntry {
                                name: ".".into(),
                                rel_path: f.rel_path.clone(),
                                qtype: QTDIR,
                                dtype: DT_DIR,
                                ino: self_ino,
                            },
                            DirCacheEntry {
                                name: "..".into(),
                                rel_path: parent_rel,
                                qtype: QTDIR,
                                dtype: DT_DIR,
                                ino: parent_ino,
                            },
                        ];
                        entries.extend(g.merged_children(&exp.root, &f.rel_path)?);
                        f.dir_entries = Some(entries);
                    } else {
                        let host_path = export_entry(&exp.root, &f.rel_path)?;
                        let self_meta = host_path.metadata().map_err(io_to_errno)?;
                        let self_ino = meta_ino(&self_meta, &f.rel_path);
                        let mut entries = vec![
                            DirCacheEntry {
                                name: ".".into(),
                                rel_path: f.rel_path.clone(),
                                qtype: QTDIR,
                                dtype: DT_DIR,
                                ino: self_ino,
                            },
                            DirCacheEntry {
                                name: "..".into(),
                                rel_path: parent_rel,
                                qtype: QTDIR,
                                dtype: DT_DIR,
                                ino: self_ino,
                            },
                        ];
                        for dent in host_path
                            .root
                            .read_dir(&host_path.rel)
                            .map_err(io_to_errno)?
                        {
                            if entries.len() >= MAX_ENTRIES {
                                return Err(ENOSPC);
                            }
                            let Ok(dent) = dent else { continue };
                            let Ok(meta) = dent.metadata() else { continue };
                            let name = dent.file_name().to_string_lossy().into_owned();
                            let ft = meta.file_type();
                            let (qtype, dtype) = if ft.is_dir() {
                                (QTDIR, DT_DIR)
                            } else if ft.is_symlink() {
                                (QTSYMLINK, DT_LNK)
                            } else {
                                (QTFILE, DT_REG)
                            };
                            let child_rel = f.rel_path.join(&name);
                            let child_ino = meta_ino(&meta, &child_rel);
                            entries.push(DirCacheEntry {
                                rel_path: child_rel,
                                name,
                                qtype,
                                dtype,
                                ino: child_ino,
                            });
                        }
                        f.dir_entries = Some(entries);
                    }
                }

                let max = count.min((self.msize as usize).saturating_sub(HDR_LEN + 4));
                let mut w = Writer::new(max.min(65536) + HDR_LEN + 4);
                let count_pos = w.buf.len();
                w.u32(0);
                let data_start = w.buf.len();

                if let Some(entries) = &f.dir_entries {
                    for (i, e) in entries.iter().enumerate().skip(offset) {
                        let nb = e.name.as_bytes();
                        if (w.buf.len() - data_start) + 24 + nb.len() > max {
                            break;
                        }
                        let _ = &e.rel_path;
                        w.u8(e.qtype);
                        w.u32(0);
                        w.u64(e.ino);
                        w.u64((i + 1) as u64);
                        w.u8(e.dtype);
                        w.u16(nb.len() as u16);
                        w.bytes(nb);
                    }
                }
                let written = (w.buf.len() - data_start) as u32;
                w.buf[count_pos..count_pos + 4].copy_from_slice(&written.to_le_bytes());
                Ok(w)
            }
            TREAD => {
                let fid = r.u32()?;
                let offset = r.u64()?;
                let req_count = r.u32()? as usize;
                let count = req_count.min((self.msize as usize).saturating_sub(HDR_LEN + 4));
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                let mut buf = vec![0u8; count];
                let n = if let Some(cow) = &exp.cow {
                    if !f.cow_open {
                        return Err(if f.is_dir { EISDIR } else { EBADF });
                    }
                    cow.lock()
                        .unwrap()
                        .read_at(&exp.root, &f.rel_path, offset, &mut buf)?
                } else {
                    let Some(file) = &f.file else {
                        return Err(if f.is_dir { EISDIR } else { EBADF });
                    };
                    file_read_at(file, &mut buf, offset).map_err(io_to_errno)?
                };
                let mut w = Writer::new(HDR_LEN + 4 + n);
                w.u32(n as u32);
                w.bytes(&buf[..n]);
                Ok(w)
            }
            TWRITE => {
                let fid = r.u32()?;
                let offset = r.u64()?;
                let count = r.u32()? as usize;
                let data = r.bytes(count)?;
                let (rel_path, write_approved) = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    (f.rel_path.clone(), f.write_approved)
                };
                if !write_approved {
                    self.gate_fs_write(&exp, "write", &rel_path, None)?;
                    if let Some(f) = self.fids.get_mut(&fid) {
                        f.write_approved = true;
                    }
                }
                if let Some(cow) = &exp.cow {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if !f.cow_open {
                        return Err(if f.is_dir { EISDIR } else { EBADF });
                    }
                    cow.lock().unwrap().edit_file(
                        &exp.root,
                        &rel_path,
                        None,
                        |file, _, mtime, budget| {
                            file.write_at(offset, data, budget)?;
                            *mtime = now_sec();
                            Ok(())
                        },
                    )?;
                    self.audit_fs(&exp, "write", &rel_path, None, Some(data.len()), "allow");
                    let mut w = Writer::new(16);
                    w.u32(data.len() as u32);
                    return Ok(w);
                }
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                let Some(file) = &f.file else {
                    return Err(if f.is_dir { EISDIR } else { EBADF });
                };
                let n = file_write_at(file, data, offset).map_err(io_to_errno)?;
                self.audit_fs(&exp, "write", &rel_path, None, Some(n), "allow");
                let mut w = Writer::new(16);
                w.u32(n as u32);
                Ok(w)
            }
            TFSYNC => {
                let fid = r.u32()?;
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                if let Some(file) = &f.file {
                    file.sync_all().map_err(io_to_errno)?;
                }
                Ok(Writer::new(HDR_LEN))
            }
            TLOCK => {
                let fid = r.u32()?;
                if !self.fids.contains_key(&fid) {
                    return Err(EBADF);
                }
                let mut w = Writer::new(12);
                w.u8(0); // P9_LOCK_SUCCESS
                Ok(w)
            }
            TGETLOCK => {
                let fid = r.u32()?;
                if !self.fids.contains_key(&fid) {
                    return Err(EBADF);
                }
                let _ty = r.u8()?;
                let start = r.u64()?;
                let len = r.u64()?;
                let proc_id = r.u32()?;
                let client = r.str()?;
                let mut w = Writer::new(48);
                w.u8(2); // F_UNLCK
                w.u64(start);
                w.u64(len);
                w.u32(proc_id);
                w.str(client);
                Ok(w)
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}

fn format_guest_rel(mount_root: &str, rel: &Path) -> String {
    let base = mount_root.trim_end_matches('/');
    let rel_s = rel.to_string_lossy().replace('\\', "/");
    if rel_s.is_empty() {
        if base.is_empty() {
            "/".to_string()
        } else {
            base.to_string()
        }
    } else {
        format!("{base}/{rel_s}")
    }
}

fn validate_component(name: &str) -> std::result::Result<(), u32> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(EINVAL);
    }
    #[cfg(windows)]
    if name.contains(':') {
        return Err(EINVAL);
    }
    Ok(())
}

fn step_rel(base: &Path, name: &str) -> std::result::Result<PathBuf, u32> {
    if name == ".." {
        Ok(base.parent().unwrap_or(Path::new("")).to_path_buf())
    } else if name == "." {
        Ok(base.to_path_buf())
    } else {
        validate_component(name)?;
        let next = base.join(name);
        if !valid_overlay_path(&norm_rel_key(&next)) {
            return Err(EINVAL);
        }
        Ok(next)
    }
}

#[derive(Clone)]
struct EntryPath {
    root: Arc<Dir>,
    rel: PathBuf,
}

impl EntryPath {
    fn new(root: &Arc<Dir>, rel: impl Into<PathBuf>) -> Self {
        Self {
            root: root.clone(),
            rel: rel.into(),
        }
    }

    fn metadata(&self) -> io::Result<Metadata> {
        self.root.symlink_metadata(&self.rel)
    }
    fn rename(&self, to: &Self) -> io::Result<()> {
        self.root.rename(&self.rel, &to.root, &to.rel)
    }
}

fn export_entry(root: &Arc<Dir>, rel: &Path) -> std::result::Result<EntryPath, u32> {
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(EINVAL);
    }
    Ok(EntryPath::new(
        root,
        if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        },
    ))
}

fn file_read_at(file: &File, dst: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(dst, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(dst, offset)
    }
}

fn file_write_at(file: &File, src: &[u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_at(src, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_write(src, offset)
    }
}

fn configure_open_options(oo: &mut OpenOptions, mode: Option<u32>) {
    oo.follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_tempfile::cap_std::fs::OpenOptionsExt;
        if let Some(m) = mode {
            oo.mode(m);
        }
        oo.custom_flags(libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use cap_tempfile::cap_std::fs::OpenOptionsExt;
        let _ = mode;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE allows POSIX-like rename/unlink while open
        oo.share_mode(1 | 2 | 4);
    }
}

fn open_nofollow(oo: &OpenOptions, host_path: &EntryPath) -> std::result::Result<File, u32> {
    host_path
        .root
        .open_with(&host_path.rel, oo)
        .map(|f| f.into_std())
        .map_err(io_to_errno)
}

fn open_cow_path(
    path: &EntryPath,
    options: &mut OpenOptions,
    mode: Option<u32>,
) -> std::result::Result<(File, Metadata), u32> {
    configure_open_options(options, mode);
    #[cfg(windows)]
    {
        use cap_tempfile::cap_std::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = open_nofollow(options, path)?;
    let meta = Metadata::from_file(&file).map_err(io_to_errno)?;
    #[cfg(windows)]
    {
        use cap_tempfile::cap_std::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(EACCES);
        }
    }
    Ok((file, meta))
}

fn open_backing_file(path: &EntryPath) -> std::result::Result<(File, Metadata), u32> {
    let (file, meta) = open_cow_path(path, OpenOptions::new().read(true), None)?;
    if meta.is_dir() {
        return Err(EISDIR);
    }
    if !meta.is_file() {
        return Err(EINVAL);
    }
    Ok((file, meta))
}

fn set_handle_mode(file: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        Ok(())
    }
}

#[cfg(unix)]
fn set_unix_mode(path: &EntryPath, mode: u32) -> std::result::Result<(), u32> {
    use std::ffi::{CString, OsStr};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let parent = path.rel.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = path
        .root
        .open_dir(parent.unwrap_or(Path::new(".")))
        .map_err(io_to_errno)?;
    let leaf = path.rel.file_name().unwrap_or(OsStr::new("."));
    let leaf = CString::new(leaf.as_bytes()).map_err(|_| EINVAL)?;

    // libc implements no-follow chmod on Linux even when the target is mode 000.
    // SAFETY: dir pins the resolved parent and leaf is a single NUL-terminated component.
    #[allow(clippy::unnecessary_cast)] // mode_t has different widths across Unix targets.
    let rc = unsafe {
        libc::fchmodat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io_to_errno(io::Error::last_os_error()))
    }
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &EntryPath, _mode: u32) -> std::result::Result<(), u32> {
    Ok(())
}

fn create_symlink(target: &str, path: &EntryPath) -> std::result::Result<(), u32> {
    #[cfg(unix)]
    {
        path.root
            .symlink_contents(target, &path.rel)
            .map_err(io_to_errno)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, path);
        Err(EOPNOTSUPP)
    }
}

fn meta_ino(meta: &Metadata, rel_path: &Path) -> u64 {
    #[cfg(unix)]
    {
        use cap_tempfile::cap_std::fs::MetadataExt;
        let _ = rel_path;
        meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        let norm = rel_path.to_string_lossy().replace('\\', "/");
        if norm.is_empty() {
            return 1;
        }
        // Stable deterministic FNV-1a 64-bit hash for synthetic Windows inodes (never 0 or 1)
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in norm.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h | 2
    }
}

fn meta_perm(meta: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use cap_tempfile::cap_std::fs::MetadataExt;
        meta.mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() {
            0o755
        } else if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

fn meta_nlink(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use cap_tempfile::cap_std::fs::MetadataExt;
        meta.nlink()
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() { 2 } else { 1 }
    }
}

fn meta_times(meta: &Metadata) -> (u64, u64, u64, u64, u64, u64) {
    #[cfg(unix)]
    {
        use cap_tempfile::cap_std::fs::MetadataExt;
        (
            meta.atime().max(0) as u64,
            meta.atime_nsec().max(0) as u64,
            meta.mtime().max(0) as u64,
            meta.mtime_nsec().max(0) as u64,
            meta.ctime().max(0) as u64,
            meta.ctime_nsec().max(0) as u64,
        )
    }
    #[cfg(not(unix))]
    {
        let to_pair = |res: io::Result<cap_tempfile::cap_std::time::SystemTime>| -> (u64, u64) {
            res.ok()
                .and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs(), d.subsec_nanos() as u64))
                .unwrap_or((0, 0))
        };
        let (as_, an) = to_pair(meta.accessed());
        let (ms, mn) = to_pair(meta.modified());
        let (cs, cn) = to_pair(meta.created());
        (as_, an, ms, mn, cs, cn)
    }
}

fn meta_to_qid(meta: &Metadata, rel_path: &Path) -> (u8, u32, u64) {
    let ft = meta.file_type();
    let qt = if ft.is_dir() {
        QTDIR
    } else if ft.is_symlink() {
        QTSYMLINK
    } else {
        QTFILE
    };
    let ver = meta
        .modified()
        .ok()
        .and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0)
        });
    (qt, ver, meta_ino(meta, rel_path))
}

fn io_to_errno(e: io::Error) -> u32 {
    #[cfg(unix)]
    if let Some(raw) = e.raw_os_error()
        && raw > 0
    {
        return raw as u32;
    }
    #[cfg(windows)]
    if let Some(raw) = e.raw_os_error() {
        match raw {
            32 | 33 => return EBUSY, // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
            145 => return ENOTEMPTY, // ERROR_DIR_NOT_EMPTY
            _ => {}
        }
    }
    match e.kind() {
        io::ErrorKind::NotFound => ENOENT,
        io::ErrorKind::PermissionDenied => EACCES,
        io::ErrorKind::AlreadyExists => EEXIST,
        io::ErrorKind::InvalidInput => EINVAL,
        io::ErrorKind::NotADirectory => ENOTDIR,
        io::ErrorKind::IsADirectory => EISDIR,
        io::ErrorKind::DirectoryNotEmpty => ENOTEMPTY,
        io::ErrorKind::ReadOnlyFilesystem => EROFS,
        _ => EIO,
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, p: 0 }
    }
    fn u8(&mut self) -> std::result::Result<u8, u32> {
        if self.p + 1 > self.buf.len() {
            return Err(EPROTO);
        }
        let v = self.buf[self.p];
        self.p += 1;
        Ok(v)
    }
    fn u16(&mut self) -> std::result::Result<u16, u32> {
        if self.p + 2 > self.buf.len() {
            return Err(EPROTO);
        }
        let v = u16::from_le_bytes([self.buf[self.p], self.buf[self.p + 1]]);
        self.p += 2;
        Ok(v)
    }
    fn u32(&mut self) -> std::result::Result<u32, u32> {
        if self.p + 4 > self.buf.len() {
            return Err(EPROTO);
        }
        let v = u32::from_le_bytes(self.buf[self.p..self.p + 4].try_into().unwrap());
        self.p += 4;
        Ok(v)
    }
    fn u64(&mut self) -> std::result::Result<u64, u32> {
        if self.p + 8 > self.buf.len() {
            return Err(EPROTO);
        }
        let v = u64::from_le_bytes(self.buf[self.p..self.p + 8].try_into().unwrap());
        self.p += 8;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> std::result::Result<&'a [u8], u32> {
        if self.p + n > self.buf.len() {
            return Err(EPROTO);
        }
        let s = &self.buf[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn str(&mut self) -> std::result::Result<&'a str, u32> {
        let len = self.u16()? as usize;
        let b = self.bytes(len)?;
        std::str::from_utf8(b).map_err(|_| EINVAL)
    }
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new(cap: usize) -> Self {
        let mut buf = Vec::with_capacity(cap.max(HDR_LEN));
        buf.resize(HDR_LEN, 0);
        Self { buf }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        let b = s.as_bytes();
        self.u16(b.len() as u16);
        self.bytes(b);
    }
    fn qid(&mut self, meta: &Metadata, rel_path: &Path) {
        let (qt, ver, ino) = meta_to_qid(meta, rel_path);
        self.u8(qt);
        self.u32(ver);
        self.u64(ino);
    }
    fn cow_qid(&mut self, st: &CowStat) {
        self.u8(st.qtype);
        self.u32((st.mtime as u32).wrapping_add(st.epoch as u32));
        self.u64(st.ino);
    }
    fn finish(mut self, mtype: u8, tag: u16) -> Vec<u8> {
        let sz = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&sz.to_le_bytes());
        self.buf[4] = mtype;
        self.buf[5..7].copy_from_slice(&tag.to_le_bytes());
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_stays_attached_to_the_selected_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("work");
        fs::create_dir(&path)?;
        fs::write(path.join("note"), b"original")?;
        let root = Arc::new(Dir::open_ambient_dir(
            &path,
            cap_tempfile::ambient_authority(),
        )?);
        let moved = temp.path().join("moved");
        #[cfg(not(windows))]
        {
            fs::rename(&path, &moved)?;
            fs::create_dir(&path)?;
            fs::write(path.join("note"), b"replacement")?;
        }
        #[cfg(windows)]
        {
            // The open export handle denies delete sharing, which also prevents renaming.
            fs::rename(&path, &moved).expect_err("Windows holds the export directory open");
        }
        let mut layer = CowLayer::default();
        assert_eq!(
            layer.read_file(&root, Path::new("note")).unwrap().unwrap(),
            b"original"
        );
        layer
            .edit_file(&root, Path::new("note"), None, |file, _, _, budget| {
                file.write_at(0, b"edited", budget)
            })
            .unwrap();
        layer.commit(&root, "/work")?;
        #[cfg(windows)]
        {
            drop(root);
            fs::rename(&path, &moved)?;
        }
        #[cfg(not(windows))]
        assert_eq!(fs::read(path.join("note"))?, b"replacement");
        assert_eq!(fs::read(moved.join("note"))?, b"editedal");
        assert_eq!(fs::read_dir(moved)?.count(), 1);
        Ok(())
    }

    #[test]
    fn metadata_budget_charges_empty_files_and_whiteouts() {
        let mut layer = CowLayer::default();
        for index in 0..MAX_ENTRIES {
            layer.entries.insert(index.to_string(), CowEntry::Whiteout);
        }
        assert_eq!(layer.block_count(), 0);
        assert!(layer.reserve_entry("1").is_ok());
        assert_eq!(layer.reserve_entry("new"), Err(ENOSPC));
        assert!(!valid_overlay_path(&vec!["dir"; 65].join("/")));
    }

    #[test]
    fn image_workspace_keeps_modes_and_links_through_copy_up_and_commit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("rootfs");
        fs::create_dir(&root)?;
        let root = fs::canonicalize(root)?;
        let metadata = ImageMetadata::new(temp.path().join("metadata"));
        let tool = Path::new("tool");
        let alias = Path::new("alias");
        fs::write(root.join(tool), b"program")?;
        fs::write(root.join(alias), b"/tool")?;
        metadata.set_mode(tool, 0o751)?;
        metadata.set_mode(alias, LINK_MODE)?;
        let root = Arc::new(Dir::open_ambient_dir(
            root,
            cap_tempfile::ambient_authority(),
        )?);
        let mut cow = CowLayer {
            image_metadata: Some(metadata),
            ..Default::default()
        };
        assert_eq!(cow.read_link(&root, alias).unwrap(), "/tool");
        assert_eq!(cow.stat_entry(&root, alias).unwrap().fmt, S_IFLNK);
        assert!(
            cow.merged_children(&root, Path::new(""))
                .unwrap()
                .iter()
                .any(|entry| entry.name == "alias" && entry.dtype == DT_LNK)
        );
        cow.edit_file(&root, tool, None, |_, mode, _, _| {
            assert_eq!(*mode, 0o751);
            *mode = 0o750;
            Ok(())
        })
        .unwrap();
        cow.rename_entry(&root, alias, Path::new("renamed"))
            .unwrap();
        let changes = cow.commit(&root, "/mnt/oci")?;
        assert_eq!(changes.modified, ["tool"]);
        assert_eq!(cow.stat_entry(&root, tool).unwrap().perm, 0o750);
        assert_eq!(cow.read_link(&root, Path::new("renamed")).unwrap(), "/tool");
        assert_eq!(cow.read_link(&root, alias), Err(ENOENT));
        assert!(cow.diff(Some(&root), "/mnt/oci").is_empty());
        // An ordinary workspace sharing the physical directory gets normal host semantics.
        assert!(
            CowLayer::default()
                .stat_entry(&root, Path::new("renamed"))
                .unwrap()
                .is_file
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn chmod_updates_modes_on_exported_files_and_directories() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let host = tempfile::tempdir()?;
        let folder = host.path().join("folder");
        fs::create_dir(&folder)?;
        let file = folder.join("note");
        fs::write(&file, b"workspace data")?;
        let vsock = VsockHost::new(Arc::new(|| {}));
        let export = P9Server::attach(&vsock, None).add_export(host.path(), "/work", false)?;
        let folder = export.host_root.join("folder");
        let file = folder.join("note");
        for (path, mode) in [(&file, 0), (&file, 0o640), (&folder, 0o750)] {
            let relative = EntryPath::new(&export.root, path.strip_prefix(&export.host_root)?);
            set_unix_mode(&relative, mode).map_err(|errno| format_err!("chmod errno {errno}"))?;
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o7777, mode);
        }
        std::os::unix::fs::symlink("folder/note", host.path().join("alias"))?;
        let _ = set_unix_mode(&EntryPath::new(&export.root, "alias"), 0o600);
        assert_eq!(fs::metadata(file)?.permissions().mode() & 0o7777, 0o640);
        Ok(())
    }

    #[test]
    fn failed_commit_restores_host_files_and_keeps_staged_edits() -> Result<()> {
        let host = tempfile::tempdir()?;
        fs::write(host.path().join("keep.txt"), b"original")?;
        fs::write(host.path().join("occupied"), b"regular file")?;
        let mut layer = CowLayer::default();
        layer.entries.insert("keep.txt".into(), CowEntry::Whiteout);
        layer.entries.insert(
            "occupied/new.txt".into(),
            CowEntry::File {
                data: {
                    let mut data = CowFile::default();
                    data.write_at(0, b"staged", WORKSPACE_BLOCK_LIMIT).unwrap();
                    data
                },
                mode: 0o644,
                mtime: 0,
            },
        );
        assert!(
            layer
                .commit(
                    &Arc::new(Dir::open_ambient_dir(
                        host.path(),
                        cap_tempfile::ambient_authority()
                    )?),
                    "/work"
                )
                .is_err()
        );
        assert_eq!(fs::read(host.path().join("keep.txt"))?, b"original");
        assert_eq!(layer.entries.len(), 2);
        assert_eq!(fs::read_dir(host.path())?.count(), 2);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn failed_symlink_commit_preserves_the_overlay() -> Result<()> {
        let host = tempfile::tempdir()?;
        fs::write(host.path().join("entry"), b"workspace data")?;
        let mut layer = CowLayer::default();
        layer.entries.insert(
            "alias".into(),
            CowEntry::Symlink {
                target: "entry".into(),
                mtime: 0,
            },
        );
        assert!(
            layer
                .commit(
                    &Arc::new(Dir::open_ambient_dir(
                        host.path(),
                        cap_tempfile::ambient_authority()
                    )?),
                    "/work"
                )
                .is_err()
        );
        assert!(layer.entries.contains_key("alias"));
        assert_eq!(fs::read(host.path().join("entry"))?, b"workspace data");
        Ok(())
    }

    #[test]
    fn cow_host_reads_keep_regular_file_and_missing_path_behavior() -> Result<()> {
        let host = tempfile::tempdir()?;
        fs::write(host.path().join("entry"), b"workspace data")?;
        let layer = CowLayer::default();
        assert_eq!(
            layer.read_file(
                &Arc::new(Dir::open_ambient_dir(
                    host.path(),
                    cap_tempfile::ambient_authority()
                )?),
                Path::new("entry")
            ),
            Ok(Some(b"workspace data".to_vec()))
        );
        assert_eq!(
            layer.read_file(
                &Arc::new(Dir::open_ambient_dir(
                    host.path(),
                    cap_tempfile::ambient_authority()
                )?),
                Path::new("absent")
            ),
            Ok(None)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cow_reads_require_a_direct_file() -> Result<()> {
        let host = tempfile::tempdir()?;
        fs::write(host.path().join("entry"), b"workspace data")?;
        std::os::unix::fs::symlink("entry", host.path().join("alias"))?;
        let layer = CowLayer::default();
        assert!(
            layer
                .read_file(
                    &Arc::new(Dir::open_ambient_dir(
                        host.path(),
                        cap_tempfile::ambient_authority()
                    )?),
                    Path::new("alias")
                )
                .is_err()
        );
        Ok(())
    }
}
