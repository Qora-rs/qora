//! Poll file metadata on the control pool. Record the candidate set before
//! reading it, including failed candidates, so fixing a fragment triggers a retry.
use qora_core::config::FileProvider;
use qora_core::ConfigError;
use std::{
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

#[derive(Debug, PartialEq, Eq)]
struct Stamp {
    path: PathBuf,
    modified: SystemTime,
    size: u64,
    #[cfg(unix)]
    inode: u64,
}

fn stamp(path: &Path) -> Result<Stamp, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(Stamp {
        path: path.into(),
        modified: meta
            .modified()
            .map_err(|e| format!("{}: {e}", path.display()))?,
        size: meta.len(),
        #[cfg(unix)]
        inode: std::os::unix::fs::MetadataExt::ino(&meta),
    })
}

fn supported(path: &Path) -> bool {
    path.extension()
        .and_then(|v| v.to_str())
        .is_some_and(|ext| {
            ["yaml", "yml", "toml"]
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e))
        })
}

fn scan(main: &Path, provider: Option<&FileProvider>) -> Result<Vec<Stamp>, String> {
    let parent = main.parent().unwrap_or(Path::new("."));
    let resolve = |path: &Path| {
        if path.as_os_str().is_empty() {
            Err("empty provider path".to_owned())
        } else {
            Ok(parent.join(path))
        }
    };
    match provider {
        None => Ok(Vec::new()),
        Some(FileProvider::Filename { filename }) => {
            let path = resolve(filename)?;
            if !supported(&path) {
                return Err(format!("expected .yaml, .yml or .toml: {}", path.display()));
            }
            Ok(vec![stamp(&path)?])
        }
        Some(FileProvider::Directory { directory }) => {
            let dir = resolve(directory)?;
            let error = |e: std::io::Error| format!("{}: {e}", dir.display());
            let mut files = Vec::new();
            for entry in fs::read_dir(&dir).map_err(error)? {
                let entry = entry.map_err(error)?;
                let path = entry.path();
                if !supported(&path)
                    || entry.file_name().to_string_lossy().starts_with('.')
                    || entry.file_type().map_err(error)?.is_dir()
                {
                    continue;
                }
                files.push(stamp(&path)?);
            }
            files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            Ok(files)
        }
    }
}

#[derive(Default)]
pub struct Watch {
    main: Option<Result<Stamp, String>>,
    provider: Option<FileProvider>,
    files: Option<Result<Vec<Stamp>, String>>,
}

impl Watch {
    pub fn changed(&self, path: &Path) -> bool {
        self.main.as_ref() != Some(&stamp(path))
            || self
                .files
                .as_ref()
                .is_some_and(|old| *old != scan(path, self.provider.as_ref()))
    }
    pub(super) fn begin(&mut self, path: &Path) {
        self.main = Some(stamp(path));
        self.files = None;
        self.provider = None;
    }
    pub(super) fn routes(
        &mut self,
        path: &Path,
        provider: Option<&FileProvider>,
    ) -> Result<impl Iterator<Item = &Path>, ConfigError> {
        self.provider = provider.cloned();
        let files = self.files.insert(scan(path, provider));
        let files = files
            .as_ref()
            .map_err(|e| ConfigError::FileProvider(e.clone()))?;
        Ok(files.iter().map(|s| s.path.as_path()))
    }
}
