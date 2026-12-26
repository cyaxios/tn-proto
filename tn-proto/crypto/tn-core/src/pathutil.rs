//! Resolve absolute Windows and Unix paths and relative configuration paths.

use std::path::{Path, PathBuf};

/// Resolve `p` against `base`, honoring absolute paths cross-platform: an
/// absolute `p` (Unix `/…` or Windows `<drive>:[\\/]…`) is returned
/// unchanged; a relative `p` is joined onto `base`.
pub fn resolve(base: &Path, p: &Path) -> PathBuf {
    if is_absolute_xplat_path(p) {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

/// Cross-platform absolute-path test. Accepts anything the host stdlib
/// considers absolute, plus two forms the stdlib only recognizes on
/// *some* targets:
///   - a leading `/` (Unix root): `Path::is_absolute()` rejects this on
///     Windows for lacking a drive, so a Unix-authored `/var/…` path
///     would otherwise be re-joined when the ceremony runs there;
///   - a Windows `<drive>:[\\/]` prefix (e.g. `C:\` or `C:/`): wasm32 and
///     Unix hosts reject this, which is the double-join bug this module
///     exists to prevent.
///
/// A bare drive-relative path like `c:foo` (no separator after the colon)
/// stays relative, matching the platform definition.
pub(crate) fn is_absolute_xplat_path(p: &Path) -> bool {
    if p.is_absolute() {
        return true;
    }
    let s = p.to_string_lossy();
    let bytes = s.as_bytes();
    // Unix root: `/…` (absolute on Unix/wasm; a valid root on Windows).
    if bytes.first() == Some(&b'/') {
        return true;
    }
    // Windows drive-absolute: `<drive>:[\\/]…`.
    if bytes.len() >= 3 {
        let drive = bytes[0];
        if drive.is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'/' || bytes[2] == b'\\')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_absolute_is_absolute() {
        assert!(is_absolute_xplat_path(Path::new("/var/log/tn.ndjson")));
    }

    #[test]
    fn windows_drive_absolute_on_every_target() {
        // The whole point of this helper: these are absolute even on Unix
        // and wasm32, where `Path::is_absolute()` returns false for them.
        assert!(is_absolute_xplat_path(Path::new("C:\\Users\\x\\logs")));
        assert!(is_absolute_xplat_path(Path::new("D:/data/logs")));
    }

    #[test]
    fn relative_paths_are_not_absolute() {
        assert!(!is_absolute_xplat_path(Path::new("logs/tn.ndjson")));
        assert!(!is_absolute_xplat_path(Path::new("./logs")));
        // Drive-relative (no separator after the colon) is not absolute.
        assert!(!is_absolute_xplat_path(Path::new("c:relative")));
    }

    #[test]
    fn resolve_joins_relative() {
        assert_eq!(
            resolve(Path::new("/cer"), Path::new("logs/tn.ndjson")),
            PathBuf::from("/cer/logs/tn.ndjson"),
        );
    }

    #[test]
    fn resolve_keeps_windows_absolute() {
        assert_eq!(
            resolve(Path::new("/cer"), Path::new("C:\\logs\\tn.ndjson")),
            PathBuf::from("C:\\logs\\tn.ndjson"),
        );
    }
}
