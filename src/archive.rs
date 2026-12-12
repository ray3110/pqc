use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};
use walkdir::WalkDir;

const TAG_END: u8 = 0;
const TAG_DIR: u8 = 1;
const TAG_FILE: u8 = 2;
const MAX_PATH_BYTES: usize = 1024 * 1024;

pub(crate) fn write_directory<W: Write>(root: &Path, out: &mut W) -> Result<()> {
    let walker = WalkDir::new(root)
        .min_depth(1)
        .follow_links(false)
        .sort_by_file_name();

    for entry in walker {
        let entry = entry.with_context(|| {
            format!(
                "failed to read a directory entry under '{}'",
                root.display()
            )
        })?;
        let file_type = entry.file_type();
        let relative = entry.path().strip_prefix(root).with_context(|| {
            format!(
                "failed to make '{}' relative to '{}'",
                entry.path().display(),
                root.display()
            )
        })?;
        let encoded = encode_relative_path(relative)?;

        if file_type.is_symlink() {
            bail!(
                "symbolic links are not supported: {}",
                entry.path().display()
            );
        } else if file_type.is_dir() {
            out.write_all(&[TAG_DIR])?;
            write_path(out, &encoded)?;
        } else if file_type.is_file() {
            let mut file = File::open(entry.path())
                .with_context(|| format!("failed to open '{}'", entry.path().display()))?;
            let size = file
                .metadata()
                .with_context(|| format!("failed to inspect '{}'", entry.path().display()))?
                .len();

            out.write_all(&[TAG_FILE])?;
            write_path(out, &encoded)?;
            out.write_all(&size.to_le_bytes())?;

            let copied = io::copy(&mut Read::by_ref(&mut file).take(size), out)
                .with_context(|| format!("failed to encrypt '{}'", entry.path().display()))?;
            ensure!(
                copied == size,
                "file changed while being encrypted: {}",
                entry.path().display()
            );

            let mut extra = [0u8; 1];
            ensure!(
                file.read(&mut extra)
                    .with_context(|| format!("failed to read '{}'", entry.path().display()))?
                    == 0,
                "file changed while being encrypted: {}",
                entry.path().display()
            );
        } else {
            bail!("unsupported file type: {}", entry.path().display());
        }
    }

    out.write_all(&[TAG_END])?;
    Ok(())
}

pub(crate) fn extract_directory<R: Read>(reader: &mut R, output: &Path) -> Result<()> {
    loop {
        let mut tag = [0u8; 1];
        reader
            .read_exact(&mut tag)
            .context("truncated directory archive")?;

        match tag[0] {
            TAG_END => break,
            TAG_DIR => {
                let relative = read_path(reader)?;
                let destination = safe_join(output, &relative)?;
                fs::create_dir_all(&destination).with_context(|| {
                    format!(
                        "failed to create extracted directory '{}'",
                        destination.display()
                    )
                })?;
            }
            TAG_FILE => {
                let relative = read_path(reader)?;
                let size = read_u64(reader)?;
                let destination = safe_join(output, &relative)?;
                if let Some(parent) = destination.parent() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!(
                            "failed to create parent directory for '{}'",
                            destination.display()
                        )
                    })?;
                }

                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&destination)
                    .with_context(|| {
                        format!(
                            "failed to create extracted file '{}'",
                            destination.display()
                        )
                    })?;

                let copied = io::copy(&mut Read::by_ref(reader).take(size), &mut file)
                    .with_context(|| format!("failed to extract '{}'", destination.display()))?;
                ensure!(
                    copied == size,
                    "truncated file data for '{}'",
                    destination.display()
                );
            }
            other => bail!("invalid directory archive entry tag {other}"),
        }
    }

    let mut extra = [0u8; 1];
    ensure!(
        reader
            .read(&mut extra)
            .context("failed to check the directory archive end")?
            == 0,
        "trailing data after directory archive"
    );
    Ok(())
}

fn encode_relative_path(path: &Path) -> Result<String> {
    let mut parts = Vec::new();

    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str().with_context(|| {
                    format!(
                        "directory entry path is not valid UTF-8: {}",
                        path.display()
                    )
                })?;
                validate_component(part)
                    .with_context(|| format!("unsupported path '{}'", path.display()))?;
                parts.push(part);
            }
            _ => bail!("unsupported path component in '{}'", path.display()),
        }
    }

    ensure!(!parts.is_empty(), "directory archive path is empty");
    let joined = parts.join("/");
    ensure!(
        joined.len() <= MAX_PATH_BYTES,
        "directory archive path is too long"
    );
    Ok(joined)
}

fn write_path<W: Write>(out: &mut W, path: &str) -> Result<()> {
    let bytes = path.as_bytes();
    ensure!(!bytes.is_empty(), "cannot write an empty archive path");
    let len: u32 = bytes.len().try_into().context("archive path is too long")?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)?;
    Ok(())
}

fn read_path<R: Read>(reader: &mut R) -> Result<String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .context("truncated directory archive path length")?;
    let len = u32::from_le_bytes(len_buf) as usize;
    ensure!(
        (1..=MAX_PATH_BYTES).contains(&len),
        "invalid directory archive path length"
    );

    let mut bytes = vec![0u8; len];
    reader
        .read_exact(&mut bytes)
        .context("truncated directory archive path")?;
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("archive path is not valid UTF-8"))
}

fn read_u64<R: Read>(reader: &mut R) -> Result<u64> {
    let mut bytes = [0u8; 8];
    reader
        .read_exact(&mut bytes)
        .context("truncated directory archive file size")?;
    Ok(u64::from_le_bytes(bytes))
}

fn safe_join(root: &Path, encoded: &str) -> Result<PathBuf> {
    ensure!(
        !encoded.is_empty() && encoded.len() <= MAX_PATH_BYTES,
        "invalid archive path"
    );

    let mut path = root.to_path_buf();
    for part in encoded.split('/') {
        validate_component(part)?;
        path.push(part);
    }
    Ok(path)
}

fn validate_component(part: &str) -> Result<()> {
    ensure!(!part.is_empty(), "archive path contains an empty component");
    ensure!(
        part != ".",
        "archive path contains a current-directory component"
    );
    ensure!(
        part != "..",
        "archive path contains a parent-directory component"
    );
    ensure!(!part.contains('\\'), "archive path contains a backslash");
    ensure!(!part.contains('\0'), "archive path contains a NUL byte");
    ensure!(!part.contains(':'), "archive path contains a colon");

    let mut components = Path::new(part).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
        "invalid archive path component"
    );

    #[cfg(windows)]
    ensure!(
        !is_windows_reserved(part),
        "archive path uses a reserved Windows name"
    );

    Ok(())
}

#[cfg(windows)]
fn is_windows_reserved(part: &str) -> bool {
    if part.ends_with(' ') || part.ends_with('.') {
        return true;
    }

    let stem = part.split('.').next().unwrap_or(part).to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }

    let bytes = stem.as_bytes();
    bytes.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && bytes[3].is_ascii_digit()
        && bytes[3] != b'0'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_and_unsafe_components() {
        let root = Path::new("output");
        assert!(safe_join(root, "../escape").is_err());
        assert!(safe_join(root, "a/../../escape").is_err());
        assert!(safe_join(root, "a//b").is_err());
        assert!(safe_join(root, "a/./b").is_err());
        assert!(safe_join(root, "a\\b").is_err());
        assert!(safe_join(root, "a:b").is_err());
        assert!(safe_join(root, "a\0b").is_err());
        assert!(safe_join(root, "a/b").is_ok());
    }
}
