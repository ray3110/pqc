mod archive;
mod chunk;

use anyhow::{Context, Result, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use ml_kem::{
    Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, Seed,
    ml_kem_768::{Ciphertext as KemCiphertext, DecapsulationKey as KemDecapsulationKey},
};
use sha2::Sha256;
use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::Builder;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"PQC1";
const VERSION: u8 = 1;
const ALG_KEM_MLKEM768: u8 = 1;
const ALG_AEAD_XCHACHA20POLY1305: u8 = 1;
const ALG_KDF_ARGON2ID: u8 = 1;
const ARGON_M_COST: u32 = 64 * 1024;
const ARGON_T_COST: u32 = 3;
const ARGON_P_COST: u32 = 1;
const SALT_LEN: usize = 16;
const PREFIX_LEN: usize = 16;
const WRAP_NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const KEM_CIPHERTEXT_LEN: usize = 1088;
const KEM_SEED_LEN: usize = 64;
const TAG_LEN: usize = 16;
const WRAPPED_SEED_LEN: usize = KEM_SEED_LEN + TAG_LEN;
const CORE_LEN: usize = 4
    + 1
    + 1
    + 1
    + 1
    + 1
    + 12
    + SALT_LEN
    + PREFIX_LEN
    + 4
    + KEM_CIPHERTEXT_LEN
    + WRAP_NONCE_LEN
    + 4;
const CONTENT_KEY_INFO: &[u8] = b"pqc-v1 content key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    File,
    Directory,
}

impl EntryKind {
    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::File),
            1 => Ok(Self::Directory),
            _ => bail!("invalid pqc entry kind {value}"),
        }
    }

    fn as_byte(self) -> u8 {
        match self {
            Self::File => 0,
            Self::Directory => 1,
        }
    }
}

struct RawHeader {
    kind: EntryKind,
    core: Vec<u8>,
    salt: [u8; SALT_LEN],
    content_prefix: [u8; PREFIX_LEN],
    kem_ciphertext: Vec<u8>,
    wrapped_nonce: [u8; WRAP_NONCE_LEN],
    wrapped_seed: Vec<u8>,
}

struct OpenedHeader {
    kind: EntryKind,
    core: Vec<u8>,
    content_prefix: [u8; PREFIX_LEN],
    content_key: Zeroizing<[u8; KEY_LEN]>,
}

struct EncryptionMaterial {
    core: Vec<u8>,
    header: Vec<u8>,
    content_prefix: [u8; PREFIX_LEN],
    content_key: Zeroizing<[u8; KEY_LEN]>,
}

pub fn encrypt_path(input: &Path, output: &Path, passphrase: &[u8]) -> Result<()> {
    ensure!(!passphrase.is_empty(), "passphrase must not be empty");

    let metadata = fs::symlink_metadata(input)
        .with_context(|| format!("cannot read input '{}'", input.display()))?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "input must not be a symbolic link"
    );

    let kind = if metadata.is_file() {
        EntryKind::File
    } else if metadata.is_dir() {
        EntryKind::Directory
    } else {
        bail!("input must be a regular file or directory");
    };

    let parent = prepare_output(input, output, kind)?;
    let material = prepare_encryption(kind, passphrase)?;

    let temp = Builder::new()
        .prefix(".pqc-")
        .suffix(".tmp")
        .tempfile_in(&parent)
        .with_context(|| {
            format!(
                "cannot create a temporary output file in '{}'",
                parent.display()
            )
        })?;

    {
        let mut out = BufWriter::new(temp.as_file());
        out.write_all(&material.header)?;

        {
            let mut chunks = chunk::ChunkWriter::new(
                &mut out,
                &material.core,
                &material.content_key[..],
                material.content_prefix,
            )?;

            if kind == EntryKind::File {
                let expected_size = metadata.len();
                let mut input_file = File::open(input)
                    .with_context(|| format!("cannot open input '{}'", input.display()))?;
                let copied = io::copy(&mut input_file, &mut chunks)
                    .with_context(|| format!("failed to encrypt '{}'", input.display()))?;
                ensure!(
                    copied == expected_size,
                    "input file changed while being encrypted: {}",
                    input.display()
                );

                let mut extra = [0u8; 1];
                ensure!(
                    input_file
                        .read(&mut extra)
                        .with_context(|| format!("failed to read '{}'", input.display()))?
                        == 0,
                    "input file changed while being encrypted: {}",
                    input.display()
                );
            } else {
                archive::write_directory(input, &mut chunks)?;
            }

            chunks.finish()?;
        }

        out.flush()?;
    }

    temp.as_file().sync_all()?;
    temp.persist_noclobber(output)
        .map_err(|err| anyhow!("cannot create output '{}': {}", output.display(), err.error))?;
    Ok(())
}

pub fn decrypt_path(input: &Path, output: &Path, passphrase: &[u8]) -> Result<()> {
    ensure!(!passphrase.is_empty(), "passphrase must not be empty");

    let metadata = fs::symlink_metadata(input)
        .with_context(|| format!("cannot read input '{}'", input.display()))?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "input must be a regular .pqc file"
    );

    let input_file =
        File::open(input).with_context(|| format!("cannot open input '{}'", input.display()))?;
    let mut reader = BufReader::new(input_file);
    let raw_header = read_header(&mut reader)?;
    let opened = decrypt_header(raw_header, passphrase)?;

    let parent = output_parent(output)?;
    ensure_output_available(output)?;

    match opened.kind {
        EntryKind::File => {
            let temp = Builder::new()
                .prefix(".pqc-")
                .suffix(".tmp")
                .tempfile_in(&parent)
                .with_context(|| {
                    format!(
                        "cannot create a temporary output file in '{}'",
                        parent.display()
                    )
                })?;

            {
                let mut out = BufWriter::new(temp.as_file());
                let mut chunks = chunk::ChunkReader::new(
                    reader,
                    &opened.content_key[..],
                    opened.content_prefix,
                    opened.core,
                )?;
                io::copy(&mut chunks, &mut out)
                    .context("failed to decrypt the encrypted file contents")?;
                out.flush()?;
            }

            temp.as_file().sync_all()?;
            temp.persist_noclobber(output).map_err(|err| {
                anyhow!("cannot create output '{}': {}", output.display(), err.error)
            })?;
        }
        EntryKind::Directory => {
            let temp = Builder::new()
                .prefix(".pqc-")
                .tempdir_in(&parent)
                .with_context(|| {
                    format!(
                        "cannot create a temporary output directory in '{}'",
                        parent.display()
                    )
                })?;

            {
                let mut chunks = chunk::ChunkReader::new(
                    reader,
                    &opened.content_key[..],
                    opened.content_prefix,
                    opened.core,
                )?;
                let mut archive_reader = BufReader::new(&mut chunks);
                archive::extract_directory(&mut archive_reader, temp.path())?;
            }

            let temp_path = temp.keep();
            if let Err(err) = fs::rename(&temp_path, output) {
                let _ = fs::remove_dir_all(&temp_path);
                return Err(err).with_context(|| {
                    format!("cannot create output directory '{}'", output.display())
                });
            }
        }
    }

    Ok(())
}

fn prepare_output(input: &Path, output: &Path, kind: EntryKind) -> Result<PathBuf> {
    let parent = output_parent(output)?;
    ensure_output_available(output)?;

    if kind == EntryKind::Directory {
        let input_canonical = fs::canonicalize(input)
            .with_context(|| format!("cannot resolve input '{}'", input.display()))?;
        let parent_canonical = fs::canonicalize(&parent)
            .with_context(|| format!("cannot resolve output parent '{}'", parent.display()))?;
        ensure!(
            !parent_canonical.starts_with(&input_canonical),
            "output cannot be inside the input directory"
        );
    }

    Ok(parent)
}

fn output_parent(output: &Path) -> Result<PathBuf> {
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };

    let metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("cannot read output parent '{}'", parent.display()))?;
    ensure!(
        metadata.is_dir(),
        "output parent is not a directory: {}",
        parent.display()
    );
    Ok(parent.to_path_buf())
}

fn ensure_output_available(output: &Path) -> Result<()> {
    match fs::symlink_metadata(output) {
        Ok(_) => bail!("output already exists: {}", output.display()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("cannot inspect output '{}'", output.display()))
        }
    }
}

fn prepare_encryption(kind: EntryKind, passphrase: &[u8]) -> Result<EncryptionMaterial> {
    let salt = random::<SALT_LEN>()?;
    let content_prefix = random::<PREFIX_LEN>()?;
    let wrapped_nonce = random::<WRAP_NONCE_LEN>()?;

    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let (kem_ciphertext, mut shared_secret) = encapsulation_key.encapsulate();
    ensure!(
        kem_ciphertext.len() == KEM_CIPHERTEXT_LEN,
        "unexpected ML-KEM ciphertext size"
    );

    let mut seed = decapsulation_key.to_bytes();
    ensure!(seed.len() == KEM_SEED_LEN, "unexpected ML-KEM seed size");

    let content_key = derive_content_key(shared_secret.as_slice(), &salt)?;
    shared_secret.as_mut_slice().zeroize();

    let core = build_core(
        kind,
        &salt,
        &content_prefix,
        kem_ciphertext.as_slice(),
        &wrapped_nonce,
    )?;

    let kek = derive_kek(passphrase, &salt)?;
    let wrapping_cipher = XChaCha20Poly1305::new_from_slice(&kek[..])
        .map_err(|_| anyhow!("invalid wrapping key length"))?;
    let wrapped_seed = wrapping_cipher
        .encrypt(
            &XNonce::from(wrapped_nonce),
            Payload {
                msg: seed.as_slice(),
                aad: &core,
            },
        )
        .map_err(|_| anyhow!("failed to wrap the ML-KEM seed"))?;
    ensure!(
        wrapped_seed.len() == WRAPPED_SEED_LEN,
        "unexpected wrapped ML-KEM seed size"
    );
    seed.as_mut_slice().zeroize();

    let mut header = Vec::with_capacity(CORE_LEN + WRAPPED_SEED_LEN);
    header.extend_from_slice(&core);
    header.extend_from_slice(&wrapped_seed);

    Ok(EncryptionMaterial {
        core,
        header,
        content_prefix,
        content_key,
    })
}

fn build_core(
    kind: EntryKind,
    salt: &[u8; SALT_LEN],
    content_prefix: &[u8; PREFIX_LEN],
    kem_ciphertext: &[u8],
    wrapped_nonce: &[u8; WRAP_NONCE_LEN],
) -> Result<Vec<u8>> {
    let mut core = Vec::with_capacity(CORE_LEN);
    core.extend_from_slice(MAGIC);
    core.push(VERSION);
    core.push(kind.as_byte());
    core.push(ALG_KEM_MLKEM768);
    core.push(ALG_AEAD_XCHACHA20POLY1305);
    core.push(ALG_KDF_ARGON2ID);
    core.extend_from_slice(&ARGON_M_COST.to_le_bytes());
    core.extend_from_slice(&ARGON_T_COST.to_le_bytes());
    core.extend_from_slice(&ARGON_P_COST.to_le_bytes());
    core.extend_from_slice(salt);
    core.extend_from_slice(content_prefix);
    core.extend_from_slice(&(KEM_CIPHERTEXT_LEN as u32).to_le_bytes());
    core.extend_from_slice(kem_ciphertext);
    core.extend_from_slice(wrapped_nonce);
    core.extend_from_slice(&(WRAPPED_SEED_LEN as u32).to_le_bytes());
    ensure!(core.len() == CORE_LEN, "internal pqc header size mismatch");
    Ok(core)
}

fn read_header<R: Read>(reader: &mut R) -> Result<RawHeader> {
    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .context("not a pqc file (missing header)")?;
    ensure!(&magic == MAGIC, "not a pqc file (bad magic)");

    let mut core = Vec::with_capacity(CORE_LEN);
    core.extend_from_slice(&magic);

    let version = read_u8_core(reader, &mut core, "version")?;
    ensure!(version == VERSION, "unsupported pqc file version {version}");

    let kind = EntryKind::from_byte(read_u8_core(reader, &mut core, "entry kind")?)?;

    let kem_algorithm = read_u8_core(reader, &mut core, "KEM algorithm")?;
    ensure!(
        kem_algorithm == ALG_KEM_MLKEM768,
        "unsupported pqc KEM algorithm {kem_algorithm}"
    );

    let aead_algorithm = read_u8_core(reader, &mut core, "AEAD algorithm")?;
    ensure!(
        aead_algorithm == ALG_AEAD_XCHACHA20POLY1305,
        "unsupported pqc AEAD algorithm {aead_algorithm}"
    );

    let kdf_algorithm = read_u8_core(reader, &mut core, "KDF algorithm")?;
    ensure!(
        kdf_algorithm == ALG_KDF_ARGON2ID,
        "unsupported pqc KDF algorithm {kdf_algorithm}"
    );

    let m_cost = read_u32_core(reader, &mut core, "Argon2 memory cost")?;
    let t_cost = read_u32_core(reader, &mut core, "Argon2 time cost")?;
    let p_cost = read_u32_core(reader, &mut core, "Argon2 parallelism")?;
    ensure!(
        m_cost == ARGON_M_COST && t_cost == ARGON_T_COST && p_cost == ARGON_P_COST,
        "unsupported Argon2 parameters"
    );

    let salt = read_n_core::<SALT_LEN, _>(reader, &mut core, "salt")?;
    let content_prefix = read_n_core::<PREFIX_LEN, _>(reader, &mut core, "nonce prefix")?;

    let kem_ciphertext_len = read_u32_core(reader, &mut core, "ML-KEM ciphertext length")?;
    ensure!(
        kem_ciphertext_len as usize == KEM_CIPHERTEXT_LEN,
        "invalid ML-KEM ciphertext length"
    );
    let kem_ciphertext = read_vec_core(reader, &mut core, KEM_CIPHERTEXT_LEN, "ML-KEM ciphertext")?;

    let wrapped_nonce = read_n_core::<WRAP_NONCE_LEN, _>(reader, &mut core, "wrapped key nonce")?;
    let wrapped_seed_len = read_u32_core(reader, &mut core, "wrapped key length")?;
    ensure!(
        wrapped_seed_len as usize == WRAPPED_SEED_LEN,
        "invalid wrapped key length"
    );
    let wrapped_seed = read_vec(reader, WRAPPED_SEED_LEN, "wrapped key")?;

    ensure!(core.len() == CORE_LEN, "invalid pqc header length");

    Ok(RawHeader {
        kind,
        core,
        salt,
        content_prefix,
        kem_ciphertext,
        wrapped_nonce,
        wrapped_seed,
    })
}

fn decrypt_header(header: RawHeader, passphrase: &[u8]) -> Result<OpenedHeader> {
    let kek = derive_kek(passphrase, &header.salt)?;
    let wrapping_cipher = XChaCha20Poly1305::new_from_slice(&kek[..])
        .map_err(|_| anyhow!("invalid wrapping key length"))?;

    let mut seed_bytes = wrapping_cipher
        .decrypt(
            &XNonce::from(header.wrapped_nonce),
            Payload {
                msg: &header.wrapped_seed,
                aad: &header.core,
            },
        )
        .map_err(|_| anyhow!("wrong passphrase or corrupted file"))?;
    ensure!(
        seed_bytes.len() == KEM_SEED_LEN,
        "invalid wrapped ML-KEM seed"
    );

    let seed = Seed::try_from(seed_bytes.as_slice())
        .map_err(|_| anyhow!("invalid wrapped ML-KEM seed"))?;
    seed_bytes.as_mut_slice().zeroize();

    let decapsulation_key = KemDecapsulationKey::from_seed(seed);
    let kem_ciphertext = KemCiphertext::try_from(header.kem_ciphertext.as_slice())
        .map_err(|_| anyhow!("invalid ML-KEM ciphertext"))?;
    let mut shared_secret = decapsulation_key.decapsulate(&kem_ciphertext);

    let content_key = derive_content_key(shared_secret.as_slice(), &header.salt)?;
    shared_secret.as_mut_slice().zeroize();

    Ok(OpenedHeader {
        kind: header.kind,
        core: header.core,
        content_prefix: header.content_prefix,
        content_key,
    })
}

fn derive_kek(passphrase: &[u8], salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let params = Params::new(ARGON_M_COST, ARGON_T_COST, ARGON_P_COST, Some(KEY_LEN))
        .map_err(|err| anyhow!("invalid Argon2 parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|err| anyhow!("failed to derive the passphrase key: {err}"))?;
    Ok(key)
}

fn derive_content_key(
    shared_secret: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(CONTENT_KEY_INFO, &mut key[..])
        .map_err(|_| anyhow!("failed to derive the content key"))?;
    Ok(key)
}

fn read_n_core<const N: usize, R: Read>(
    reader: &mut R,
    core: &mut Vec<u8>,
    what: &str,
) -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    reader
        .read_exact(&mut bytes)
        .with_context(|| format!("truncated pqc header while reading {what}"))?;
    core.extend_from_slice(&bytes);
    Ok(bytes)
}

fn read_u8_core<R: Read>(reader: &mut R, core: &mut Vec<u8>, what: &str) -> Result<u8> {
    Ok(read_n_core::<1, _>(reader, core, what)?[0])
}

fn read_u32_core<R: Read>(reader: &mut R, core: &mut Vec<u8>, what: &str) -> Result<u32> {
    Ok(u32::from_le_bytes(read_n_core::<4, _>(reader, core, what)?))
}

fn read_vec_core<R: Read>(
    reader: &mut R,
    core: &mut Vec<u8>,
    len: usize,
    what: &str,
) -> Result<Vec<u8>> {
    let bytes = read_vec(reader, len, what)?;
    core.extend_from_slice(&bytes);
    Ok(bytes)
}

fn read_vec<R: Read>(reader: &mut R, len: usize, what: &str) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    reader
        .read_exact(&mut bytes)
        .with_context(|| format!("truncated pqc header while reading {what}"))?;
    Ok(bytes)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|err| anyhow!("secure random number generation failed: {err}"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    #[test]
    fn file_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input.bin");
        let encrypted = temp.path().join("input.pqc");
        let restored = temp.path().join("restored.bin");

        let mut data = Vec::with_capacity(2 * chunk::CHUNK_SIZE + 123);
        for index in 0..data.capacity() {
            data.push((index % 251) as u8);
        }
        fs::write(&input, &data).unwrap();

        encrypt_path(&input, &encrypted, PASSPHRASE).unwrap();
        decrypt_path(&encrypted, &restored, PASSPHRASE).unwrap();

        assert_eq!(fs::read(restored).unwrap(), data);
    }

    #[test]
    fn empty_file_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("empty.bin");
        let encrypted = temp.path().join("empty.pqc");
        let restored = temp.path().join("restored.bin");

        fs::write(&input, b"").unwrap();
        encrypt_path(&input, &encrypted, PASSPHRASE).unwrap();
        decrypt_path(&encrypted, &restored, PASSPHRASE).unwrap();

        assert_eq!(fs::read(restored).unwrap(), b"");
    }

    #[test]
    fn directory_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("tree");
        let encrypted = temp.path().join("tree.pqc");
        let restored = temp.path().join("restored");

        fs::create_dir_all(input.join("nested").join("empty")).unwrap();
        fs::write(input.join("root.txt"), b"root").unwrap();
        fs::write(
            input.join("nested").join("data.bin"),
            vec![7u8; chunk::CHUNK_SIZE + 5],
        )
        .unwrap();
        fs::write(input.join("nested").join("empty").join("keep"), b"").unwrap();

        encrypt_path(&input, &encrypted, PASSPHRASE).unwrap();
        decrypt_path(&encrypted, &restored, PASSPHRASE).unwrap();

        assert_eq!(fs::read(restored.join("root.txt")).unwrap(), b"root");
        assert_eq!(
            fs::read(restored.join("nested").join("data.bin")).unwrap(),
            vec![7u8; chunk::CHUNK_SIZE + 5]
        );
        assert!(restored.join("nested").join("empty").is_dir());
        assert_eq!(
            fs::read(restored.join("nested").join("empty").join("keep")).unwrap(),
            b""
        );
    }

    #[test]
    fn wrong_passphrase_leaves_no_output() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input.bin");
        let encrypted = temp.path().join("input.pqc");
        let restored = temp.path().join("restored.bin");

        fs::write(&input, b"secret").unwrap();
        encrypt_path(&input, &encrypted, PASSPHRASE).unwrap();

        let error = decrypt_path(&encrypted, &restored, b"wrong").unwrap_err();
        assert!(format!("{error:#}").contains("wrong passphrase"));
        assert!(!restored.exists());
    }

    #[test]
    fn tampered_ciphertext_fails_without_output() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input.bin");
        let encrypted = temp.path().join("input.pqc");
        let tampered = temp.path().join("tampered.pqc");
        let restored = temp.path().join("restored.bin");

        fs::write(&input, b"authenticated data").unwrap();
        encrypt_path(&input, &encrypted, PASSPHRASE).unwrap();

        let mut bytes = fs::read(&encrypted).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x80;
        fs::write(&tampered, bytes).unwrap();

        assert!(decrypt_path(&tampered, &restored, PASSPHRASE).is_err());
        assert!(!restored.exists());
    }

    #[test]
    fn existing_output_is_not_overwritten() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input.bin");
        let output = temp.path().join("output.pqc");

        fs::write(&input, b"secret").unwrap();
        fs::write(&output, b"keep me").unwrap();

        assert!(encrypt_path(&input, &output, PASSPHRASE).is_err());
        assert_eq!(fs::read(output).unwrap(), b"keep me");
    }

    #[test]
    fn directory_output_inside_input_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("tree");
        let output = input.join("archive.pqc");

        fs::create_dir(&input).unwrap();
        fs::write(input.join("file.txt"), b"data").unwrap();

        let error = encrypt_path(&input, &output, PASSPHRASE).unwrap_err();
        assert!(format!("{error:#}").contains("inside the input directory"));
        assert!(!output.exists());
    }
}
