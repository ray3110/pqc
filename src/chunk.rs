use anyhow::{Context, Result, anyhow, bail, ensure};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use std::io::{self, Read, Write};
use zeroize::Zeroize;

pub(crate) const CHUNK_SIZE: usize = 1024 * 1024;
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = 16;

pub(crate) struct ChunkWriter<'a, W: Write> {
    out: &'a mut W,
    aad_base: &'a [u8],
    cipher: XChaCha20Poly1305,
    prefix: [u8; PREFIX_LEN],
    counter: u64,
    pending: Vec<u8>,
    finished: bool,
}

impl<'a, W: Write> ChunkWriter<'a, W> {
    pub(crate) fn new(
        out: &'a mut W,
        aad_base: &'a [u8],
        key: &[u8],
        prefix: [u8; PREFIX_LEN],
    ) -> Result<Self> {
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| anyhow!("invalid content key length"))?;
        Ok(Self {
            out,
            aad_base,
            cipher,
            prefix,
            counter: 0,
            pending: Vec::with_capacity(CHUNK_SIZE),
            finished: false,
        })
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        ensure!(!self.finished, "encrypted stream is already finished");
        self.emit(true)?;
        self.finished = true;
        self.out.flush()?;
        Ok(())
    }

    fn write_internal(&mut self, mut buf: &[u8]) -> Result<()> {
        ensure!(!self.finished, "write after final encrypted chunk");

        while !buf.is_empty() {
            let space = CHUNK_SIZE - self.pending.len();
            if space == 0 {
                self.emit(false)?;
                continue;
            }

            let take = space.min(buf.len());
            self.pending.extend_from_slice(&buf[..take]);
            buf = &buf[take..];

            if self.pending.len() == CHUNK_SIZE {
                self.emit(false)?;
            }
        }

        Ok(())
    }

    fn emit(&mut self, final_chunk: bool) -> Result<()> {
        ensure!(
            self.pending.len() <= CHUNK_SIZE,
            "plaintext chunk is too large"
        );
        if !final_chunk {
            ensure!(
                self.pending.len() == CHUNK_SIZE,
                "internal non-final chunk has an invalid size"
            );
        }

        let nonce = make_nonce(&self.prefix, self.counter);
        let aad = make_aad(self.aad_base, self.counter, final_chunk);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &self.pending,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("failed to encrypt data chunk"))?;

        let len: u32 = ciphertext
            .len()
            .try_into()
            .context("encrypted chunk is too large")?;
        self.out.write_all(&len.to_le_bytes())?;
        self.out.write_all(&[if final_chunk { 1 } else { 0 }])?;
        self.out.write_all(&ciphertext)?;

        self.counter = self
            .counter
            .checked_add(1)
            .context("encrypted chunk counter exhausted")?;
        self.pending.as_mut_slice().zeroize();
        self.pending.clear();
        Ok(())
    }
}

impl<W: Write> Write for ChunkWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_internal(buf)
            .map_err(|err| io::Error::other(format!("{err:#}")))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl<W: Write> Drop for ChunkWriter<'_, W> {
    fn drop(&mut self) {
        self.pending.as_mut_slice().zeroize();
    }
}

pub(crate) struct ChunkReader<R: Read> {
    inner: R,
    cipher: XChaCha20Poly1305,
    prefix: [u8; PREFIX_LEN],
    aad_base: Vec<u8>,
    counter: u64,
    plaintext: Vec<u8>,
    pos: usize,
    saw_final: bool,
}

impl<R: Read> ChunkReader<R> {
    pub(crate) fn new(
        inner: R,
        key: &[u8],
        prefix: [u8; PREFIX_LEN],
        aad_base: Vec<u8>,
    ) -> Result<Self> {
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| anyhow!("invalid content key length"))?;
        Ok(Self {
            inner,
            cipher,
            prefix,
            aad_base,
            counter: 0,
            plaintext: Vec::new(),
            pos: 0,
            saw_final: false,
        })
    }

    fn load_next(&mut self) -> Result<()> {
        ensure!(!self.saw_final, "read after final encrypted chunk");

        let mut len_buf = [0u8; 4];
        self.inner
            .read_exact(&mut len_buf)
            .context("truncated encrypted stream")?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;

        let mut flag = [0u8; 1];
        self.inner
            .read_exact(&mut flag)
            .context("truncated encrypted chunk")?;
        let final_chunk = match flag[0] {
            0 => false,
            1 => true,
            _ => bail!("invalid encrypted chunk flags"),
        };

        ensure!(
            (TAG_LEN..=CHUNK_SIZE + TAG_LEN).contains(&ct_len),
            "invalid encrypted chunk size"
        );
        if !final_chunk {
            ensure!(
                ct_len == CHUNK_SIZE + TAG_LEN,
                "invalid non-final encrypted chunk size"
            );
        }

        let mut ciphertext = vec![0u8; ct_len];
        self.inner
            .read_exact(&mut ciphertext)
            .context("truncated encrypted chunk")?;

        let nonce = make_nonce(&self.prefix, self.counter);
        let aad = make_aad(&self.aad_base, self.counter, final_chunk);
        let mut plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("encrypted data is corrupted or has been tampered with"))?;

        if final_chunk {
            ensure!(
                plaintext.len() <= CHUNK_SIZE,
                "invalid final plaintext chunk size"
            );
        } else {
            ensure!(
                plaintext.len() == CHUNK_SIZE,
                "invalid non-final plaintext chunk size"
            );
        }

        self.counter = self
            .counter
            .checked_add(1)
            .context("encrypted chunk counter exhausted")?;

        if final_chunk {
            let mut extra = [0u8; 1];
            if self
                .inner
                .read(&mut extra)
                .context("failed to check the encrypted stream end")?
                != 0
            {
                plaintext.zeroize();
                bail!("trailing data after final encrypted chunk");
            }
            self.saw_final = true;
        }

        self.plaintext.as_mut_slice().zeroize();
        self.plaintext = plaintext;
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for ChunkReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if self.pos < self.plaintext.len() {
                let n = (self.plaintext.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.plaintext[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }

            if self.saw_final {
                return Ok(0);
            }

            self.load_next()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("{err:#}")))?;
        }
    }
}

impl<R: Read> Drop for ChunkReader<R> {
    fn drop(&mut self) {
        self.plaintext.as_mut_slice().zeroize();
    }
}

fn make_nonce(prefix: &[u8; PREFIX_LEN], counter: u64) -> XNonce {
    let mut bytes = [0u8; 24];
    bytes[..PREFIX_LEN].copy_from_slice(prefix);
    bytes[PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());
    XNonce::from(bytes)
}

fn make_aad(base: &[u8], counter: u64, final_chunk: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(base.len() + 9);
    aad.extend_from_slice(base);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.push(if final_chunk { 1 } else { 0 });
    aad
}
