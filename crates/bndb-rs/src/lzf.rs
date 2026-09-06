//! LZF block decompression, as used for every compressed value in a .bndb.

use anyhow::{bail, Result};

pub fn decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0;
    while i < input.len() {
        let ctrl = input[i] as usize;
        i += 1;
        if ctrl < 32 {
            let n = ctrl + 1;
            if i + n > input.len() {
                bail!("truncated literal run at {i}");
            }
            out.extend_from_slice(&input[i..i + n]);
            i += n;
        } else {
            let mut len = ctrl >> 5;
            if len == 7 {
                let Some(&extra) = input.get(i) else {
                    bail!("truncated match length at {i}")
                };
                i += 1;
                len += extra as usize;
            }
            let Some(&low) = input.get(i) else {
                bail!("truncated match offset at {i}")
            };
            i += 1;
            let off = ((ctrl & 0x1f) << 8 | low as usize) + 1;
            if off > out.len() {
                bail!("match offset {off} before start of output");
            }
            let mut src = out.len() - off;
            for _ in 0..len + 2 {
                out.push(out[src]);
                src += 1;
            }
        }
    }
    if out.len() != expected_len {
        bail!("expected {expected_len} bytes, decompressed {}", out.len());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::decompress;

    #[test]
    fn literal_run() {
        assert_eq!(decompress(&[0x03, b'a', b'b', b'c', b'd'], 4).unwrap(), b"abcd");
    }

    #[test]
    fn back_reference() {
        let out = decompress(&[0x03, b'a', b'b', b'c', b'd', 0x40, 0x03], 8).unwrap();
        assert_eq!(out, b"abcdabcd");
    }

    #[test]
    fn rejects_offset_before_start() {
        assert!(decompress(&[0x40, 0x03], 8).is_err());
    }

    #[test]
    fn rejects_short_output() {
        assert!(decompress(&[0x00, b'a'], 99).is_err());
    }
}
