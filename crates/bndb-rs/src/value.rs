//! Decoding of the length-prefixed values stored in every BLOB column.

use anyhow::{bail, Result};

use crate::lzf;

const RAW_FLAG: u32 = 0x8000_0000;

pub fn decode(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 4 {
        bail!("value is only {} bytes, need a 4 byte header", blob.len());
    }
    let header = u32::from_le_bytes(blob[..4].try_into().unwrap());
    let payload = &blob[4..];
    if header & RAW_FLAG != 0 {
        let len = (header & !RAW_FLAG) as usize;
        if payload.len() < len {
            bail!("raw value claims {len} bytes, blob holds {}", payload.len());
        }
        Ok(payload[..len].to_vec())
    } else {
        lzf::decompress(payload, header as usize)
    }
}

pub fn encode_raw(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32 | RAW_FLAG).to_le_bytes());
    out.extend_from_slice(data);
    out
}

pub fn decode_str(blob: &[u8]) -> Result<String> {
    Ok(String::from_utf8(decode(blob)?)?)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode_raw};

    #[test]
    fn raw_value() {
        assert_eq!(decode(&[0x01, 0x00, 0x00, 0x80, b'2']).unwrap(), b"2");
    }

    #[test]
    fn raw_round_trip() {
        assert_eq!(decode(&encode_raw(b"Mapped/symbols")).unwrap(), b"Mapped/symbols");
    }

    #[test]
    fn compressed_value() {
        let blob = [8, 0, 0, 0, 0x03, b'a', b'b', b'c', b'd', 0x40, 0x03];
        assert_eq!(decode(&blob).unwrap(), b"abcdabcd");
    }

    #[test]
    fn rejects_stub_header() {
        assert!(decode(&[0x01, 0x00]).is_err());
    }
}
