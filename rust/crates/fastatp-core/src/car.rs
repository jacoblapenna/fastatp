//! CARv1 (Content Addressable aRchive) encode/decode: the one
//! `fastatp.repo.car` serves to Python.
//!
//! Layout: varint-prefixed DAG-CBOR header `{"roots": [CID], "version": 1}`,
//! then blocks as `varint(len(cid_bytes + data)) || cid_bytes || data`.
//! Block CIDs are re-derived and verified on decode — a CAR cannot smuggle a
//! block that does not hash to its claimed address.

use thiserror::Error;

use crate::cid::Cid;
use crate::dagcbor::{self, Value};
use crate::varint;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CarError {
    #[error("invalid CAR: {0}")]
    Invalid(String),
    #[error("invalid CAR header: {0}")]
    Header(String),
    #[error("truncated CAR section")]
    TruncatedSection,
    #[error("invalid CID in CAR section: {0}")]
    SectionCid(String),
    /// No longer returned: a block of any codec is accepted when it hashes
    /// to its CID.
    #[error("unsupported codec {0:#x} in CAR block")]
    UnsupportedCodec(u64),
    #[error("CAR block does not hash to its CID ({0})")]
    BlockHashMismatch(Cid),
    /// The block is addressed by a hash this reader does not compute, so
    /// whether it is the block its CID names cannot be checked. Only
    /// SHA-256 is read.
    #[error("CAR block is addressed by a hash other than SHA-256 ({0})")]
    UnsupportedHash(Cid),
}

/// Encode a CARv1: header roots + blocks in the given order.
pub fn encode_car(roots: &[Cid], blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
    let header = Value::map(vec![
        (
            "roots",
            Value::Array(roots.iter().cloned().map(Value::Link).collect()),
        ),
        ("version", Value::Integer(1)),
    ]);
    let header_bytes = dagcbor::encode(&header).expect("static header shape");
    let mut out = Vec::new();
    varint::write(header_bytes.len() as u64, &mut out);
    out.extend_from_slice(&header_bytes);
    for (cid, data) in blocks {
        let cid_bytes = cid.to_bytes();
        varint::write((cid_bytes.len() + data.len()) as u64, &mut out);
        out.extend_from_slice(&cid_bytes);
        out.extend_from_slice(data);
    }
    out
}

/// Decode a CARv1 into (roots, blocks). Block CIDs are verified.
#[allow(clippy::type_complexity)]
pub fn decode_car(data: &[u8]) -> Result<(Vec<Cid>, Vec<(Cid, Vec<u8>)>), CarError> {
    let (header_len, mut offset) =
        varint::decode(data, 0).map_err(|e| CarError::Invalid(e.to_string()))?;
    let header_end = usize::try_from(header_len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .filter(|end| *end <= data.len())
        .ok_or(CarError::TruncatedSection)?;
    let header =
        dagcbor::decode(&data[offset..header_end]).map_err(|e| CarError::Header(e.to_string()))?;
    offset = header_end;
    if header.get("version").and_then(Value::as_integer) != Some(1) {
        return Err(CarError::Header("expected version 1".into()));
    }
    let roots: Vec<Cid> = match header.get("roots") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_link().cloned())
            .collect::<Option<Vec<Cid>>>()
            .ok_or_else(|| CarError::Header("invalid roots".into()))?,
        _ => return Err(CarError::Header("invalid roots".into())),
    };

    let mut blocks: Vec<(Cid, Vec<u8>)> = Vec::new();
    while offset < data.len() {
        let (section_len, next) =
            varint::decode(data, offset).map_err(|e| CarError::Invalid(e.to_string()))?;
        let end = usize::try_from(section_len)
            .ok()
            .and_then(|len| next.checked_add(len))
            .filter(|end| *end <= data.len())
            .ok_or(CarError::TruncatedSection)?;
        let section = &data[next..end];
        offset = end;
        // CIDv1 prefix: version varint, codec varint, hash code, digest length
        let (digest_len, digest_start) = (|| -> Result<(u64, usize), varint::VarintError> {
            let (_, pos) = varint::decode(section, 0)?;
            let (_, pos) = varint::decode(section, pos)?;
            let (_, pos) = varint::decode(section, pos)?;
            varint::decode(section, pos)
        })()
        .map_err(|e| CarError::SectionCid(e.to_string()))?;
        // an untrusted length: one past the section is a truncated section,
        // never an addition that wraps
        let cid_end = usize::try_from(digest_len)
            .ok()
            .and_then(|len| digest_start.checked_add(len))
            .filter(|end| *end <= section.len())
            .ok_or(CarError::TruncatedSection)?;
        let cid = Cid::from_bytes(&section[..cid_end])
            .map_err(|e| CarError::SectionCid(e.to_string()))?;
        let block = &section[cid_end..];
        // whatever the codec, the block must hash to its address: a CAR is
        // a container, and what a block means is the reader's business
        if !cid.is_sha256() {
            return Err(CarError::UnsupportedHash(cid));
        }
        if Cid::create(cid.codec(), block) != cid {
            return Err(CarError::BlockHashMismatch(cid));
        }
        blocks.push((cid, block.to_vec()));
    }
    Ok((roots, blocks))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block under a SHA-512 or a short SHA-256 address is refused for
    /// what it is, not as a block that fails its hash.
    #[test]
    fn a_block_addressed_by_another_hash_says_so() {
        let block = b"block".to_vec();
        for head in [
            &[1u8, 0x71, 0x13, 64][..],
            &[1, 0x71, 0x12, 31],
            &[1, 0x55, 0x11, 20],
        ] {
            let mut raw = head.to_vec();
            raw.extend(std::iter::repeat_n(7, usize::from(head[3])));
            let odd = Cid::from_bytes(&raw).unwrap();
            let car = encode_car(&[], &[(odd.clone(), block.clone())]);
            assert!(matches!(
                decode_car(&car),
                Err(CarError::UnsupportedHash(cid)) if cid == odd
            ));
        }
        // the right hash over other bytes is still a mismatch
        let other = Cid::from_raw(b"other");
        let car = encode_car(&[], &[(other.clone(), block)]);
        assert!(matches!(
            decode_car(&car),
            Err(CarError::BlockHashMismatch(cid)) if cid == other
        ));
    }

    #[test]
    fn a_declared_length_past_the_input_is_truncated() {
        let empty = encode_car(&[], &[]);
        // header length of 2^64 - 1
        let mut data = varint::encode(u64::MAX);
        data.extend_from_slice(&empty[1..]);
        assert!(matches!(decode_car(&data), Err(CarError::TruncatedSection)));
        // section length of 2^64 - 1
        let mut data = empty.clone();
        data.extend_from_slice(&varint::encode(u64::MAX));
        data.push(0x01);
        assert!(matches!(decode_car(&data), Err(CarError::TruncatedSection)));
        // a section whose CID declares a digest of 2^64 - 1 bytes
        let mut section = vec![0x01, 0x71, 0x12];
        section.extend_from_slice(&varint::encode(u64::MAX));
        let mut data = empty;
        data.extend_from_slice(&varint::encode(section.len() as u64));
        data.extend_from_slice(&section);
        assert!(matches!(decode_car(&data), Err(CarError::TruncatedSection)));
    }

    #[test]
    fn a_length_has_one_spelling() {
        let cid = Cid::from_dag_cbor(b"\xf6");
        let car = encode_car(
            std::slice::from_ref(&cid),
            &[(cid.clone(), b"\xf6".to_vec())],
        );
        assert!(decode_car(&car).is_ok());
        let header_len = usize::from(car[0]);
        assert!(header_len < 0x80, "the header length is one byte here");
        let (header, section) = car[1..].split_at(header_len);
        let section_len = section[0];
        assert!(section_len < 0x80, "and so is the section length");
        let invalid = |data: &[u8]| match decode_car(data) {
            Err(CarError::Invalid(reason)) => reason,
            other => panic!("expected an invalid CAR, got {other:?}"),
        };

        // the header length with a spare zero group
        let mut data = vec![car[0] | 0x80, 0x00];
        data.extend_from_slice(&car[1..]);
        assert_eq!(invalid(&data), "non-minimal varint");

        // the section length with one
        let mut data = vec![car[0]];
        data.extend_from_slice(header);
        data.extend_from_slice(&[section_len | 0x80, 0x00]);
        data.extend_from_slice(&section[1..]);
        assert_eq!(invalid(&data), "non-minimal varint");

        // a length that does not fit in 64 bits
        let mut data = vec![0x80; 9];
        data.push(0x02);
        data.extend_from_slice(&car[1..]);
        assert_eq!(invalid(&data), "varint too long");

        // the section's own CID with its codec spelled long: the block
        // still hashes to the CID those numbers name, and it is refused
        let mut body = vec![0x01, 0xf1, 0x00];
        body.extend_from_slice(&cid.as_bytes()[2..]);
        body.push(0xf6);
        let mut data = vec![car[0]];
        data.extend_from_slice(header);
        data.push(body.len() as u8);
        data.extend_from_slice(&body);
        assert!(matches!(
            decode_car(&data),
            Err(CarError::SectionCid(reason)) if reason == "non-minimal varint"
        ));
    }
}
