//! Unsigned LEB128 varints (multiformats "unsigned-varint").
//!
//! Seven bits of the value per byte, lowest first, with 0x80 set on every
//! byte but the last. Values are `u64`, and a varint with more than 64 bits
//! of payload is rejected.
//!
//! This is the one reader of varints in the core: a CID's version, codec,
//! hash code and digest length, and a CAR's header and section lengths, all
//! come through [`decode`]. A number has exactly one accepted spelling
//! here, the shortest one. A CID is an address, and two byte strings that
//! read as the same CID would be two addresses for one block, so a longer
//! spelling is refused, not read.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum VarintError {
    #[error("truncated varint")]
    Truncated,
    #[error("varint too long")]
    TooLong,
    #[error("non-minimal varint")]
    NonMinimal,
}

/// Append `value` to `out` as an unsigned varint, in its shortest form,
/// which is the only form [`decode`] reads.
pub fn write(value: u64, out: &mut Vec<u8>) {
    let mut value = value;
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            return;
        }
    }
}

/// Encode `value` as an unsigned varint.
pub fn encode(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    write(value, &mut out);
    out
}

/// Read one varint from `data` at `offset`; returns `(value, new_offset)`.
///
/// Refuses a varint that ends early, one whose value does not fit in a
/// `u64`, and one that is not the shortest spelling of its value.
pub fn decode(data: &[u8], offset: usize) -> Result<(u64, usize), VarintError> {
    let start = offset;
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    let mut offset = offset;
    loop {
        let byte = *data.get(offset).ok_or(VarintError::Truncated)?;
        offset += 1;
        let bits = u64::from(byte & 0x7f);
        // the tenth byte holds bit 63 and nothing above it: anything more
        // does not fit in a u64, and shifting would silently drop it
        if shift == 63 && bits > 1 {
            return Err(VarintError::TooLong);
        }
        value |= bits << shift;
        if byte & 0x80 == 0 {
            // a last byte of zero after other bytes adds nothing to the
            // value: the same number has a shorter spelling, and only that
            // one is accepted (0x80 0x00 is not another way to write 0)
            if byte == 0 && offset - start > 1 {
                return Err(VarintError::NonMinimal);
            }
            return Ok((value, offset));
        }
        shift += 7;
        if shift > 63 {
            return Err(VarintError::TooLong);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for value in [0u64, 1, 23, 127, 128, 300, 0x71, 0xffff_ffff, u64::MAX] {
            let encoded = encode(value);
            assert_eq!(decode(&encoded, 0), Ok((value, encoded.len())));
        }
    }

    #[test]
    fn a_value_past_u64_is_refused_not_truncated() {
        // nine continuation bytes, then a tenth: bit 63 is all it may hold
        let mut data = vec![0x80u8; 9];
        data.push(0x01);
        assert_eq!(decode(&data, 0), Ok((1 << 63, 10)));
        for tenth in [0x02u8, 0x03, 0x7f] {
            let mut data = vec![0x80u8; 9];
            data.push(tenth);
            assert_eq!(decode(&data, 0), Err(VarintError::TooLong));
        }
    }

    #[test]
    fn known_bytes() {
        assert_eq!(encode(0), vec![0x00]);
        assert_eq!(encode(127), vec![0x7f]);
        assert_eq!(encode(128), vec![0x80, 0x01]);
        assert_eq!(encode(300), vec![0xac, 0x02]);
    }

    #[test]
    fn truncated_and_too_long_fail() {
        assert_eq!(decode(&[0x80], 0), Err(VarintError::Truncated));
        assert_eq!(decode(&[], 0), Err(VarintError::Truncated));
        assert_eq!(decode(&[0x80; 11], 0), Err(VarintError::TooLong));
    }

    #[test]
    fn only_the_shortest_spelling_is_read() {
        // each of these spells a number that has a shorter form
        let cases: [(&[u8], &[u8]); 5] = [
            (&[0x80, 0x00], &[0x00]),             // 0
            (&[0x81, 0x00], &[0x01]),             // 1
            (&[0xf1, 0x00], &[0x71]),             // 0x71, dag-cbor
            (&[0x80, 0x80, 0x00], &[0x00]),       // 0, three bytes
            (&[0xac, 0x82, 0x00], &[0xac, 0x02]), // 300
        ];
        for (long, short) in cases {
            assert_eq!(decode(long, 0), Err(VarintError::NonMinimal), "{long:02x?}");
            assert!(decode(short, 0).is_ok(), "{short:02x?}");
        }
        // ten bytes ending in zero is non-minimal too: a spare group at
        // the very top is still a spare group
        let mut data = vec![0x80u8; 9];
        data.push(0x00);
        assert_eq!(decode(&data, 0), Err(VarintError::NonMinimal));
        // the rule counts from where the varint starts, not from the
        // start of the data: a lone zero after other bytes is still 0
        assert_eq!(decode(&[0xff, 0x00], 1), Ok((0, 2)));
        assert_eq!(decode(&[0xff, 0x80, 0x00], 1), Err(VarintError::NonMinimal));
        // a zero byte in the middle carries no rule: 0x80 0x01 is 128
        assert_eq!(decode(&[0x80, 0x01], 0), Ok((128, 2)));
        // and the writer never produces a form the reader refuses
        for value in [0u64, 1, 127, 128, 16_383, 16_384, 1 << 63, u64::MAX] {
            let encoded = encode(value);
            assert_eq!(decode(&encoded, 0), Ok((value, encoded.len())));
        }
    }
}
