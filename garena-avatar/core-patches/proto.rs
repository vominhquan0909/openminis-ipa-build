//! Minimal protobuf wire encode/decode for the GXX protocol, written by us.
//! Only what the protocol uses: varint fields and length-delimited fields.
//! The reader mirrors the recovered behaviour: scanning stops at field 0 or
//! an unknown wire type, the first occurrence of a field wins, unknown
//! fields are skipped.

pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

pub fn put_field_varint(out: &mut Vec<u8>, field: u32, value: u64) {
    put_varint(out, ((field as u64) << 3) | 0);
    put_varint(out, value);
}

pub fn put_field_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_varint(out, ((field as u64) << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        if shift >= 64 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 70 {
            return None;
        }
    }
}

enum FieldValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn next_field<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u32, FieldValue<'a>)> {
    if *pos >= data.len() {
        return None;
    }
    let tag = read_varint(data, pos)?;
    let field = (tag >> 3) as u32;
    let wire = tag & 7;
    if field == 0 {
        return None;
    }
    match wire {
        0 => Some((field, FieldValue::Varint(read_varint(data, pos)?))),
        1 => {
            *pos = pos.checked_add(8)?;
            if *pos > data.len() {
                return None;
            }
            Some((field, FieldValue::Fixed))
        }
        2 => {
            let len = read_varint(data, pos)? as usize;
            let end = pos.checked_add(len)?;
            let bytes = data.get(*pos..end)?;
            *pos = end;
            Some((field, FieldValue::Bytes(bytes)))
        }
        5 => {
            *pos = pos.checked_add(4)?;
            if *pos > data.len() {
                return None;
            }
            Some((field, FieldValue::Fixed))
        }
        _ => None,
    }
}

pub fn find_varint(data: &[u8], wanted: u32) -> Option<u64> {
    let mut pos = 0;
    while let Some((field, value)) = next_field(data, &mut pos) {
        if field == wanted {
            if let FieldValue::Varint(v) = value {
                return Some(v);
            }
            return None;
        }
    }
    None
}

pub fn find_bytes<'a>(data: &'a [u8], wanted: u32) -> Option<&'a [u8]> {
    let mut pos = 0;
    while let Some((field, value)) = next_field(data, &mut pos) {
        if field == wanted {
            if let FieldValue::Bytes(bytes) = value {
                return Some(bytes);
            }
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_first_wins() {
        let mut buf = Vec::new();
        put_field_varint(&mut buf, 1, 0);
        put_field_varint(&mut buf, 2, 1);
        put_field_bytes(&mut buf, 3, b"fake_account_123");
        put_field_varint(&mut buf, 4, 4353);
        put_field_varint(&mut buf, 5, 283);
        // Exact inner packet 1 layout recovered in phase 1.
        let mut expected = vec![0x08, 0x00, 0x10, 0x01, 0x1a, 0x10];
        expected.extend_from_slice(b"fake_account_123");
        expected.extend_from_slice(&[0x20, 0x81, 0x22, 0x28, 0x9b, 0x02]);
        assert_eq!(buf, expected);
        assert_eq!(find_varint(&buf, 4), Some(4353));
        assert_eq!(find_bytes(&buf, 3), Some(b"fake_account_123".as_slice()));
        assert_eq!(find_varint(&buf, 9), None);
    }
}
