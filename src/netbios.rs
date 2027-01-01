//! NetBIOS name service (RFC 1002), as far as finding file servers needs it.

const NAME: u16 = 0x20;
const STATUS: u16 = 0x21;
pub const PORT: u16 = 137;

#[derive(Debug, Default, PartialEq)]
pub struct Host {
    pub name: String,
    pub workgroup: String,
    /// It has registered the file server name.
    pub shares_files: bool,
}

/// The workgroup of Windows and Samba unless someone changes it.
pub const WORKGROUP: &str = "WORKGROUP";

/// Asks every host for a name that all of them should answer to. Windows
/// does not, see [`search_group`].
pub fn search(id: u16) -> Vec<u8> {
    query(id, 0x0110, NAME, &ANY)
}

/// Asks every host in a workgroup.
pub fn search_group(id: u16, group: &str) -> Vec<u8> {
    let mut name = [b' '; 16];
    for (to, from) in name[..15].iter_mut().zip(group.bytes()) {
        *to = from;
    }
    name[15] = 0;
    query(id, 0x0110, NAME, &name)
}

/// Asks one host for all its names.
pub fn status(id: u16) -> Vec<u8> {
    query(id, 0, STATUS, &ANY)
}

/// "*" filled up with zeros
const ANY: [u8; 16] = [b'*', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn query(id: u16, flags: u16, kind: u16, name: &[u8; 16]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    for value in [id, flags, 1, 0, 0, 0] {
        packet.extend(value.to_be_bytes());
    }
    // Each half byte as a letter from A.
    packet.push(32);
    packet.extend(name.iter().flat_map(|b| [b'A' + (b >> 4), b'A' + (b & 15)]));
    packet.push(0);
    packet.extend(kind.to_be_bytes());
    packet.extend(1u16.to_be_bytes());
    packet
}

fn u16_at(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?))
}

/// The names in the answer to [`status`]; None for any other packet.
pub fn read_status(packet: &[u8]) -> Option<Host> {
    if u16_at(packet, 2)? & 0x8000 == 0 || u16_at(packet, 6)? == 0 {
        return None;
    }
    let mut at = 12;
    // The name asked for, in full or as a pointer.
    loop {
        match *packet.get(at)? {
            0 => {
                at += 1;
                break;
            }
            n if n >= 0xc0 => {
                at += 2;
                break;
            }
            n => at += 1 + n as usize,
        }
    }
    if u16_at(packet, at)? != STATUS {
        return None;
    }
    at += 10; // type, class, lifetime and length
    let count = *packet.get(at)? as usize;
    let mut host = Host::default();
    for entry in packet.get(at + 1..)?.as_chunks::<18>().0.iter().take(count) {
        let name: String = entry[..15].iter().map(|&b| printable(b)).collect();
        let name = name.trim_end().to_string();
        let group = entry[16] & 0x80 != 0;
        match (entry[15], group) {
            (0x00, false) if host.name.is_empty() => host.name = name,
            (0x00, true) if host.workgroup.is_empty() => host.workgroup = name,
            (0x20, false) => host.shares_files = true,
            _ => {}
        }
    }
    Some(host)
}

/// Other characters are in a code page of the server that nobody knows.
fn printable(byte: u8) -> char {
    match byte {
        0 => ' ',
        0x20..=0x7e => byte as char,
        _ => '?',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(names: &[(&str, u8, u16)]) -> Vec<u8> {
        let mut p = status(7);
        p[2] = 0x84;
        p[5] = 0; // no question
        p[7] = 1; // one answer
        p.extend([0, 0, 0, 0, 0, 0]);
        p.push(names.len() as u8);
        for (name, suffix, flags) in names {
            p.extend(format!("{name:<15}").bytes());
            p.push(*suffix);
            p.extend(flags.to_be_bytes());
        }
        p.extend([0; 46]); // statistics
        p
    }

    #[test]
    fn asks_for_the_star_name() {
        let p = search(0x1234);
        assert_eq!(p.len(), 50);
        assert_eq!(&p[..15], b"\x12\x34\x01\x10\0\x01\0\0\0\0\0\0\x20CK");
        assert_eq!(&p[15..45], [b'A'; 30]);
        assert_eq!(&p[45..], b"\0\0\x20\0\x01");
    }

    #[test]
    fn asks_for_a_workgroup() {
        let p = search_group(0x1234, "WORKGROUP");
        assert_eq!(p.len(), 50);
        assert_eq!(&p[13..45], b"FHEPFCELEHFCEPFFFACACACACACACAAA");
        assert_eq!(search_group(1, "A name that is far too long").len(), 50);
    }

    #[test]
    fn reads_the_names() {
        let p = answer(&[
            ("NAS", 0x00, 0x0400),
            ("NAS", 0x20, 0x0400),
            ("HOME", 0x00, 0x8400),
        ]);
        let host = read_status(&p).unwrap();
        assert_eq!((host.name.as_str(), host.workgroup.as_str()), ("NAS", "HOME"));
        assert!(host.shares_files);
        assert!(!read_status(&answer(&[("PC", 0, 0x0400)])).unwrap().shares_files);
    }

    #[test]
    fn survives_damaged_packets() {
        let p = answer(&[("NAS", 0x00, 0x0400), ("NAS", 0x20, 0x0400)]);
        for end in 0..p.len() {
            let _ = read_status(&p[..end]);
        }
        for at in 0..p.len() {
            for value in [0, 0x3f, 0xc0, 0xff] {
                let mut bad = p.clone();
                bad[at] = value;
                let _ = read_status(&bad);
            }
        }
        assert_eq!(read_status(&status(1)), None);
    }
}
