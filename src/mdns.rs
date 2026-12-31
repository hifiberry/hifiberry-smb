//! Multicast DNS (RFC 6762), as far as finding file servers needs it.

use std::net::Ipv4Addr;

pub const PORT: u16 = 5353;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const SERVICE: &str = "_smb._tcp.local";

const A: u16 = 1;
const PTR: u16 = 12;
const SRV: u16 = 33;

#[derive(Debug, PartialEq)]
pub struct Host {
    /// Without ".local"
    pub name: String,
    /// Empty if the answer has none
    pub addresses: Vec<Ipv4Addr>,
}

/// Asks for all file servers. From any port but 5353 the answer comes back
/// to that port alone.
pub fn search() -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in SERVICE.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.bytes());
    }
    packet.extend([0, 0, PTR as u8, 0, 1]);
    packet
}

struct Reader<'a> {
    packet: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let found = self.packet.get(self.at..self.at + count)?;
        self.at += count;
        Some(found)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.bytes(2)?.try_into().ok()?))
    }

    fn name(&mut self) -> Option<Vec<String>> {
        let mut labels = Vec::new();
        let mut at = self.at;
        let mut end = None;
        // More labels than any valid name has: a loop of pointers ends here.
        for _ in 0..128 {
            let length = *self.packet.get(at)? as usize;
            match length {
                0 => {
                    self.at = end.unwrap_or(at + 1);
                    return Some(labels);
                }
                1..=63 => {
                    let label = self.packet.get(at + 1..at + 1 + length)?;
                    labels.push(String::from_utf8_lossy(label).into_owned());
                    at += 1 + length;
                }
                192.. => {
                    end = end.or(Some(at + 2));
                    at = (length & 63) << 8 | *self.packet.get(at + 1)? as usize;
                }
                _ => return None,
            }
        }
        None
    }
}

fn same(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// The file servers in an answer; None if it is about something else.
pub fn read(packet: &[u8]) -> Option<Vec<Host>> {
    let mut r = Reader { packet, at: 2 };
    if r.u16()? & 0x8000 == 0 {
        return None;
    }
    let questions = r.u16()?;
    let records = (0..3).try_fold(0, |sum, _| Some(sum + r.u16()? as usize))?;
    for _ in 0..questions {
        r.name()?;
        r.bytes(4)?;
    }
    let service: Vec<String> = SERVICE.split('.').map(String::from).collect();
    let (mut instances, mut targets, mut addresses) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..records {
        let Some(name) = r.name() else { break };
        let (Some(kind), Some(_), Some(_), Some(length)) =
            (r.u16(), r.u16(), r.bytes(4), r.u16())
        else {
            break;
        };
        let end = r.at + length as usize;
        if end > packet.len() {
            break;
        }
        match kind {
            PTR if same(&name, &service) => instances.extend(r.name()),
            SRV => {
                r.at += 6; // priority, weight and port
                targets.extend(r.name().map(|target| (name, target)));
            }
            A if length == 4 => {
                let ip: [u8; 4] = r.bytes(4)?.try_into().ok()?;
                addresses.push((name, Ipv4Addr::from(ip)));
            }
            _ => {}
        }
        r.at = end;
    }
    let hosts: Vec<Host> = instances
        .iter()
        .filter_map(|instance| {
            let target = targets.iter().find(|(name, _)| same(name, instance)).map(|(_, t)| t);
            Some(Host {
                // The first part of the instance is its name for people.
                name: target.unwrap_or(instance).first()?.clone(),
                addresses: addresses
                    .iter()
                    .filter(|(name, _)| target.is_some_and(|t| same(name, t)))
                    .map(|(_, ip)| *ip)
                    .collect(),
            })
        })
        .collect();
    (!hosts.is_empty()).then_some(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PTR, SRV and A, with pointers as real servers send them.
    fn answer() -> Vec<u8> {
        let mut p = search();
        p[2] = 0x84;
        p[7] = 1;
        p[11] = 2;
        let mut record = |name: &[u8], kind: u16, data: &[u8]| {
            let at = p.len();
            p.extend(name);
            p.extend(kind.to_be_bytes());
            p.extend([0, 1, 0, 0, 0, 10]);
            p.extend((data.len() as u16).to_be_bytes());
            p.extend(data);
            at + name.len() + 10
        };
        let instance = record(&[0xc0, 12], PTR, b"\x08My Files\xc0\x0c");
        let pointer = [0xc0, instance as u8];
        let host = record(&pointer, SRV, b"\0\0\0\0\x01\xbd\x03nas\xc0\x16") + 6;
        record(&[0xc0, host as u8], A, &[192, 0, 2, 7]);
        p
    }

    #[test]
    fn reads_an_answer() {
        assert_eq!(&search()[12..], b"\x04_smb\x04_tcp\x05local\0\0\x0c\0\x01");
        let want = Host { name: "nas".into(), addresses: vec![Ipv4Addr::new(192, 0, 2, 7)] };
        assert_eq!(read(&answer()), Some(vec![want]));
    }

    #[test]
    fn does_without_the_address() {
        let mut p = answer();
        p.truncate(p.len() - 16);
        assert_eq!(read(&p), Some(vec![Host { name: "nas".into(), addresses: vec![] }]));
    }

    #[test]
    fn survives_damaged_packets() {
        let p = answer();
        for end in 0..p.len() {
            let _ = read(&p[..end]);
        }
        for at in 0..p.len() {
            for value in [0, 12, 0x3f, 0x80, 0xc0, 0xff] {
                let mut bad = p.clone();
                bad[at] = value;
                let _ = read(&bad);
            }
        }
        assert_eq!(read(&search()), None);
    }
}
