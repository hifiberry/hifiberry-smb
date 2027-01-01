//! Finds file servers on the local networks.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use if_addrs::{IfAddr, Ifv4Addr};
use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};

use crate::{mdns, netbios};

const REACHABLE: Duration = Duration::from_secs(1);
const MOST_GROUPS: usize = 8;

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Server {
    pub name: String,
    /// Empty if the server did not tell
    pub workgroup: String,
}

#[derive(Serialize)]
struct Found {
    ip: Ipv4Addr,
    #[serde(flatten)]
    server: Server,
}

#[derive(Serialize)]
pub struct Servers {
    servers: Vec<Found>,
}

fn local(ip: Ipv4Addr, net: &Ifv4Addr) -> bool {
    let mask = u32::from(net.netmask);
    u32::from(ip) & mask == u32::from(net.ip) & mask
}

/// NetBIOS: everyone is asked for a sign of life, and who answers for its
/// names. Windows only answers to the name of its workgroup, so those are
/// asked for too: the usual one, and each that another server tells.
async fn by_netbios(net: &Ifv4Addr, end: Instant) -> Option<Vec<(Ipv4Addr, Server)>> {
    let id = std::process::id() as u16;
    let socket = UdpSocket::bind((net.ip, 0)).await.ok()?;
    socket.set_broadcast(true).ok()?;
    let broadcast = net.broadcast?;
    let to = (broadcast, netbios::PORT);
    let mut groups = vec![netbios::WORKGROUP.to_string()];
    socket.send_to(&netbios::search(id), to).await.ok()?;
    let _ = socket.send_to(&netbios::search_group(id, netbios::WORKGROUP), to).await;
    let again = Instant::now() + (end - Instant::now()) / 3;
    let mut repeated = false;
    let mut found: Vec<(Ipv4Addr, Server)> = Vec::new();
    let mut packet = [0; 2048];
    loop {
        // A lost packet would hide a server, so it is asked twice.
        let until = if repeated { end } else { again };
        let Ok(received) = timeout_at(until, socket.recv_from(&mut packet)).await else {
            if repeated {
                return Some(found);
            }
            repeated = true;
            let _ = socket.send_to(&netbios::search(id), to).await;
            for group in &groups {
                let _ = socket.send_to(&netbios::search_group(id, group), to).await;
            }
            continue;
        };
        let Ok((length, std::net::SocketAddr::V4(from))) = received else {
            continue;
        };
        let ip = *from.ip();
        if found.iter().any(|(known, _)| *known == ip) || !local(ip, net) {
            continue;
        }
        match netbios::read_status(&packet[..length]) {
            Some(host) if host.shares_files => {
                let group = &host.workgroup;
                if !group.is_empty() && !groups.contains(group) && groups.len() < MOST_GROUPS {
                    let _ = socket.send_to(&netbios::search_group(id, group), to).await;
                    groups.push(group.clone());
                }
                found.push((ip, Server { name: host.name, workgroup: host.workgroup }));
            }
            Some(_) => {}
            None => {
                let _ = socket.send_to(&netbios::status(id), from).await;
            }
        }
    }
}

async fn by_mdns(net: &Ifv4Addr, end: Instant) -> Option<Vec<(Ipv4Addr, Server)>> {
    let socket = UdpSocket::bind((net.ip, 0)).await.ok()?;
    socket.send_to(&mdns::search(), (mdns::GROUP, mdns::PORT)).await.ok()?;
    let again = Instant::now() + (end - Instant::now()) / 3;
    let mut repeated = false;
    let mut found = Vec::new();
    let mut packet = [0; 9000];
    loop {
        let until = if repeated { end } else { again };
        let Ok(received) = timeout_at(until, socket.recv_from(&mut packet)).await else {
            if repeated {
                return Some(found);
            }
            repeated = true;
            let _ = socket.send_to(&mdns::search(), (mdns::GROUP, mdns::PORT)).await;
            continue;
        };
        let Ok((length, std::net::SocketAddr::V4(from))) = received else {
            continue;
        };
        for host in mdns::read(&packet[..length]).unwrap_or_default() {
            // A server can have more addresses than those on this network.
            let ip = match host.addresses.iter().find(|ip| local(**ip, net)) {
                Some(ip) => *ip,
                None if host.addresses.is_empty() => *from.ip(),
                None => continue,
            };
            if local(ip, net) {
                found.push((ip, Server { name: host.name, workgroup: String::new() }));
            }
        }
    }
}

pub async fn find(wait: Duration) -> Servers {
    let nets: Vec<Ifv4Addr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .filter_map(|i| match i.addr {
            IfAddr::V4(v4) => Some(v4),
            IfAddr::V6(_) => None,
        })
        .collect();
    let own: Vec<Ipv4Addr> = nets.iter().map(|n| n.ip).collect();
    let end = Instant::now() + wait;
    let runtime = tokio::runtime::Handle::current();
    let searches: Vec<_> = nets
        .into_iter()
        .map(|net| {
            runtime.spawn(async move {
                let (a, b) = tokio::join!(by_netbios(&net, end), by_mdns(&net, end));
                (a.unwrap_or_default(), b.unwrap_or_default())
            })
        })
        .collect();
    let (mut netbios, mut mdns) = (Vec::new(), Vec::new());
    for search in searches {
        if let Ok((a, b)) = search.await {
            netbios.extend(a);
            mdns.extend(b);
        }
    }
    let checks: Vec<_> = merge(netbios, mdns, &own)
        .into_iter()
        .map(|found| runtime.spawn(async move { reachable(found.ip).await.then_some(found) }))
        .collect();
    let mut servers = Vec::new();
    for check in checks {
        servers.extend(check.await.ok().flatten());
    }
    Servers { servers }
}

/// Some printers announce themselves as file servers but take no connection.
async fn reachable(ip: Ipv4Addr) -> bool {
    let connect = tokio::net::TcpStream::connect((ip, 445));
    matches!(tokio::time::timeout(REACHABLE, connect).await, Ok(Ok(_)))
}

/// One entry for each address. NetBIOS goes first: it also has the workgroup.
fn merge(
    netbios: Vec<(Ipv4Addr, Server)>,
    mdns: Vec<(Ipv4Addr, Server)>,
    own: &[Ipv4Addr],
) -> Vec<Found> {
    let mut all = BTreeMap::new();
    for (ip, server) in netbios.into_iter().chain(mdns) {
        if own.contains(&ip) {
            continue;
        }
        let known: &mut Server = all.entry(ip).or_default();
        if known.name.is_empty() {
            known.name = server.name;
        }
        if known.workgroup.is_empty() {
            known.workgroup = server.workgroup;
        }
    }
    all.into_iter().map(|(ip, server)| Found { ip, server }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_both_searches() {
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        let server = |name: &str, group: &str| Server { name: name.into(), workgroup: group.into() };
        let found = merge(
            vec![(ip(9), server("NAS", "HOME")), (ip(1), server("ME", "HOME"))],
            vec![(ip(9), server("nas", "")), (ip(3), server("mac", ""))],
            &[ip(1)],
        );
        assert_eq!(
            serde_json::to_string(&Servers { servers: found }).unwrap(),
            r#"{"servers":[{"ip":"192.0.2.3","name":"mac","workgroup":""},{"ip":"192.0.2.9","name":"NAS","workgroup":"HOME"}]}"#
        );
    }
}
