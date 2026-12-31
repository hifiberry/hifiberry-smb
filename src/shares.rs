//! Logs in to a server and lists its shares.

use std::net::Ipv6Addr;
use std::time::Duration;

use serde::Serialize;
use smb2::{ClientConfig, ErrorKind, SmbClient};

const CONNECT: Duration = Duration::from_secs(5);
/// For one login and the list together.
const TOTAL: Duration = Duration::from_secs(10);

#[derive(Default, PartialEq)]
pub struct Login {
    pub username: String,
    pub password: String,
    pub domain: String,
}

impl Login {
    /// Reads the format of a mount.cifs credentials file.
    pub fn parse(text: &str) -> Login {
        let mut login = Login::default();
        for line in text.lines() {
            // Only the line end is cut off: a password may end in a space.
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "username" | "user" => login.username = value.trim().to_string(),
                "password" | "pass" => login.password = value.to_string(),
                "domain" | "dom" | "workgroup" => login.domain = value.trim().to_string(),
                _ => {}
            }
        }
        // DOMAIN\user, as Windows and mount.cifs take it.
        if let Some((domain, user)) = login.username.clone().split_once('\\') {
            login.domain = domain.to_string();
            login.username = user.to_string();
        }
        login
    }

    fn named(username: &str) -> Login {
        Login { username: username.to_string(), ..Login::default() }
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Share {
    pub name: String,
    pub comment: String,
}

#[derive(Debug, Serialize)]
pub struct Shares {
    /// "SMB2" or "SMB3"
    pub version: &'static str,
    /// Such as "3.1.1"
    pub dialect: String,
    pub shares: Vec<Share>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Error {
    /// For programs; the list is in README.md.
    pub code: &'static str,
    pub message: String,
}

/// "nas", "192.0.2.1", "nas:1445", "2001:db8::1" or "[2001:db8::1]:1445"
fn address(server: &str) -> String {
    let bare = server.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<Ipv6Addr>().is_ok() {
        return format!("[{bare}]:445");
    }
    match server.rsplit_once(':') {
        Some((_, port)) if port.parse::<u16>().is_ok() => server.to_string(),
        _ => format!("{server}:445"),
    }
}

fn explain(error: &smb2::Error, server: &str, guest: bool) -> Error {
    let (code, message) = match error.kind() {
        ErrorKind::HostLookupFailed => ("not_found", format!("Server {server} not found")),
        ErrorKind::AuthRequired
        | ErrorKind::SigningRequired
        | ErrorKind::AccessDenied
        | ErrorKind::GuestSessionRefused
            if guest =>
        {
            ("login_required", "Server requires authentication".into())
        }
        ErrorKind::AuthRequired => ("login_failed", "Authentication failed".into()),
        // Some servers let every unknown user in as a guest.
        ErrorKind::GuestSessionRefused => (
            "login_failed",
            "Authentication failed: the server only accepts this user as a guest".into(),
        ),
        ErrorKind::AccessDenied => {
            ("access_denied", "This user may not list the shares".into())
        }
        ErrorKind::TimedOut => ("timeout", format!("Connection to {server} timed out")),
        ErrorKind::ConnectionLost | ErrorKind::Io => {
            ("unreachable", format!("Server {server} is not reachable: {error}"))
        }
        _ => ("failed", format!("Connection failed: {error}")),
    };
    Error { code, message }
}

async fn list_as(server: &str, login: &Login) -> smb2::Result<Shares> {
    let attempt = async {
        let mut client = SmbClient::connect(ClientConfig {
            addr: address(server),
            timeout: CONNECT,
            username: login.username.clone(),
            password: login.password.clone(),
            domain: login.domain.clone(),
            compression: false,
            dfs_enabled: false,
            ..ClientConfig::default()
        })
        .await?;
        let dialect = client
            .connection()
            .params()
            .map(|p| p.dialect as u16)
            .unwrap_or_default();
        let mut shares: Vec<Share> = client
            .list_shares()
            .await?
            .into_iter()
            .map(|s| Share { name: s.name, comment: s.comment })
            .collect();
        shares.sort_by_key(|s| s.name.to_lowercase());
        let (version, dialect) = version(dialect);
        Ok(Shares { version, dialect, shares })
    };
    tokio::time::timeout(TOTAL, attempt)
        .await
        .unwrap_or(Err(smb2::Error::Timeout))
}

/// 0x0311 is SMB 3.1.1.
fn version(dialect: u16) -> (&'static str, String) {
    let (major, minor, patch) = (dialect >> 8, dialect >> 4 & 15, dialect & 15);
    let name = if major >= 3 { "SMB3" } else { "SMB2" };
    let dialect = match patch {
        0 => format!("{major}.{minor}"),
        _ => format!("{major}.{minor}.{patch}"),
    };
    (name, dialect)
}

/// Without a login, or with an empty name, as a guest.
pub async fn list(server: &str, login: Option<Login>) -> Result<Shares, Error> {
    if let Some(login) = login.filter(|l| !l.username.is_empty()) {
        return list_as(server, &login).await.map_err(|e| explain(&e, server, false));
    }
    // Some servers take only an empty name, others only "Guest".
    let first = match list_as(server, &Login::default()).await {
        Ok(found) => return Ok(found),
        Err(e) => e,
    };
    let refused = explain(&first, server, true);
    if refused.code != "login_required" {
        return Err(refused);
    }
    list_as(server, &Login::named("Guest")).await.map_err(|_| refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_the_port() {
        for (server, want) in [
            ("nas", "nas:445"),
            ("192.0.2.1", "192.0.2.1:445"),
            ("nas.local:1445", "nas.local:1445"),
            ("2001:db8::1", "[2001:db8::1]:445"),
            ("[2001:db8::1]", "[2001:db8::1]:445"),
            ("[2001:db8::1]:1445", "[2001:db8::1]:1445"),
        ] {
            assert_eq!(address(server), want);
        }
    }

    #[test]
    fn reads_a_login() {
        let login = Login::parse("username=anna\r\npassword=a=b c \ndomain=HOME\nother=x\n");
        assert_eq!((login.username.as_str(), login.domain.as_str()), ("anna", "HOME"));
        assert_eq!(login.password, "a=b c ");
        let login = Login::parse("username=OFFICE\\anna\npassword=x");
        assert_eq!((login.username.as_str(), login.domain.as_str()), ("anna", "OFFICE"));
        assert!(Login::parse("") == Login::default());
    }

    #[test]
    fn names_the_version() {
        assert_eq!(version(0x0311), ("SMB3", "3.1.1".into()));
        assert_eq!(version(0x0300), ("SMB3", "3.0".into()));
        assert_eq!(version(0x0202), ("SMB2", "2.0.2".into()));
        assert_eq!(version(0x0210), ("SMB2", "2.1".into()));
    }
}
