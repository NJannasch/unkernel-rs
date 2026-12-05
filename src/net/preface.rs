use rustls::server::Acceptor;

const LIMIT: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct Preface {
    pending: Vec<u8>,
    hello: Option<Acceptor>,
    http: bool,
    remaining_body: u64,
    pub(super) complete: bool,
    pub(super) tls: bool,
    pub(super) sni: Option<String>,
    pub(super) http_host: Option<String>,
}

impl Preface {
    pub(super) fn pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Return only bytes that can be forwarded. Retain incomplete TLS or HTTP headers.
    pub(super) fn filter(
        &mut self,
        data: Vec<u8>,
        restricted: bool,
        port: u16,
        allowed: impl Fn(&str) -> bool,
    ) -> Result<Vec<u8>, ()> {
        if self.complete && !self.http {
            return Ok(data);
        }
        if data.is_empty() {
            return Ok(data);
        }
        if self.pending.is_empty() && !self.http && self.hello.is_none() {
            if data[0] == 22 {
                self.hello = Some(Acceptor::default());
            } else if restricted {
                self.http = true;
            } else {
                if (20..=23).contains(&data[0]) {
                    return Err(());
                }
                self.complete = true;
                return Ok(data);
            }
        }
        if let Some(hello) = self.hello.as_mut() {
            if data.len() > LIMIT - self.pending.len() {
                return Err(());
            }
            self.pending.extend_from_slice(&data);
            let mut input = data.as_slice();
            while !input.is_empty() {
                if hello.read_tls(&mut input).map_err(|_| ())? == 0 {
                    return Err(());
                }
                if let Some(accepted) = hello.accept().map_err(|_| ())? {
                    self.sni = accepted
                        .client_hello()
                        .server_name()
                        .map(str::to_ascii_lowercase);
                    if restricted && !self.sni.as_deref().is_some_and(allowed) {
                        return Err(());
                    }
                    self.hello = None;
                    self.complete = true;
                    self.tls = true;
                    return Ok(std::mem::take(&mut self.pending));
                }
            }
            return Ok(Vec::new());
        }

        let mut input = data.as_slice();
        let mut ready = Vec::new();
        while !input.is_empty() {
            if self.remaining_body != 0 {
                let n = self.remaining_body.min(input.len() as u64) as usize;
                ready.extend_from_slice(&input[..n]);
                self.remaining_body -= n as u64;
                input = &input[n..];
                continue;
            }
            let n = input
                .iter()
                .position(|&b| b == b'\n')
                .map_or(input.len(), |i| i + 1);
            if self.pending.len() + n > 16 * 1024 {
                return Err(());
            }
            self.pending.extend_from_slice(&input[..n]);
            input = &input[n..];
            if self.pending.last() == Some(&b'\n') && !self.pending.ends_with(b"\r\n") {
                return Err(());
            }
            if self.pending.ends_with(b"\r\n\r\n") {
                let (length, host) = validate_http(&self.pending, port, &allowed)?;
                if self.http_host.as_ref().is_some_and(|first| first != &host) {
                    return Err(());
                }
                self.http_host = Some(host);
                self.remaining_body = length;
                ready.append(&mut self.pending);
                self.complete = true;
            }
        }
        Ok(ready)
    }
}

fn validate_http(
    head: &[u8],
    port: u16,
    allowed: &impl Fn(&str) -> bool,
) -> Result<(u64, String), ()> {
    let mut lines = std::str::from_utf8(head).map_err(|_| ())?.split("\r\n");
    let mut request = lines.next().ok_or(())?.split(' ');
    if !matches!(
        request.next(),
        Some("GET" | "POST" | "PUT" | "HEAD" | "DELETE" | "PATCH" | "OPTIONS")
    ) || !request.next().is_some_and(|p| {
        p.starts_with('/') && !p.starts_with("//") && !p.bytes().any(|b| b.is_ascii_control())
    }) || !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || request.next().is_some()
    {
        return Err(());
    }
    let mut authority = None;
    let mut length = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (key, value) = line.split_once(':').ok_or(())?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(());
        }
        let value = value.trim_matches([' ', '\t']);
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                let host = if let Some((host, p)) = value.split_once(':') {
                    if p.parse::<u16>() != Ok(port) {
                        return Err(());
                    }
                    host
                } else {
                    value
                };
                if authority.is_some() || !allowed(host) {
                    return Err(());
                }
                authority = Some(host.trim_end_matches('.').to_ascii_lowercase());
            }
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(());
                }
                length = Some(value.parse::<u64>().map_err(|_| ())?);
            }
            "transfer-encoding" | "upgrade" | "proxy-connection" => return Err(()),
            "connection"
                if !matches!(value.to_ascii_lowercase().as_str(), "close" | "keep-alive") =>
            {
                return Err(());
            }
            _ => {}
        }
    }
    Ok((length.unwrap_or(0), authority.ok_or(())?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_client_hello_selects_the_authorized_name_across_reads() {
        use rustls::{ClientConfig, ClientConnection, RootCertStore};
        let provider = rustls::crypto::ring::default_provider();
        let config = ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut client = ClientConnection::new(
            std::sync::Arc::new(config),
            "one.example".try_into().unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut preface = Preface::default();
        let mut approved = Vec::new();
        for part in wire.chunks(7) {
            approved.extend(
                preface
                    .filter(part.to_vec(), true, 443, |name| name == "one.example")
                    .unwrap(),
            );
        }
        assert_eq!(approved, wire);
        assert!(preface.tls);
        assert_eq!(preface.sni.as_deref(), Some("one.example"));
        assert!(
            Preface::default()
                .filter(wire, true, 443, |name| name == "two.example")
                .is_err()
        );
    }

    #[test]
    fn checks_each_http_authority_before_forwarding() {
        let ok = |name: &str| name == "one.example";
        let mut p = Preface::default();
        assert!(
            p.filter(b"GET / HTTP/1.1\r\nHo".to_vec(), true, 80, ok)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            p.filter(b"st: one.example\r\n\r\n".to_vec(), true, 80, ok)
                .unwrap(),
            b"GET / HTTP/1.1\r\nHost: one.example\r\n\r\n"
        );
        assert!(
            p.filter(
                b"GET / HTTP/1.1\r\nHost: two.example\r\n\r\n".to_vec(),
                true,
                80,
                ok
            )
            .is_err()
        );
    }
}
