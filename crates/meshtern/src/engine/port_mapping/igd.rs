use super::{Grant, LEASE_SECONDS, REQUEST_TIMEOUT, Time, connected, public_ip};
use reqwest::{Client, RequestBuilder, StatusCode, Url};
use roxmltree::{Document, Node, ParsingOptions};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use tokio::time::timeout;

const IGD: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
const IGD2: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
const WAN_IP_V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MAX_XML: usize = 64 * 1024;

pub(super) struct Mapping {
    local: SocketAddrV4,
    http: Client,
    control: Url,
    service: String,
    description: String,
    external: Option<u16>,
}

enum Reply {
    Address(Ipv4Addr),
    Vacant,
    Owned(u32),
    Reserved(u16),
    Done,
}

impl Mapping {
    pub async fn discover(local: SocketAddrV4, gateway: SocketAddrV4) -> Option<Self> {
        let location = timeout(REQUEST_TIMEOUT, search(*local.ip(), gateway))
            .await
            .ok()??;
        let http = Client::builder()
            .local_address(IpAddr::V4(*local.ip()))
            .no_proxy()
            // Only literal, gateway-local HTTP URLs are allowed. Avoid loading OS trust stores.
            .tls_built_in_root_certs(false)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .ok()?;
        let (status, body) = read(http.get(location.clone())).await?;
        if status != StatusCode::OK {
            return None;
        }
        let (control, service) = control_url(&location, &body)?;
        Some(Self {
            local,
            http,
            control,
            service,
            description: format!("MeshTern-{:016x}", rand::random::<u64>()),
            external: None,
        })
    }

    fn key(&self) -> String {
        format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort>\
                 <NewProtocol>UDP</NewProtocol>",
            self.external.unwrap_or(self.local.port())
        )
    }

    async fn entry(&self) -> Option<Reply> {
        self.call("GetSpecificPortMappingEntry", &self.key()).await
    }

    pub async fn refresh(&mut self) -> Option<Grant> {
        let ip = match self.call("GetExternalIPAddress", "").await? {
            Reply::Address(ip) if public_ip(ip) => ip,
            _ => return None,
        };
        let action = match (self.external, self.entry().await?) {
            (None, Reply::Vacant) if self.service == WAN_IP_V2 => "AddAnyPortMapping",
            (None, Reply::Vacant) | (Some(_), Reply::Owned(1..=LEASE_SECONDS)) => "AddPortMapping",
            _ => return None,
        };
        let arguments = format!(
            "{}<NewInternalPort>{}</NewInternalPort><NewInternalClient>{}</NewInternalClient>\
             <NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription>\
             <NewLeaseDuration>{LEASE_SECONDS}</NewLeaseDuration>",
            self.key(),
            self.local.port(),
            self.local.ip(),
            self.description
        );
        self.external.get_or_insert(self.local.port());
        let start = Time::sample();
        if let Reply::Reserved(port) = self.call(action, &arguments).await? {
            self.external = Some(port);
        }
        match self.entry().await? {
            Reply::Owned(seconds) => Grant::new(start, ip, self.external?, seconds),
            _ => None,
        }
    }

    pub async fn release(&self) {
        if self.external.is_some() && matches!(self.entry().await, Some(Reply::Owned(_))) {
            self.call("DeletePortMapping", &self.key()).await;
        }
    }

    async fn call(&self, action: &str, arguments: &str) -> Option<Reply> {
        let request = self.http.post(self.control.clone())
            .header("Content-Type", "text/xml; charset=\"utf-8\"")
            .header("SOAPAction", format!("\"{}#{action}\"", self.service))
            .body(format!(
                "<?xml version=\"1.0\"?>\
                 <s:Envelope xmlns:s=\"{SOAP}\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
                 <s:Body><u:{action} xmlns:u=\"{}\">{arguments}</u:{action}></s:Body></s:Envelope>",
                self.service
            ));
        let (code, body) = read(request).await?;
        self.parse(action, code, &body)
    }

    fn parse(&self, action: &str, code: StatusCode, body: &str) -> Option<Reply> {
        let doc = xml(body)?;
        let envelope = doc.root_element();
        let body = child(envelope, "Body")?;
        if !envelope.has_tag_name((SOAP, "Envelope")) || !body.has_tag_name((SOAP, "Body")) {
            return None;
        }
        let mut elements = body.children().filter(Node::is_element);
        let result = elements.next()?;
        if elements.next().is_some() {
            return None;
        }
        if code == StatusCode::INTERNAL_SERVER_ERROR
            && action == "GetSpecificPortMappingEntry"
            && result.has_tag_name((SOAP, "Fault"))
        {
            let error = child(child(result, "detail")?, "UPnPError")?;
            return (error.tag_name().namespace() == Some("urn:schemas-upnp-org:control-1-0")
                && field(error, "errorCode")? == "714")
                .then_some(Reply::Vacant);
        }
        if code != StatusCode::OK
            || result.tag_name().namespace() != Some(&self.service)
            || result.tag_name().name().strip_suffix("Response") != Some(action)
        {
            return None;
        }
        match action {
            "GetExternalIPAddress" => Some(Reply::Address(
                field(result, "NewExternalIPAddress")?.parse().ok()?,
            )),
            "AddAnyPortMapping" => {
                let port = field(result, "NewReservedPort")?.parse().ok()?;
                (port != 0).then_some(Reply::Reserved(port))
            }
            "GetSpecificPortMappingEntry" => {
                if field(result, "NewInternalClient")?
                    .parse::<Ipv4Addr>()
                    .ok()?
                    != *self.local.ip()
                    || field(result, "NewInternalPort")?.parse::<u16>().ok()? != self.local.port()
                    || field(result, "NewPortMappingDescription")? != self.description
                    || !matches!(field(result, "NewEnabled")?, "1" | "true")
                {
                    return None;
                }
                Some(Reply::Owned(
                    field(result, "NewLeaseDuration")?.parse().ok()?,
                ))
            }
            "AddPortMapping" | "DeletePortMapping" => result
                .children()
                .all(|n| n.is_text() && n.text().is_some_and(|value| value.trim().is_empty()))
                .then_some(Reply::Done),
            _ => None,
        }
    }
}

async fn search(local: Ipv4Addr, gateway: SocketAddrV4) -> Option<Url> {
    let socket = connected(local, gateway).await?;
    let request = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {gateway}\r\nMAN: \"ssdp:discover\"\r\nST: {IGD}\r\n\r\n"
    );
    socket.send(request.as_bytes()).await.ok()?;
    let mut bytes = [0; 2049];
    let len = socket.recv(&mut bytes).await.ok()?;
    if len == bytes.len() {
        return None;
    }
    location(&bytes[..len], *gateway.ip())
}

fn location(bytes: &[u8], gateway: Ipv4Addr) -> Option<Url> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut reply = httparse::Response::new(&mut headers);
    if reply.parse(bytes).ok()? != httparse::Status::Complete(bytes.len())
        || reply.version != Some(1)
        || reply.code != Some(200)
    {
        return None;
    }
    let header = |name: &str| {
        let mut values = reply
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let value = std::str::from_utf8(values.next()?.value).ok()?.trim();
        values.next().is_none().then_some(value)
    };
    if !matches!(header("ST")?, IGD | IGD2) {
        return None;
    }
    let url = Url::parse(header("LOCATION")?).ok()?;
    valid_url(&url, gateway).then_some(url)
}

fn valid_url(url: &Url, gateway: Ipv4Addr) -> bool {
    url.scheme() == "http"
        && url
            .host_str()
            .and_then(|host| host.parse::<Ipv4Addr>().ok())
            == Some(gateway)
        && url.port_or_known_default() != Some(0)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn control_url(location: &Url, body: &str) -> Option<(Url, String)> {
    let doc = xml(body)?;
    let root = doc.root_element();
    let device = child(root, "device")?;
    if !root.has_tag_name(("urn:schemas-upnp-org:device-1-0", "root"))
        || !matches!(field(device, "deviceType")?, IGD | IGD2)
    {
        return None;
    }
    let gateway = location.host_str()?.parse().ok()?;
    let base = match root.children().find(|n| n.has_tag_name("URLBase")) {
        Some(_) => Url::parse(field(root, "URLBase")?).ok()?,
        None => location.clone(),
    };
    if !valid_url(&base, gateway) || base.origin() != location.origin() {
        return None;
    }
    let service = device
        .descendants()
        .filter(|n| {
            n.has_tag_name("service")
                && n.parent()
                    .is_some_and(|parent| parent.has_tag_name("serviceList"))
        })
        .find(|n| {
            matches!(
                field(*n, "serviceType"),
                Some(
                    "urn:schemas-upnp-org:service:WANIPConnection:1"
                        | WAN_IP_V2
                        | "urn:schemas-upnp-org:service:WANPPPConnection:1"
                )
            )
        })?;
    let url = base.join(field(service, "controlURL")?).ok()?;
    if !valid_url(&url, gateway) || url.origin() != location.origin() {
        return None;
    }
    Some((url, field(service, "serviceType")?.to_owned()))
}

async fn read(request: RequestBuilder) -> Option<(StatusCode, String)> {
    let mut response = request.send().await.ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > MAX_XML {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some((response.status(), String::from_utf8(bytes).ok()?))
}

fn xml(body: &str) -> Option<Document<'_>> {
    Document::parse_with_options(
        body,
        ParsingOptions {
            nodes_limit: 2048,
            ..Default::default()
        },
    )
    .ok()
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    let mut children = node.children().filter(|n| n.has_tag_name(name));
    let value = children.next()?;
    children.next().is_none().then_some(value)
}

fn field<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    let value = child(node, name)?;
    if value.children().count() != 1 {
        return None;
    }
    value.text().map(str::trim).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssdp_and_igd_urls_stay_on_the_original_gateway() {
        let gateway = Ipv4Addr::new(192, 168, 0, 1);
        let description = |url: &str| {
            location(
                format!("HTTP/1.1 200 OK\r\nST: {IGD}\r\nLocation: {url}\r\n\r\n").as_bytes(),
                gateway,
            )
        };
        let base = description("http://192.168.0.1:5000/desc.xml").unwrap();
        for value in [
            "http://192.168.0.2:5000/desc.xml",
            "http://192.168.0.1@example.com/",
            "http://user@192.168.0.1/",
            "https://192.168.0.1/",
            "http://192.168.0.1/\r\nlocation: http://192.168.0.1/",
            "http://127.0.0.1/",
        ] {
            assert!(description(value).is_none());
        }
        let control = |url_base: &str, url: &str| {
            control_url(
                &base,
                &format!(
                    "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">{url_base}<device>\
                 <deviceType>{IGD2}</deviceType><serviceList><service>\
                 <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>\
                 <controlURL>{url}</controlURL></service></serviceList></device></root>"
                ),
            )
        };
        assert_eq!(
            control("", "/control").unwrap().0,
            base.join("/control").unwrap()
        );
        assert!(control("", "//192.168.0.2:5000/path").is_none());
        assert!(control("", "http://192.168.0.1:80/path").is_none());
        assert!(control("<URLBase>http://192.168.0.2:5000/</URLBase>", "control").is_none());
        assert!(xml("<!DOCTYPE root><root/>").is_none());
    }
}
