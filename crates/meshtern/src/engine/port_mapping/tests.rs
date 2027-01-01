use super::*;
use std::net::SocketAddr;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 48123);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const WAIT: Duration = Duration::from_secs(3);

struct Lab {
    pmp: UdpSocket,
    ssdp: UdpSocket,
    route: watch::Sender<Gateway>,
    local: watch::Sender<Endpoint>,
    mapped: watch::Receiver<Published>,
    worker: JoinHandle<()>,
}

impl Lab {
    async fn new() -> Self {
        let pmp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ssdp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let gateway = Gateway {
            index: 1,
            pmp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, pmp.local_addr().unwrap().port()),
            ssdp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, ssdp.local_addr().unwrap().port()),
        };
        let (local, requested) = watch::channel(Some(LOCAL));
        let (publish, mapped) = watch::channel(None);
        let (route, current) = watch::channel(gateway);
        let worker = tokio::spawn(watch_port(requested, publish, async move |_| {
            Some(*current.borrow())
        }));
        Self {
            pmp,
            ssdp,
            route,
            local,
            mapped,
            worker,
        }
    }

    async fn expect(&mut self, value: Published) {
        timeout(WAIT, self.mapped.wait_for(|v| *v == value))
            .await
            .unwrap()
            .unwrap();
    }

    async fn request(&self, local: SocketAddrV4, suggested: u16) -> SocketAddr {
        let (request, src) = receive(&self.pmp).await;
        assert_eq!(request, [0, 0]);
        let mut response = vec![0, 128, 0, 0, 0, 0, 0, 7];
        response.extend(PUBLIC.octets());
        self.pmp.send_to(&response, src).await.unwrap();
        let (request, dest) = receive(&self.pmp).await;
        assert_eq!(dest, src);
        assert_eq!(request, mapping(local.port(), suggested, LEASE_SECONDS));
        dest
    }

    async fn grant(&mut self, local: SocketAddrV4, external: u16, seconds: u32) {
        let dest = self.request(local, 0).await;
        let response = response(local.port(), external, seconds);
        self.pmp.send_to(&response, dest).await.unwrap();
        self.expect(Some((local, SocketAddrV4::new(PUBLIC, external))))
            .await;
    }

    async fn deleted(&self, local: SocketAddrV4) {
        assert_eq!(receive(&self.pmp).await.0, mapping(local.port(), 0, 0));
    }
}

fn mapping(internal: u16, external: u16, seconds: u32) -> Vec<u8> {
    let mut message = vec![0, 1, 0, 0];
    message.extend(internal.to_be_bytes());
    message.extend(external.to_be_bytes());
    message.extend(seconds.to_be_bytes());
    message
}

fn response(internal: u16, external: u16, seconds: u32) -> Vec<u8> {
    let mut message = vec![0, 129, 0, 0, 0, 0, 0, 7];
    message.extend(&mapping(internal, external, seconds)[4..]);
    message
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 1024];
    let (size, source) = timeout(WAIT, socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    (buffer[..size].to_vec(), source)
}

#[tokio::test]
async fn idle_or_closed_watch_never_looks_up_a_gateway() {
    let (local, requested) = watch::channel(None);
    let (publish, mut mapped) = watch::channel(Some((LOCAL, LOCAL)));
    let worker = tokio::spawn(watch_port(requested, publish, async |_| {
        panic!("idle lookup")
    }));
    mapped.changed().await.unwrap();
    assert_eq!(*mapped.borrow(), None);
    local
        .send(Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    tokio::task::yield_now().await;
    drop(local);
    timeout(WAIT, worker).await.unwrap().unwrap();

    let (local, requested) = watch::channel(Some(LOCAL));
    let (publish, _mapped) = watch::channel(None);
    drop(local);
    timeout(WAIT, tokio::spawn(run(requested, publish)))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn dropping_the_mapped_receiver_also_releases_the_mapping() {
    let mut lab = Lab::new().await;
    lab.grant(LOCAL, 53499, LEASE_SECONDS).await;
    drop(lab.mapped);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
    assert_eq!(receive(&lab.pmp).await.0, mapping(LOCAL.port(), 0, 0));
}

#[tokio::test]
async fn local_switch_withdrawal_and_shutdown_release_only_the_corresponding_udp_port() {
    let mut lab = Lab::new().await;
    lab.grant(LOCAL, 53500, 120).await;
    let next = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51212);
    lab.local.send(Some(next)).unwrap();
    lab.expect(None).await;
    lab.deleted(LOCAL).await;
    lab.grant(next, 53501, 120).await;
    lab.local.send(None).unwrap();
    lab.expect(None).await;
    lab.deleted(next).await;
    assert!(
        timeout(Duration::from_millis(50), receive(&lab.pmp))
            .await
            .is_err()
    );
    lab.local.send(Some(LOCAL)).unwrap();
    lab.grant(LOCAL, 53502, 120).await;
    // No yield between revocation and a new grant for the same physical socket.
    lab.local.send(None).unwrap();
    lab.local.send(Some(LOCAL)).unwrap();
    lab.expect(None).await;
    lab.deleted(LOCAL).await;
    lab.grant(LOCAL, 53503, 120).await;
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
    assert_eq!(*lab.mapped.borrow(), None);
    assert_eq!(receive(&lab.pmp).await.0, mapping(LOCAL.port(), 0, 0));
}

#[tokio::test]
async fn renewal_uses_the_assigned_port_and_withdraws_on_a_mismatched_reply() {
    let mut lab = Lab::new().await;
    lab.grant(LOCAL, 55231, 2).await;
    let dest = lab.request(LOCAL, 55231).await;
    lab.pmp
        .send_to(&response(LOCAL.port(), 55232, 2), dest)
        .await
        .unwrap();
    lab.expect(Some((LOCAL, SocketAddrV4::new(PUBLIC, 55232))))
        .await;
    let dest = lab.request(LOCAL, 55232).await;
    lab.pmp
        .send_to(&response(123, 55232, 120), dest)
        .await
        .unwrap();
    lab.expect(None).await;
    lab.deleted(LOCAL).await;
    assert!(
        timeout(Duration::from_millis(50), receive(&lab.pmp))
            .await
            .is_err()
    );
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
}

#[tokio::test]
async fn gateway_change_with_the_same_local_ip_withdraws_without_writing_to_a_different_router() {
    let mut lab = Lab::new().await;
    lab.grant(LOCAL, 55301, 2).await;
    lab.route.send_modify(|gateway| gateway.index += 1);
    lab.expect(None).await;
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
    assert!(lab.pmp.try_recv(&mut [0; 32]).is_err());
}

#[tokio::test]
async fn rejected_mapping_is_neither_advertised_nor_deleted() {
    let lab = Lab::new().await;
    let dest = lab.request(LOCAL, 0).await;
    let mut denied = response(LOCAL.port(), 0, 0);
    denied[3] = 2;
    lab.pmp.send_to(&denied, dest).await.unwrap();
    receive(&lab.ssdp).await;
    assert!(!lab.mapped.has_changed().unwrap());
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
    assert!(lab.pmp.try_recv(&mut [0; 32]).is_err());
}

#[tokio::test]
async fn malformed_or_non_public_nat_pmp_replies_never_trigger_a_mapping_request() {
    for response in [
        vec![0, 128, 0, 0, 0, 0, 0, 7, 93, 184, 216],
        vec![0, 128, 0, 0, 0, 0, 0, 7, 93, 184, 216, 34, 0],
        vec![0, 129, 0, 0, 0, 0, 0, 7, 93, 184, 216, 34],
        vec![0, 128, 0, 0, 0, 0, 0, 7, 100, 64, 0, 2],
    ] {
        let lab = Lab::new().await;
        let (_, source) = receive(&lab.pmp).await;
        lab.pmp.send_to(&response, source).await.unwrap();
        receive(&lab.ssdp).await;
        assert!(!lab.mapped.has_changed().unwrap());
        drop(lab.local);
        timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
        assert!(lab.pmp.try_recv(&mut [0; 32]).is_err());
    }
}

#[tokio::test]
async fn cancellation_while_mapping_is_in_flight_cleans_up_without_publishing() {
    let lab = Lab::new().await;
    let dest = lab.request(LOCAL, 0).await;
    let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    other
        .send_to(&response(LOCAL.port(), 55300, 120), dest)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!lab.mapped.has_changed().unwrap());
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
    assert_eq!(receive(&lab.pmp).await.0, mapping(LOCAL.port(), 0, 0));
    assert_eq!(*lab.mapped.borrow(), None);
}

#[test]
fn local_special_use_and_non_routable_addresses_are_never_published() {
    for ip in [
        "0.0.0.0",
        "127.0.0.1",
        "192.168.1.9",
        "100.72.0.1",
        "169.254.1.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.2",
        "198.18.1.9",
        "224.0.1.2",
        "255.255.255.255",
    ] {
        assert!(!public_ip(ip.parse().unwrap()));
    }
    assert!(public_ip(PUBLIC));
    for (port, seconds) in [(0, 10), (1, 0), (1, LEASE_SECONDS + 1)] {
        assert!(Grant::new(Time::sample(), PUBLIC, port, seconds).is_none());
    }
    let mut start = Time::sample();
    start.tick -= 2_000;
    assert!(
        Grant::new(start, PUBLIC, 53500, 2)
            .unwrap()
            .remaining()
            .is_none()
    );
}

const WAN: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SPECIFIC: &str = "GetSpecificPortMappingEntry";

struct Router {
    http: TcpListener,
    service: &'static str,
}

impl Router {
    async fn request(&self, action: &str) -> (TcpStream, String) {
        let (stream, _) = timeout(WAIT, self.http.accept()).await.unwrap().unwrap();
        let mut input = BufReader::new(stream);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(input.read_line(&mut headers).await.unwrap() > 0);
        }
        if action.is_empty() {
            assert!(headers.starts_with("GET /root.xml HTTP/1.1"));
            return (input.into_inner(), String::new());
        }
        assert!(headers.starts_with("POST /wan/control HTTP/1.1"));
        assert!(headers.contains(&format!("\"{}#{action}\"", self.service)));
        let len = headers
            .to_ascii_lowercase()
            .lines()
            .find_map(|line| line.strip_prefix("content-length: ")?.parse::<usize>().ok())
            .unwrap();
        let mut bytes = vec![0; len];
        input.read_exact(&mut bytes).await.unwrap();
        (input.into_inner(), String::from_utf8(bytes).unwrap())
    }

    async fn respond(mut stream: TcpStream, status: &str, body: &str) {
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(reply.as_bytes()).await.unwrap();
    }

    async fn answer(&self, stream: TcpStream, action: &str, fields: &str) {
        let service = self.service;
        let xml = format!(
            "<s:Envelope xmlns:s=\"{SOAP}\"><s:Body>\
             <u:{action}Response xmlns:u=\"{service}\">{fields}</u:{action}Response>\
             </s:Body></s:Envelope>"
        );
        Self::respond(stream, "200 OK", &xml).await;
    }

    async fn discover(lab: &Lab, service: &'static str) -> Self {
        let router = Self {
            http: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            service,
        };
        let (query, source) = receive(&lab.pmp).await;
        assert_eq!(query, [0, 0]);
        lab.pmp
            .send_to(&[0, 128, 0, 2, 0, 0, 0, 7, 0, 0, 0, 0], source)
            .await
            .unwrap();
        let (query, source) = receive(&lab.ssdp).await;
        let device = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
        assert!(
            String::from_utf8(query)
                .unwrap()
                .contains(&format!("ST: {device}\r\n"))
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nST: {device}\r\nLOCATION: http://{}/root.xml\r\n\r\n",
            router.http.local_addr().unwrap()
        );
        lab.ssdp.send_to(reply.as_bytes(), source).await.unwrap();
        let xml = format!(
            "<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>\
             <deviceType>{device}</deviceType><deviceList><device><serviceList>\
             <service><serviceType>{service}</serviceType><controlURL>/wan/control</controlURL>\
             </service></serviceList></device></deviceList></device></root>"
        );
        Self::respond(router.request("").await.0, "200 OK", &xml).await;
        router.external_ip().await;
        router
    }

    async fn external_ip(&self) {
        let action = "GetExternalIPAddress";
        self.answer(
            self.request(action).await.0,
            action,
            &format!("<NewExternalIPAddress>{PUBLIC}</NewExternalIPAddress>"),
        )
        .await;
    }

    async fn create(&self, external: u16, seconds: u32) -> String {
        let (stream, key) = self.request(SPECIFIC).await;
        assert!(
            key.contains("<NewExternalPort>48123</NewExternalPort><NewProtocol>UDP</NewProtocol>")
        );
        let fault = format!(
            "<s:Envelope xmlns:s=\"{SOAP}\"><s:Body><s:Fault><detail>\
             <UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>714</errorCode>\
             </UPnPError></detail></s:Fault></s:Body></s:Envelope>"
        );
        Self::respond(stream, "500 Internal Server Error", &fault).await;
        let (action, reply) = match self.service {
            WAN => ("AddPortMapping", String::new()),
            _ => (
                "AddAnyPortMapping",
                format!("<NewReservedPort>{external}</NewReservedPort>"),
            ),
        };
        let (stream, add) = self.request(action).await;
        let (_, data) = add.split_once("<NewInternalPort>").unwrap();
        let fields = format!(
            "<NewInternalPort>{}",
            data.split_once(&format!("</u:{action}>")).unwrap().0
        );
        assert!(fields.starts_with(
            "<NewInternalPort>48123</NewInternalPort>\
             <NewInternalClient>127.0.0.1</NewInternalClient>"
        ));
        assert!(fields.contains("<NewPortMappingDescription>MeshTern-"));
        assert!(fields.contains(&format!(
            "<NewLeaseDuration>{LEASE_SECONDS}</NewLeaseDuration>"
        )));
        self.answer(stream, action, &reply).await;
        let fields = fields.replace(
            &format!(">{LEASE_SECONDS}</NewLeaseDuration>"),
            &format!(">{seconds}</NewLeaseDuration>"),
        );
        let (stream, key) = self.request(SPECIFIC).await;
        assert!(key.contains(&format!("<NewExternalPort>{external}</NewExternalPort>")));
        self.answer(stream, SPECIFIC, &fields).await;
        fields
    }

    async fn expect_release(
        &self,
        external: u16,
        fields: &str,
        mapped: &watch::Receiver<Published>,
    ) {
        let (stream, key) = self.request(SPECIFIC).await;
        assert_eq!(*mapped.borrow(), None);
        let expected =
            format!("<NewExternalPort>{external}</NewExternalPort><NewProtocol>UDP</NewProtocol>");
        assert!(key.contains(&expected));
        self.answer(stream, SPECIFIC, fields).await;
        let (stream, delete) = self.request("DeletePortMapping").await;
        assert!(delete.contains(&expected));
        self.answer(stream, "DeletePortMapping", "").await;
    }
}

#[tokio::test]
async fn igd_fallback_checks_ownership_before_publishing_and_on_shutdown() {
    let mut lab = Lab::new().await;
    let server = Router::discover(&lab, WAN).await;
    let fields = server.create(LOCAL.port(), LEASE_SECONDS).await;
    lab.expect(Some((LOCAL, SocketAddrV4::new(PUBLIC, LOCAL.port()))))
        .await;
    drop(lab.local);
    server
        .expect_release(LOCAL.port(), &fields, &lab.mapped)
        .await;
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
}

#[tokio::test]
async fn igd_v2_renews_and_deletes_only_the_assigned_external_port() {
    let mut lab = Lab::new().await;
    let server = Router::discover(&lab, "urn:schemas-upnp-org:service:WANIPConnection:2").await;
    let fields = server.create(55992, 2).await;
    lab.expect(Some((LOCAL, SocketAddrV4::new(PUBLIC, 55992))))
        .await;
    server.external_ip().await;
    let (stream, query) = server.request(SPECIFIC).await;
    assert!(query.contains("<NewExternalPort>55992</NewExternalPort>"));
    server.answer(stream, SPECIFIC, &fields).await;
    let (stream, renewal) = server.request("AddPortMapping").await;
    assert!(renewal.contains("<NewExternalPort>55992</NewExternalPort>"));
    assert!(renewal.contains("<NewInternalPort>48123</NewInternalPort>"));
    server.answer(stream, "AddPortMapping", "").await;
    let (stream, query) = server.request(SPECIFIC).await;
    assert!(query.contains("<NewExternalPort>55992</NewExternalPort>"));
    server.answer(stream, SPECIFIC, &fields).await;
    drop(lab.local);
    server.expect_release(55992, &fields, &lab.mapped).await;
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
}

#[tokio::test]
async fn igd_unexpected_permanent_mapping_is_withdrawn_without_being_published() {
    let lab = Lab::new().await;
    let server = Router::discover(&lab, WAN).await;
    let fields = server.create(LOCAL.port(), 0).await;
    server
        .expect_release(LOCAL.port(), &fields, &lab.mapped)
        .await;
    assert!(!lab.mapped.has_changed().unwrap());
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
}

#[tokio::test]
async fn igd_never_replaces_an_occupied_port() {
    let lab = Lab::new().await;
    let server = Router::discover(&lab, WAN).await;
    server
        .answer(
            server.request(SPECIFIC).await.0,
            SPECIFIC,
            "<NewInternalClient>192.168.0.7</NewInternalClient>\
             <NewInternalPort>48123</NewInternalPort>",
        )
        .await;
    assert!(
        timeout(Duration::from_millis(80), server.http.accept())
            .await
            .is_err()
    );
    assert!(!lab.mapped.has_changed().unwrap());
    drop(lab.local);
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
}

#[tokio::test]
async fn igd_never_deletes_a_replacement_with_the_same_internal_address_and_port() {
    let mut lab = Lab::new().await;
    let server = Router::discover(&lab, WAN).await;
    let fields = server.create(LOCAL.port(), LEASE_SECONDS).await;
    lab.expect(Some((LOCAL, SocketAddrV4::new(PUBLIC, LOCAL.port()))))
        .await;
    drop(lab.local);
    server
        .answer(
            server.request(SPECIFIC).await.0,
            SPECIFIC,
            &fields.replace("MeshTern-", "Other-"),
        )
        .await;
    timeout(REQUEST_TIMEOUT, lab.worker).await.unwrap().unwrap();
    assert!(
        timeout(Duration::from_millis(50), server.http.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn slow_igd_cleanup_is_bounded_and_never_keeps_the_endpoint_live() {
    let mut lab = Lab::new().await;
    let server = Router::discover(&lab, WAN).await;
    server.create(LOCAL.port(), LEASE_SECONDS).await;
    lab.expect(Some((LOCAL, SocketAddrV4::new(PUBLIC, LOCAL.port()))))
        .await;
    drop(lab.local);
    let (_stalled, _) = server.request(SPECIFIC).await;
    assert_eq!(*lab.mapped.borrow(), None);
    timeout(Duration::from_secs(1), lab.worker)
        .await
        .unwrap()
        .unwrap();
}
