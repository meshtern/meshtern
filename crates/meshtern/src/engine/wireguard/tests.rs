#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/common/rpc.rs"]
mod rpc;

use super::*;
use crate::{
    auth,
    changes::{self, Mutation},
    client::Profile,
    engine::{Instance, routes::Interface, start},
    store::{id, now},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use common::Lab;
use etherparse::PacketBuilder;
use serde_json::{Value, json};
use std::{net::Ipv4Addr, os::unix::fs::PermissionsExt, time::Duration};
use tokio::time::{sleep, timeout};

async fn agent(
    home: &std::path::Path,
    profile: &Profile,
    listen: Option<SocketAddr>,
) -> Result<(Instance, mpsc::Receiver<Vec<u8>>)> {
    fs::create_dir(home)?;
    profile.save(home)?;
    let instance = start(
        home,
        || Ok(Interface::vpn_service(Default::default())),
        "127.0.0.1:0".parse()?,
        None,
        true,
        listen,
    )
    .await?;
    let (tx, rx) = mpsc::channel(16);
    instance.shared.node.lock().tun_sink = Some(tx);
    Ok((instance, rx))
}

struct Client {
    socket: UdpSocket,
    tunnel: Tunn,
}

impl Client {
    async fn connect(addr: SocketAddr, private: [u8; 32], public: [u8; 32]) -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(addr).await?;
        let mut tunnel = Tunn::new(
            StaticSecret::from(private),
            PublicKey::from(public),
            None,
            None,
            42,
            None,
        );
        let mut buf = [0; 2048];
        let mut input = [0; 2048];
        let init = match tunnel.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(packet) => packet,
            _ => anyhow::bail!("missing handshake"),
        };
        socket.send(init).await?;
        let len = socket.recv(&mut input).await?;
        let ack = match tunnel.decapsulate(Some(addr.ip()), &input[..len], &mut buf) {
            TunnResult::WriteToNetwork(packet) => packet,
            _ => anyhow::bail!("missing confirmation"),
        };
        socket.send(ack).await?;
        Ok(Self { socket, tunnel })
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        match self.tunnel.encapsulate(bytes, &mut [0; 2048]) {
            TunnResult::WriteToNetwork(data) => {
                self.socket.send(data).await?;
            }
            _ => anyhow::bail!("missing datagram"),
        }
        Ok(())
    }

    async fn reply(&mut self) -> Result<Vec<u8>> {
        let mut input = [0; 2048];
        let len = timeout(Duration::from_secs(3), self.socket.recv(&mut input)).await??;
        match self.tunnel.decapsulate(None, &input[..len], &mut [0; 2048]) {
            TunnResult::WriteToTunnelV4(bytes, _) => Ok(bytes.to_vec()),
            _ => anyhow::bail!("missing encrypted reply"),
        }
    }
}

fn packets(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut request = Vec::new();
    let mut response = Vec::new();
    let out = PacketBuilder::ipv4(src.octets(), dst.octets(), 64);
    let back = PacketBuilder::ipv4(dst.octets(), src.octets(), 64);
    match port {
        8 => {
            out.icmpv4_echo_request(4, 5).write(&mut request, b"echo")?;
            back.icmpv4_echo_reply(4, 5).write(&mut response, b"echo")?;
        }
        443 => {
            out.tcp(40000, port, 1, 4096)
                .syn()
                .write(&mut request, &[])?;
            back.tcp(port, 40000, 2, 4096)
                .syn()
                .ack(2)
                .write(&mut response, &[])?;
        }
        _ => {
            out.udp(40000, port).write(&mut request, b"request")?;
            back.udp(port, 40000).write(&mut response, b"response")?;
        }
    }
    Ok((request, response))
}

async fn exchange(
    client: &mut Client,
    node: &Instance,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    pair: (Vec<u8>, Vec<u8>),
) -> Result<()> {
    let (request, response) = pair;
    client.send(&request).await?;
    assert_eq!(
        timeout(Duration::from_secs(3), rx.recv()).await?.unwrap(),
        request
    );
    {
        let nets = node.shared.state.read();
        node.shared
            .node
            .lock()
            .outbound(
                &nets,
                Packet::parse(response.clone()).unwrap(),
                Time::sample(),
            )
            .context("reply rejected")?;
    }
    assert_eq!(client.reply().await?, response);
    Ok(())
}

#[tokio::test]
async fn boringtun_udp_enforces_independent_leases_and_retires_old_sessions() -> Result<()> {
    let lab = Lab::new("100.71.0.0/24")?;
    let mut remote = lab.start().await?;
    let http = remote.http()?;
    let base = format!("{}/api/v1/tenants/{}", remote.https, lab.admin.tenant);
    let token = lab
        .store
        .write(|db| auth::issue_session(db, lab.admin.clone(), "local", None))?
        .token;
    remote.grpc = remote.grpc.replace("localhost", "127.0.0.1");
    let enrollment = lab.key(2, "setup")?;
    let gateway = lab.profile(&remote, &enrollment, "gateway")?;
    let target = lab.profile(&remote, &enrollment, "target")?;
    let gw = gateway.registration.device.as_ref().unwrap();
    let listen = UdpSocket::bind("127.0.0.1:0").await?.local_addr()?;
    let tenant = &lab.admin.tenant;
    lab.store.change(|db| {
        db.execute(r#"UPDATE device SET tags='["gateway"]' WHERE id=?"#, [gw])?;
        crate::store::advance(db, tenant)?;
        Ok(())
    })?;
    let home = lab._dir.path().join("gateway");
    let (gateway_node, mut local) = agent(&home, &gateway, Some(listen)).await?;
    let (target_node, mut overlay) = agent(&lab._dir.path().join("target"), &target, None).await?;
    let key = home.join("wg.key");
    assert_eq!(fs::metadata(&key)?.permissions().mode() & 0o777, 0o600);
    let private: [u8; 32] = fs::read(key)?.try_into().unwrap();
    assert!(private.as_slice() != URL_SAFE_NO_PAD.decode(&gateway.keys.data)?);
    let public = wireguard_public(private);
    let wait = Duration::from_secs(5);
    let pause = || sleep(Duration::from_millis(25));
    timeout(wait,async {
        while !lab.store.read(|db|Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM satellite_meta WHERE device=? AND wireguard_public_key=?)",
            [gw,&public],|r|r.get::<_,bool>(0))?))? {pause().await}
        Ok::<_,anyhow::Error>(())
    }).await.context("gateway key report")??;
    http.put(format!("{base}/satellites/{gw}"))
        .bearer_auth(&token)
        .json(&json!({"wireguard_endpoint":listen}))
        .send()
        .await?
        .error_for_status()?;
    let create = json!({"owner":lab.admin.id,"name":"mobile","network":lab.network,"gateway":gw,"tags":["tag:mobile"]});
    let peer: Value = http
        .post(format!("{base}/wireguard/peers"))
        .bearer_auth(&token)
        .json(&create)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let device = peer["device_id"].as_str().unwrap();
    let source: Ipv4Addr = peer["address"].as_str().unwrap().parse()?;
    let local_ip = gateway.registration.memberships[0].address;
    let remote_ip = target.registration.memberships[0].address;
    let policy = |changes: Value| -> Result<changes::Progress> {
        let batch = serde_json::from_value(json!({"changes":changes}))?;
        let preview = lab
            .store
            .read(|db| changes::preview(db, &lab.admin, &batch))?;
        Ok(changes::submit(
            &lab.store,
            &lab.admin,
            &id(),
            Mutation::Policy(batch, preview.base_policy_rev),
            now(),
        )?)
    };
    let rule = |name: &str, device: &str| {
        json!({"action":"put_rule","rule":{"id":name,"network":lab.network,
        "subjects":{"users":[lab.admin.id],"tags":["tag:mobile"]},"target":{"kind":"device","network":lab.network,"device_id":device},
        "services":[{"protocol":"udp","port":53},{"protocol":"tcp","port":443},{"protocol":"icmp","port":8}]}})
    };
    let mut rules = json!([
        rule("local", gw),
        rule("remote", target.registration.device.as_ref().unwrap()),
        rule("diagnostic", target.registration.device.as_ref().unwrap())
    ]);
    rules[2]["rule"]["subjects"] = json!({"devices":[gw]});
    rules[0]["rule"]["grade"] = json!("critical");
    policy(rules.clone())?;
    let installed = |key: Option<&str>| {
        let node = gateway_node.shared.node.lock();
        let ingress = node.wireguard.as_ref().unwrap();
        let desired = ingress.desired.borrow();
        desired.get(device).map(AsRef::as_ref) == key
    };
    timeout(Duration::from_secs(12), async {
        while !installed(peer["public_key"].as_str())
            || !gateway_node
                .shared
                .node
                .lock()
                .healthy(target.registration.device.as_ref().unwrap(), Time::sample())
        {
            pause().await;
        }
    })
    .await
    .context("gateway and overlay readiness")?;
    let report = crate::engine::ipc::execute(
        gateway_node.shared.clone(),
        crate::engine::Action::Diagnose { resource: None },
    )
    .await
    .unwrap();
    assert_eq!(report["dns_probe"]["ok"], true, "{report}");
    assert_eq!(report["dns_probe"]["resolved"], json!([remote_ip]));
    assert!(report["dns_probe"]["latency_ms"].is_u64());
    let decode = |body: &Value| -> Result<[u8; 32]> {
        let key = body["config"]
            .as_str()
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("PrivateKey = "))
            .unwrap();
        Ok(STANDARD.decode(key)?.try_into().unwrap())
    };
    let old = decode(&peer)?;
    let connect = |key| Client::connect(listen, key, wireguard_key(&public).unwrap());
    let mut client = timeout(wait, connect(old)).await??;
    {
        let nets = gateway_node.shared.state.read();
        let peer = &nets.by_id[&lab.network]
            .current
            .as_ref()
            .unwrap()
            .view
            .wireguard_peers[0];
        let mut bytes = Vec::new();
        PacketBuilder::ipv4(source.octets(), remote_ip.octets(), 64)
            .udp(40000, 53)
            .write(&mut bytes, &[0; crate::engine::transport::MAX_IP_PACKET])?;
        let mut node = gateway_node.shared.node.lock();
        assert!(
            node.forward_wireguard(
                &nets,
                peer,
                Packet::parse(bytes).unwrap(),
                1,
                Time::sample()
            )
            .is_none()
        );
        assert!(node.flows.outgoing.is_empty());
    }
    for port in [443, 53, 8] {
        exchange(
            &mut client,
            &gateway_node,
            &mut local,
            packets(source, local_ip, port)?,
        )
        .await?;
        exchange(
            &mut client,
            &target_node,
            &mut overlay,
            packets(source, remote_ip, port)?,
        )
        .await?;
    }
    let mut reset = Vec::new();
    PacketBuilder::ipv4(remote_ip.octets(), source.octets(), 64)
        .tcp(443, 40000, 3, 4096)
        .rst()
        .write(&mut reset, &[])?;
    let flow = Packet::parse(reset.clone()).unwrap().flow.reverse();
    assert!(
        gateway_node
            .shared
            .node
            .lock()
            .flows
            .outgoing
            .contains_key(&flow)
    );
    exchange(
        &mut client,
        &target_node,
        &mut overlay,
        (packets(source, remote_ip, 443)?.0, reset),
    )
    .await?;
    assert!(
        !gateway_node
            .shared
            .node
            .lock()
            .flows
            .outgoing
            .contains_key(&flow)
    );
    let mut inbound_reset = Vec::new();
    PacketBuilder::ipv4(source.octets(), local_ip.octets(), 64)
        .tcp(40000, 443, 3, 4096)
        .rst()
        .write(&mut inbound_reset, &[])?;
    let reverse = Packet::parse(inbound_reset.clone()).unwrap().flow.reverse();
    assert!(
        gateway_node
            .shared
            .node
            .lock()
            .flows
            .replies
            .contains_key(&reverse)
    );
    client.send(&inbound_reset).await?;
    assert_eq!(timeout(wait, local.recv()).await?.unwrap(), inbound_reset);
    assert!(
        !gateway_node
            .shared
            .node
            .lock()
            .flows
            .replies
            .contains_key(&reverse)
    );
    // The local grant has zero disconnect grace. The same tunnel and ordinary
    // overlay flow must still carry requests and replies without a new handshake.
    {
        let mut nets = gateway_node.shared.state.write();
        let mut node = gateway_node.shared.node.lock();
        let at = Time::sample();
        nets.disconnect(at);
        let ingress = node.wireguard.as_mut().unwrap();
        ingress.reconcile(&nets, at, true);
        assert!(ingress.sessions.contains_key(device));
        let live = nets.by_id[&lab.network].current.as_ref().unwrap();
        let peer = &live.view.wireguard_peers[0];
        let request = Packet::parse(packets(source, local_ip, 53)?.0).unwrap();
        assert!(
            node.forward_wireguard(&nets, peer, request, 1, at)
                .is_none()
        );
    }
    exchange(
        &mut client,
        &target_node,
        &mut overlay,
        packets(source, remote_ip, 53)?,
    )
    .await?;
    let denied = gateway_node.shared.node.lock().stats.denied;
    for (src, dst, port) in [
        (source, local_ip, 54),
        (source, remote_ip, 54),
        (source, Ipv4Addr::LOCALHOST, 53),
        (remote_ip, local_ip, 53),
    ] {
        client.send(&packets(src, dst, port)?.0).await?;
    }
    timeout(wait, async {
        while gateway_node.shared.node.lock().stats.denied < denied + 4 {
            pause().await
        }
    })
    .await?;
    assert!(local.try_recv().is_err() && overlay.try_recv().is_err());
    let path = format!("{base}/devices/{device}/wireguard");
    let next: Value = http
        .post(format!("{path}/rotate"))
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let mut allowed = vec![format!("{local_ip}/32"), format!("{remote_ip}/32")];
    allowed.sort();
    assert_eq!(next["allowed_ips"], json!(allowed));
    timeout(wait, async {
        while !installed(next["public_key"].as_str()) {
            pause().await
        }
    })
    .await?;
    client.send(&packets(source, local_ip, 53)?.0).await?;
    let short = Duration::from_millis(250);
    assert!(timeout(short, connect(old)).await.is_err());
    assert!(local.try_recv().is_err());
    let latest = decode(&next)?;
    let mut rotated = timeout(wait, connect(latest)).await??;
    exchange(
        &mut rotated,
        &gateway_node,
        &mut local,
        packets(source, local_ip, 53)?,
    )
    .await?;
    for (rule, seconds) in [("local", 10), ("remote", 300)] {
        let removal = policy(json!([{"action":"remove_rule","rule_id":rule}]))?;
        let delivery = removal.targets.iter().find(|t| t.device_id == *gw).unwrap();
        assert_eq!(
            delivery.lease_not_after,
            Some(removal.accepted_at + seconds * 1000)
        );
    }
    timeout(wait, async {
        while !installed(None) {
            pause().await
        }
    })
    .await?;
    rotated.send(&packets(source, remote_ip, 53)?.0).await?;
    assert!(timeout(short, connect(latest)).await.is_err());
    assert!(overlay.try_recv().is_err());
    policy(rules)?;
    timeout(wait, async {
        while !installed(next["public_key"].as_str()) {
            pause().await
        }
    })
    .await?;
    let mut restored = timeout(wait, connect(latest)).await??;
    exchange(
        &mut restored,
        &gateway_node,
        &mut local,
        packets(source, local_ip, 53)?,
    )
    .await?;
    http.delete(&path)
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?;
    timeout(wait, async {
        while !installed(None) {
            pause().await
        }
    })
    .await?;
    restored.send(&packets(source, local_ip, 53)?.0).await?;
    assert!(timeout(short, connect(latest)).await.is_err());
    assert!(local.try_recv().is_err());
    Ok(())
}
