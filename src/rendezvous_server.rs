// src/rendezvous_server.rs
// 设备注册、在线状态、打洞及中继信令。
use crate::common::*;
use crate::peer::*;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{OK, SERVER_ERROR, TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    tcp::{listen_any, Encrypt, FramedStream},
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, sleep_until, Duration, Instant as TokioInstant},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;
use sodiumoxide::crypto::{box_, sign};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
enum Sink {
    TcpStream(TcpStreamSink),
    Ws(WsSink),
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
type EncryptState = Arc<Mutex<Option<Encrypt>>>;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
// 同一条 TCP/WS 连接的所有输出（响应、保活、信令推送、打洞结果）共用一个写入端。
// 打洞只登记这个写入端的引用，连接任务始终保留自己的写入能力。
type SharedSink = Arc<Mutex<Sink>>;

struct TcpRegistration {
    tx: PeerTx,
    id: Option<String>,
}

enum FrameStatus {
    Valid,
    Ignored,
    Close,
}
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry { tm: Instant, from_ip: String, to_ip: String, to_id: String }
static PUNCH_REQS: Lazy<TokioMutex<Vec<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(Vec::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, (SharedSink, EncryptState)>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
}

impl RendezvousServer {
    #[tokio::main(flavor = "multi_thread")]
    pub async fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        if !(3..=i32::from(u16::MAX) - 2).contains(&port) {
            bail!("Invalid rendezvous port: {}", port);
        }
        let (key, sk) = Self::get_server_sk(key);
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let web_port = get_arg_or("web-port", "0".to_owned());
        let web_port = web_port.parse::<u16>().unwrap_or_else(|_| {
            log::error!("web admin disabled: invalid port {}", web_port);
            0
        });
        if web_port > 0 {
            let password = std::env::var("WEB_ADMIN_PASSWORD").unwrap_or_default();
            if [port, nat_port, ws_port].contains(&i32::from(web_port)) {
                log::error!("web admin disabled: port {} reserved by hbbs", web_port);
            } else if password.is_empty() {
                log::warn!("web admin disabled: WEB_ADMIN_PASSWORD is empty");
            } else {
                let web_dir = get_arg_or("web-dir", "./admin".to_owned());
                crate::web::start(pm.clone(), web_port, web_dir, password).await?;
            }
        }
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        log::info!("Listening on tcp/udp :{}", port);
        log::info!("Listening on tcp :{}, extra port for NAT test", nat_port);
        log::info!("Listening on websocket :{}", ws_port);
        let mut socket = create_udp_listener(port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
            }),
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(port).await?;
        let mut listener2 = create_tcp_listener(nat_port).await?;
        let mut listener3 = create_tcp_listener(ws_port).await?;
        let test_addr = std::env::var("TEST_HBBS").unwrap_or_default();
        if std::env::var("ALWAYS_USE_RELAY")
            .unwrap_or_default()
            .to_uppercase()
            == "Y"
        {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(nat_port).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => { allow_err!(socket.send(msg.as_ref(), addr).await); }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket, key).await {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    // 客户端更改 ID 时仅带 old_id、新 ID 和 uuid，不带公钥。
    async fn handle_change_id(&self, rk: &RegisterPk) -> Result<LockPeer, register_pk_response::Result> {
        let old_id = &rk.old_id;
        let new_id = &rk.id;
        let peer = self.pm.load_peer(old_id).await.map_err(|err| {
            log::error!("load peer {} failed: {}", old_id, err);
            SERVER_ERROR
        })?.ok_or(UUID_MISMATCH)?;
        let guid = {
            let r = peer.read().await;
            if r.uuid != rk.uuid {
                return Err(UUID_MISMATCH);
            }
            r.guid.clone()
        };
        if new_id.len() < 6 {
            return Err(register_pk_response::Result::INVALID_ID_FORMAT);
        }
        if new_id != old_id {
            if self.pm.load_peer(new_id).await.map_err(|_| SERVER_ERROR)?.is_some() {
                return Err(register_pk_response::Result::ID_EXISTS);
            }
            match self.pm.db.rename_peer(&guid, old_id, new_id).await {
                Ok(true) => self.pm.rename_in_memory(old_id, new_id).await,
                Ok(false) => return Err(UUID_MISMATCH),
                Err(err) => {
                    log::error!("change id: {} -> {} failed: {}", old_id, new_id, err);
                    return Err(SERVER_ERROR);
                }
            }
        }
        log::info!("peer id changed: {} -> {}", old_id, new_id);
        Ok(peer)
    }

    fn register_response(result: register_pk_response::Result) -> RendezvousMessage {
        let mut msg = RendezvousMessage::new();
        msg.set_register_pk_response(RegisterPkResponse {
            result: result.into(),
            ..Default::default()
        });
        msg
    }

    // UDP 和 TCP 共用注册校验；只有落库成功后才发布地址和当前连接。
    async fn handle_register_pk(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
        registration: Option<&mut TcpRegistration>,
    ) -> (Option<RendezvousMessage>, bool) {
        let change_id = rk.pk.is_empty() && !rk.old_id.is_empty() && !rk.id.is_empty();
        if rk.uuid.is_empty() || (rk.pk.is_empty() && !change_id) {
            return (None, false);
        }
        let _guard = self.pm.mutations.lock().await;
        if let Some(reg) = registration.as_deref() {
            if let Some(current) = &reg.id {
                let expected = if change_id { &rk.old_id } else { &rk.id };
                if current != expected || !self.check_tcp_peer(reg, addr, false).await {
                    return (Some(Self::register_response(UUID_MISMATCH)), false);
                }
            }
        }
        let id = rk.id.clone();
        let result = if change_id {
            self.handle_change_id(&rk).await
        } else {
            self.register_peer_pk(rk, addr).await
        };
        match result {
            Ok(peer) => {
                let mut w = peer.write().await;
                w.socket_addr = addr;
                w.last_reg_time = Instant::now();
                w.route = registration.map_or(PeerRoute::Udp, |reg| {
                    log::info!("peer {} registered over tcp from {}", id, addr);
                    reg.id = Some(id);
                    PeerRoute::Tcp(reg.tx.clone())
                });
                (Some(Self::register_response(OK)), true)
            }
            Err(res) => (Some(Self::register_response(res)), false),
        }
    }

    async fn register_peer_pk(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
    ) -> Result<LockPeer, register_pk_response::Result> {
        let id = rk.id;
        let ip = addr.ip().to_string();
        if id.len() < 6 {
            return Err(UUID_MISMATCH);
        } else if !self.check_ip_blocker(&ip, &id).await {
            return Err(TOO_FREQUENT);
        }
        let peer = self.pm.load_peer(&id).await.map_err(|err| {
            log::error!("load peer {} failed: {}", id, err);
            SERVER_ERROR
        })?.unwrap_or_default();
        let (changed, ip_changed) = {
            let pr = peer.read().await;
            if pr.uuid.is_empty() {
                (true, false)
            } else {
                if pr.uuid == rk.uuid {
                    if pr.info.ip != ip && pr.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            id,
                            ip,
                            rk.pk,
                            pr.info.ip,
                            pr.pk,
                        );
                        drop(pr);
                        return Err(UUID_MISMATCH);
                    }
                } else {
                    log::warn!(
                        "Peer {} uuid mismatch: {:?} vs {:?}",
                        id,
                        rk.uuid,
                        pr.uuid
                    );
                    drop(pr);
                    return Err(UUID_MISMATCH);
                }
                let ip_changed = pr.info.ip != ip;
                (
                    pr.uuid != rk.uuid || pr.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return Err(TOO_FREQUENT);
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        if changed {
            self.pm.update_pk(&id, &peer, rk.uuid, rk.pk, ip).await.map_err(|err| {
                log::error!("update_pk {} failed: {}", id, err);
                SERVER_ERROR
            })?;
        }
        Ok(peer)
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        key: &str,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        self.update_addr(rp.id, addr, socket).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let (msg_out, _) = self.handle_register_pk(rk, addr, None).await;
                    if let Some(msg_out) = msg_out {
                        socket.send(&msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    self.handle_hole_sent(phs, addr, Some(socket)).await?;
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    self.handle_local_addr(la, addr, Some(socket)).await?;
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &SharedSink,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        encrypt: &EncryptState,
        ephemeral_sk: &mut Option<box_::SecretKey>,
        registration: Option<&mut TcpRegistration>,
    ) -> FrameStatus {
        let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) else {
            log::warn!("unparsable message from {} ({} bytes)", addr, bytes.len());
            return FrameStatus::Close;
        };
        {
            match msg_in.union {
                // secure_tcp 握手的客户端应答: keys[0] 是它的临时 box 公钥, keys[1] 是用该
                // 公钥封给我们临时公钥的对称密钥。我们主动发 KeyExchange 后才会走到这里。
                Some(rendezvous_message::Union::KeyExchange(ex)) => {
                    if ex.keys.len() != 2 {
                        return FrameStatus::Close;
                    }
                    let Some(sk) = ephemeral_sk.take() else {
                        // 没有进行中的握手(重复包/乱序), 不致命, 忽略
                        return FrameStatus::Ignored;
                    };
                    match Encrypt::decode(&ex.keys[1], &ex.keys[0], &sk) {
                        Ok(key) => {
                            *encrypt.lock().await = Some(Encrypt::new(key));
                            log::info!("secure_tcp: key exchange done, {}", addr);
                        }
                        Err(err) => {
                            log::warn!("secure_tcp: key exchange failed from {}: {}", addr, err);
                            return FrameStatus::Close;
                        }
                    }
                    return FrameStatus::Valid;
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // 注册连接上也可能发起打洞，这里只登记共享写入端，不能把 sink 从连接任务里取走。
                    self.stash_tcp_punch(addr, sink, encrypt).await;
                    allow_err!(
                        self.handle_tcp_punch_hole_request(addr, ph, key, ws, sink, encrypt)
                            .await
                    );
                    return FrameStatus::Valid;
                }
                Some(rendezvous_message::Union::RequestRelay(mut rf)) => {
                    // 中继响应后续要靠地址回推，同样只登记共享写入端。
                    self.stash_tcp_punch(addr, sink, encrypt).await;
                    if let Some(peer) = self.pm.get_in_memory(&rf.id).await {
                        let mut msg_out = RendezvousMessage::new();
                        let id = rf.id.clone();
                        rf.socket_addr = AddrMangle::encode(addr).into();
                        msg_out.set_request_relay(rf);
                        let peer_addr = peer.read().await.socket_addr;
                        allow_err!(self.send_to_peer(msg_out, &id, peer_addr).await);
                    }
                    return FrameStatus::Valid;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    allow_err!(Self::send_to_sink(sink, msg_out, encrypt).await);
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let Some(reg) = registration else {
                        // WS 只处理打洞和中继，没有注册通道。
                        let msg = Self::register_response(register_pk_response::Result::NOT_SUPPORT);
                        allow_err!(Self::send_to_sink(sink, msg, encrypt).await);
                        return FrameStatus::Close;
                    };
                    let (msg_out, accepted) = self.handle_register_pk(rk, addr, Some(reg)).await;
                    if let Some(msg_out) = msg_out {
                        if let Err(err) = Self::send_to_sink(sink, msg_out, encrypt).await {
                            log::warn!("register response to {} failed: {}", addr, err);
                            return FrameStatus::Close;
                        }
                    }
                    return if accepted { FrameStatus::Valid } else { FrameStatus::Ignored };
                }
                _ => {
                    log::warn!("unhandled message from {} ({} bytes)", addr, bytes.len());
                }
            }
        }
        FrameStatus::Close
    }

    #[inline]
    async fn update_addr(
        &mut self,
        id: String,
        socket_addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.route = PeerRoute::Udp;
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            ..Default::default()
        });
        socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        let conn_type = ph.conn_type.value().to_string();
        let log_from_ip = try_into_v4(addr).ip().to_string();
        if !key.is_empty() && ph.licence_key != key {
            log::warn!("Authentication failed from {} for peer {} - invalid key", addr, ph.id);
            allow_err!(
                self.pm
                    .db
                    .add_conn_log(&log_from_ip, &ph.id, &conn_type, "auth_failed")
                    .await
            );
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        // 访问控制: 开启后, 已登录用户(带 token)按用户组授权校验; 未登录一律拒绝
        if let Ok(Some(v)) = self.pm.db.get_setting("access_control").await {
            if v == "1" {
                let allowed = if ph.token.is_empty() {
                    false
                } else {
                    self.pm.db.access_allowed(&ph.token, &ph.id).await.unwrap_or(false)
                };
                if !allowed {
                    log::warn!(
                        "access control: deny {} -> {} (token: {})",
                        addr,
                        ph.id,
                        if ph.token.is_empty() { "无" } else { "有" }
                    );
                    allow_err!(
                        self.pm
                            .db
                            .add_conn_log(&log_from_ip, &ph.id, &conn_type, "denied")
                            .await
                    );
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_punch_hole_response(PunchHoleResponse {
                        failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                        ..Default::default()
                    });
                    return Ok((msg_out, None));
                }
            }
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (online, peer_addr) = {
                let r = peer.read().await;
                (r.is_online(), r.socket_addr)
            };
            if !online {
                allow_err!(
                    self.pm
                        .db
                        .add_conn_log(&log_from_ip, &id, &conn_type, "offline")
                        .await
                );
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            
            // record punch hole request (from addr -> peer id/peer_addr)
            {
                let from_ip = try_into_v4(addr).ip().to_string();
                let to_ip = try_into_v4(peer_addr).ip().to_string();
                let to_id_clone = id.clone();
                let mut lock = PUNCH_REQS.lock().await;
                let mut dup = false;
                for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
                    if e.from_ip == from_ip && e.to_id == to_id_clone {
                        if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
                        break;
                    }
                }
                if !dup { lock.push(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id: to_id_clone }); }
            }

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip());
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            let same_intranet: bool = !ws
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    ..Default::default()
                });
            }
            allow_err!(
                self.pm
                    .db
                    .add_conn_log(&log_from_ip, &id, &conn_type, "requested")
                    .await
            );
            Ok((msg_out, Some(peer_addr)))
        } else {
            allow_err!(
                self.pm
                    .db
                    .add_conn_log(&log_from_ip, &id, &conn_type, "id_not_exist")
                    .await
            );
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let online = peer.read().await.is_online();
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if online {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    // 登记 addr 发起的打洞/中继请求来自这条连接；条目只在连接收尾时清理，所以
    // 后续 PunchHoleResponse/RelayResponse 都能回推到发起方的连接上。
    async fn stash_tcp_punch(&self, addr: SocketAddr, sink: &SharedSink, encrypt: &EncryptState) {
        self.tcp_punch
            .lock()
            .await
            .insert(try_into_v4(addr), (sink.clone(), encrypt.clone()));
    }

    async fn tcp_punch_entry(&self, addr: SocketAddr) -> Option<(SharedSink, EncryptState)> {
        self.tcp_punch
            .lock()
            .await
            .get(&try_into_v4(addr))
            .map(|(sink, encrypt)| (sink.clone(), encrypt.clone()))
    }

    // 只清自己登记的条目；端口/NAT 复用后同地址可能已是新连接，不能误删。
    async fn remove_tcp_punch(&self, addr: SocketAddr, sink: &SharedSink) {
        let mut map = self.tcp_punch.lock().await;
        let key = try_into_v4(addr);
        if map
            .get(&key)
            .map_or(false, |(owner, _)| Arc::ptr_eq(owner, sink))
        {
            map.remove(&key);
        }
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        if let Some((sink, encrypt)) = self.tcp_punch_entry(addr).await {
            tokio::spawn(async move {
                allow_err!(Self::send_to_sink(&sink, msg, &encrypt).await);
            });
        } else {
            log::debug!("send_to_tcp: no tcp sink for {:?}", addr);
        }
    }

    #[inline]
    async fn send_to_sink(
        sink: &SharedSink,
        msg: RendezvousMessage,
        encrypt: &EncryptState,
    ) -> ResultType<()> {
        let mut bytes = msg.write_to_bytes()?;
        if let Some(enc) = encrypt.lock().await.as_mut() {
            bytes = enc.enc(&bytes);
        }
        Self::send_bytes(sink, bytes).await
    }

    // 空帧保活不经过加密；写超时后不能继续复用已经写了一部分的帧。
    async fn send_bytes(sink: &SharedSink, bytes: Vec<u8>) -> ResultType<()> {
        let mut sink = sink.lock().await;
        match &mut *sink {
            Sink::TcpStream(s) => {
                tokio::time::timeout(WRITE_TIMEOUT, s.send(Bytes::from(bytes))).await??;
            }
            Sink::Ws(ws) => {
                tokio::time::timeout(WRITE_TIMEOUT, ws.send(tungstenite::Message::Binary(bytes)))
                    .await??;
            }
        }
        Ok(())
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let Some((sink, encrypt)) = self.tcp_punch_entry(addr).await else {
            bail!("no TCP sink for {}", addr);
        };
        Self::send_to_sink(&sink, msg, &encrypt).await
    }

    // 登记地址与下发通道必须来自同一台设备，过期 TCP 地址不能当成 UDP 目标。
    async fn send_to_peer(&self, msg: RendezvousMessage, id: &str, addr: SocketAddr) -> ResultType<()> {
        let Some(peer) = self.pm.get_in_memory(id).await else {
            bail!("peer {} no longer registered", id);
        };
        let r = peer.read().await;
        if r.socket_addr != addr || !r.is_online() {
            bail!("peer {} offline or address changed", id);
        }
        if let PeerRoute::Tcp(tx) = &r.route {
            tx.send(msg)?;
        } else {
            self.tx.send(Data::Msg(msg.into(), addr))?;
        }
        Ok(())
    }

    async fn check_tcp_peer(&self, reg: &TcpRegistration, addr: SocketAddr, renew: bool) -> bool {
        let Some(id) = &reg.id else { return true };
        let Some(peer) = self.pm.get_in_memory(id).await else { return false };
        let mut w = peer.write().await;
        if !w.owns_tcp(addr, &reg.tx) {
            return false;
        }
        if renew {
            w.last_reg_time = Instant::now();
        }
        true
    }

    async fn disconnect_tcp_peer(&self, reg: &TcpRegistration, addr: SocketAddr) {
        let Some(id) = &reg.id else { return };
        let Some(peer) = self.pm.get_in_memory(id).await else { return };
        peer.write().await.disconnect_tcp(addr, &reg.tx);
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
        sink: &SharedSink,
        encrypt: &EncryptState,
    ) -> ResultType<()> {
        let id = ph.id.clone();
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(to_addr) = to_addr {
            self.send_to_peer(msg, &id, to_addr).await?;
        } else {
            // 错误响应直接写回请求方自己的连接，不按地址查表，避免同地址的新连接误收。
            Self::send_to_sink(sink, msg, encrypt).await?;
        }
        Ok(())
    }

    #[inline]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let id = ph.id.clone();
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, false).await?;
        if let Some(to_addr) = to_addr {
            self.send_to_peer(msg, &id, to_addr).await?;
        } else {
            self.tx.send(Data::Msg(msg.into(), addr))?;
        }
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur)",
                    "test-geo(tg) <ip1> <ip2>"
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg { lock.clear(); }
                else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds.next().and_then(|x| x.parse::<usize>().ok()).unwrap_or(10);
                    if page_size == 0 { page_size = 10; }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(res, "{} {} -> {}@{}", event_iso, e.from_ip, e.to_id, e.to_ip);
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        stream.write(res.as_bytes()).await.ok();
                    }
                }
            });
            return;
        }
        let stream = FramedStream::from(stream, addr);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        self.handle_listener_conn(
            stream,
            addr,
            key,
            ws,
            Duration::from_secs(10),
            Duration::from_millis(REG_TIMEOUT),
        )
        .await
    }

    // 保活周期和读超时作为参数传入，测试里可以用短超时走完连接的生命周期。
    async fn handle_listener_conn(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
        keepalive_period: Duration,
        read_timeout: Duration,
    ) -> ResultType<()> {
        let sink: SharedSink;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                let real_ip = headers
                    .get("X-Real-IP")
                    .or_else(|| headers.get("X-Forwarded-For"))
                    .and_then(|header_value| header_value.to_str().ok());
                if let Some(ip) = real_ip {
                    if ip.contains('.') {
                        addr = format!("{ip}:0").parse().unwrap_or(addr);
                    } else {
                        addr = format!("[{ip}]:0").parse().unwrap_or(addr);
                    }
                }
                Ok(response)
            };
            let ws_stream = tokio_tungstenite::accept_hdr_async(stream, callback).await?;
            let (a, mut b) = ws_stream.split();
            sink = Arc::new(Mutex::new(Sink::Ws(a)));
            let encrypt: EncryptState = Arc::new(Mutex::new(None));
            let mut ephemeral_sk: Option<box_::SecretKey> = None;
            while let Ok(Some(Ok(msg))) = timeout(30_000, b.next()).await {
                if let tungstenite::Message::Binary(bytes) = msg {
                    let status = self.handle_tcp(
                        &bytes, &sink, addr, key, ws, &encrypt, &mut ephemeral_sk, None,
                    ).await;
                    if matches!(status, FrameStatus::Close) {
                        break;
                    }
                }
            }
        } else {
            let (a, mut b) = Framed::new(stream, BytesCodec::new()).split();
            sink = Arc::new(Mutex::new(Sink::TcpStream(a)));
            let encrypt: EncryptState = Arc::new(Mutex::new(None));
            let mut ephemeral_sk: Option<box_::SecretKey> = None;
            // secure_tcp 握手: 服务器必须先发签名的临时公钥。客户端的 key_exchange()
            // 等到它之前一个字节都不会发, 原版 hbbs 不发, 客户端 18 秒后超时重连。
            if let Some(sk) = self.inner.sk.as_ref() {
                let (our_pk, our_sk) = loop {
                    let (pk, kp_sk) = box_::gen_keypair();
                    // 客户端把临时公钥末字节的最高位当作 "带 signed_params 的新协议" 标志,
                    // 这里挑一个最高位为 0 的密钥对, 走它认识的 version 0 流程
                    if pk.0[31] & 0x80 == 0 {
                        break (pk, kp_sk);
                    }
                };
                let signed = sign::sign(&our_pk.0, sk);
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_key_exchange(KeyExchange {
                    keys: vec![Bytes::from(signed)],
                    ..Default::default()
                });
                Self::send_to_sink(&sink, msg_out, &encrypt).await?;
                ephemeral_sk = Some(our_sk);
            }
            let (tx, mut peer_rx) = mpsc::unbounded_channel::<RendezvousMessage>();
            let mut reg = TcpRegistration { tx, id: None };
            let mut keepalive =
                tokio::time::interval_at(TokioInstant::now() + keepalive_period, keepalive_period);
            let mut deadline = TokioInstant::now() + read_timeout;
            while TokioInstant::now() < deadline {
                tokio::select! {
                    _ = sleep_until(deadline) => break,
                    res = b.next() => {
                        let Some(Ok(mut bytes)) = res else { break };
                        let received = TokioInstant::now();
                        if received >= deadline || !self.check_tcp_peer(&reg, addr, false).await {
                            break;
                        }
                        if let Some(enc) = encrypt.lock().await.as_mut() {
                            if enc.dec(&mut bytes).is_err() {
                                log::warn!("secure_tcp: decrypt failed from {}", addr);
                                break;
                            }
                        }
                        if !bytes.is_empty() {
                            match self.handle_tcp(
                                &bytes, &sink, addr, key, ws, &encrypt,
                                &mut ephemeral_sk, Some(&mut reg),
                            ).await {
                                FrameStatus::Close => break,
                                FrameStatus::Ignored => continue,
                                FrameStatus::Valid => {}
                            }
                        }
                        // 客户端回的空帧和有效消息才续期，主动写入不影响接收期限。
                        deadline = received + read_timeout;
                        if !self.check_tcp_peer(&reg, addr, true).await {
                            break;
                        }
                    }
                    Some(msg) = peer_rx.recv() => {
                        if !self.check_tcp_peer(&reg, addr, false).await {
                            break;
                        }
                        if let Err(err) = Self::send_to_sink(&sink, msg, &encrypt).await {
                            log::warn!("send to {} failed: {}", addr, err);
                            break;
                        }
                    }
                    _ = keepalive.tick(), if reg.id.is_some() => {
                        if !self.check_tcp_peer(&reg, addr, false).await {
                            break;
                        }
                        if let Err(err) = Self::send_bytes(&sink, Vec::new()).await {
                            log::warn!("keepalive to {} failed: {}", addr, err);
                            break;
                        }
                    }
                }
            }
            self.disconnect_tcp_peer(&reg, addr).await;
        }
        // 连接结束后只清自己登记的 tcp_punch 条目，同地址的新连接不受影响。
        self.remove_tcp_punch(addr, &sink).await;
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> (String, Option<sign::SecretKey>) {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0);
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        (key, out_sk)
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

async fn create_udp_listener(port: i32, rmem: usize) -> ResultType<FramedSocket> {
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(port: i32) -> ResultType<TcpListener> {
    let s = listen_any(port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    type ConnStream = hbb_common::futures_util::stream::SplitStream<Framed<TcpStream, BytesCodec>>;

    fn test_server(pm: PeerMap) -> RendezvousServer {
        let (tx, _rx) = mpsc::unbounded_channel::<Data>();
        RendezvousServer {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx,
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Default::default(),
            inner: Arc::new(Inner {
                serial: 0,
                version: String::new(),
                software_url: String::new(),
                mask: None,
                local_ip: String::new(),
                sk: None,
            }),
        }
    }

    fn to_bytes(msg: &RendezvousMessage) -> Bytes {
        Bytes::from(msg.write_to_bytes().unwrap())
    }

    async fn next_frame(rx: &mut ConnStream, wait: Duration) -> Option<std::io::Result<BytesMut>> {
        tokio::time::timeout(wait, rx.next())
            .await
            .expect("timed out waiting for a server frame")
    }

    async fn next_msg(rx: &mut ConnStream, wait: Duration) -> RendezvousMessage {
        loop {
            match next_frame(rx, wait).await {
                Some(Ok(frame)) if !frame.is_empty() => {
                    return RendezvousMessage::parse_from_bytes(&frame).unwrap();
                }
                Some(Ok(_)) => continue, // 保活空帧
                Some(Err(err)) => panic!("read failed: {}", err),
                None => panic!("connection closed while waiting for a message"),
            }
        }
    }

    // 注册连接在同一个连接上打洞后，保活仍走共享写入端（不断线）；读截止时间到达才断开并清理。
    #[tokio::test]
    async fn registered_tcp_punch_keeps_keepalive_until_read_deadline() {
        const ID: &str = "tcp-test-1";
        let pm = PeerMap::in_memory().await.unwrap();
        let mut server = test_server(pm.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            server
                .handle_listener_conn(
                    stream,
                    peer_addr,
                    "",
                    false,
                    Duration::from_millis(50),
                    Duration::from_millis(1500),
                )
                .await
                .unwrap();
            server
        });
        let stream = TcpStream::connect(listen_addr).await.unwrap();
        let (mut tx, mut rx) = Framed::new(stream, BytesCodec::new()).split();

        let mut msg = RendezvousMessage::new();
        msg.set_register_pk(RegisterPk {
            id: ID.to_owned(),
            uuid: Bytes::from(vec![1u8; 16]),
            pk: Bytes::from(vec![2u8; 32]),
            ..Default::default()
        });
        tx.send(to_bytes(&msg)).await.unwrap();
        let resp = next_msg(&mut rx, Duration::from_secs(2)).await;
        let Some(rendezvous_message::Union::RegisterPkResponse(resp)) = resp.union else {
            panic!("expected RegisterPkResponse");
        };
        assert_eq!(resp.result.value(), register_pk_response::Result::OK as i32);
        let peer = pm.get_in_memory(ID).await.unwrap();
        assert!(peer.read().await.is_online());

        // 同一条注册连接上发起打洞；目标不存在，服务器从这个共享写入端直接回错误响应
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: "missing-id".to_owned(),
            ..Default::default()
        });
        tx.send(to_bytes(&msg)).await.unwrap();
        let resp = next_msg(&mut rx, Duration::from_secs(2)).await;
        let Some(rendezvous_message::Union::PunchHoleResponse(resp)) = resp.union else {
            panic!("expected PunchHoleResponse");
        };
        assert_eq!(
            resp.failure.value(),
            punch_hole_response::Failure::ID_NOT_EXIST as i32
        );

        // 打洞后保活仍能写出：收到空帧，连接保持在线
        let frame = next_frame(&mut rx, Duration::from_secs(2)).await;
        assert!(
            matches!(frame, Some(Ok(ref f)) if f.is_empty()),
            "expected keepalive frame"
        );
        assert!(peer.read().await.is_online());

        // 客户端不再回帧：主动写入不续期，服务端在读截止时间到达后断开并清掉 tcp_punch 条目
        let closed = tokio::time::timeout(Duration::from_secs(6), async {
            while let Some(frame) = rx.next().await {
                assert!(
                    frame.unwrap().is_empty(),
                    "unexpected message after punch response"
                );
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "server should close the connection at the read deadline"
        );
        let server = server_task.await.unwrap();
        assert!(!pm.get_in_memory(ID).await.unwrap().read().await.is_online());
        let empty = server.tcp_punch.lock().await.is_empty();
        assert!(empty);
    }

    // 同地址换了新连接后，旧连接的清理不能删掉新连接登记的 tcp_punch 条目。
    #[tokio::test]
    async fn tcp_punch_cleanup_only_removes_own_entry() {
        let server = test_server(PeerMap::in_memory().await.unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let c1 = TcpStream::connect(listen_addr).await.unwrap();
        let _s1 = listener.accept().await.unwrap();
        let c2 = TcpStream::connect(listen_addr).await.unwrap();
        let _s2 = listener.accept().await.unwrap();
        let (old, _old_rx) = Framed::new(c1, BytesCodec::new()).split();
        let (new, _new_rx) = Framed::new(c2, BytesCodec::new()).split();
        let old: SharedSink = Arc::new(Mutex::new(Sink::TcpStream(old)));
        let new: SharedSink = Arc::new(Mutex::new(Sink::TcpStream(new)));
        let encrypt: EncryptState = Arc::new(Mutex::new(None));
        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        server.stash_tcp_punch(addr, &old, &encrypt).await;
        server.stash_tcp_punch(addr, &new, &encrypt).await;
        server.remove_tcp_punch(addr, &old).await;
        let entry = server.tcp_punch_entry(addr).await;
        assert!(entry
            .as_ref()
            .map_or(false, |(sink, _)| Arc::ptr_eq(sink, &new)));
        server.remove_tcp_punch(addr, &new).await;
        assert!(server.tcp_punch_entry(addr).await.is_none());
    }
}
