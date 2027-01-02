// src/peer.rs
// 设备缓存、注册持久化与当前 TCP 下发通道。
use crate::common::*;
use crate::database;
use hbb_common::{
    bytes::Bytes,
    log,
    rendezvous_proto::*,
    tokio::sync::{mpsc, Mutex, RwLock},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{collections::HashMap, collections::HashSet, net::SocketAddr, sync::Arc, time::Instant};

type IpBlockMap = HashMap<String, ((u32, Instant), (HashSet<String>, Instant))>;
type UserStatusMap = HashMap<Vec<u8>, Arc<(Option<Vec<u8>>, bool)>>;
type IpChangesMap = HashMap<String, (Instant, HashMap<String, i32>)>;
lazy_static::lazy_static! {
    pub(crate) static ref IP_BLOCKER: Mutex<IpBlockMap> = Default::default();
    pub(crate) static ref USER_STATUS: RwLock<UserStatusMap> = Default::default();
    pub(crate) static ref IP_CHANGES: Mutex<IpChangesMap> = Default::default();
}
pub const IP_CHANGE_DUR: u64 = 180;
pub const IP_CHANGE_DUR_X2: u64 = IP_CHANGE_DUR * 2;
pub const DAY_SECONDS: u64 = 3600 * 24;
pub const IP_BLOCK_DUR: u64 = 60;

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(crate) struct PeerInfo {
    #[serde(default)]
    pub(crate) ip: String,
}

pub(crate) const REG_TIMEOUT: u64 = 30_000;
pub(crate) type PeerTx = mpsc::UnboundedSender<RendezvousMessage>;

pub(crate) enum PeerRoute {
    Offline,
    Udp,
    Tcp(PeerTx),
}

pub(crate) struct Peer {
    pub(crate) route: PeerRoute,
    pub(crate) socket_addr: SocketAddr,
    pub(crate) last_reg_time: Instant,
    pub(crate) guid: Vec<u8>,
    pub(crate) uuid: Bytes,
    pub(crate) pk: Bytes,
    // pub(crate) user: Option<Vec<u8>>,
    pub(crate) info: PeerInfo,
    // pub(crate) disabled: bool,
    pub(crate) reg_pk: (u32, Instant), // how often register_pk
}

impl Peer {
    pub(crate) fn is_online(&self) -> bool {
        !matches!(self.route, PeerRoute::Offline)
            && self.last_reg_time.elapsed() < std::time::Duration::from_millis(REG_TIMEOUT)
    }

    pub(crate) fn owns_tcp(&self, addr: SocketAddr, tx: &PeerTx) -> bool {
        self.socket_addr == addr
            && matches!(&self.route, PeerRoute::Tcp(current) if current.same_channel(tx))
    }

    pub(crate) fn disconnect_tcp(&mut self, addr: SocketAddr, tx: &PeerTx) {
        if self.owns_tcp(addr, tx) {
            // 断开即离线，保留最后一次实际收到消息的时间。
            self.route = PeerRoute::Offline;
        }
    }
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            route: PeerRoute::Offline,
            socket_addr: "0.0.0.0:0".parse().unwrap(),
            last_reg_time: get_expired_time(),
            guid: Vec::new(),
            uuid: Bytes::new(),
            pk: Bytes::new(),
            info: Default::default(),
            // user: None,
            // disabled: false,
            reg_pk: (0, get_expired_time()),
        }
    }
}

pub(crate) type LockPeer = Arc<RwLock<Peer>>;

#[derive(Clone)]
pub(crate) struct PeerMap {
    map: Arc<RwLock<HashMap<String, LockPeer>>>,
    // 注册、改 ID、删除及缓存首次加载按同一顺序发布，心跳和信令不走这把锁。
    pub(crate) mutations: Arc<Mutex<()>>,
    pub(crate) db: database::Database,
}

impl PeerMap {
    pub(crate) async fn new() -> ResultType<Self> {
        let db = std::env::var("DB_URL").unwrap_or({
            let mut db = "db_v2.sqlite3".to_owned();
            #[cfg(all(windows, not(debug_assertions)))]
            {
                if let Some(path) = hbb_common::config::Config::icon_path().parent() {
                    db = format!("{}\\{}", path.to_str().unwrap_or("."), db);
                }
            }
            #[cfg(not(windows))]
            {
                db = format!("./{db}");
            }
            db
        });
        log::info!("DB_URL={}", db);
        let pm = Self {
            map: Default::default(),
            mutations: Default::default(),
            db: database::Database::new(&db).await?,
        };
        Ok(pm)
    }

    #[cfg(test)]
    pub(crate) async fn in_memory() -> ResultType<Self> {
        Ok(Self {
            map: Default::default(),
            mutations: Default::default(),
            db: database::Database::in_memory().await?,
        })
    }

    #[inline]
    pub(crate) async fn update_pk(
        &self,
        id: &str,
        peer: &LockPeer,
        uuid: Bytes,
        pk: Bytes,
        ip: String,
    ) -> ResultType<()> {
        let info = PeerInfo { ip };
        let info_str = serde_json::to_string(&info)?;
        let guid = peer.read().await.guid.clone();
        let insert = guid.is_empty();
        let guid = if insert {
            self.db.insert_peer(id, &uuid, &pk, &info_str).await?
        } else {
            self.db.update_pk(&guid, id, &pk, &info_str).await?;
            guid
        };
        {
            let mut w = peer.write().await;
            w.guid = guid;
            w.uuid = uuid;
            w.pk = pk;
            w.info = info;
        }
        if insert {
            self.map.write().await.insert(id.to_owned(), peer.clone());
        }
        Ok(())
    }

    #[inline]
    pub(crate) async fn get(&self, id: &str) -> Option<LockPeer> {
        if let Some(p) = self.get_in_memory(id).await {
            return Some(p);
        }
        let _guard = self.mutations.lock().await;
        self.load_peer(id).await.ok().flatten()
    }

    // 调用方持有 mutations，避免旧查询结果覆盖刚注册或改名的设备。
    pub(crate) async fn load_peer(&self, id: &str) -> ResultType<Option<LockPeer>> {
        if let Some(p) = self.get_in_memory(id).await {
            return Ok(Some(p));
        }
        let Some(v) = self.db.get_peer(id).await? else {
            return Ok(None);
        };
        let peer = Arc::new(RwLock::new(Peer {
            guid: v.guid,
            uuid: v.uuid.into(),
            pk: v.pk.into(),
            info: serde_json::from_str::<PeerInfo>(&v.info).unwrap_or_default(),
            ..Default::default()
        }));
        self.map.write().await.insert(id.to_owned(), peer.clone());
        Ok(Some(peer))
    }

    #[inline]
    pub(crate) async fn get_in_memory(&self, id: &str) -> Option<LockPeer> {
        self.map.read().await.get(id).cloned()
    }

    #[inline]
    pub(crate) async fn is_in_memory(&self, id: &str) -> bool {
        self.map.read().await.contains_key(id)
    }

    // 管理页设备快照：(id, 连接地址, 距上次注册的毫秒数, IP, 是否在线)
    #[inline]
    pub(crate) async fn list_in_memory(&self) -> Vec<(String, SocketAddr, i64, String, bool)> {
        let map = self.map.read().await;
        let mut out = Vec::with_capacity(map.len());
        for (id, p) in map.iter() {
            let r = p.read().await;
            out.push((
                id.clone(),
                r.socket_addr,
                r.last_reg_time.elapsed().as_millis() as i64,
                r.info.ip.clone(),
                r.is_online(),
            ));
        }
        out
    }

    #[inline]
    pub(crate) async fn remove_in_memory(&self, id: &str) {
        self.map.write().await.remove(id);
    }

    // 改 ID 后把内存里的 key 也挪一下
    #[inline]
    pub(crate) async fn rename_in_memory(&self, old_id: &str, new_id: &str) {
        let mut map = self.map.write().await;
        if let Some(p) = map.remove(old_id) {
            map.insert(new_id.to_owned(), p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_owns_route_even_when_address_is_reused() {
        let (old, _old_rx) = mpsc::unbounded_channel();
        let (current, _rx) = mpsc::unbounded_channel();
        let addr = SocketAddr::from(([127, 0, 0, 1], 12345));
        let mut peer = Peer {
            socket_addr: addr,
            route: PeerRoute::Tcp(current.clone()),
            last_reg_time: Instant::now(),
            ..Default::default()
        };
        assert!(!peer.owns_tcp(addr, &old));
        peer.disconnect_tcp(addr, &old);
        assert!(peer.owns_tcp(addr, &current));
        assert!(peer.is_online());
        peer.disconnect_tcp(addr, &current);
        assert!(!peer.is_online());
        assert!(!peer.owns_tcp(addr, &old));

        peer.route = PeerRoute::Udp;
        peer.disconnect_tcp(addr, &current);
        assert!(peer.is_online());
    }
}
