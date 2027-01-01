// src/web.rs
// 管理页后端：/api/* JSON 接口 + admin-ui 构建产物的静态托管
// 启动方式：hbbs --web-port=21114 --web-dir=./admin（密码走环境变量 WEB_ADMIN_PASSWORD）
use crate::peer::PeerMap;
use axum::{
    extract::{OriginalUri, Path},
    handler::Handler,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use hbb_common::{log, tokio, ResultType};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

// 和 rendezvous_server.rs 里的 REG_TIMEOUT 保持一致
const ONLINE_WINDOW_MS: i64 = 30_000;
const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct WebState {
    pm: PeerMap,
    password: String,
    tokens: Mutex<HashSet<String>>,
    started: Instant,
    web_dir: PathBuf,
}

fn new_token() -> String {
    sodiumoxide::randombytes::randombytes(24)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn is_authed(st: &WebState, headers: &HeaderMap) -> bool {
    let v = match headers.get("authorization").and_then(|v| v.to_str().ok()) {
        Some(v) => v,
        None => return false,
    };
    match v.strip_prefix("Bearer ") {
        Some(token) => st.tokens.lock().map(|s| s.contains(token)).unwrap_or(false),
        None => false,
    }
}

fn unauthorized() -> (StatusCode, Json<Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "未登录或登录已过期" })),
    )
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn login(
    Extension(st): Extension<Arc<WebState>>,
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    if req.password != st.password {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "密码不正确" }))).into_response();
    }
    let token = new_token();
    if let Ok(mut tokens) = st.tokens.lock() {
        tokens.insert(token.clone());
    }
    audit(&st, "login", "管理台登录").await;
    Json(json!({ "token": token })).into_response()
}

// ::ffff:1.2.3.4 -> 1.2.3.4
fn clean_ip(ip: &str) -> String {
    ip.trim_start_matches("::ffff:").to_owned()
}

fn info_ip(info: &str) -> String {
    serde_json::from_str::<Value>(info)
        .ok()
        .and_then(|v| {
            v.get("ip")
                .and_then(|x| x.as_str())
                .map(|s| clean_ip(s))
        })
        .unwrap_or_default()
}

async fn peers(Extension(st): Extension<Arc<WebState>>, headers: HeaderMap) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let mut mem: HashMap<String, (i64, SocketAddr, String)> = HashMap::new();
    for (id, addr, ms, ip) in st.pm.list_in_memory().await {
        mem.insert(id, (ms, addr, ip));
    }
    let mut groups: HashMap<Vec<u8>, String> = HashMap::new();
    for (guid, name, _created_at, _members) in st.pm.db.list_groups().await.unwrap_or_default() {
        groups.insert(guid, name);
    }
    let mut peer_groups: HashMap<String, Vec<u8>> = HashMap::new();
    for (peer_id, guid) in st.pm.db.list_peer_groups().await.unwrap_or_default() {
        peer_groups.insert(peer_id, guid);
    }
    let mut out = Vec::new();
    for (id, note, created_at, info) in st.pm.db.list_peers().await.unwrap_or_default() {
        let (online, last_seen_secs, addr, ip) = match mem.get(&id) {
            Some((ms, addr, ip)) => (
                *ms < ONLINE_WINDOW_MS,
                Some(*ms / 1000),
                Some(addr.to_string()),
                clean_ip(ip),
            ),
            None => (false, None, None, info_ip(&info)),
        };
        let (group_guid, group) = match peer_groups.get(&id) {
            Some(g) => (hex(g), groups.get(g).cloned().unwrap_or_default()),
            None => (String::new(), String::new()),
        };
        out.push(json!({
            "id": id,
            "note": note.unwrap_or_default(),
            "online": online,
            "last_seen_secs": last_seen_secs,
            "addr": addr,
            "ip": ip,
            "created_at": created_at,
            "group_guid": group_guid,
            "group": group,
        }));
    }
    // 在线的排前面
    out.sort_by(|a, b| {
        b["online"]
            .as_bool()
            .unwrap_or(false)
            .cmp(&a["online"].as_bool().unwrap_or(false))
    });
    let online = out
        .iter()
        .filter(|p| p["online"].as_bool().unwrap_or(false))
        .count();
    Json(json!({
        "peers": out,
        "online": online,
        "total": out.len(),
        "version": VERSION,
        "uptime_secs": st.started.elapsed().as_secs(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct NoteReq {
    note: String,
}

async fn set_note(
    Extension(st): Extension<Arc<WebState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<NoteReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    if req.note.chars().count() > 300 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "备注最长 300 字" })),
        )
            .into_response();
    }
    match st.pm.db.set_peer_note(&id, &req.note).await {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_peer(
    Extension(st): Extension<Arc<WebState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    if let Err(err) = st.pm.db.delete_peer(&id).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    st.pm.remove_in_memory(&id).await;
    Json(json!({ "ok": true })).into_response()
}

// 静态资源（admin-ui 的 dist），axum 0.5 的 fallback 要求 Error=Infallible，
// ServeDir 的 io::Error 塞不进去，这里手写一个小的静态文件处理器
fn mime_of(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

async fn static_files(
    Extension(st): Extension<Arc<WebState>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let rel = uri.path().trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    // 防目录穿越
    if rel.split('/').any(|p| p == ".." || p == ".") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let mut file = st.web_dir.join(rel);
    if tokio::fs::metadata(&file)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        file = file.join("index.html");
    }
    match tokio::fs::read(&file).await {
        Ok(bytes) => {
            let mut res = bytes.into_response();
            res.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime_of(&file)));
            res
        }
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

// ---- 管理台扩展：设备分组 / 批量操作 / 连接日志 / 审计日志 ----

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

async fn audit(st: &WebState, action: &str, detail: &str) {
    if let Err(err) = st.pm.db.add_audit_log(action, detail).await {
        log::warn!("audit log failed: {}", err);
    }
}

async fn groups(Extension(st): Extension<Arc<WebState>>, headers: HeaderMap) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let list: Vec<Value> = st
        .pm
        .db
        .list_groups()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(guid, name, created_at, members)| {
            json!({ "guid": hex(&guid), "name": name, "created_at": created_at, "members": members })
        })
        .collect();
    Json(json!({ "groups": list })).into_response()
}

#[derive(Deserialize)]
struct NameReq {
    name: String,
}

async fn group_create(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<NameReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "名称不能为空" }))).into_response();
    }
    match st.pm.db.add_group(&name).await {
        Ok(guid) => {
            audit(&st, "group.create", &name).await;
            Json(json!({ "ok": true, "guid": hex(&guid) })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn group_rename(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<NameReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let name = req.name.trim().to_string();
    let Some(g) = unhex(&guid) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "guid 不合法" }))).into_response();
    };
    match st.pm.db.rename_group(&g, &name).await {
        Ok(_) => {
            audit(&st, "group.rename", &format!("{} -> {}", guid, name)).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn group_delete(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let Some(g) = unhex(&guid) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "guid 不合法" }))).into_response();
    };
    match st.pm.db.delete_group(&g).await {
        Ok(_) => {
            audit(&st, "group.delete", &guid).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct GroupReq {
    group: String,
}

async fn peer_set_group(
    Extension(st): Extension<Arc<WebState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<GroupReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let g = if req.group.trim().is_empty() {
        None
    } else {
        match unhex(&req.group) {
            Some(g) => Some(g),
            None => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "guid 不合法" })))
                    .into_response()
            }
        }
    };
    match st.pm.db.set_peer_group(&id, g.as_deref()).await {
        Ok(_) => {
            audit(&st, "peer.group", &format!("{} -> {}", id, req.group)).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct BatchReq {
    action: String,
    ids: Vec<String>,
    #[serde(default)]
    value: String,
}

async fn batch(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<BatchReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    if req.ids.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "没有选中设备" }))).into_response();
    }
    match req.action.as_str() {
        "delete" => {
            let mut n = 0;
            for id in &req.ids {
                if st.pm.db.delete_peer(id).await.is_ok() {
                    st.pm.remove_in_memory(id).await;
                    n += 1;
                }
            }
            audit(&st, "peer.batch_delete", &format!("{} 台设备", n)).await;
            Json(json!({ "ok": true, "count": n })).into_response()
        }
        "note" => {
            let note = req.value.trim();
            for id in &req.ids {
                let _ = st.pm.db.set_peer_note(id, note).await;
            }
            audit(&st, "peer.batch_note", &format!("{} 台设备", req.ids.len())).await;
            Json(json!({ "ok": true })).into_response()
        }
        "group" => {
            let g = if req.value.trim().is_empty() {
                None
            } else {
                unhex(&req.value)
            };
            for id in &req.ids {
                let _ = st.pm.db.set_peer_group(id, g.as_deref()).await;
            }
            audit(&st, "peer.batch_group", &format!("{} 台设备", req.ids.len())).await;
            Json(json!({ "ok": true })).into_response()
        }
        _ => (StatusCode::BAD_REQUEST, Json(json!({ "error": "unknown action" }))).into_response(),
    }
}

async fn conn_logs(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let list: Vec<Value> = st
        .pm
        .db
        .list_conn_logs(200)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, ts, from_ip, target_id, conn_type, result)| {
            json!({ "id": id, "ts": ts, "from_ip": from_ip, "target_id": target_id,
                    "conn_type": conn_type, "result": result })
        })
        .collect();
    Json(json!({ "logs": list })).into_response()
}

async fn audit_logs(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let list: Vec<Value> = st
        .pm
        .db
        .list_audit_logs(200)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(id, ts, action, detail)| {
            json!({ "id": id, "ts": ts, "action": action, "detail": detail })
        })
        .collect();
    Json(json!({ "logs": list })).into_response()
}

pub async fn start(pm: PeerMap, port: u16, web_dir: String, password: String) -> ResultType<()> {
    let state = Arc::new(WebState {
        pm,
        password,
        tokens: Mutex::new(HashSet::new()),
        started: Instant::now(),
        web_dir: PathBuf::from(&web_dir),
    });
    let app = Router::new()
        .route("/api/login", post(login))
        .route("/api/peers", get(peers))
        .route("/api/peers/:id/note", post(set_note))
        .route("/api/peers/:id/delete", post(delete_peer))
        .route("/api/peers/:id/group", post(peer_set_group))
        .route("/api/groups", get(groups).post(group_create))
        .route("/api/groups/:guid/rename", post(group_rename))
        .route("/api/groups/:guid/delete", post(group_delete))
        .route("/api/batch", post(batch))
        .route("/api/conn-logs", get(conn_logs))
        .route("/api/audit-logs", get(audit_logs))
        .fallback(static_files.into_service())
        .layer(Extension(state));
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    log::info!("admin web: http://{} (dir: {})", addr, web_dir);
    tokio::spawn(async move {
        if let Err(err) = axum::Server::bind(&addr).serve(app.into_make_service()).await {
            log::error!("admin web server stopped: {}", err);
        }
    });
    Ok(())
}
