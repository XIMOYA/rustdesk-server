// src/web.rs
// 管理页后端：/api/* JSON 接口 + admin-ui 构建产物的静态托管
// 启动方式：hbbs --web-port=21114 --web-dir=./admin（密码走环境变量 WEB_ADMIN_PASSWORD）
use crate::common::get_arg_or;
use crate::{database::PeerChange, peer::PeerMap};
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

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct WebState {
    pm: PeerMap,
    password: String,
    tokens: Mutex<HashSet<String>>,
    api_keys: Mutex<HashSet<String>>,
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
        Some(token) => {
            if st.tokens.lock().map(|s| s.contains(token)).unwrap_or(false) {
                return true;
            }
            st.api_keys
                .lock()
                .map(|s| s.contains(token))
                .unwrap_or(false)
        }
        None => false,
    }
}

fn unauthorized() -> (StatusCode, Json<Value>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "未登录或登录已过期" })),
    )
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

fn db_error(err: impl std::fmt::Display) -> Response {
    log::error!("web database error: {}", err);
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "数据库读写失败，请稍后重试" }))).into_response()
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

// 同一个 /api/login 两种用法:
// - 管理台: {"password": "..."}  -> {"token": "..."}
// - RustDesk 客户端: {"username","password",...} -> {access_token, type, user}
async fn login(
    Extension(st): Extension<Arc<WebState>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let password = body
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let username = body
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !username.is_empty() {
        return client_login(st, username, password).await;
    }
    if password != st.password {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "密码不正确" }))).into_response();
    }
    // 管理台 2FA
    if st
        .pm
        .db
        .get_setting("twofa_enabled")
        .await
        .ok()
        .flatten()
        .as_deref()
        == Some("1")
    {
        let otp = body.get("otp").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if otp.is_empty() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "需要两步验证码", "need_2fa": true })),
            )
                .into_response();
        }
        let secret_hex = st
            .pm
            .db
            .get_setting("twofa_secret")
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let ok = unhex(&secret_hex).map(|s| totp_verify(&s, &otp)).unwrap_or(false);
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "两步验证码不正确", "need_2fa": true })),
            )
                .into_response();
        }
    }
    let token = new_token();
    if let Ok(mut tokens) = st.tokens.lock() {
        tokens.insert(token.clone());
    }
    audit(&st, "login", "管理台登录").await;
    Json(json!({ "token": token })).into_response()
}

async fn client_login(st: Arc<WebState>, username: String, password: String) -> Response {
    let fail = || (StatusCode::UNAUTHORIZED, Json(json!({ "error": "用户名或密码错误" }))).into_response();
    let Ok(Some((guid, uname, hash, display_name, email, note, is_admin, status))) =
        st.pm.db.get_user_by_username(&username).await
    else {
        return fail();
    };
    if status != 1 {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "账号已禁用" }))).into_response();
    }
    if !bcrypt::verify(&password, &hash).unwrap_or(false) {
        return fail();
    }
    let token = new_token();
    if let Err(err) = st.pm.db.add_api_token(&token, &guid).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    audit(&st, "client.login", &uname).await;
    Json(json!({
        "access_token": token,
        "type": "access_token",
        "user": user_payload(&uname, &display_name, &email, &note, is_admin != 0, status),
    }))
    .into_response()
}

fn user_payload(name: &str, display_name: &str, email: &str, note: &str, is_admin: bool, status: i64) -> Value {
    json!({
        "name": name,
        "display_name": display_name,
        "avatar": "",
        "email": email,
        "note": note,
        "verifier": "",
        "status": status,
        "is_admin": is_admin,
    })
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

// 客户端 token -> 用户行 (guid, username, display_name, email, note, is_admin, status)
async fn token_user(
    st: &WebState,
    headers: &HeaderMap,
) -> Result<(Vec<u8>, String, String, String, String, i64, i64), Response> {
    let token = bearer(headers).ok_or_else(|| unauthorized().into_response())?;
    st.pm.db.get_user_by_token(&token).await.map_err(db_error)?
        .ok_or_else(|| unauthorized().into_response())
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
        if let Err(res) = token_user(&st, &headers).await {
            return res;
        }
    }
    let mut mem = HashMap::new();
    for (id, addr, ms, ip, online) in st.pm.list_in_memory().await {
        mem.insert(id, (ms, addr, ip, online));
    }
    let mut dinfo: HashMap<String, (String, String, String, String)> = HashMap::new();
    for (pid, hostname, os, username, version) in
        st.pm.db.list_device_info().await.unwrap_or_default()
    {
        dinfo.insert(pid, (hostname, os, username, version));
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
            Some((ms, addr, ip, online)) => (
                *online,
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
        let (hostname, os, username, version) = dinfo.get(&id).cloned().unwrap_or_default();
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
            "hostname": hostname,
            "os": os,
            "username": username,
            "version": version,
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
    // 客户端的「我的设备」格式
    let client_data: Vec<Value> = out
        .iter()
        .map(|p| {
            let id = p["id"].clone();
            let hostname = p["hostname"].as_str().unwrap_or("");
            let device_name = if hostname.is_empty() {
                id.clone()
            } else {
                p["hostname"].clone()
            };
            json!({
                "id": id,
                "info": {
                    "device_name": device_name,
                    "username": p["username"],
                    "os": p["os"],
                },
                "status": 1,
                "user": "",
                "user_name": "",
                "device_group_name": p["group"],
                "note": p["note"],
            })
        })
        .collect();
    Json(json!({
        "peers": out,
        "data": client_data,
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
    match apply_peer_change(&st, &[id], PeerChange::Note(&req.note)).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(res) => res,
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
    match apply_peer_change(&st, &[id], PeerChange::Delete).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(res) => res,
    }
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

fn parse_guid(s: &str) -> Option<Vec<u8>> {
    if s.len() != 32 {
        return None;
    }
    unhex(s).filter(|guid| guid.len() == 16)
}

fn parse_device_group(s: &str) -> Result<Option<Vec<u8>>, Response> {
    if s.is_empty() {
        return Ok(None);
    }
    parse_guid(s).map(Some).ok_or_else(|| bad_request("设备组 GUID 不合法"))
}

// 给客户端填写的 API 服务器地址：优先 PUBLIC_API_URL / --public-api-url，
// 没配置时返回 null，前端显示当前访问地址并提示按客户端可达地址替换。
fn public_api_url() -> Option<String> {
    let url = std::env::var("PUBLIC_API_URL")
        .unwrap_or_else(|_| get_arg_or("public-api-url", String::new()));
    let url = url.trim().trim_end_matches('/');
    if url.is_empty() {
        None
    } else {
        Some(url.to_owned())
    }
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
    let group = match parse_device_group(&req.group) {
        Ok(group) => group,
        Err(res) => return res,
    };
    let change = PeerChange::Group(group.as_deref());
    if let Err(res) = apply_peer_change(&st, std::slice::from_ref(&id), change).await {
        return res;
    }
    audit(&st, "peer.group", &format!("{} -> {}", id, req.group)).await;
    Json(json!({ "ok": true })).into_response()
}

async fn apply_peer_change(
    st: &WebState,
    ids: &[String],
    change: PeerChange<'_>,
) -> Result<(), Response> {
    let deleting = matches!(change, PeerChange::Delete);
    let _guard = if deleting { Some(st.pm.mutations.lock().await) } else { None };
    if !st.pm.db.change_peers(ids, change).await.map_err(db_error)? {
        return Err(bad_request("设备或设备组不存在，请刷新后重试"));
    }
    if deleting {
        for id in ids {
            st.pm.remove_in_memory(id).await;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct BatchReq {
    action: String,
    ids: Vec<String>,
    value: Option<String>,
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
        return bad_request("没有选中设备");
    }
    let mut ids = HashSet::new();
    if req.ids.iter().any(|id| id.trim().is_empty() || !ids.insert(id)) {
        return bad_request("设备 ID 不能为空或重复");
    }
    let group;
    let change = match (req.action.as_str(), req.value.as_deref()) {
        ("delete", _) => PeerChange::Delete,
        ("note", Some(value)) => {
            let note = value.trim();
            if note.chars().count() > 300 {
                return bad_request("备注最长 300 字");
            }
            PeerChange::Note(note)
        }
        ("group", Some(value)) => {
            group = match parse_device_group(value) {
                Ok(g) => g,
                Err(res) => return res,
            };
            PeerChange::Group(group.as_deref())
        }
        _ => return bad_request("批量操作或参数不合法"),
    };
    if let Err(res) = apply_peer_change(&st, &req.ids, change).await {
        return res;
    }
    let n = req.ids.len();
    audit(&st, &format!("peer.batch_{}", req.action), &format!("{} 台设备", n)).await;
    Json(json!({ "ok": true, "count": n })).into_response()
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

// ---- 客户端 HTTP API (RustDesk client -> API server) ----

async fn login_options() -> impl IntoResponse {
    Json(json!([]))
}

async fn current_user(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    match token_user(&st, &headers).await {
        Ok((_, username, display_name, email, note, is_admin, status)) => {
            Json(user_payload(&username, &display_name, &email, &note, is_admin != 0, status))
                .into_response()
        }
        Err(res) => res,
    }
}

async fn logout(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(token) = bearer(&headers) {
        let _ = st.pm.db.delete_api_token(&token).await;
        if let Ok(mut tokens) = st.tokens.lock() {
            tokens.remove(&token);
        }
    }
    StatusCode::OK.into_response()
}

async fn heartbeat(
    Extension(st): Extension<Arc<WebState>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let client_ts = body
        .get("modified_at")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    match st.pm.db.get_strategy().await {
        Ok(Some((opts, ts))) if ts != client_ts => {
            let parsed: Value = serde_json::from_str(&opts).unwrap_or_else(|_| json!({}));
            return Json(json!({
                "strategy": { "config_options": parsed, "extra": {} },
                "modified_at": ts,
            }))
            .into_response();
        }
        Err(err) => return db_error(err),
        _ => {}
    }
    Json(json!({})).into_response()
}

async fn sysinfo(
    Extension(st): Extension<Arc<WebState>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if id.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing device id").into_response();
    }
    let s = |k: &str| body.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let hostname = s("hostname");
    let os = s("os");
    let username = s("username");
    let version = s("version");
    log::info!(
        "sysinfo: id={} hostname={:?} os={:?} username={:?} version={:?}",
        id,
        hostname,
        os,
        username,
        version
    );
    if let Err(err) = st
        .pm
        .db
        .set_device_info(&id, &hostname, &os, &username, &version)
        .await
    {
        log::warn!("sysinfo: save failed for {}: {}", id, err);
        return (StatusCode::INTERNAL_SERVER_ERROR, "save failed").into_response();
    }
    let mut res = "SYSINFO_UPDATED".into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

async fn sysinfo_ver() -> impl IntoResponse {
    let mut res = "".into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

async fn ab_get(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (guid, ..) = match token_user(&st, &headers).await {
        Ok(user) => user,
        Err(res) => return res,
    };
    let (data, updated_at) = match st.pm.db.get_address_book(&guid).await {
        Ok(Some(book)) => book,
        Ok(None) => Default::default(),
        Err(err) => return db_error(err),
    };
    Json(json!({ "data": data, "updated_at": updated_at, "licensed_devices": 0 })).into_response()
}

#[derive(Deserialize)]
struct AbReq {
    data: String,
}

async fn ab_post(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<AbReq>,
) -> impl IntoResponse {
    let (guid, ..) = match token_user(&st, &headers).await {
        Ok(user) => user,
        Err(res) => return res,
    };
    if serde_json::from_str::<Value>(&req.data).is_err() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "通讯录不是合法 JSON" })))
            .into_response();
    }
    if let Err(err) = st.pm.db.set_address_book(&guid, &req.data).await {
        return db_error(err);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn device_groups_accessible(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        if let Err(res) = token_user(&st, &headers).await {
            return res;
        }
    }
    let list: Vec<Value> = st
        .pm
        .db
        .list_groups()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(_, name, ..)| json!({ "name": name }))
        .collect();
    let total = list.len();
    Json(json!({ "data": list, "total": total })).into_response()
}

// ---- 管理台：用户管理 ----

async fn users(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let console = is_authed(&st, &headers);
    if !console {
        if let Err(res) = token_user(&st, &headers).await {
            return res;
        }
    }
    let list = st.pm.db.list_users().await.unwrap_or_default();
    let console_list: Vec<Value> = list
        .iter()
        .map(|(guid, un, dn, em, no, ia, stt, ca)| {
            json!({
                "guid": hex(guid), "username": un, "display_name": dn, "email": em,
                "note": no, "is_admin": *ia != 0, "status": *stt, "created_at": ca
            })
        })
        .collect();
    let client_data: Vec<Value> = list
        .iter()
        .map(|(_, un, dn, em, no, ia, stt, _)| {
            user_payload(un, dn, em, no, *ia != 0, *stt)
        })
        .collect();
    Json(json!({ "users": console_list, "data": client_data, "total": list.len() }))
        .into_response()
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    is_admin: bool,
}

async fn user_create(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<CreateUserReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let username = req.username.trim().to_string();
    if username.is_empty() || req.password.len() < 4 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "用户名不能为空，密码至少 4 位" })),
        )
            .into_response();
    }
    let hash = match bcrypt::hash(&req.password, bcrypt::DEFAULT_COST) {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };
    match st
        .pm
        .db
        .create_user(&username, &hash, &req.display_name, &req.email, &req.note, req.is_admin)
        .await
    {
        Ok(guid) => {
            audit(&st, "user.create", &username).await;
            Json(json!({ "ok": true, "guid": hex(&guid) })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PasswordReq {
    password: String,
}

async fn user_password(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<PasswordReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let Some(g) = unhex(&guid) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "guid 不合法" }))).into_response();
    };
    if req.password.len() < 4 {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "密码至少 4 位" }))).into_response();
    }
    let hash = match bcrypt::hash(&req.password, bcrypt::DEFAULT_COST) {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };
    match st.pm.db.update_user_password(&g, &hash).await {
        Ok(_) => {
            audit(&st, "user.password", &guid).await;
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
struct StatusReq {
    status: i64,
}

async fn user_status(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<StatusReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let Some(g) = unhex(&guid) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "guid 不合法" }))).into_response();
    };
    match st.pm.db.set_user_status(&g, req.status).await {
        Ok(_) => {
            audit(&st, "user.status", &format!("{} -> {}", guid, req.status)).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn user_delete(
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
    match st.pm.db.delete_user(&g).await {
        Ok(_) => {
            audit(&st, "user.delete", &guid).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

// ---- 策略（Strategy）与 API Key ----

async fn strategy_get(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    match st.pm.db.get_strategy().await {
        Err(err) => db_error(err),
        Ok(Some((opts, ts))) => {
            let v: Value = serde_json::from_str(&opts).unwrap_or_else(|_| json!({}));
            Json(json!({ "config_options": v, "updated_at": ts })).into_response()
        }
        Ok(None) => Json(json!({ "config_options": {}, "updated_at": 0 })).into_response(),
    }
}

#[derive(Deserialize)]
struct StrategyReq {
    config_options: Value,
}

async fn strategy_set(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<StrategyReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    if !req.config_options.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "config_options 必须是 JSON 对象" })),
        )
            .into_response();
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let opts = req.config_options.to_string();
    match st.pm.db.set_strategy(&opts, ts).await {
        Ok(ts) => {
            audit(&st, "strategy.set", &opts).await;
            Json(json!({ "ok": true, "updated_at": ts })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn api_keys_list(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let keys: Vec<Value> = st
        .pm
        .db
        .list_api_keys()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(key, note, created_at)| json!({ "key": key, "note": note, "created_at": created_at }))
        .collect();
    Json(json!({ "keys": keys })).into_response()
}

#[derive(Deserialize)]
struct ApiKeyReq {
    #[serde(default)]
    note: String,
}

async fn api_key_create(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<ApiKeyReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let key = new_token();
    match st.pm.db.add_api_key(&key, &req.note).await {
        Ok(_) => {
            if let Ok(mut s) = st.api_keys.lock() {
                s.insert(key.clone());
            }
            audit(&st, "apikey.create", &req.note).await;
            Json(json!({ "ok": true, "key": key })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ApiKeyDelReq {
    key: String,
}

async fn api_key_delete(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<ApiKeyDelReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    match st.pm.db.delete_api_key(&req.key).await {
        Ok(_) => {
            if let Ok(mut s) = st.api_keys.lock() {
                s.remove(&req.key);
            }
            audit(&st, "apikey.delete", &req.key).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

// ---- 用户组与访问控制 ----

async fn user_groups(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let groups = match st.pm.db.list_user_groups().await {
        Ok(groups) => groups,
        Err(err) => return db_error(err),
    };
    let members = match st.pm.db.list_user_group_members().await {
        Ok(members) => members,
        Err(err) => return db_error(err),
    };
    let access = match st.pm.db.list_user_group_access().await {
        Ok(access) => access,
        Err(err) => return db_error(err),
    };
    let list: Vec<Value> = groups
        .into_iter()
        .map(|(guid, name, created_at)| {
            let ghex = hex(&guid);
            let m: Vec<String> = members
                .iter()
                .filter(|(g, _)| hex(g) == ghex)
                .map(|(_, u)| hex(u))
                .collect();
            let a: Vec<String> = access
                .iter()
                .filter(|(g, _)| hex(g) == ghex)
                .map(|(_, dg)| hex(dg))
                .collect();
            json!({
                "guid": ghex, "name": name, "created_at": created_at,
                "members": m, "access": a,
            })
        })
        .collect();
    Json(json!({ "groups": list })).into_response()
}

async fn user_group_create(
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
    match st.pm.db.add_user_group(&name).await {
        Ok(guid) => {
            audit(&st, "user_group.create", &name).await;
            Json(json!({ "ok": true, "guid": hex(&guid) })).into_response()
        }
        Err(err) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": err.to_string() }))).into_response()
        }
    }
}

async fn user_group_rename(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<NameReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let Some(g) = unhex(&guid) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "guid 不合法" }))).into_response();
    };
    match st.pm.db.rename_user_group(&g, req.name.trim()).await {
        Ok(_) => {
            audit(&st, "user_group.rename", &format!("{} -> {}", guid, req.name)).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": err.to_string() }))).into_response()
        }
    }
}

async fn user_group_delete(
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
    match st.pm.db.delete_user_group(&g).await {
        Ok(_) => {
            audit(&st, "user_group.delete", &guid).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": err.to_string() }))).into_response()
        }
    }
}

#[derive(Deserialize)]
struct PermissionsReq {
    users: Vec<String>,
    groups: Vec<String>,
}

async fn user_group_permissions(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<PermissionsReq>,
) -> Response {
    save_user_group(&st, &headers, &guid, Some(req.users), Some(req.groups)).await
}

#[derive(Deserialize)]
struct IdsReq {
    users: Vec<String>,
}

async fn user_group_members(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<IdsReq>,
) -> Response {
    save_user_group(&st, &headers, &guid, Some(req.users), None).await
}

#[derive(Deserialize)]
struct AccessReq {
    groups: Vec<String>,
}

async fn user_group_access(
    Extension(st): Extension<Arc<WebState>>,
    Path(guid): Path<String>,
    headers: HeaderMap,
    Json(req): Json<AccessReq>,
) -> Response {
    save_user_group(&st, &headers, &guid, None, Some(req.groups)).await
}

fn parse_guids(values: Vec<String>) -> Result<Vec<Vec<u8>>, ()> {
    let mut seen = HashSet::new();
    for value in values {
        if !seen.insert(parse_guid(&value).ok_or(())?) {
            return Err(());
        }
    }
    Ok(seen.into_iter().collect())
}

async fn save_user_group(
    st: &WebState,
    headers: &HeaderMap,
    guid: &str,
    users: Option<Vec<String>>,
    groups: Option<Vec<String>>,
) -> Response {
    if !is_authed(st, headers) {
        return unauthorized().into_response();
    }
    let Some(g) = parse_guid(guid) else { return bad_request("用户组 GUID 不合法") };
    let Ok(users) = users.map(parse_guids).transpose() else {
        return bad_request("用户 GUID 不合法或重复");
    };
    let Ok(groups) = groups.map(parse_guids).transpose() else {
        return bad_request("设备组 GUID 不合法或重复");
    };
    match st.pm.db.set_user_group_permissions(&g, users.as_deref(), groups.as_deref()).await {
        Ok(true) => {
            let (action, detail) = match (&users, &groups) {
                (Some(u), Some(d)) => ("user_group.permissions", format!("{} ({} 人，{} 个设备组)", guid, u.len(), d.len())),
                (Some(u), _) => ("user_group.members", format!("{} ({} 人)", guid, u.len())),
                (_, Some(d)) => ("user_group.access", format!("{} ({} 个设备组)", guid, d.len())),
                _ => return bad_request("未指定成员或授权"),
            };
            audit(st, action, &detail).await;
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => bad_request("用户组、用户或设备组不存在，请刷新后重试"),
        Err(err) => db_error(err),
    }
}

async fn settings_get(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let ac = st
        .pm
        .db
        .get_setting("access_control")
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "0".to_string());
    Json(json!({ "access_control": ac, "public_api_url": public_api_url() })).into_response()
}

#[derive(Deserialize)]
struct SettingsReq {
    access_control: String,
}

async fn settings_set(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<SettingsReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let v = if req.access_control == "1" { "1" } else { "0" };
    match st.pm.db.set_setting("access_control", v).await {
        Ok(_) => {
            audit(&st, "settings.access_control", v).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": err.to_string() }))).into_response()
        }
    }
}

// ---- 2FA (TOTP) ----

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn hotp(secret: &[u8], counter: u64) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = match Hmac::<sha1::Sha1>::new_from_slice(secret) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(&counter.to_be_bytes());
    let r = mac.finalize().into_bytes();
    let off = (r[19] & 0x0f) as usize;
    let bin = (((r[off] as u32) & 0x7f) << 24)
        | ((r[off + 1] as u32) << 16)
        | ((r[off + 2] as u32) << 8)
        | (r[off + 3] as u32);
    format!("{:06}", bin % 1_000_000)
}

fn totp_verify(secret: &[u8], code: &str) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let step = (now / 30) as i64;
    for d in [-1i64, 0, 1] {
        if hotp(secret, (step + d) as u64) == code {
            return true;
        }
    }
    false
}

async fn twofa_state(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let enabled = st
        .pm
        .db
        .get_setting("twofa_enabled")
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        == "1";
    let pending = st
        .pm
        .db
        .get_setting("twofa_pending")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut out = json!({ "enabled": enabled });
    if !pending.is_empty() {
        if let Some(sec) = unhex(&pending) {
            let b32 = base32_encode(&sec);
            out["secret"] = json!(b32);
            out["otpauth"] = json!(format!(
                "otpauth://totp/RustDesk%20Admin?secret={}&issuer=RustDesk",
                b32
            ));
        }
    }
    Json(out).into_response()
}

async fn twofa_setup(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let enabled = st
        .pm
        .db
        .get_setting("twofa_enabled")
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        == "1";
    if enabled {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "已启用，请先关闭" }))).into_response();
    }
    let sec = sodiumoxide::randombytes::randombytes(20);
    let hexsec = hex(&sec);
    if let Err(e) = st.pm.db.set_setting("twofa_pending", &hexsec).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    let b32 = base32_encode(&sec);
    Json(json!({
        "secret": b32,
        "otpauth": format!("otpauth://totp/RustDesk%20Admin?secret={}&issuer=RustDesk", b32),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct OtpReq {
    code: String,
}

async fn twofa_enable(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<OtpReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let pending = st
        .pm
        .db
        .get_setting("twofa_pending")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let Some(sec) = unhex(&pending) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "请先生成密钥（setup）" }))).into_response();
    };
    if !totp_verify(&sec, &req.code) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "验证码不正确" }))).into_response();
    }
    let _ = st.pm.db.set_setting("twofa_secret", &pending).await;
    let _ = st.pm.db.set_setting("twofa_enabled", "1").await;
    let _ = st.pm.db.set_setting("twofa_pending", "").await;
    audit(&st, "2fa.enable", "").await;
    Json(json!({ "ok": true })).into_response()
}

async fn twofa_disable(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<OtpReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let secret = st
        .pm
        .db
        .get_setting("twofa_secret")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let ok = unhex(&secret).map(|s| totp_verify(&s, &req.code)).unwrap_or(false);
    if !ok {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "验证码不正确" }))).into_response();
    }
    let _ = st.pm.db.set_setting("twofa_enabled", "0").await;
    let _ = st.pm.db.set_setting("twofa_secret", "").await;
    audit(&st, "2fa.disable", "").await;
    Json(json!({ "ok": true })).into_response()
}

// ---- SMTP 设置 / 测试发信（明文 SMTP + AUTH LOGIN） ----

async fn smtp_state(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let mut settings = match st.pm.db.smtp_settings().await {
        Ok(settings) => settings,
        Err(err) => return db_error(err),
    };
    let host = settings.remove("smtp_host").unwrap_or_default();
    let port = settings.remove("smtp_port").unwrap_or_default();
    let user = settings.remove("smtp_user").unwrap_or_default();
    let from = settings.remove("smtp_from").unwrap_or_default();
    let has_pass = !settings.remove("smtp_pass").unwrap_or_default().is_empty();
    Json(json!({ "host": host, "port": port, "user": user, "from": from, "has_pass": has_pass }))
        .into_response()
}

#[derive(Deserialize)]
struct SmtpReq {
    host: String,
    port: String,
    user: String,
    password: String,
    from: String,
}

async fn smtp_set(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let mut values = vec![
        ("smtp_host", req.host.trim()),
        ("smtp_port", req.port.trim()),
        ("smtp_user", req.user.trim()),
        ("smtp_from", req.from.trim()),
    ];
    if !req.password.is_empty() {
        values.push(("smtp_pass", req.password.as_str()));
    }
    if let Err(err) = st.pm.db.set_settings(&values).await {
        return db_error(err);
    }
    audit(&st, "smtp.set", &req.host).await;
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct SmtpTestReq {
    to: String,
}

async fn smtp_test(
    Extension(st): Extension<Arc<WebState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpTestReq>,
) -> impl IntoResponse {
    if !is_authed(&st, &headers) {
        return unauthorized().into_response();
    }
    let mut settings = match st.pm.db.smtp_settings().await {
        Ok(settings) => settings,
        Err(err) => return db_error(err),
    };
    let host = settings.remove("smtp_host").unwrap_or_default();
    let port = settings.remove("smtp_port").unwrap_or_default().parse().unwrap_or(25);
    let user = settings.remove("smtp_user").unwrap_or_default();
    let pass = settings.remove("smtp_pass").unwrap_or_default();
    let from = settings.remove("smtp_from").unwrap_or_default();
    if host.is_empty() || from.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "请先填写 SMTP 主机和发件人" }))).into_response();
    }
    let send = smtp_send(
        &host, port, &user, &pass, &from, req.to.trim(),
        "RustDesk 管理台测试邮件", "这是一封来自 RustDesk 管理台的测试邮件。",
    );
    match tokio::time::timeout(std::time::Duration::from_secs(20), send).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(e)) => bad_request(&e),
        Err(_) => (StatusCode::GATEWAY_TIMEOUT, Json(json!({ "error": "SMTP 测试发信超时" }))).into_response(),
    }
}

async fn smtp_read_line(
    r: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<String, String> {
    use tokio::io::AsyncBufReadExt;
    let mut acc = String::new();
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("smtp 连接被关闭".into());
        }
        acc.push_str(&line);
        let b = line.as_bytes();
        if b.len() < 4 {
            return Err(format!("smtp 响应异常: {:?}", line.trim()));
        }
        if b[3] == b' ' {
            return Ok(acc);
        }
    }
}

async fn smtp_write(w: &mut tokio::net::tcp::OwnedWriteHalf, s: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    w.write_all(s.as_bytes()).await.map_err(|e| e.to_string())
}

async fn smtp_send(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), String> {
    use tokio::io::BufReader;
    use tokio::net::TcpStream;
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("连接 {}:{} 失败: {}", host, port, e))?;
    let (rh, mut w) = stream.into_split();
    let mut r = BufReader::new(rh);
    let g = smtp_read_line(&mut r).await?;
    if !g.starts_with("220") {
        return Err(format!("握手失败: {}", g.trim()));
    }
    smtp_write(&mut w, "EHLO rustdesk\r\n").await?;
    let e = smtp_read_line(&mut r).await?;
    if !e.starts_with("250") {
        return Err(format!("EHLO 失败: {}", e.trim()));
    }
    if !user.is_empty() {
        smtp_write(&mut w, "AUTH LOGIN\r\n").await?;
        let a = smtp_read_line(&mut r).await?;
        if !a.starts_with("334") {
            return Err(format!("AUTH 失败: {}", a.trim()));
        }
        smtp_write(&mut w, &format!("{}\r\n", base64::encode(user))).await?;
        let a = smtp_read_line(&mut r).await?;
        if !a.starts_with("334") {
            return Err(format!("AUTH 失败: {}", a.trim()));
        }
        smtp_write(&mut w, &format!("{}\r\n", base64::encode(pass))).await?;
        let a = smtp_read_line(&mut r).await?;
        if !a.starts_with("235") {
            return Err(format!("AUTH 失败: {}", a.trim()));
        }
    }
    smtp_write(&mut w, &format!("MAIL FROM:<{}>\r\n", from)).await?;
    let m = smtp_read_line(&mut r).await?;
    if !m.starts_with("250") {
        return Err(format!("MAIL FROM 失败: {}", m.trim()));
    }
    smtp_write(&mut w, &format!("RCPT TO:<{}>\r\n", to)).await?;
    let m = smtp_read_line(&mut r).await?;
    if !m.starts_with("250") {
        return Err(format!("RCPT TO 失败: {}", m.trim()));
    }
    smtp_write(&mut w, "DATA\r\n").await?;
    let m = smtp_read_line(&mut r).await?;
    if !m.starts_with("354") {
        return Err(format!("DATA 失败: {}", m.trim()));
    }
    let msg = format!(
        "From: {}\r\nTo: {}\r\nSubject: =?UTF-8?B?{}?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}\r\n.\r\n",
        from,
        to,
        base64::encode(subject),
        body
    );
    smtp_write(&mut w, &msg).await?;
    let d = smtp_read_line(&mut r).await?;
    if !d.starts_with("250") {
        return Err(format!("发送失败: {}", d.trim()));
    }
    let _ = smtp_write(&mut w, "QUIT\r\n").await;
    Ok(())
}

pub async fn start(pm: PeerMap, port: u16, web_dir: String, password: String) -> ResultType<()> {
    let api_keys: HashSet<String> = pm
        .db
        .list_api_keys()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(k, _, _)| k)
        .collect();
    let state = Arc::new(WebState {
        pm,
        password,
        tokens: Mutex::new(HashSet::new()),
        api_keys: Mutex::new(api_keys),
        started: Instant::now(),
        web_dir: PathBuf::from(&web_dir),
    });
    let app = Router::new()
        .route("/api/login", post(login))
        .route("/api/login-options", get(login_options))
        .route("/api/currentUser", post(current_user))
        .route("/api/logout", post(logout))
        .route("/api/heartbeat", post(heartbeat))
        .route("/api/sysinfo", post(sysinfo))
        .route("/api/sysinfo_ver", post(sysinfo_ver))
        .route("/api/ab", get(ab_get).post(ab_post))
        .route("/api/ab/get", post(ab_get))
        .route("/api/device-group/accessible", get(device_groups_accessible))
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
        .route("/api/users", get(users).post(user_create))
        .route("/api/users/:guid/password", post(user_password))
        .route("/api/users/:guid/status", post(user_status))
        .route("/api/users/:guid/delete", post(user_delete))
        .route("/api/strategy", get(strategy_get).post(strategy_set))
        .route("/api/api-keys", get(api_keys_list).post(api_key_create))
        .route("/api/api-keys/delete", post(api_key_delete))
        .route("/api/user-groups", get(user_groups).post(user_group_create))
        .route("/api/user-groups/:guid/rename", post(user_group_rename))
        .route("/api/user-groups/:guid/delete", post(user_group_delete))
        .route("/api/user-groups/:guid/permissions", post(user_group_permissions))
        .route("/api/user-groups/:guid/members", post(user_group_members))
        .route("/api/user-groups/:guid/access", post(user_group_access))
        .route("/api/settings", get(settings_get).post(settings_set))
        .route("/api/2fa", get(twofa_state))
        .route("/api/2fa/setup", post(twofa_setup))
        .route("/api/2fa/enable", post(twofa_enable))
        .route("/api/2fa/disable", post(twofa_disable))
        .route("/api/smtp", get(smtp_state).post(smtp_set))
        .route("/api/smtp/test", post(smtp_test))
        .fallback(static_files.into_service())
        .layer(Extension(state));
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let server = match axum::Server::try_bind(&addr) {
        Ok(server) => server,
        Err(err) => {
            log::error!("admin web disabled: cannot bind {}: {}", addr, err);
            return Ok(());
        }
    };
    log::info!("admin web: http://{} (dir: {})", addr, web_dir);
    tokio::spawn(async move {
        if let Err(err) = server.serve(app.into_make_service()).await {
            log::error!("admin web server stopped: {}", err);
        }
    });
    Ok(())
}
