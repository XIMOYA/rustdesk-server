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
        out.push(json!({
            "id": id,
            "note": note.unwrap_or_default(),
            "online": online,
            "last_seen_secs": last_seen_secs,
            "addr": addr,
            "ip": ip,
            "created_at": created_at,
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
