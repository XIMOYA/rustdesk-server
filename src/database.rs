use async_trait::async_trait;
use hbb_common::{log, ResultType};
use sqlx::{
    sqlite::SqliteConnectOptions, ConnectOptions, Connection, Error as SqlxError, Row,
    SqliteConnection,
};
use std::{ops::DerefMut, str::FromStr};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;

pub struct DbPool {
    url: String,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        let mut opt = SqliteConnectOptions::from_str(&self.url).unwrap();
        opt.log_statements(log::LevelFilter::Debug);
        SqliteConnection::connect_with(&opt).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        Ok(obj.ping().await?)
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        if !std::path::Path::new(url).exists() {
            std::fs::File::create(url).ok();
        }
        let n: usize = std::env::var("MAX_DATABASE_CONNECTIONS")
            .unwrap_or_else(|_| "1".to_owned())
            .parse()
            .unwrap_or(1);
        log::debug!("MAX_DATABASE_CONNECTIONS={}", n);
        let pool = Pool::new(
            DbPool {
                url: url.to_owned(),
            },
            n,
        );
        let _ = pool.get().await?; // test
        let db = Database { pool };
        db.create_tables().await?;
        Ok(db)
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);
        "
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        self.create_admin_tables().await?;
        Ok(())
    }

    // 管理台扩展的表：设备分组 / 连接日志 / 审计日志
    async fn create_admin_tables(&self) -> ResultType<()> {
        sqlx::query(
            "create table if not exists device_group (
                guid blob primary key not null,
                name varchar(100) not null unique,
                created_at datetime not null default(current_timestamp)
            );
            create table if not exists device_group_member (
                peer_id varchar(100) primary key not null,
                group_guid blob not null
            );
            create table if not exists connection_log (
                id integer primary key autoincrement,
                ts datetime not null default(current_timestamp),
                from_ip text not null,
                target_id text not null,
                conn_type text not null default(''),
                result text not null
            );
            create table if not exists audit_log (
                id integer primary key autoincrement,
                ts datetime not null default(current_timestamp),
                action text not null,
                detail text not null
            );
            create table if not exists app_user (
                guid blob primary key not null,
                username varchar(100) not null unique,
                password_hash varchar(200) not null,
                display_name varchar(200) not null default(''),
                email varchar(200) not null default(''),
                note varchar(300) not null default(''),
                is_admin tinyint not null default(0),
                status tinyint not null default(1),
                created_at datetime not null default(current_timestamp)
            );
            create table if not exists api_token (
                token varchar(100) primary key not null,
                user_guid blob not null,
                created_at datetime not null default(current_timestamp)
            );
            create table if not exists address_book (
                user_guid blob primary key not null,
                data text not null,
                updated_at datetime not null default(current_timestamp)
            );
            create table if not exists device_info (
                peer_id varchar(100) primary key not null,
                hostname varchar(200) not null default(''),
                os varchar(200) not null default(''),
                username varchar(200) not null default(''),
                version varchar(100) not null default(''),
                updated_at datetime not null default(current_timestamp)
            );
            create table if not exists strategy (
                guid blob primary key not null,
                config_options text not null default('{}'),
                updated_at integer not null default(0)
            );
            create table if not exists api_key (
                key text primary key not null,
                note varchar(200) not null default(''),
                created_at datetime not null default(current_timestamp)
            );
            create table if not exists user_group (
                guid blob primary key not null,
                name varchar(100) not null unique,
                created_at datetime not null default(current_timestamp)
            );
            create table if not exists user_group_member (
                user_guid blob not null,
                group_guid blob not null,
                primary key (user_guid, group_guid)
            );
            create table if not exists user_group_access (
                group_guid blob not null,
                device_group_guid blob not null,
                primary key (group_guid, device_group_guid)
            );
            create table if not exists settings (
                k text primary key not null,
                v text not null default('')
            );",
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    // ---- 用户组 / 访问控制 / 设置 ----

    // (guid, name, created_at)
    pub async fn list_user_groups(&self) -> ResultType<Vec<(Vec<u8>, String, String)>> {
        let rows = sqlx::query(
            "select guid, name, cast(created_at as text) as created_at from user_group order by name",
        )
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<Vec<u8>, _>("guid")?,
                r.try_get::<String, _>("name")?,
                r.try_get::<String, _>("created_at")?,
            ));
        }
        Ok(out)
    }

    // (user_group_guid, user_guid)
    pub async fn list_user_group_members(&self) -> ResultType<Vec<(Vec<u8>, Vec<u8>)>> {
        let rows = sqlx::query("select user_guid, group_guid from user_group_member")
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<Vec<u8>, _>("group_guid")?,
                r.try_get::<Vec<u8>, _>("user_guid")?,
            ));
        }
        Ok(out)
    }

    // (user_group_guid, device_group_guid)
    pub async fn list_user_group_access(&self) -> ResultType<Vec<(Vec<u8>, Vec<u8>)>> {
        let rows = sqlx::query("select group_guid, device_group_guid from user_group_access")
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<Vec<u8>, _>("group_guid")?,
                r.try_get::<Vec<u8>, _>("device_group_guid")?,
            ));
        }
        Ok(out)
    }

    pub async fn add_user_group(&self, name: &str) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query("insert into user_group(guid, name) values(?, ?)")
            .bind(&guid)
            .bind(name)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(guid)
    }

    pub async fn rename_user_group(&self, guid: &[u8], name: &str) -> ResultType<()> {
        sqlx::query("update user_group set name = ? where guid = ?")
            .bind(name)
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn delete_user_group(&self, guid: &[u8]) -> ResultType<()> {
        sqlx::query("delete from user_group_member where group_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        sqlx::query("delete from user_group_access where group_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        sqlx::query("delete from user_group where guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn set_user_group_members(&self, guid: &[u8], users: &[Vec<u8>]) -> ResultType<()> {
        sqlx::query("delete from user_group_member where group_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        for u in users {
            sqlx::query("insert or ignore into user_group_member(user_guid, group_guid) values(?, ?)")
                .bind(u)
                .bind(guid)
                .execute(self.pool.get().await?.deref_mut())
                .await?;
        }
        Ok(())
    }

    pub async fn set_user_group_access(&self, guid: &[u8], device_groups: &[Vec<u8>]) -> ResultType<()> {
        sqlx::query("delete from user_group_access where group_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        for g in device_groups {
            sqlx::query("insert or ignore into user_group_access(group_guid, device_group_guid) values(?, ?)")
                .bind(guid)
                .bind(g)
                .execute(self.pool.get().await?.deref_mut())
                .await?;
        }
        Ok(())
    }

    pub async fn get_setting(&self, k: &str) -> ResultType<Option<String>> {
        let rows = sqlx::query("select v from settings where k = ?")
            .bind(k)
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        if let Some(r) = rows.first() {
            return Ok(Some(r.try_get::<String, _>("v")?));
        }
        Ok(None)
    }

    pub async fn set_setting(&self, k: &str, v: &str) -> ResultType<()> {
        sqlx::query("insert into settings(k, v) values(?, ?) on conflict(k) do update set v = excluded.v")
            .bind(k)
            .bind(v)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // 访问控制: 登录用户的组 -> 允许访问的设备组; 设备不在任何组 -> 允许
    pub async fn access_allowed(&self, token: &str, target_id: &str) -> ResultType<bool> {
        let rows = sqlx::query(
            "select u.guid as ug, g.guid as gg from api_token t join app_user u on u.guid = t.user_guid
             join user_group_member m on m.user_guid = u.guid
             join user_group g on g.guid = m.group_guid
             where t.token = ?",
        )
        .bind(token)
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        if rows.is_empty() {
            // 未登录 / token 无效 / 用户不在任何用户组
            return Ok(false);
        }
        // 目标设备的分组
        let dg = sqlx::query("select group_guid from device_group_member where peer_id = ?")
            .bind(target_id)
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        let Some(dgr) = dg.first() else {
            // 设备没分组 -> 不限制
            return Ok(true);
        };
        let target_group: Vec<u8> = dgr.try_get::<Vec<u8>, _>("group_guid")?;
        let mut allowed = false;
        for r in rows {
            let gg: Vec<u8> = r.try_get::<Vec<u8>, _>("gg")?;
            let hit = sqlx::query("select 1 as x from user_group_access where group_guid = ? and device_group_guid = ?")
                .bind(&gg)
                .bind(&target_group)
                .fetch_all(self.pool.get().await?.deref_mut())
                .await?;
            if !hit.is_empty() {
                allowed = true;
                break;
            }
        }
        Ok(allowed)
    }

    // 全局策略: (config_options json, updated_at unix 秒)
    pub async fn get_strategy(&self) -> ResultType<Option<(String, i64)>> {
        let rows = sqlx::query(
            "select config_options, updated_at from strategy order by updated_at desc limit 1",
        )
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        if let Some(r) = rows.first() {
            return Ok(Some((
                r.try_get::<String, _>("config_options")?,
                r.try_get::<i64, _>("updated_at")?,
            )));
        }
        Ok(None)
    }

    pub async fn set_strategy(&self, config_options: &str, updated_at: i64) -> ResultType<()> {
        sqlx::query("delete from strategy")
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query("insert into strategy(guid, config_options, updated_at) values(?, ?, ?)")
            .bind(&guid)
            .bind(config_options)
            .bind(updated_at)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // (key, note, created_at)
    pub async fn list_api_keys(&self) -> ResultType<Vec<(String, String, String)>> {
        let rows = sqlx::query("select key, note, cast(created_at as text) as created_at from api_key order by created_at desc")
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<String, _>("key")?,
                r.try_get::<String, _>("note")?,
                r.try_get::<String, _>("created_at")?,
            ));
        }
        Ok(out)
    }

    pub async fn add_api_key(&self, key: &str, note: &str) -> ResultType<()> {
        sqlx::query("insert into api_key(key, note) values(?, ?)")
            .bind(key)
            .bind(note)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn delete_api_key(&self, key: &str) -> ResultType<()> {
        sqlx::query("delete from api_key where key = ?")
            .bind(key)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn is_api_key_valid(&self, key: &str) -> ResultType<bool> {
        let rows = sqlx::query("select 1 as x from api_key where key = ?")
            .bind(key)
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        Ok(!rows.is_empty())
    }

    // ---- 用户 / 客户端 API / 通讯录 / sysinfo ----

    // (guid, username, display_name, email, note, is_admin, status, created_at)
    pub async fn list_users(
        &self,
    ) -> ResultType<Vec<(Vec<u8>, String, String, String, String, i64, i64, String)>> {
        let rows = sqlx::query(
            "select guid, username, display_name, email, note, is_admin, status,
                    cast(created_at as text) as created_at
             from app_user order by created_at",
        )
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<Vec<u8>, _>("guid")?,
                r.try_get::<String, _>("username")?,
                r.try_get::<String, _>("display_name")?,
                r.try_get::<String, _>("email")?,
                r.try_get::<String, _>("note")?,
                r.try_get::<i64, _>("is_admin")?,
                r.try_get::<i64, _>("status")?,
                r.try_get::<String, _>("created_at")?,
            ));
        }
        Ok(out)
    }

    pub async fn get_user_by_username(
        &self,
        username: &str,
    ) -> ResultType<Option<(Vec<u8>, String, String, String, String, String, i64, i64)>> {
        let rows = sqlx::query(
            "select guid, username, password_hash, display_name, email, note, is_admin, status
             from app_user where username = ?",
        )
        .bind(username)
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        if let Some(r) = rows.first() {
            return Ok(Some((
                r.try_get::<Vec<u8>, _>("guid")?,
                r.try_get::<String, _>("username")?,
                r.try_get::<String, _>("password_hash")?,
                r.try_get::<String, _>("display_name")?,
                r.try_get::<String, _>("email")?,
                r.try_get::<String, _>("note")?,
                r.try_get::<i64, _>("is_admin")?,
                r.try_get::<i64, _>("status")?,
            )));
        }
        Ok(None)
    }

    pub async fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        display_name: &str,
        email: &str,
        note: &str,
        is_admin: bool,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query(
            "insert into app_user(guid, username, password_hash, display_name, email, note, is_admin)
             values(?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(username)
        .bind(password_hash)
        .bind(display_name)
        .bind(email)
        .bind(note)
        .bind(if is_admin { 1 } else { 0 })
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    pub async fn update_user_password(&self, guid: &[u8], password_hash: &str) -> ResultType<()> {
        sqlx::query("update app_user set password_hash = ? where guid = ?")
            .bind(password_hash)
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn set_user_status(&self, guid: &[u8], status: i64) -> ResultType<()> {
        sqlx::query("update app_user set status = ? where guid = ?")
            .bind(status)
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn delete_user(&self, guid: &[u8]) -> ResultType<()> {
        sqlx::query("delete from api_token where user_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        sqlx::query("delete from address_book where user_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        sqlx::query("delete from app_user where guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn add_api_token(&self, token: &str, user_guid: &[u8]) -> ResultType<()> {
        sqlx::query("insert into api_token(token, user_guid) values(?, ?)")
            .bind(token)
            .bind(user_guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // (guid, username, display_name, email, note, is_admin, status)
    pub async fn get_user_by_token(
        &self,
        token: &str,
    ) -> ResultType<Option<(Vec<u8>, String, String, String, String, i64, i64)>> {
        let rows = sqlx::query(
            "select u.guid, u.username, u.display_name, u.email, u.note, u.is_admin, u.status
             from api_token t join app_user u on u.guid = t.user_guid
             where t.token = ?",
        )
        .bind(token)
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        if let Some(r) = rows.first() {
            return Ok(Some((
                r.try_get::<Vec<u8>, _>("guid")?,
                r.try_get::<String, _>("username")?,
                r.try_get::<String, _>("display_name")?,
                r.try_get::<String, _>("email")?,
                r.try_get::<String, _>("note")?,
                r.try_get::<i64, _>("is_admin")?,
                r.try_get::<i64, _>("status")?,
            )));
        }
        Ok(None)
    }

    pub async fn delete_api_token(&self, token: &str) -> ResultType<()> {
        sqlx::query("delete from api_token where token = ?")
            .bind(token)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // (data, updated_at)
    pub async fn get_address_book(&self, user_guid: &[u8]) -> ResultType<Option<(String, String)>> {
        let rows = sqlx::query(
            "select data, cast(updated_at as text) as updated_at from address_book where user_guid = ?",
        )
        .bind(user_guid)
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        if let Some(r) = rows.first() {
            return Ok(Some((
                r.try_get::<String, _>("data")?,
                r.try_get::<String, _>("updated_at")?,
            )));
        }
        Ok(None)
    }

    pub async fn set_address_book(&self, user_guid: &[u8], data: &str) -> ResultType<()> {
        sqlx::query(
            "insert into address_book(user_guid, data, updated_at) values(?, ?, current_timestamp)
             on conflict(user_guid) do update set data = excluded.data, updated_at = current_timestamp",
        )
        .bind(user_guid)
        .bind(data)
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn set_device_info(
        &self,
        peer_id: &str,
        hostname: &str,
        os: &str,
        username: &str,
        version: &str,
    ) -> ResultType<()> {
        sqlx::query(
            "insert into device_info(peer_id, hostname, os, username, version, updated_at)
             values(?, ?, ?, ?, ?, current_timestamp)
             on conflict(peer_id) do update set hostname = excluded.hostname, os = excluded.os,
                 username = excluded.username, version = excluded.version, updated_at = current_timestamp",
        )
        .bind(peer_id)
        .bind(hostname)
        .bind(os)
        .bind(username)
        .bind(version)
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    // (peer_id, hostname, os, username, version)
    pub async fn list_device_info(&self) -> ResultType<Vec<(String, String, String, String, String)>> {
        let rows = sqlx::query("select peer_id, hostname, os, username, version from device_info")
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<String, _>("peer_id")?,
                r.try_get::<String, _>("hostname")?,
                r.try_get::<String, _>("os")?,
                r.try_get::<String, _>("username")?,
                r.try_get::<String, _>("version")?,
            ));
        }
        Ok(out)
    }

    // (guid, name, created_at, members)
    pub async fn list_groups(&self) -> ResultType<Vec<(Vec<u8>, String, String, i64)>> {
        let rows = sqlx::query(
            "select g.guid, g.name, cast(g.created_at as text) as created_at,
                    (select count(*) from device_group_member m where m.group_guid = g.guid) as members
             from device_group g order by g.name",
        )
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.try_get::<Vec<u8>, _>("guid")?,
                row.try_get::<String, _>("name")?,
                row.try_get::<String, _>("created_at")?,
                row.try_get::<i64, _>("members")?,
            ));
        }
        Ok(out)
    }

    pub async fn add_group(&self, name: &str) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query("insert into device_group(guid, name) values(?, ?)")
            .bind(&guid)
            .bind(name)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(guid)
    }

    pub async fn rename_group(&self, guid: &[u8], name: &str) -> ResultType<()> {
        sqlx::query("update device_group set name = ? where guid = ?")
            .bind(name)
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn delete_group(&self, guid: &[u8]) -> ResultType<()> {
        sqlx::query("delete from device_group_member where group_guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        sqlx::query("delete from device_group where guid = ?")
            .bind(guid)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn set_peer_group(&self, peer_id: &str, group_guid: Option<&[u8]>) -> ResultType<()> {
        match group_guid {
            Some(g) => {
                sqlx::query(
                    "insert into device_group_member(peer_id, group_guid) values(?, ?)
                     on conflict(peer_id) do update set group_guid = excluded.group_guid",
                )
                .bind(peer_id)
                .bind(g)
                .execute(self.pool.get().await?.deref_mut())
                .await?;
            }
            None => {
                sqlx::query("delete from device_group_member where peer_id = ?")
                    .bind(peer_id)
                    .execute(self.pool.get().await?.deref_mut())
                    .await?;
            }
        }
        Ok(())
    }

    // (peer_id, group_guid)
    pub async fn list_peer_groups(&self) -> ResultType<Vec<(String, Vec<u8>)>> {
        let rows = sqlx::query("select peer_id, group_guid from device_group_member")
            .fetch_all(self.pool.get().await?.deref_mut())
            .await?;
        let mut out = Vec::new();
        for r in rows {
            out.push((
                r.try_get::<String, _>("peer_id")?,
                r.try_get::<Vec<u8>, _>("group_guid")?,
            ));
        }
        Ok(out)
    }

    pub async fn add_conn_log(
        &self,
        from_ip: &str,
        target_id: &str,
        conn_type: &str,
        result: &str,
    ) -> ResultType<()> {
        sqlx::query(
            "insert into connection_log(from_ip, target_id, conn_type, result) values(?, ?, ?, ?)",
        )
        .bind(from_ip)
        .bind(target_id)
        .bind(conn_type)
        .bind(result)
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    // (id, ts, from_ip, target_id, conn_type, result)
    pub async fn list_conn_logs(
        &self,
        limit: i64,
    ) -> ResultType<Vec<(i64, String, String, String, String, String)>> {
        let rows = sqlx::query(
            "select id, cast(ts as text) as ts, from_ip, target_id, conn_type, result
             from connection_log order by id desc limit ?",
        )
        .bind(limit)
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<i64, _>("id")?,
                r.try_get::<String, _>("ts")?,
                r.try_get::<String, _>("from_ip")?,
                r.try_get::<String, _>("target_id")?,
                r.try_get::<String, _>("conn_type")?,
                r.try_get::<String, _>("result")?,
            ));
        }
        Ok(out)
    }

    pub async fn add_audit_log(&self, action: &str, detail: &str) -> ResultType<()> {
        sqlx::query("insert into audit_log(action, detail) values(?, ?)")
            .bind(action)
            .bind(detail)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // (id, ts, action, detail)
    pub async fn list_audit_logs(
        &self,
        limit: i64,
    ) -> ResultType<Vec<(i64, String, String, String)>> {
        let rows = sqlx::query(
            "select id, cast(ts as text) as ts, action, detail from audit_log order by id desc limit ?",
        )
        .bind(limit)
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((
                r.try_get::<i64, _>("id")?,
                r.try_get::<String, _>("ts")?,
                r.try_get::<String, _>("action")?,
                r.try_get::<String, _>("detail")?,
            ));
        }
        Ok(out)
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer where id = ?",
            id
        )
        .fetch_optional(self.pool.get().await?.deref_mut())
        .await?)
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)",
            guid,
            id,
            uuid,
            pk,
            info
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    pub async fn update_pk(
        &self,
        guid: &Vec<u8>,
        id: &str,
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        sqlx::query!(
            "update peer set id=?, pk=?, info=? where guid=?",
            id,
            pk,
            info,
            guid
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }
    // 管理页用: (id, note, created_at, info)
    pub async fn list_peers(&self) -> ResultType<Vec<(String, Option<String>, String, String)>> {
        let rows = sqlx::query(
            "select id, note, cast(created_at as text) as created_at, info from peer order by created_at desc",
        )
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.try_get::<String, _>("id")?,
                row.try_get::<Option<String>, _>("note")?,
                row.try_get::<String, _>("created_at")?,
                row.try_get::<String, _>("info")?,
            ));
        }
        Ok(out)
    }

    pub async fn set_peer_note(&self, id: &str, note: &str) -> ResultType<()> {
        let note = if note.is_empty() { None } else { Some(note) };
        sqlx::query("update peer set note = ? where id = ?")
            .bind(note)
            .bind(id)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn delete_peer(&self, id: &str) -> ResultType<()> {
        sqlx::query("delete from peer where id = ?")
            .bind(id)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // 改 ID: 把 peer 行的 id 从 old_id 改成 new_id
    pub async fn rename_peer(&self, old_id: &str, new_id: &str) -> ResultType<()> {
        sqlx::query("update peer set id = ? where id = ?")
            .bind(new_id)
            .bind(old_id)
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::tokio;
    #[test]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let db = super::Database::new("test.sqlite3").await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let empty_vec = Vec::new();
                cloned
                    .insert_peer(&id, &empty_vec, &empty_vec, "")
                    .await
                    .unwrap();
            });
            jobs.push(a);
        }
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                cloned.get_peer(&id).await.unwrap();
            });
            jobs.push(a);
        }
        hbb_common::futures::future::join_all(jobs).await;
    }
}
