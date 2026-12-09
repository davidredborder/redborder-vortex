use redborder_vortex::config::daemon_config::RedisConnectionTarget;
use redborder_vortex::event::Event;
use redborder_vortex::filters::redborder::NetflowEnrichFilter;
use redborder_vortex::filters::Filter;
use redborder_vortex::state::{
    spawn_redis_pubsub_task, ClusterBackend, RedisClusterBackend, RedisConnector, StateStore,
    COUNTER_STORE, PUBSUB_CHANNEL, RADIUS_STORE, SENSOR_PSQL_STORE,
};
use serde_json::{json, Map};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone)]
enum MockRole {
    Master { replicas: Vec<(String, u16, i64)> },
    Replica { master_host: String, master_port: u16 },
    Sentinel,
}

#[derive(Clone)]
struct SentinelMasterInfo {
    name: String,
    ip: String,
    port: u16,
    flags: String,
}

#[derive(Default)]
struct MockServerState {
    role: Option<MockRole>,
    expected_password: Option<String>,
    sentinel_master: Option<SentinelMasterInfo>,
    sentinel_fail_first_n: usize,
    sentinel_queries: usize,
    write_error: Option<String>,
    pubsub_publish_on_subscribe: Option<String>,
    kv: HashMap<String, String>,
    hashes: HashMap<String, HashMap<String, String>>,
    commands: Vec<Vec<String>>,
}

struct MockRedisServer {
    port: u16,
    state: Arc<Mutex<MockServerState>>,
    readonly: Arc<AtomicBool>,
    drop_on_write: Arc<AtomicBool>,
    blackhole: Arc<AtomicBool>,
    disconnect_subscribers: Arc<AtomicBool>,
    subscriber_count: Arc<AtomicUsize>,
    auth_count: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockRedisServer {
    fn start(role: MockRole, expected_password: Option<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock redis");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let state = Arc::new(Mutex::new(MockServerState {
            role: Some(role),
            expected_password,
            ..Default::default()
        }));
        let readonly = Arc::new(AtomicBool::new(false));
        let drop_on_write = Arc::new(AtomicBool::new(false));
        let blackhole = Arc::new(AtomicBool::new(false));
        let disconnect_subscribers = Arc::new(AtomicBool::new(false));
        let subscriber_count = Arc::new(AtomicUsize::new(0));
        let auth_count = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let st = Arc::clone(&state);
        let ro = Arc::clone(&readonly);
        let dow = Arc::clone(&drop_on_write);
        let bh = Arc::clone(&blackhole);
        let ds = Arc::clone(&disconnect_subscribers);
        let sc = Arc::clone(&subscriber_count);
        let ac = Arc::clone(&auth_count);
        let sd = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            let mut client_handles = Vec::new();
            while !sd.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let c_st = Arc::clone(&st);
                        let c_ro = Arc::clone(&ro);
                        let c_dow = Arc::clone(&dow);
                        let c_bh = Arc::clone(&bh);
                        let c_ds = Arc::clone(&ds);
                        let c_sc = Arc::clone(&sc);
                        let c_ac = Arc::clone(&ac);
                        let c_sd = Arc::clone(&sd);
                        client_handles.push(thread::spawn(move || {
                            handle_client(stream, c_st, c_ro, c_dow, c_bh, c_ds, c_sc, c_ac, c_sd);
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in client_handles {
                let _ = h.join();
            }
        });

        Self {
            port,
            state,
            readonly,
            drop_on_write,
            blackhole,
            disconnect_subscribers,
            subscriber_count,
            auth_count,
            shutdown,
            handle: Some(handle),
        }
    }

    fn set_sentinel_master(&self, name: &str, ip: &str, port: u16, flags: &str) {
        let mut guard = self.state.lock().unwrap();
        guard.sentinel_master = Some(SentinelMasterInfo {
            name: name.to_string(),
            ip: ip.to_string(),
            port,
            flags: flags.to_string(),
        });
    }

    fn set_sentinel_fail_first_n(&self, n: usize) {
        self.state.lock().unwrap().sentinel_fail_first_n = n;
    }

    fn set_role(&self, role: MockRole) {
        self.state.lock().unwrap().role = Some(role);
    }

    fn set_readonly(&self, val: bool) {
        self.readonly.store(val, Ordering::SeqCst);
    }

    fn set_write_error(&self, err: Option<&str>) {
        self.state.lock().unwrap().write_error = err.map(|s| s.to_string());
    }

    fn clear_sentinel_master(&self) {
        self.state.lock().unwrap().sentinel_master = None;
    }

    fn set_hash_field(&self, key: &str, field: &str, val: &str) {
        self.state
            .lock()
            .unwrap()
            .hashes
            .entry(key.to_string())
            .or_default()
            .insert(field.to_string(), val.to_string());
    }

    fn get_hash_field(&self, key: &str, field: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .hashes
            .get(key)
            .and_then(|h| h.get(field))
            .cloned()
    }

    fn set_drop_on_write(&self, val: bool) {
        self.drop_on_write.store(val, Ordering::SeqCst);
    }

    fn set_blackhole(&self, val: bool) {
        self.blackhole.store(val, Ordering::SeqCst);
    }

    fn set_disconnect_subscribers(&self, val: bool) {
        self.disconnect_subscribers.store(val, Ordering::SeqCst);
    }

    fn set_pubsub_publish_on_subscribe(&self, payload: &str) {
        self.state.lock().unwrap().pubsub_publish_on_subscribe = Some(payload.to_string());
    }

    fn subscriber_count(&self) -> usize {
        self.subscriber_count.load(Ordering::SeqCst)
    }

    fn sentinel_query_count(&self) -> usize {
        self.state.lock().unwrap().sentinel_queries
    }

    fn commands(&self) -> Vec<Vec<String>> {
        self.state.lock().unwrap().commands.clone()
    }

    fn kv_get(&self, key: &str) -> Option<String> {
        self.state.lock().unwrap().kv.get(key).cloned()
    }

    fn auth_count(&self) -> usize {
        self.auth_count.load(Ordering::SeqCst)
    }
}

impl Drop for MockRedisServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_resp_command(reader: &mut BufReader<TcpStream>, shutdown: &AtomicBool) -> Option<Vec<String>> {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return None;
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => return None,
            Ok(_) => {
                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(count_str) = trimmed.strip_prefix('*') {
                    let count: usize = count_str.parse().ok()?;
                    let mut args = Vec::with_capacity(count);
                    for _ in 0..count {
                        let mut len_line = String::new();
                        reader.read_line(&mut len_line).ok()?;
                        let len_str = len_line
                            .trim_end_matches(&['\r', '\n'][..])
                            .strip_prefix('$')?;
                        let len: usize = len_str.parse().ok()?;
                        let mut buf = vec![0u8; len + 2];
                        reader.read_exact(&mut buf).ok()?;
                        args.push(String::from_utf8_lossy(&buf[..len]).to_string());
                    }
                    return Some(args);
                } else {
                    // Inline command fallback
                    return Some(trimmed.split_whitespace().map(|s| s.to_string()).collect());
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}

fn resp_bulk(s: &str) -> String {
    format!("${}\r\n{}\r\n", s.len(), s)
}

fn handle_client(
    stream: TcpStream,
    state: Arc<Mutex<MockServerState>>,
    readonly: Arc<AtomicBool>,
    drop_on_write: Arc<AtomicBool>,
    blackhole: Arc<AtomicBool>,
    disconnect_subscribers: Arc<AtomicBool>,
    subscriber_count: Arc<AtomicUsize>,
    auth_count: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let mut authed = state.lock().unwrap().expected_password.is_none();

    while let Some(args) = read_resp_command(&mut reader, &shutdown) {
        if args.is_empty() {
            continue;
        }
        if blackhole.load(Ordering::SeqCst) {
            while !shutdown.load(Ordering::Relaxed) && blackhole.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(20));
            }
            break;
        }
        let cmd = args[0].to_ascii_uppercase();
        {
            let mut guard = state.lock().unwrap();
            guard.commands.push(args.clone());
        }

        if cmd == "AUTH" {
            let expected = state.lock().unwrap().expected_password.clone();
            let (username, provided) = if args.len() >= 3 {
                (Some(args[1].as_str()), args[2].as_str())
            } else if args.len() == 2 {
                (None, args[1].as_str())
            } else {
                (None, "")
            };
            let reply = match expected {
                Some(_) if username == Some("restricted") => {
                    "-WRONGPASS invalid username-password pair\r\n"
                }
                Some(ref pw) if pw == provided => {
                    authed = true;
                    auth_count.fetch_add(1, Ordering::SeqCst);
                    "+OK\r\n"
                }
                None => {
                    authed = true;
                    auth_count.fetch_add(1, Ordering::SeqCst);
                    "+OK\r\n"
                }
                Some(_) => "-WRONGPASS invalid username-password pair\r\n",
            };
            if writer.write_all(reply.as_bytes()).is_err() {
                break;
            }
            continue;
        }

        if cmd == "CLIENT" {
            if writer.write_all(b"+OK\r\n").is_err() {
                break;
            }
            continue;
        }

        if !authed {
            if writer
                .write_all(b"-NOAUTH Authentication required.\r\n")
                .is_err()
            {
                break;
            }
            continue;
        }

        let reply: String = match cmd.as_str() {
            "PING" => "+PONG\r\n".to_string(),
            "ROLE" => {
                let role = state.lock().unwrap().role.clone();
                match role {
                    Some(MockRole::Master { replicas }) => {
                        let mut out = format!("*3\r\n$6\r\nmaster\r\n:100\r\n*{}\r\n", replicas.len());
                        for (ip, port, off) in replicas {
                            let port_s = port.to_string();
                            let off_s = off.to_string();
                            out.push_str("*3\r\n");
                            out.push_str(&resp_bulk(&ip));
                            out.push_str(&resp_bulk(&port_s));
                            out.push_str(&resp_bulk(&off_s));
                        }
                        out
                    }
                    Some(MockRole::Replica {
                        master_host,
                        master_port,
                    }) => {
                        format!(
                            "*5\r\n$5\r\nslave\r\n{}:{}\r\n$9\r\nconnected\r\n:0\r\n",
                            resp_bulk(&master_host),
                            master_port
                        )
                    }
                    Some(MockRole::Sentinel) => "*2\r\n$8\r\nsentinel\r\n*0\r\n".to_string(),
                    None => "-ERR no role configured\r\n".to_string(),
                }
            }
            "SENTINEL" => {
                let sub = args.get(1).map(|s| s.to_ascii_uppercase()).unwrap_or_default();
                if sub == "MASTERS" {
                    let mut guard = state.lock().unwrap();
                    guard.sentinel_queries += 1;
                    if guard.sentinel_queries <= guard.sentinel_fail_first_n {
                        "*0\r\n".to_string()
                    } else if let Some(ref m) = guard.sentinel_master {
                        let port_s = m.port.to_string();
                        format!(
                            "*1\r\n*8\r\n{}{}{}{}{}{}{}{}",
                            resp_bulk("name"),
                            resp_bulk(&m.name),
                            resp_bulk("ip"),
                            resp_bulk(&m.ip),
                            resp_bulk("port"),
                            resp_bulk(&port_s),
                            resp_bulk("flags"),
                            resp_bulk(&m.flags),
                        )
                    } else {
                        "*0\r\n".to_string()
                    }
                } else {
                    "-ERR unsupported sentinel subcommand\r\n".to_string()
                }
            }
            "SET" => {
                if drop_on_write.load(Ordering::SeqCst) {
                    break;
                }
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else {
                    let mut guard = state.lock().unwrap();
                    if let Some(ref custom_err) = guard.write_error {
                        format!("-{}\r\n", custom_err)
                    } else if args.len() >= 3 {
                        guard.kv.insert(args[1].clone(), args[2].clone());
                        "+OK\r\n".to_string()
                    } else {
                        "-ERR wrong number of arguments\r\n".to_string()
                    }
                }
            }
            "SETEX" => {
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else if args.len() >= 4 {
                    state
                        .lock()
                        .unwrap()
                        .kv
                        .insert(args[1].clone(), args[3].clone());
                    "+OK\r\n".to_string()
                } else {
                    "-ERR wrong number of arguments\r\n".to_string()
                }
            }
            "GET" => {
                if args.len() >= 2 {
                    match state.lock().unwrap().kv.get(&args[1]) {
                        Some(v) => resp_bulk(v),
                        None => "$-1\r\n".to_string(),
                    }
                } else {
                    "-ERR wrong number of arguments\r\n".to_string()
                }
            }
            "HSET" => {
                if drop_on_write.load(Ordering::SeqCst) {
                    break;
                }
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else {
                    let mut guard = state.lock().unwrap();
                    if let Some(ref custom_err) = guard.write_error {
                        format!("-{}\r\n", custom_err)
                    } else if args.len() >= 4 {
                        guard
                            .hashes
                            .entry(args[1].clone())
                            .or_default()
                            .insert(args[2].clone(), args[3].clone());
                        ":1\r\n".to_string()
                    } else {
                        "-ERR wrong number of arguments\r\n".to_string()
                    }
                }
            }
            "HINCRBY" => {
                if drop_on_write.load(Ordering::SeqCst) {
                    break;
                }
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else {
                    let mut guard = state.lock().unwrap();
                    if let Some(ref custom_err) = guard.write_error {
                        format!("-{}\r\n", custom_err)
                    } else if args.len() >= 4 {
                        let delta: i64 = args[3].parse().unwrap_or(0);
                        let h = guard.hashes.entry(args[1].clone()).or_default();
                        let cur: i64 = h
                            .get(&args[2])
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let next = cur + delta;
                        h.insert(args[2].clone(), next.to_string());
                        format!(":{}\r\n", next)
                    } else {
                        "-ERR wrong number of arguments\r\n".to_string()
                    }
                }
            }
            "MULTI" => "+OK\r\n".to_string(),
            "EXEC" => {
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else {
                    "*2\r\n:1\r\n:1\r\n".to_string()
                }
            }
            "ZADD" => {
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else {
                    ":1\r\n".to_string()
                }
            }
            "HGET" => {
                if args.len() >= 3 {
                    match state
                        .lock()
                        .unwrap()
                        .hashes
                        .get(&args[1])
                        .and_then(|h| h.get(&args[2]))
                    {
                        Some(v) => resp_bulk(v),
                        None => "$-1\r\n".to_string(),
                    }
                } else {
                    "-ERR wrong number of arguments\r\n".to_string()
                }
            }
            "HGETALL" => {
                if args.len() >= 2 {
                    let guard = state.lock().unwrap();
                    if let Some(h) = guard.hashes.get(&args[1]) {
                        let mut out = format!("*{}\r\n", h.len() * 2);
                        for (k, v) in h {
                            out.push_str(&resp_bulk(k));
                            out.push_str(&resp_bulk(v));
                        }
                        out
                    } else {
                        "*0\r\n".to_string()
                    }
                } else {
                    "-ERR wrong number of arguments\r\n".to_string()
                }
            }
            "PUBLISH" => {
                if readonly.load(Ordering::SeqCst) {
                    "-READONLY You can't write against a read only replica.\r\n".to_string()
                } else {
                    ":1\r\n".to_string()
                }
            }
            "SUBSCRIBE" => {
                let ch = args.get(1).map(String::as_str).unwrap_or("");
                let sub_ack = format!("*3\r\n$9\r\nsubscribe\r\n{}:1\r\n", resp_bulk(ch));
                if writer.write_all(sub_ack.as_bytes()).is_err() {
                    break;
                }
                subscriber_count.fetch_add(1, Ordering::SeqCst);
                let maybe_payload = state.lock().unwrap().pubsub_publish_on_subscribe.clone();
                if let Some(payload) = maybe_payload {
                    let msg = format!(
                        "*3\r\n$7\r\nmessage\r\n{}{}",
                        resp_bulk(ch),
                        resp_bulk(&payload)
                    );
                    if writer.write_all(msg.as_bytes()).is_err() {
                        break;
                    }
                }
                while !shutdown.load(Ordering::Relaxed)
                    && !disconnect_subscribers.load(Ordering::SeqCst)
                {
                    thread::sleep(Duration::from_millis(15));
                }
                break;
            }
            "QUIT" => {
                let _ = writer.write_all(b"+OK\r\n");
                break;
            }
            _ => format!("-ERR unknown command '{}'\r\n", cmd),
        };

        if writer.write_all(reply.as_bytes()).is_err() {
            break;
        }
    }
}

fn unused_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[test]
fn test_sentinel_master_discovery_and_auth() {
    let master = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("masterpass".to_string()),
    );
    let sentinel = MockRedisServer::start(MockRole::Sentinel, Some("sentinelpass".to_string()));
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: Some("masterpass".to_string()),
        sentinel_password: Some("sentinelpass".to_string()),
        fallback_url: None,
    };

    let backend = RedisClusterBackend::from_target(&target).expect("should discover master via Sentinel");
    assert!(backend.connector().is_sentinel());
    let desc = backend.connector().describe();
    assert!(
        !desc.contains("sentinelpass"),
        "describe() must redact injected sentinel_password: {}",
        desc
    );
    assert!(
        !desc.contains("masterpass"),
        "describe() must redact master password: {}",
        desc
    );

    backend
        .set_raw_kv("hello", "world", None)
        .expect("SET should succeed on discovered master");
    assert_eq!(
        backend.get_raw_kv("hello").expect("GET should succeed"),
        Some("world".to_string())
    );

    let mut rec = Map::new();
    rec.insert("k".to_string(), json!("v"));
    backend
        .hset_record("devices", "dev1", &rec)
        .expect("HSET should succeed on discovered master");

    assert!(sentinel.auth_count() >= 1, "Sentinel must authenticate");
    assert!(master.auth_count() >= 1, "Master must authenticate");
    assert_eq!(master.kv_get("hello").as_deref(), Some("world"));

    // Verify no write commands were ever sent to Sentinel
    let sentinel_cmds = sentinel.commands();
    assert!(
        sentinel_cmds.iter().any(|c| c[0].eq_ignore_ascii_case("SENTINEL")),
        "Sentinel should receive SENTINEL MASTERS"
    );
    assert!(
        !sentinel_cmds.iter().any(|c| {
            let up = c[0].to_ascii_uppercase();
            up == "SET" || up == "HSET" || up == "PUBLISH"
        }),
        "Sentinel must never receive data writes"
    );

    let master_cmds = master.commands();
    assert!(master_cmds.iter().any(|c| c[0].eq_ignore_ascii_case("PING")));
    assert!(master_cmds.iter().any(|c| c[0].eq_ignore_ascii_case("ROLE")));
    assert!(master_cmds.iter().any(|c| c[0].eq_ignore_ascii_case("SET")));
    assert!(master_cmds.iter().any(|c| c[0].eq_ignore_ascii_case("HSET")));
}

#[test]
fn test_sentinel_node_failover() {
    let dead_sentinel_port = unused_local_port();
    let master = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel2 = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel2.set_sentinel_master("mymaster", "127.0.0.1", master.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![
            format!("redis://127.0.0.1:{}", dead_sentinel_port),
            format!("redis://127.0.0.1:{}", sentinel2.port),
        ],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = RedisClusterBackend::from_target(&target)
        .expect("should fail over to second Sentinel node");
    assert!(backend.connector().is_sentinel());
    backend.set_raw_kv("failover_node", "ok", None).unwrap();
    assert_eq!(master.kv_get("failover_node").as_deref(), Some("ok"));
}

#[test]
fn test_master_failover_readonly_recovery_and_pool_flush() {
    let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let master2 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = RedisClusterBackend::from_target(&target).expect("connect via Sentinel");
    backend.set_raw_kv("phase1", "m1", None).expect("write to master1");
    assert_eq!(master1.kv_get("phase1").as_deref(), Some("m1"));

    // Simulate failover: master1 demotes to READONLY, Sentinel promotes master2
    master1.set_readonly(true);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");

    // Write hits stale pooled connection to master1 -> READONLY -> pool flush -> Sentinel re-query -> master2
    backend
        .set_raw_kv("phase2", "m2", None)
        .expect("write should recover on master2 after READONLY");
    assert_eq!(master2.kv_get("phase2").as_deref(), Some("m2"));
    assert_eq!(backend.get_raw_kv("phase2").unwrap().as_deref(), Some("m2"));
}

#[test]
fn test_single_node_auto_fallback_when_sentinel_unavailable() {
    let dead_sentinel_port = unused_local_port();
    let standalone = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", dead_sentinel_port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: Some(format!("redis://127.0.0.1:{}", standalone.port)),
    };

    let backend = RedisClusterBackend::from_target(&target)
        .expect("single-node standalone master should allow auto-fallback");
    assert!(
        !backend.connector().is_sentinel(),
        "fallback backend should operate in Standalone mode"
    );
    backend.set_raw_kv("standalone_key", "yes", None).unwrap();
    assert_eq!(standalone.kv_get("standalone_key").as_deref(), Some("yes"));
}

#[test]
fn test_cluster_replica_and_replicated_master_fallback_rejected() {
    let dead_sentinel_port = unused_local_port();

    // Case 1: Replica node must NOT be accepted as standalone fallback
    let replica = MockRedisServer::start(
        MockRole::Replica {
            master_host: "10.0.2.2".to_string(),
            master_port: 26379,
        },
        None,
    );
    let target_replica = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", dead_sentinel_port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: Some(format!("redis://127.0.0.1:{}", replica.port)),
    };
    assert!(
        RedisClusterBackend::from_target(&target_replica).is_err(),
        "fallback to a replica must be rejected"
    );

    // Case 2: Replicated master (replica_count > 0) must NOT be accepted as standalone fallback
    let replicated_master = MockRedisServer::start(
        MockRole::Master {
            replicas: vec![("10.0.2.3".to_string(), 26379, 100)],
        },
        None,
    );
    let target_replicated = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", dead_sentinel_port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: Some(format!("redis://127.0.0.1:{}", replicated_master.port)),
    };
    assert!(
        RedisClusterBackend::from_target(&target_replicated).is_err(),
        "fallback to a replicated cluster master must be rejected when Sentinel is down"
    );
}

#[test]
fn test_standalone_url_role_redirect_and_failover() {
    let master1 = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("pw123".to_string()),
    );
    let master2 = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("pw123".to_string()),
    );
    let replica = MockRedisServer::start(
        MockRole::Replica {
            master_host: "127.0.0.1".to_string(),
            master_port: master1.port,
        },
        Some("pw123".to_string()),
    );

    let target = RedisConnectionTarget::Standalone {
        url: format!("redis://:pw123@127.0.0.1:{}", replica.port),
    };

    let backend = RedisClusterBackend::from_target(&target)
        .expect("Standalone URL pointing to replica should redirect to master");

    backend.set_raw_kv("redir1", "on_m1", None).unwrap();
    assert_eq!(master1.kv_get("redir1").as_deref(), Some("on_m1"));
    assert_eq!(replica.kv_get("redir1"), None);

    // Master1 demotes to READONLY; replica now points to master2
    master1.set_readonly(true);
    replica.set_role(MockRole::Replica {
        master_host: "127.0.0.1".to_string(),
        master_port: master2.port,
    });

    backend
        .set_raw_kv("redir2", "on_m2", None)
        .expect("Standalone failover should re-resolve original_url to new master");
    assert_eq!(master2.kv_get("redir2").as_deref(), Some("on_m2"));
}

#[test]
fn test_startup_retries_succeeds_after_transient_failures() {
    let master = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master.port, "master");
    // Fail the first 2 SENTINEL MASTERS queries to simulate startup convergence
    sentinel.set_sentinel_fail_first_n(2);

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = RedisClusterBackend::from_target_with_retries(
        &target,
        5,
        &[Duration::from_millis(20), Duration::from_millis(20)],
    )
    .expect("from_target_with_retries should succeed once Sentinel reports master");

    backend.set_raw_kv("retry_ok", "1", None).unwrap();
    assert_eq!(master.kv_get("retry_ok").as_deref(), Some("1"));
}

#[test]
fn test_connector_describe_redacts_passwords() {
    let standalone = RedisConnector::standalone("redis://:SuperSecretDataPw@127.0.0.1:26379")
        .expect("build standalone connector");
    let s_desc = standalone.describe();
    assert!(
        !s_desc.contains("SuperSecretDataPw"),
        "Standalone describe() leaked password: {}",
        s_desc
    );
    assert!(s_desc.contains("127.0.0.1:26379"));

    let sentinel = RedisConnector::sentinel(
        &["redis://:SuperSecretSentinelPw@127.0.0.1:26380".to_string()],
        "mymaster",
        Some("SuperSecretDataPw".to_string()),
    )
    .expect("build sentinel connector");
    let sent_desc = sentinel.describe();
    assert!(
        !sent_desc.contains("SuperSecretSentinelPw"),
        "Sentinel describe() leaked sentinel password: {}",
        sent_desc
    );
    assert!(
        !sent_desc.contains("SuperSecretDataPw"),
        "Sentinel describe() leaked data password: {}",
        sent_desc
    );
    assert!(sent_desc.contains("mymaster"));
    assert!(sent_desc.contains("127.0.0.1:26380"));
}

#[test]
fn test_non_failover_error_is_not_retried() {
    let master = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = RedisClusterBackend::from_target(&target).expect("connect via Sentinel");
    let queries_before = sentinel.sentinel_query_count();

    master.set_write_error(Some(
        "WRONGTYPE Operation against a key holding the wrong kind of value",
    ));
    let res = backend.set_raw_kv("bad_key", "val", None);
    assert!(res.is_err(), "WRONGTYPE must return Err");

    let set_calls = master
        .commands()
        .iter()
        .filter(|c| c[0].eq_ignore_ascii_case("SET"))
        .count();
    assert_eq!(
        set_calls, 1,
        "Non-failover WRONGTYPE error must not be retried"
    );
    assert_eq!(
        sentinel.sentinel_query_count(),
        queries_before,
        "Non-failover error must not re-query Sentinel"
    );
}

#[test]
fn test_dropped_tcp_connection_triggers_pool_flush_and_failover() {
    let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let master2 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = RedisClusterBackend::from_target(&target).expect("connect via Sentinel");
    backend.set_raw_kv("warm", "1", None).expect("warm pooled conn on master1");
    assert_eq!(master1.kv_get("warm").as_deref(), Some("1"));

    // master1 drops TCP socket on write; Sentinel promotes master2
    master1.set_drop_on_write(true);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");

    backend
        .set_raw_kv("after_drop", "2", None)
        .expect("dropped TCP connection should flush pool, re-query Sentinel, and succeed on master2");
    assert_eq!(master2.kv_get("after_drop").as_deref(), Some("2"));
}

#[tokio::test]
async fn test_pubsub_task_reconnects_to_new_master_via_sentinel() {
    let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let master2 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

    let payload = json!({
        "op": "hset",
        "store": "devices",
        "key": "dev_pubsub",
        "data": { "host": "ap-1" }
    })
    .to_string();
    master2.set_pubsub_publish_on_subscribe(&payload);

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };
    let backend = RedisClusterBackend::from_target(&target).expect("connect via Sentinel");
    let connector = backend.connector();
    let state = Arc::new(StateStore::new_standalone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    spawn_redis_pubsub_task(connector, Arc::clone(&state), shutdown_rx);

    // Wait for initial SUBSCRIBE on master1
    let start = Instant::now();
    while master1.subscriber_count() == 0 {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "Timed out waiting for pubsub task to subscribe to master1"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Switch Sentinel to master2 and disconnect master1's subscriber
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");
    master1.set_disconnect_subscribers(true);

    // Wait for pubsub task to reconnect to master2 and deliver message into StateStore
    let reconnect_start = Instant::now();
    loop {
        if master2.subscriber_count() >= 1 && state.get_record("devices", "dev_pubsub").is_some() {
            break;
        }
        assert!(
            reconnect_start.elapsed() < Duration::from_secs(5),
            "Timed out waiting for pubsub task to reconnect to master2 (sub_count={})",
            master2.subscriber_count()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let rec = state
        .get_record("devices", "dev_pubsub")
        .expect("pubsub message from new master should populate StateStore");
    assert_eq!(rec.get("host"), Some(&json!("ap-1")));
    assert!(master2
        .commands()
        .iter()
        .any(|c| c[0].eq_ignore_ascii_case("SUBSCRIBE") && c.get(1).map(String::as_str) == Some(PUBSUB_CHANNEL)));

    // Clean shutdown
    let _ = shutdown_tx.send(true);
    master2.set_disconnect_subscribers(true);
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[test]
fn test_netflow_enrich_zero_flow_drops_and_exact_counter_during_master_swap() {
    let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let master2 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = Arc::new(RedisClusterBackend::from_target(&target).expect("connect via Sentinel"));
    let state = StateStore::with_backend(backend);

    // Seed L1 enrichment record (proves enrichment remains 100% active during failover)
    let mut sensor_rec = Map::new();
    sensor_rec.insert("sensor_name".to_string(), json!("FlowSensor-A"));
    sensor_rec.insert("namespace_uuid".to_string(), json!("ns-1"));
    state.put_record_local(SENSOR_PSQL_STORE, "sensor-1", sensor_rec);

    let filter = NetflowEnrichFilter::new(true);

    // 1. Pre-failover flow splitting into 3 slices (1000..1125 crosses 1020 and 1080)
    let mut ev0 = Map::new();
    ev0.insert("sensor_uuid".to_string(), json!("sensor-1"));
    ev0.insert("namespace_uuid".to_string(), json!("ns-1"));
    ev0.insert("first_switched".to_string(), json!(1000));
    ev0.insert("timestamp".to_string(), json!(1125));
    ev0.insert("bytes".to_string(), json!(300));
    let out0 = filter
        .process(Event::from_map(ev0), &state)
        .expect("pre-failover flow should succeed");
    assert_eq!(out0.len(), 3);
    assert_eq!(out0[0].get_str("sensor_name").as_deref(), Some("FlowSensor-A"));
    assert_eq!(
        master1.get_hash_field("rb:counters:counterStore", "rb_flow").as_deref(),
        Some("3")
    );

    // Replicate initial state to master2 before swap
    master2.set_hash_field("rb:counters:counterStore", "rb_flow", "3");
    master2.set_hash_field("rb:counters:counterStore", "rb_flow_ns-1", "3");

    // 2. Simulate active Sentinel promotion window (>250ms): master1 is READONLY and Sentinel has no master yet
    master1.set_readonly(true);
    sentinel.clear_sentinel_master();

    // First flow triggers failover retries + enters cooldown; subsequent flows fast-fail to L1 without stalling
    let mut burst_elapsed = Duration::ZERO;
    for i in 0..5 {
        let mut ev = Map::new();
        ev.insert("sensor_uuid".to_string(), json!("sensor-1"));
        ev.insert("namespace_uuid".to_string(), json!("ns-1"));
        ev.insert("timestamp".to_string(), json!(2000 + i));
        ev.insert("bytes".to_string(), json!(100));

        let t0 = Instant::now();
        let out = filter
            .process(Event::from_map(ev), &state)
            .expect("flow MUST NOT be dropped while Redis master is swapping");
        if i > 0 {
            burst_elapsed += t0.elapsed();
        }
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].get_str("sensor_name").as_deref(),
            Some("FlowSensor-A"),
            "L1 enrichment must keep working during master swap"
        );
    }

    // Cooldown must prevent flows 2..5 from each stalling 250ms (total should be well under 150ms)
    assert!(
        burst_elapsed < Duration::from_millis(150),
        "Failover cooldown should prevent hot-path stalls (flows 2..5 took {:?})",
        burst_elapsed
    );
    assert_eq!(state.get_counter(COUNTER_STORE, "rb_flow"), 8);
    assert_eq!(state.get_counter(COUNTER_STORE, "rb_flow_ns-1"), 8);

    // 3. Sentinel finishes promoting master2; wait past 500ms cooldown and send 1 more flow
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");
    thread::sleep(Duration::from_millis(550));

    let mut ev_after = Map::new();
    ev_after.insert("sensor_uuid".to_string(), json!("sensor-1"));
    ev_after.insert("namespace_uuid".to_string(), json!("ns-1"));
    ev_after.insert("timestamp".to_string(), json!(3000));
    ev_after.insert("bytes".to_string(), json!(100));
    let out_after = filter
        .process(Event::from_map(ev_after), &state)
        .expect("post-failover flow should succeed");
    assert_eq!(out_after.len(), 1);

    // Pending 5 deltas + 1 new flow must be flushed to master2 (3 + 5 + 1 = 9)
    assert_eq!(
        master2.get_hash_field("rb:counters:counterStore", "rb_flow").as_deref(),
        Some("9"),
        "All buffered counter deltas must flush to the new master"
    );
    assert_eq!(
        master2.get_hash_field("rb:counters:counterStore", "rb_flow_ns-1").as_deref(),
        Some("9")
    );
    assert_eq!(state.get_counter(COUNTER_STORE, "rb_flow"), 9);
}

#[test]
fn test_put_record_with_ttl_preserves_l1_during_failover() {
    let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = Arc::new(RedisClusterBackend::from_target(&target).expect("connect via Sentinel"));
    let state = StateStore::with_backend(backend);

    // Simulate active failover outage
    master1.set_readonly(true);
    sentinel.clear_sentinel_master();

    let mut rec = Map::new();
    rec.insert("client_id".to_string(), json!("alice"));
    state
        .put_record_with_ttl(RADIUS_STORE, "mac1ns1", rec, Some(3600))
        .expect("put_record_with_ttl should degrade gracefully to L1 during failover");

    let stored = state
        .get_record(RADIUS_STORE, "mac1ns1")
        .expect("L1 record must be present even when Redis L2 write fails");
    assert_eq!(stored.get("client_id"), Some(&json!("alice")));
}

#[test]
fn test_loading_and_masterdown_errors_trigger_failover_retry() {
    for err_msg in [
        "LOADING Redis is loading the dataset in memory",
        "MASTERDOWN Link with MASTER is down and replica-serve-stale-data is set to 'no'.",
    ] {
        let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
        let master2 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
        let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
        sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

        let target = RedisConnectionTarget::Sentinel {
            nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
            master_name: "mymaster".to_string(),
            password: None,
            sentinel_password: None,
            fallback_url: None,
        };

        let backend = RedisClusterBackend::from_target(&target).expect("connect via Sentinel");
        backend.set_raw_kv("warm", "1", None).expect("warm master1");

        master1.set_write_error(Some(err_msg));
        sentinel.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");

        backend
            .set_raw_kv("recovered", "ok", None)
            .unwrap_or_else(|e| panic!("Expected failover recovery for '{}', got: {}", err_msg, e));
        assert_eq!(master2.kv_get("recovered").as_deref(), Some("ok"));
    }
}

#[test]
fn test_failover_cooldown_single_probe_prevents_thundering_herd() {
    let master1 = MockRedisServer::start(MockRole::Master { replicas: vec![] }, None);
    let sentinel = MockRedisServer::start(MockRole::Sentinel, None);
    sentinel.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![format!("redis://127.0.0.1:{}", sentinel.port)],
        master_name: "mymaster".to_string(),
        password: None,
        sentinel_password: None,
        fallback_url: None,
    };

    let backend = Arc::new(RedisClusterBackend::from_target(&target).expect("connect via Sentinel"));
    let state = Arc::new(StateStore::with_backend(backend));

    // Enter failover outage and trigger initial cooldown
    master1.set_readonly(true);
    sentinel.clear_sentinel_master();
    let _ = state.increment_counter(COUNTER_STORE, "rb_flow", 1).unwrap();

    // Wait past 500ms cooldown so the next concurrent wave tests CAS single-probe election
    thread::sleep(Duration::from_millis(550));
    let queries_before = sentinel.sentinel_query_count();

    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = Arc::clone(&state);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let t0 = Instant::now();
            let res = st.increment_counter(COUNTER_STORE, "rb_flow", 1);
            assert!(res.is_ok(), "worker must not fail during failover");
            t0.elapsed()
        }));
    }

    let mut durations: Vec<Duration> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    durations.sort();

    // 7 of 8 workers must fast-fail to L1 without sleeping in the 250ms retry loop
    let fast_workers = durations
        .iter()
        .filter(|d| **d < Duration::from_millis(100))
        .count();
    assert!(
        fast_workers >= 7,
        "Expected >=7 concurrent workers to fast-fail to L1 while 1 probes, got {} (durations: {:?})",
        fast_workers,
        durations
    );

    // Only 1 thread should have probed Sentinel (1 acquire + 2 retries = 3 queries, not 8 * 3 = 24)
    let probe_queries = sentinel.sentinel_query_count() - queries_before;
    assert!(
        probe_queries <= 4,
        "Expected single probe thread (<=4 Sentinel queries), got {} queries",
        probe_queries
    );
    assert_eq!(state.get_counter(COUNTER_STORE, "rb_flow"), 9);
}

#[test]
fn test_blackhole_sentinel1_fails_over_to_sentinel2_without_hanging_or_blocking_workers() {
    let master1 = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("master-secret".to_string()),
    );
    let master2 = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("master-secret".to_string()),
    );
    let sentinel1 = MockRedisServer::start(MockRole::Sentinel, Some("sentinel-secret".to_string()));
    let sentinel2 = MockRedisServer::start(MockRole::Sentinel, Some("sentinel-secret".to_string()));

    // Initially sentinel1 is first in the list and resolves master1; sentinel2 knows master2
    sentinel1.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");
    sentinel2.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![
            format!("redis://127.0.0.1:{}", sentinel1.port),
            format!("redis://127.0.0.1:{}", sentinel2.port),
        ],
        master_name: "mymaster".to_string(),
        password: Some("master-secret".to_string()),
        sentinel_password: Some("sentinel-secret".to_string()),
        fallback_url: None,
    };

    let backend = Arc::new(RedisClusterBackend::from_target(&target).expect("initial connect via sentinel1"));
    let state = Arc::new(StateStore::with_backend(Arc::clone(&backend) as Arc<dyn ClusterBackend>));

    // Warm pooled connection on master1
    state.increment_counter(COUNTER_STORE, "rb_flow", 1).unwrap();
    assert_eq!(
        master1.get_hash_field("rb:counters:counterStore", "rb_flow").as_deref(),
        Some("1")
    );
    master2.set_hash_field("rb:counters:counterStore", "rb_flow", "1");

    // Simulate hard crash of node1: sentinel1 stops replying even to AUTH (TCP blackhole)
    // and master1 drops writes.
    sentinel1.set_blackhole(true);
    master1.set_drop_on_write(true);

    // 8 concurrent workers hit the crashed master1 simultaneously.
    // 1 probe thread must time out on sentinel1 AUTH in 2s, fail over to sentinel2, and recover master2;
    // the other 7 workers must fast-fail to L1 without queueing behind a Sentinel lock.
    let wave_start = Instant::now();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = Arc::clone(&state);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let t0 = Instant::now();
            st.increment_counter(COUNTER_STORE, "rb_flow", 1)
                .expect("worker must not fail during node1 crash");
            t0.elapsed()
        }));
    }

    let mut durations: Vec<Duration> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let total_wave = wave_start.elapsed();
    durations.sort();

    assert!(
        total_wave < Duration::from_secs(5),
        "Failover past blackholed sentinel1 (with AUTH) must complete within 5s (took {:?})",
        total_wave
    );

    let fast_workers = durations
        .iter()
        .filter(|d| **d < Duration::from_millis(200))
        .count();
    assert!(
        fast_workers >= 7,
        "Expected >=7 concurrent workers to fast-fail to L1 without blocking behind dead sentinel1 probe, got {} (durations: {:?})",
        fast_workers,
        durations
    );

    // Now that sentinel2 succeeded and became preferred, even a full refresh_master() + get_connection()
    // must hit sentinel2 FIRST (<300ms) instead of timing out 2s on dead sentinel1 again!
    let t_next = Instant::now();
    backend
        .connector()
        .refresh_master()
        .expect("refresh via preferred sentinel2");
    let _ = backend
        .connector()
        .get_connection()
        .expect("fresh conn via preferred sentinel2");
    let next_elapsed = t_next.elapsed();
    assert!(
        next_elapsed < Duration::from_millis(300),
        "Preferred Sentinel should now be sentinel2 (<300ms), not dead sentinel1 (took {:?})",
        next_elapsed
    );

    // Send 1 more increment to ensure all buffered L1 deltas flush cleanly to master2 (1 + 8 + 1 = 10)
    state.increment_counter(COUNTER_STORE, "rb_flow", 1).unwrap();
    assert_eq!(
        master2.get_hash_field("rb:counters:counterStore", "rb_flow").as_deref(),
        Some("10"),
        "All buffered deltas must flush to master2 after recovering via sentinel2"
    );
    assert!(
        sentinel2.auth_count() >= 1 && master2.auth_count() >= 1,
        "Expected authenticated connections to sentinel2 and master2"
    );
}

#[test]
fn test_blackhole_master1_and_sentinel1_auth_and_pubsub_epoch_recovery() {
    let master1 = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("master-secret".to_string()),
    );
    let master2 = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("master-secret".to_string()),
    );
    let sentinel1 = MockRedisServer::start(MockRole::Sentinel, Some("sentinel-secret".to_string()));
    let sentinel2 = MockRedisServer::start(MockRole::Sentinel, Some("sentinel-secret".to_string()));

    sentinel1.set_sentinel_master("mymaster", "127.0.0.1", master1.port, "master");
    sentinel2.set_sentinel_master("mymaster", "127.0.0.1", master2.port, "master");

    let payload = json!({
        "op": "hset",
        "store": SENSOR_PSQL_STORE,
        "key": "sensor-blackhole",
        "data": {"namespace_uuid": "ns-blackhole"}
    })
    .to_string();
    master2.set_pubsub_publish_on_subscribe(&payload);

    let target = RedisConnectionTarget::Sentinel {
        nodes: vec![
            format!("redis://127.0.0.1:{}", sentinel1.port),
            format!("redis://127.0.0.1:{}", sentinel2.port),
        ],
        master_name: "mymaster".to_string(),
        password: Some("master-secret".to_string()),
        sentinel_password: Some("sentinel-secret".to_string()),
        fallback_url: None,
    };

    let backend = Arc::new(RedisClusterBackend::from_target(&target).expect("connect via sentinel1"));
    let connector = backend.connector();
    let state = Arc::new(StateStore::with_backend(Arc::clone(&backend) as Arc<dyn ClusterBackend>));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    rt.block_on(async {
        spawn_redis_pubsub_task(Arc::clone(&connector), Arc::clone(&state), shutdown_rx);
    });

    // Wait for pubsub to subscribe to master1
    let deadline = Instant::now() + Duration::from_secs(3);
    while master1.subscriber_count() == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        master1.subscriber_count() >= 1,
        "Expected pubsub task to subscribe to master1"
    );

    // Hard-crash node1: BOTH master1 and sentinel1 become silent TCP blackholes (no FIN/RST).
    master1.set_blackhole(true);
    sentinel1.set_blackhole(true);

    // Worker A hits blackholed master1 -> times out in 2s -> times out on sentinel1 AUTH in 2s ->
    // recovers master2 via sentinel2 (~4.1s total).
    // Meanwhile spawn a stale Worker B 600ms later while master1 is still blackholed? No: once
    // Worker A finishes its 2s timeout on master1, it sets probe_in_flight=true, so start Worker B
    // at +100ms (before Worker A sets probe_in_flight) so Worker B ALSO blocks on master1's 2s
    // timeout and finishes AFTER Worker A has started probing / recovered.
    let st_a = Arc::clone(&state);
    let st_b = Arc::clone(&state);
    let start = Instant::now();
    let h_a = thread::spawn(move || st_a.increment_counter(COUNTER_STORE, "rb_flow", 1));
    thread::sleep(Duration::from_millis(100));
    let h_b = thread::spawn(move || st_b.increment_counter(COUNTER_STORE, "rb_flow", 1));

    h_a.join().unwrap().expect("worker A must succeed");
    h_b.join().unwrap().expect("worker B must succeed");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(7),
        "Full blackhole master1 + sentinel1 failover must finish within 7s (took {:?})",
        elapsed
    );

    // Immediately verify master2 is healthy and fast (not wiped by stale worker B)
    let t_fast = Instant::now();
    state.increment_counter(COUNTER_STORE, "rb_flow", 1).unwrap();
    assert!(
        t_fast.elapsed() < Duration::from_millis(300),
        "Post-failover write to master2 should be fast (<300ms), took {:?}",
        t_fast.elapsed()
    );
    assert_eq!(
        master2.get_hash_field("rb:counters:counterStore", "rb_flow").as_deref(),
        Some("3"),
        "All 3 increments must be reflected on master2"
    );

    // Pubsub was silently subscribed to blackholed master1 (no FIN/RST).
    // It must detect the connector epoch bump on its 500ms read timeout, reconnect to master2,
    // and deliver the pubsub update into L1 state within 3s!
    let ps_deadline = Instant::now() + Duration::from_secs(3);
    while state.get_record(SENSOR_PSQL_STORE, "sensor-blackhole").is_none()
        && Instant::now() < ps_deadline
    {
        thread::sleep(Duration::from_millis(25));
    }
    let rec = state.get_record(SENSOR_PSQL_STORE, "sensor-blackhole");

    let _ = shutdown_tx.send(true);
    master2.set_disconnect_subscribers(true);
    rt.shutdown_timeout(Duration::from_secs(2));

    let rec = rec.expect(
        "Pubsub task must detect master epoch change on blackholed master1 and reconnect to master2",
    );
    assert_eq!(
        rec.get("namespace_uuid").and_then(|v| v.as_str()),
        Some("ns-blackhole")
    );
}

#[test]
fn test_acl_username_wrongpass_does_not_fallback_to_default_user() {
    let master = MockRedisServer::start(
        MockRole::Master { replicas: vec![] },
        Some("default-pw".to_string()),
    );

    // Connecting as ACL user `restricted` with `default`'s password must fail with WRONGPASS
    // and MUST NOT silently retry password-only `AUTH default-pw` as the `default` user.
    let url = format!("redis://restricted:default-pw@127.0.0.1:{}", master.port);
    let err = match RedisClusterBackend::new(&url) {
        Ok(_) => panic!("restricted ACL user must NOT fall back to default user"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("WRONGPASS"),
        "Expected WRONGPASS error, got: {}",
        err
    );
    assert_eq!(
        master.auth_count(),
        0,
        "Must not have authenticated as default user after WRONGPASS"
    );
}
