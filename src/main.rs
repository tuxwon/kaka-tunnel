//! tunel: CGNAT arkasındaki bir yerel servisi, statik IP'li bir sunucu üzerinden yayınlayan tek dosyalık ters tünel.
//!
//! VDS'te : tunel server --token GIZLI
//! PC'de  : tunel client --server VDS_IP:7000 --local 127.0.0.1:8000 --token GIZLI

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Mutex},
    time::{interval, sleep, timeout},
};

type HmacSha256 = Hmac<Sha256>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PENDING_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(10);
const SERVER_SILENCE_LIMIT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(name = "tunel", version, about = "Basit ters TCP tüneli (CGNAT arkasını internete açar)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// VDS'te çalıştır: public portu dinler, istemciyi bekler
    Server {
        /// İstemcilerin tünel için bağlanacağı port
        #[arg(long, default_value = "0.0.0.0:7000")]
        control: String,
        /// İnternete açılacak port (ziyaretçiler buraya gelir)
        #[arg(long, default_value = "0.0.0.0:80")]
        public: String,
        /// Public porta erişimi engellenecek IPv4 ilk oktetleri (virgülle ayır).
        /// Örn. 185 => 185.x.x.x adreslerinin hepsi engellenir.
        #[arg(long, value_delimiter = ',', default_values_t = [185u8, 212u8])]
        block: Vec<u8>,
        /// Ortak gizli anahtar (veya TUNEL_TOKEN ortam değişkeni)
        #[arg(long, env = "TUNEL_TOKEN")]
        token: String,
    },
    /// PC'de çalıştır: VDS'e bağlanır, gelen trafiği yerel servise iletir
    Client {
        /// VDS adresi, örn. 1.2.3.4:7000
        #[arg(long)]
        server: String,
        /// Yayınlanacak yerel servis
        #[arg(long, default_value = "127.0.0.1:8000")]
        local: String,
        /// Ortak gizli anahtar (veya TUNEL_TOKEN ortam değişkeni)
        #[arg(long, env = "TUNEL_TOKEN")]
        token: String,
    },
}

// ---------------------------------------------------------------- yardımcılar

async fn read_line<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    // Bilerek bayt bayt okuyoruz: tampon kullanırsak satırdan sonraki veri kaybolabilir.
    let mut buf = Vec::with_capacity(64);
    loop {
        let b = r.read_u8().await.context("bağlantı kapandı")?;
        if b == b'\n' {
            break;
        }
        buf.push(b);
        if buf.len() > 256 {
            bail!("satır çok uzun");
        }
    }
    Ok(String::from_utf8(buf)?.trim().to_string())
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> Result<()> {
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn new_mac(token: &str) -> HmacSha256 {
    HmacSha256::new_from_slice(token.as_bytes()).expect("HMAC her uzunlukta anahtar kabul eder")
}

/// Token ağdan hiç geçmez: sunucu rastgele bir sayı yollar, istemci HMAC ile cevaplar.
async fn server_auth(s: &mut TcpStream, token: &str) -> Result<()> {
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    write_line(s, &format!("CHALLENGE {}", hex(&challenge))).await?;

    let line = read_line(s).await?;
    let resp = line
        .strip_prefix("AUTH ")
        .and_then(unhex)
        .ok_or_else(|| anyhow!("geçersiz kimlik doğrulama mesajı"))?;

    let mut mac = new_mac(token);
    mac.update(&challenge);
    mac.verify_slice(&resp)
        .map_err(|_| anyhow!("yanlış token"))?;
    Ok(())
}

async fn client_auth(s: &mut TcpStream, token: &str) -> Result<()> {
    let line = read_line(s).await?;
    let challenge = line
        .strip_prefix("CHALLENGE ")
        .and_then(unhex)
        .ok_or_else(|| anyhow!("sunucu tünel sunucusu gibi cevap vermedi"))?;
    let mut mac = new_mac(token);
    mac.update(&challenge);
    write_line(s, &format!("AUTH {}", hex(&mac.finalize().into_bytes()))).await
}

// ---------------------------------------------------------------- sunucu

/// IPv4 adresin ilk oktedi engel listesindeyse true (IPv4-mapped IPv6 de dahil).
fn is_blocked(ip: IpAddr, block: &[u8]) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => block.contains(&v4.octets()[0]),
        IpAddr::V6(_) => false,
    }
}

struct State {
    /// Aktif istemcinin kontrol kanalı (yeni ziyaretçi id'lerini buradan iletiyoruz)
    ctl: Mutex<Option<mpsc::UnboundedSender<u64>>>,
    /// İstemcinin veri bağlantısını bekleyen ziyaretçi bağlantıları
    pending: Mutex<HashMap<u64, TcpStream>>,
    next_id: AtomicU64,
}

async fn run_server(
    control: String,
    public: String,
    token: String,
    block: Vec<u8>,
) -> Result<()> {
    let ctl_listener = TcpListener::bind(&control)
        .await
        .with_context(|| format!("{control} dinlenemedi"))?;
    let pub_listener = TcpListener::bind(&public)
        .await
        .with_context(|| format!("{public} dinlenemedi (port kullanımda veya yetki yok?)"))?;

    println!("tünel sunucusu hazır");
    println!("  istemci portu : {control}");
    println!("  public port   : {public}");
    let list: Vec<String> = block.iter().map(|o| format!("{o}.x.x.x")).collect();
    println!("  engellenen    : {}", if list.is_empty() { "yok".into() } else { list.join(", ") });

    let st = Arc::new(State {
        ctl: Mutex::new(None),
        pending: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
    });

    // Ziyaretçileri kabul et
    {
        let st = st.clone();
        tokio::spawn(async move {
            loop {
                let (conn, addr) = match pub_listener.accept().await {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("public accept hatası: {e}");
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                // Engelli IP: bağlantıyı istemciye iletmeden hemen düşür
                if is_blocked(addr.ip(), &block) {
                    continue;
                }
                let _ = conn.set_nodelay(true);

                let tx = st.ctl.lock().await.clone();
                let Some(tx) = tx else {
                    continue; // bağlı istemci yok, bağlantı düşer
                };
                let id = st.next_id.fetch_add(1, Ordering::Relaxed);
                st.pending.lock().await.insert(id, conn);
                if tx.send(id).is_err() {
                    st.pending.lock().await.remove(&id);
                    continue;
                }
                let st2 = st.clone();
                tokio::spawn(async move {
                    sleep(PENDING_TIMEOUT).await;
                    st2.pending.lock().await.remove(&id); // zamanında eşleşmediyse at
                });
            }
        });
    }

    // İstemci bağlantılarını kabul et (hem kontrol hem veri kanalları buraya gelir)
    let token = Arc::new(token);
    loop {
        let (s, addr) = match ctl_listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("control accept hatası: {e}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (st, token) = (st.clone(), token.clone());
        tokio::spawn(async move {
            if let Err(e) = handle_client_conn(s, st, &token, addr.to_string()).await {
                eprintln!("[!] {addr}: {e}");
            }
        });
    }
}

async fn handle_client_conn(
    mut s: TcpStream,
    st: Arc<State>,
    token: &str,
    who: String,
) -> Result<()> {
    s.set_nodelay(true)?;

    let auth = timeout(HANDSHAKE_TIMEOUT, async {
        server_auth(&mut s, token).await?;
        read_line(&mut s).await
    })
    .await;

    let line = match auth {
        Ok(Ok(line)) => line,
        Ok(Err(e)) => {
            let _ = write_line(&mut s, "ERR yetkisiz").await;
            return Err(e);
        }
        Err(e) => return Err(e.into()),
    };

    if line == "CONTROL" {
        write_line(&mut s, "OK").await?;
        control_loop(s, st, who).await
    } else if let Some(id) = line.strip_prefix("ACCEPT ") {
        let id: u64 = id.parse().context("geçersiz id")?;
        let visitor = st.pending.lock().await.remove(&id);
        if let Some(mut v) = visitor {
            let _ = copy_bidirectional(&mut v, &mut s).await;
        }
        Ok(())
    } else {
        bail!("bilinmeyen komut: {line}")
    }
}

async fn control_loop(mut s: TcpStream, st: Arc<State>, who: String) -> Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<u64>();
    // Yeni istemci eskisinin yerini alır (eski göndericisi düşer, eski döngü biter)
    *st.ctl.lock().await = Some(tx);
    println!("[+] istemci bağlandı: {who}");

    let (mut rd, mut wr) = s.split();
    let mut ping = interval(PING_EVERY);
    let mut tmp = [0u8; 64];

    let res: Result<()> = loop {
        tokio::select! {
            id = rx.recv() => match id {
                Some(id) => {
                    if let Err(e) = write_line(&mut wr, &format!("CONN {id}")).await {
                        break Err(e);
                    }
                }
                None => break Ok(()),
            },
            _ = ping.tick() => {
                if let Err(e) = write_line(&mut wr, "PING").await {
                    break Err(e);
                }
            }
            r = rd.read(&mut tmp) => match r {
                Ok(0) | Err(_) => break Ok(()),
                Ok(_) => {}
            },
        }
    };

    drop(rx);
    let mut g = st.ctl.lock().await;
    if g.as_ref().map_or(false, |t| t.is_closed()) {
        *g = None;
    }
    println!("[-] istemci ayrıldı: {who}");
    res
}

// ---------------------------------------------------------------- istemci

async fn run_client(server: String, local: String, token: String) -> Result<()> {
    println!("tünel istemcisi: {server} <-> {local}");
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        if let Err(e) = client_session(&server, &local, &token).await {
            eprintln!("[!] {e:#}");
        }
        if started.elapsed() > Duration::from_secs(30) {
            backoff = Duration::from_secs(1);
        }
        eprintln!("    {} sn sonra yeniden denenecek", backoff.as_secs());
        sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn client_session(server: &str, local: &str, token: &str) -> Result<()> {
    let mut s = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(server))
        .await
        .context("sunucuya bağlanma zaman aşımı")?
        .with_context(|| format!("{server} adresine bağlanılamadı"))?;
    s.set_nodelay(true)?;

    timeout(HANDSHAKE_TIMEOUT, async {
        client_auth(&mut s, token).await?;
        write_line(&mut s, "CONTROL").await
    })
    .await
    .context("kimlik doğrulama zaman aşımı")??;

    let reply = timeout(HANDSHAKE_TIMEOUT, read_line(&mut s))
        .await
        .context("sunucu onay vermedi")??;
    if let Some(msg) = reply.strip_prefix("ERR ") {
        bail!("sunucu reddetti: {msg} (token doğru mu?)");
    }
    if reply != "OK" {
        bail!("beklenmeyen cevap: {reply}");
    }
    println!("[+] tünel açık, trafik bekleniyor");

    loop {
        let line = timeout(SERVER_SILENCE_LIMIT, read_line(&mut s))
            .await
            .context("sunucudan uzun süredir ses yok, bağlantı kopmuş olabilir")??;

        if let Some(id) = line.strip_prefix("CONN ") {
            let id: u64 = id.parse().context("geçersiz id")?;
            let (server, local, token) = (server.to_string(), local.to_string(), token.to_string());
            tokio::spawn(async move {
                if let Err(e) = forward(&server, &local, &token, id).await {
                    eprintln!("[!] bağlantı {id}: {e:#}");
                }
            });
        } else if line == "PING" {
            // canlılık sinyali
        } else if let Some(msg) = line.strip_prefix("ERR ") {
            bail!("sunucu reddetti: {msg} (token doğru mu?)");
        }
    }
}

async fn forward(server: &str, local: &str, token: &str, id: u64) -> Result<()> {
    let mut up = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(server))
        .await
        .context("veri kanalı zaman aşımı")??;
    up.set_nodelay(true)?;
    timeout(HANDSHAKE_TIMEOUT, async {
        client_auth(&mut up, token).await?;
        write_line(&mut up, &format!("ACCEPT {id}")).await
    })
    .await
    .context("veri kanalı doğrulama zaman aşımı")??;

    // Yerel servis kapalıysa `up` düşer, ziyaretçi bağlantısı da hemen kapanır.
    let mut loc = TcpStream::connect(local)
        .await
        .with_context(|| format!("yerel servise ({local}) bağlanılamadı"))?;
    loc.set_nodelay(true)?;

    let _ = copy_bidirectional(&mut up, &mut loc).await;
    Ok(())
}

// ---------------------------------------------------------------- giriş

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Server {
            control,
            public,
            block,
            token,
        } => run_server(control, public, token, block).await,
        Cmd::Client {
            server,
            local,
            token,
        } => run_client(server, local, token).await,
    }
}
