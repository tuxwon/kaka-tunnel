//! tunel v2: CGNAT arkasındaki bir yerel servisi, statik IP'li bir sunucu üzerinden yayınlayan ters tünel.
//!
//! İstemci sunucuya önceden birkaç hazır bağlantı açık tutar (havuz). Ziyaretçi gelince
//! sunucu hazır bir bağlantıyı alır ve doğrudan bağlar; ek el sıkışma beklenmez.
//!
//! VDS'te : tunel server --token GIZLI
//! PC'de  : tunel client --server VDS_IP:7000 --local 127.0.0.1:8000 --token GIZLI

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha2::Sha256;
use socket2::{SockRef, TcpKeepalive};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{copy_bidirectional_with_sizes, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, Notify},
    time::{sleep, timeout, timeout_at},
};

type HmacSha256 = Hmac<Sha256>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Hazır bağlantı kalmadıysa ziyaretçi en fazla bu kadar bekler
const VISITOR_WAIT: Duration = Duration::from_secs(5);
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BUF: usize = 64 * 1024;

#[derive(Parser)]
#[command(name = "tunel", version, about = "Basit ve hızlı ters TCP tüneli (CGNAT arkasını internete açar)")]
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
        /// Sunucuda hazır bekletilen bağlantı sayısı (aynı anda gelen ziyaretçi sayısına göre artırılabilir)
        #[arg(long, default_value_t = 16)]
        pool: usize,
    },
}

// ---------------------------------------------------------------- yardımcılar

/// TCP_NODELAY + keepalive. Keepalive, sessizce ölen bağlantıları (CGNAT zaman aşımı,
/// kablo çekilmesi) birkaç on saniye içinde fark etmemizi sağlar.
fn tune(s: &TcpStream, keepalive_idle_secs: u64) {
    let _ = s.set_nodelay(true);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(keepalive_idle_secs))
        .with_interval(Duration::from_secs(5));
    #[cfg(target_os = "linux")]
    let ka = ka.with_retries(3);
    let _ = SockRef::from(s).set_tcp_keepalive(&ka);
}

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
    let mut b = Vec::with_capacity(line.len() + 1);
    b.extend_from_slice(line.as_bytes());
    b.push(b'\n');
    w.write_all(&b).await?;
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
/// Adım adım ilerler (istemci cevabı beklemeden başka şey göndermez), böylece red mesajı kaybolmaz.
async fn server_auth(s: &mut TcpStream, token: &str) -> Result<()> {
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    write_line(s, &format!("CHALLENGE {}", hex(&challenge))).await?;

    let line = read_line(s).await?;
    let ok = line
        .strip_prefix("AUTH ")
        .and_then(unhex)
        .map_or(false, |resp| {
            let mut mac = new_mac(token);
            mac.update(&challenge);
            mac.verify_slice(&resp).is_ok()
        });
    if !ok {
        let _ = write_line(s, "ERR yetkisiz").await;
        bail!("yanlış token veya geçersiz istemci");
    }
    write_line(s, "OK").await
}

async fn client_auth(s: &mut TcpStream, token: &str) -> Result<()> {
    let line = read_line(s).await?;
    let challenge = line
        .strip_prefix("CHALLENGE ")
        .and_then(unhex)
        .ok_or_else(|| anyhow!("sunucu bir tünel sunucusu gibi cevap vermedi"))?;
    let mut mac = new_mac(token);
    mac.update(&challenge);
    write_line(s, &format!("AUTH {}", hex(&mac.finalize().into_bytes()))).await?;

    let reply = read_line(s).await?;
    if reply == "OK" {
        Ok(())
    } else if let Some(m) = reply.strip_prefix("ERR ") {
        bail!("sunucu reddetti: {m} (token doğru mu?)")
    } else {
        bail!("beklenmeyen cevap: {reply}")
    }
}

// ---------------------------------------------------------------- sunucu

/// İstemcinin önceden açtığı, ziyaretçi bekleyen bağlantılar.
/// Her eleman, bir worker görevine ziyaretçiyi teslim etmeye yarayan kanaldır.
struct Pool {
    q: Mutex<VecDeque<oneshot::Sender<TcpStream>>>,
    notify: Notify,
    last_reg: Mutex<Option<Instant>>,
}

/// IPv4 adresin ilk oktedi engel listesindeyse true (IPv4-mapped IPv6 de dahil).
fn is_blocked(ip: IpAddr, block: &[u8]) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => block.contains(&v4.octets()[0]),
        IpAddr::V6(_) => false,
    }
}

async fn run_server(control: String, public: String, token: String, block: Vec<u8>) -> Result<()> {
    let ctl = TcpListener::bind(&control)
        .await
        .with_context(|| format!("{control} dinlenemedi"))?;
    let publ = TcpListener::bind(&public)
        .await
        .with_context(|| format!("{public} dinlenemedi (port kullanımda veya yetki yok?)"))?;

    println!("tünel sunucusu hazır");
    println!("  istemci portu : {control}");
    println!("  public port   : {public}");
    let list: Vec<String> = block.iter().map(|o| format!("{o}.x.x.x")).collect();
    println!(
        "  engellenen    : {}",
        if list.is_empty() { "yok".into() } else { list.join(", ") }
    );

    let pool = Arc::new(Pool {
        q: Mutex::new(VecDeque::new()),
        notify: Notify::new(),
        last_reg: Mutex::new(None),
    });

    tokio::select! {
        r = public_loop(publ, pool.clone(), block) => r,
        r = control_loop(ctl, pool, Arc::new(token)) => r,
    }
}

async fn public_loop(l: TcpListener, pool: Arc<Pool>, block: Vec<u8>) -> Result<()> {
    loop {
        let (conn, addr) = match l.accept().await {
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
        tune(&conn, 60);
        tokio::spawn(dispatch(pool.clone(), conn));
    }
}

async fn control_loop(l: TcpListener, pool: Arc<Pool>, token: Arc<String>) -> Result<()> {
    loop {
        let (s, addr) = match l.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("control accept hatası: {e}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (pool, token) = (pool.clone(), token.clone());
        tokio::spawn(async move {
            if let Err(e) = handle_worker(s, pool, token, addr).await {
                eprintln!("[!] {addr}: {e:#}");
            }
        });
    }
}

/// Ziyaretçiyi hazır bir worker'a verir. Hazır worker yoksa kısa süre bekler.
async fn dispatch(pool: Arc<Pool>, mut visitor: TcpStream) {
    let deadline = tokio::time::Instant::now() + VISITOR_WAIT;
    loop {
        // Önce bildirime abone ol, sonra havuza bak: arada gelen worker kaçmaz.
        let notified = pool.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        // En son eklenen en tazedir, onu tercih et.
        let slot = pool.q.lock().unwrap().pop_back();
        match slot {
            Some(tx) => match tx.send(visitor) {
                Ok(()) => return,
                // Worker bu arada ölmüş: ziyaretçiyi geri al, sıradakini dene
                Err(back) => visitor = back,
            },
            None => {
                if timeout_at(deadline, notified).await.is_err() {
                    return; // zamanında worker gelmedi, ziyaretçi düşer
                }
            }
        }
    }
}

async fn handle_worker(
    mut s: TcpStream,
    pool: Arc<Pool>,
    token: Arc<String>,
    who: SocketAddr,
) -> Result<()> {
    tune(&s, 10);

    let cmd = timeout(HANDSHAKE_TIMEOUT, async {
        server_auth(&mut s, &token).await?;
        read_line(&mut s).await
    })
    .await
    .context("el sıkışma zaman aşımı")??;
    if cmd != "WORKER" {
        bail!("bilinmeyen komut: {cmd}");
    }

    // Havuza kaydol
    let (tx, mut rx) = oneshot::channel::<TcpStream>();
    {
        let mut q = pool.q.lock().unwrap();
        q.retain(|t| !t.is_closed()); // ölü kayıtları temizle
        q.push_back(tx);
        let mut lr = pool.last_reg.lock().unwrap();
        if lr.map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
            println!("[+] istemci bağlandı: {who}");
        }
        *lr = Some(Instant::now());
    }
    pool.notify.notify_one();

    // Ziyaretçi gelene kadar bekle. Boştayken istemci hiçbir şey göndermez,
    // yani okuma sonucu (kapanma veya hata) bağlantının öldüğü anlamına gelir.
    let mut probe = [0u8; 1];
    let mut visitor = tokio::select! {
        v = &mut rx => match v {
            Ok(v) => v,
            Err(_) => return Ok(()),
        },
        _ = s.read(&mut probe) => {
            // Tam bu sırada bir ziyaretçi teslim edildiyse kaybetme, başka worker'a ver
            rx.close();
            if let Ok(v) = rx.try_recv() {
                tokio::spawn(dispatch(pool.clone(), v));
            }
            return Ok(());
        }
    };

    if write_line(&mut s, "GO").await.is_err() {
        tokio::spawn(dispatch(pool, visitor));
        return Ok(());
    }
    let _ = copy_bidirectional_with_sizes(&mut visitor, &mut s, BUF, BUF).await;
    Ok(())
}

// ---------------------------------------------------------------- istemci

struct Client {
    server: String,
    local: String,
    token: String,
    /// Log gürültüsünü azaltmak için durum değişimlerini izler
    connected: AtomicBool,
    local_ok: AtomicBool,
}

async fn run_client(server: String, local: String, token: String, pool: usize) -> Result<()> {
    let pool = pool.max(1);
    println!("tünel istemcisi: {server} <-> {local} (havuz: {pool})");
    let c = Arc::new(Client {
        server,
        local,
        token,
        connected: AtomicBool::new(false),
        local_ok: AtomicBool::new(true),
    });
    for id in 0..pool {
        tokio::spawn(slot(id, c.clone()));
        sleep(Duration::from_millis(20)).await;
    }
    std::future::pending::<()>().await;
    Ok(())
}

/// Her slot sürekli bir hazır bağlantı bekletir. Ziyaretçi gelince o bağlantı kullanılır
/// ve slot hemen yenisini açar; havuz hep dolu kalır. Hata olursa kendi kendine yeniden dener.
async fn slot(id: usize, c: Arc<Client>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match idle_worker(&c, &mut backoff).await {
            Ok(stream) => {
                let c2 = c.clone();
                tokio::spawn(async move { bridge(stream, c2).await });
            }
            Err(e) => {
                let was_connected = c.connected.swap(false, Ordering::Relaxed);
                if was_connected || id == 0 {
                    eprintln!("[!] {e:#}");
                    if id == 0 {
                        eprintln!("    {} sn sonra yeniden denenecek", backoff.as_secs());
                    }
                }
                let jitter = rand::thread_rng().gen_range(0..500u64);
                sleep(backoff + Duration::from_millis(jitter)).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
        }
    }
}

/// Sunucuya bağlanır, kaydolur ve ziyaretçi gelip "GO" diyene kadar bekler.
async fn idle_worker(c: &Client, backoff: &mut Duration) -> Result<TcpStream> {
    let mut s = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&c.server))
        .await
        .context("sunucuya bağlanma zaman aşımı")?
        .with_context(|| format!("{} adresine bağlanılamadı", c.server))?;
    tune(&s, 10);

    timeout(HANDSHAKE_TIMEOUT, async {
        client_auth(&mut s, &c.token).await?;
        write_line(&mut s, "WORKER").await
    })
    .await
    .context("kimlik doğrulama zaman aşımı")??;

    *backoff = Duration::from_secs(1);
    if !c.connected.swap(true, Ordering::Relaxed) {
        println!("[+] tünel açık, trafik bekleniyor");
    }

    // Sınırsız bekle: kopma durumunu keepalive yakalar ve buradan hata döner.
    let line = read_line(&mut s).await?;
    if line != "GO" {
        bail!("beklenmeyen mesaj: {line}");
    }
    Ok(s)
}

/// Ziyaretçiyle gelen bağlantıyı yerel servise bağlar.
async fn bridge(mut up: TcpStream, c: Arc<Client>) {
    match timeout(LOCAL_CONNECT_TIMEOUT, TcpStream::connect(&c.local)).await {
        Ok(Ok(mut loc)) => {
            let _ = loc.set_nodelay(true);
            if !c.local_ok.swap(true, Ordering::Relaxed) {
                println!("[+] yerel servis tekrar erişilebilir");
            }
            let _ = copy_bidirectional_with_sizes(&mut up, &mut loc, BUF, BUF).await;
        }
        _ => {
            // up düşer, ziyaretçi bağlantısı kapanır
            if c.local_ok.swap(false, Ordering::Relaxed) {
                eprintln!("[!] yerel servise ({}) bağlanılamıyor", c.local);
            }
        }
    }
}

// ---------------------------------------------------------------- giriş

// Tek thread'li asenkron çalışma: tüm bağlantılar tek bir olay döngüsünde yürür
// (ziyaretçi başına thread açılmaz, thread'ler arası kilit/geçiş maliyeti yoktur).
#[tokio::main(flavor = "current_thread")]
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
            pool,
        } => run_client(server, local, token, pool).await,
    }
}
