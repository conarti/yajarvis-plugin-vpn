//! Официальный плагин YaJarvis «VPN»: процесс, который говорит с ядром по JSON-RPC через stdio.
mod wireguard;
mod xray;
use jarvis_plugin_sdk::process::rpc::{PROTOCOL, Peer, Result};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::OnceCell;

type Callback = Arc<
    dyn Fn(String, Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result> + Send>>
        + Send
        + Sync,
>;

enum SubTunnel {
    WireGuard(wireguard::Tunnel),
    Xray(xray::Tunnel),
}

impl SubTunnel {
    async fn stop(self) {
        match self {
            Self::WireGuard(wg) => drop(wg),
            Self::Xray(x) => x.stop().await,
        }
    }
}

struct Plugin(jarvis_vpn::Vpn, tokio::sync::Mutex<Option<SubTunnel>>);

impl Plugin {
    fn start(id: &str, peer: Peer, params: &Value) -> std::result::Result<Self, String> {
        if id != "vpn" {
            return Err(format!("Этот исполняемый файл не содержит плагин {id}"));
        }
        let services: Callback = Arc::new(move |method, params| {
            let peer = peer.clone();
            Box::pin(async move {
                let timeout = if method == "voice.brain" { 45 } else { 20 };
                peer.call(&method, params, Duration::from_secs(timeout)).await
            })
        });
        let _ = (&services, params);
        Ok(Self(jarvis_vpn::Vpn::new(), Default::default()))
    }

    async fn request(&self, peer: Peer, method: &str, params: Value) -> Result {
        let _ = &peer;
        let plugin = &self.0;
        #[allow(unreachable_patterns)]
        match method {
            "vpn" => {
                let mut sub = self.1.lock().await;
                if let Some(raw) = wireguard::profile(&params) {
                    if let Some(SubTunnel::WireGuard(current)) = sub.as_ref() {
                        if current.matches(raw) {
                            return Ok(current.snapshot());
                        }
                    }
                    let next = wireguard::Tunnel::open(raw).await?;
                    let _ = plugin.request(json!({ "link": "" })).await;
                    if let Some(old) = sub.take() {
                        old.stop().await;
                    }
                    let reply = next.snapshot();
                    *sub = Some(SubTunnel::WireGuard(next));
                    Ok(reply)
                } else if let Some(raw) = xray::profile(&params) {
                    if let Some(SubTunnel::Xray(current)) = sub.as_mut() {
                        if current.matches(raw) {
                            return Ok(current.snapshot());
                        }
                    }
                    let mut next = xray::Tunnel::open(raw).await?;
                    let _ = plugin.request(json!({ "link": "" })).await;
                    if let Some(old) = sub.take() {
                        old.stop().await;
                    }
                    let reply = next.snapshot();
                    *sub = Some(SubTunnel::Xray(next));
                    Ok(reply)
                } else {
                    let reply = plugin.request(params).await?;
                    if let Some(old) = sub.take() {
                        old.stop().await;
                    }
                    Ok(reply)
                }
            }
            "vpn.validate" if wireguard::profile(&params).is_some() => {
                wireguard::validate(wireguard::profile(&params).unwrap())
            }
            "vpn.validate" if xray::profile(&params).is_some() => {
                xray::validate(xray::profile(&params).unwrap()).await
            }
            "vpn.probe" if wireguard::profile(&params).is_some() => {
                Err("Проверяйте WireGuard кнопкой «Проверить связь» после подключения.".into())
            }
            "vpn.probe" if xray::profile(&params).is_some() => xray::probe(params).await,
            "vpn.validate" => jarvis_vpn::Vpn::validate(params),
            "vpn.probe" => jarvis_vpn::Vpn::probe(params).await,
            _ => Err(format!("Плагин не поддерживает метод {method}")),
        }
    }

    async fn stop(&self) {
        if let Some(old) = self.1.lock().await.take() {
            old.stop().await;
        }
        self.0.stop().await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    init_logger();
    let plugin = Arc::new(OnceCell::<Plugin>::new());
    let endpoint = Peer::open(
        tokio::io::stdin(),
        tokio::io::stdout(),
        Box::new(move |peer, method, params| {
            let plugin = plugin.clone();
            Box::pin(async move {
                if method == "init" {
                    if params["api"] != PROTOCOL {
                        return Err("Несовместимый API ядра".into());
                    }
                    let id = params["id"].as_str().ok_or("Нет идентификатора плагина")?;
                    plugin.get_or_try_init(|| async { Plugin::start(id, peer, &params) }).await?;
                    return Ok(json!({"api":PROTOCOL}));
                }
                let plugin = plugin.get().ok_or("Плагин ещё не запущен")?;
                if method == "shutdown" {
                    plugin.stop().await;
                    return Ok(Value::Null);
                }
                plugin.request(peer, &method, params).await
            })
        }),
    );
    endpoint.closed().await;
}

struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
            || (metadata.level() == log::Level::Info && metadata.target().starts_with("jarvis_youtube"))
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("{}", record.args());
        }
    }
    fn flush(&self) {}
}

fn init_logger() {
    static LOGGER: StderrLogger = StderrLogger;
    let _ = log::set_logger(&LOGGER).map(|()| log::set_max_level(log::LevelFilter::Info));
}
