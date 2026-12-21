//! HTTP での受け付け（RFC 3161 §3.4）。axum と tokio で作る。
//!
//! `POST /` に `Content-Type: application/timestamp-query` の要求（DER）を送ると、
//! `application/timestamp-reply` の応答（DER）を返す。要求を拒否したときも、RFC 3161 のとおり HTTP 200 で
//! rejection の応答を返す（HTTP のエラーは、HTTP として受け付けられないときだけ）。
//!
//! DoS への備え：
//! - 要求の大きさの上限（`request::MAX_REQUEST_LEN`。超えれば 413）
//! - レート制限（1 秒あたりの要求の数。超えれば 429）
//! - タイムアウト：ヘッダーの受信、本文の受信、接続の長さ（keep-alive を含む）
//! - 同時接続数の上限（超えた接続は、空くまで受け付けを待たせる）
//!
//! 検証データの公開：`HttpOptions::publish_dir` を指定すると、そこに置いた証明書と CRL を
//! `GET /pki/<ファイル名>` で配る（設定の `[publish]`）。
//!
//! TLS は持たない。外に開くときは、前に TLS を終端するリバースプロキシを置く。
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{net::TcpListener, sync::Semaphore};

use crate::{request::MAX_REQUEST_LEN, tsa::Tsa};

/// 要求（TimeStampReq）の Content-Type（RFC 3161 §3.4）。
pub const QUERY_TYPE: &str = "application/timestamp-query";
/// 応答（TimeStampResp）の Content-Type（RFC 3161 §3.4）。
pub const REPLY_TYPE: &str = "application/timestamp-reply";

/// HTTP の設定（CLI の `serve` のオプション）
#[derive(Clone, Debug)]
pub struct HttpOptions {
    /// 1 秒あたりに受け付ける要求の数（全体で。0 なら制限しない）
    pub rate_limit_per_sec: u32,
    /// ヘッダー・本文の受信のタイムアウト
    pub read_timeout: Duration,
    /// 1 つの接続を保つ長さの上限（keep-alive を含む）
    pub connection_timeout: Duration,
    /// 同時接続数の上限
    pub max_connections: usize,
    /// 証明書と CRL を `GET /pki/<ファイル名>` で配るフォルダ
    pub publish_dir: Option<PathBuf>,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            rate_limit_per_sec: 50,
            read_timeout: Duration::from_secs(10),
            connection_timeout: Duration::from_secs(60),
            max_connections: 256,
            publish_dir: None,
        }
    }
}

struct Shared {
    tsa: Mutex<Tsa>,
    opts: HttpOptions,
    /// （窓の始まり、窓の中の要求の数）。1 秒ごとの固定窓で数える
    window: Mutex<(Instant, u32)>,
}

impl Shared {
    fn allow(&self) -> bool {
        let limit = self.opts.rate_limit_per_sec;
        if limit == 0 {
            return true;
        }
        let mut w = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if now.duration_since(w.0) >= Duration::from_secs(1) {
            *w = (now, 0);
        }
        if w.1 >= limit {
            return false;
        }
        w.1 += 1;
        true
    }
}

fn plain(code: StatusCode, msg: &'static str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

/// 配るファイルの大きさの上限
const MAX_PUBLISH_LEN: u64 = 16 * 1024 * 1024;

/// 配るファイルの Content-Type（拡張子で決める。これ以外は配らない）
fn publish_type(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match ext.as_str() {
        "crl" => "application/pkix-crl",
        "der" | "cer" | "crt" => "application/pkix-cert",
        "p7c" => "application/pkcs7-mime",
        "pem" => "application/x-pem-file",
        _ => return None,
    })
}

/// `GET /pki/<name>`：公開フォルダのファイルを返す
async fn publish(s: Arc<Shared>, method: &Method, name: &str) -> Response {
    if method != Method::GET && method != Method::HEAD {
        let mut r = plain(StatusCode::METHOD_NOT_ALLOWED, "use GET\n");
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let not_found = || plain(StatusCode::NOT_FOUND, "not found\n");
    let Some(dir) = &s.opts.publish_dir else {
        return not_found();
    };
    // ファイル名だけを受け付ける（フォルダをたどらせない）
    let safe = !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    let Some(ct) = publish_type(name).filter(|_| safe) else {
        return not_found();
    };
    let path = dir.join(name);
    let read = tokio::task::spawn_blocking(move || match std::fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() <= MAX_PUBLISH_LEN => std::fs::read(&path).ok(),
        _ => None,
    })
    .await;
    let Ok(Some(body)) = read else {
        return not_found();
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ct),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        Body::from(body),
    )
        .into_response()
}

async fn handle(
    State(s): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    if let Some(name) = req.uri().path().strip_prefix("/pki/") {
        let name = name.to_owned();
        return publish(s, req.method(), &name).await;
    }
    if req.method() != Method::POST {
        let mut r = plain(StatusCode::METHOD_NOT_ALLOWED, "use POST\n");
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return r;
    }
    let ct_ok = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(QUERY_TYPE));
    if !ct_ok {
        return plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/timestamp-query\n",
        );
    }
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_REQUEST_LEN as u64) {
        return plain(StatusCode::PAYLOAD_TOO_LARGE, "request too large\n");
    }
    if !s.allow() {
        let mut r = plain(StatusCode::TOO_MANY_REQUESTS, "too many requests\n");
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        eprintln!("{peer} 429 レート制限");
        return r;
    }
    let body: Bytes = match tokio::time::timeout(
        s.opts.read_timeout,
        to_bytes(req.into_body(), MAX_REQUEST_LEN),
    )
    .await
    {
        Err(_) => return plain(StatusCode::REQUEST_TIMEOUT, "request timeout\n"),
        // 上限を超えた本文（Content-Length なしの chunked など）もここに来る
        Ok(Err(_)) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "request too large\n"),
        Ok(Ok(b)) => b,
    };
    // 署名は CPU を使うので、非同期の実行を止めないよう別のスレッドで行う
    let s2 = s.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut tsa = s2
            .tsa
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tsa.respond(&body)
    })
    .await;
    let (resp, issued) = match result {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{peer} 500 内部の失敗: {e}");
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n");
        }
    };
    match &issued {
        Some(i) => eprintln!(
            "{peer} 発行 通番 0x{:x} ポリシー {} {} {} バイト",
            i.serial,
            i.policy,
            i.algorithm.name(),
            resp.len()
        ),
        None => eprintln!("{peer} 拒否（rejection の応答を返した）"),
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, REPLY_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(resp),
    )
        .into_response()
}

/// ルーター（`POST /`、`GET /pki/<ファイル名>`）
pub fn router(tsa: Tsa, opts: HttpOptions) -> Router {
    let shared = Arc::new(Shared {
        tsa: Mutex::new(tsa),
        opts,
        window: Mutex::new((Instant::now(), 0)),
    });
    Router::new()
        .route("/", any(handle))
        .route("/pki/{name}", any(handle))
        .fallback(|| async { plain(StatusCode::NOT_FOUND, "not found (POST to /)\n") })
        .with_state(shared)
}

/// `listener` で受け付ける。`shutdown` が終わると新しい接続の受け付けをやめて戻る。
/// 1つの接続の受け付けの失敗はログに出して続ける（エラーにしない）。
///
/// # Errors
///
/// - 同時接続数のセマフォが閉じられたとき、または接続ごとのサービスを作れないとき
///   （どちらもこの関数の中では起こらない：セマフォは閉じず、サービスの作成は失敗しないため）
pub async fn serve(
    listener: TcpListener,
    tsa: Tsa,
    opts: HttpOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let app = router(tsa, opts.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let slots = Arc::new(Semaphore::new(opts.max_connections));
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            () = &mut shutdown => return Ok(()),
            p = slots.clone().acquire_owned() => p?,
        };
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => return Ok(()),
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("接続を受け付けられません: {e}");
                    continue;
                }
            },
        };
        let mut make = app.clone();
        let svc = tower::Service::call(&mut make, peer).await?;
        let opts = opts.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut b = hyper::server::conn::http1::Builder::new();
            b.timer(TokioTimer::new())
                .header_read_timeout(opts.read_timeout)
                .max_buf_size(64 * 1024);
            let conn = b.serve_connection(TokioIo::new(stream), TowerToHyperService::new(svc));
            if tokio::time::timeout(opts.connection_timeout, conn)
                .await
                .is_err()
            {
                // 長すぎる接続は切る（keep-alive で居座るものを含む）
            }
        });
    }
}
