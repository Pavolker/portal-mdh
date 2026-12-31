use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderValue, StatusCode, Uri},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, net::SocketAddr, sync::Arc};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Book {
    pub id: serde_json::Value,
    #[serde(default)]
    pub volume_num: Option<u32>,
    #[serde(default)]
    pub num: Option<String>,
    pub code: String,
    pub serie_key: String,
    pub serie_name: String,
    pub serie_badge_class: String,
    pub author: String,
    pub author_life: String,
    pub title: String,
    #[serde(default)]
    pub original_title: Option<String>,
    pub hook: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub why_read: Vec<String>,
    #[serde(default)]
    pub quote: Option<String>,
    pub cover_img: String,
    pub pdf_path: String,
    pub pages_approx: String,
    pub original_lang: String,
    pub time_read: String,
    #[serde(default)]
    pub is_pre_socratico: Option<bool>,
    #[serde(default)]
    pub price: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Purchase {
    payment_id: String,
    book_code: String,
    email: String,
    status: String,
    created_at: u64,
}

#[derive(Debug, Clone)]
struct R2Config {
    access_key: String,
    secret_key: String,
    endpoint: String, // ex.: https://ACCOUNT_ID.r2.cloudflarestorage.com
    bucket: String,
}

type HmacSha256 = Hmac<Sha256>;

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Gera uma URL pré-assinada (SigV4) para um objeto do R2/S3.
fn presign_get(r2: &R2Config, key: &str, expires_secs: u32) -> String {
    let region = "auto";
    let service = "s3";
    let host = r2
        .endpoint
        .trim_start_matches("https://")
        .trim_start_matches("http://");

    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();

    let encoded_key = key.split('/').map(urlencode).collect::<Vec<_>>().join("/");
    let canonical_uri = format!("/{}/{}", r2.bucket, encoded_key);

    let credential = format!(
        "{}/{}/{}/{}/aws4_request",
        r2.access_key, date_stamp, region, service
    );

    let canonical_query = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={}&X-Amz-Expires={}&X-Amz-SignedHeaders=host",
        urlencode(&credential),
        amz_date,
        expires_secs
    );

    let canonical_headers = format!("host:{}\n", host);
    let canonical_request = format!(
        "GET\n{}\n{}\n{}\nhost\nUNSIGNED-PAYLOAD",
        canonical_uri, canonical_query, canonical_headers
    );

    let scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        scope,
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let mut mac = HmacSha256::new_from_slice(format!("AWS4{}", r2.secret_key).as_bytes())
        .expect("chave hmac válida");
    mac.update(date_stamp.as_bytes());
    let k_date = mac.finalize().into_bytes();
    let mut mac = HmacSha256::new_from_slice(&k_date).expect("chave hmac válida");
    mac.update(region.as_bytes());
    let k_region = mac.finalize().into_bytes();
    let mut mac = HmacSha256::new_from_slice(&k_region).expect("chave hmac válida");
    mac.update(service.as_bytes());
    let k_service = mac.finalize().into_bytes();
    let mut mac = HmacSha256::new_from_slice(&k_service).expect("chave hmac válida");
    mac.update(b"aws4_request");
    let k_signing = mac.finalize().into_bytes();

    let mut mac = HmacSha256::new_from_slice(&k_signing).expect("chave hmac válida");
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());

    format!(
        "https://{}/{}/{}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={}&X-Amz-Expires={}&X-Amz-SignedHeaders=host&X-Amz-Signature={}",
        host,
        r2.bucket,
        encoded_key,
        urlencode(&credential),
        amz_date,
        expires_secs,
        signature
    )
}

async fn cover_redirect(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = uri.path().trim_start_matches('/');
    if let Some(r2) = &state.r2 {
        let url = presign_get(r2, key, 3600);
        return Redirect::temporary(&url).into_response();
    }
    // Sem R2 configurado (uso local): serve o arquivo do disco
    match tokio::fs::read(key).await {
        Ok(bytes) => bytes.into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Capa não encontrada").into_response(),
    }
}

struct AppState {
    books: Vec<Book>,
    catalogo_json: String,
    mp_token: String,
    base_url: String,
    purchases: Mutex<Vec<Purchase>>,
    purchases_path: String,
    r2: Option<R2Config>,
}

const INDEX_HTML: &str = include_str!("../templates/index.html");

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_purchases(path: &str) -> Vec<Purchase> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_purchases(path: &str, purchases: &[Purchase]) {
    if let Ok(s) = serde_json::to_string_pretty(purchases) {
        let _ = fs::write(path, s);
    }
}

fn h(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn home() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn api_catalogo(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        state.catalogo_json.clone(),
    )
}

#[derive(Deserialize)]
struct CheckoutRequest {
    code: String,
}

#[derive(Serialize)]
struct CheckoutResponse {
    init_point: String,
    preference_id: String,
}

#[derive(Serialize)]
struct MpItem {
    title: String,
    quantity: u32,
    currency_id: String,
    unit_price: f64,
    description: String,
}

#[derive(Serialize)]
struct MpBackUrls {
    success: String,
    failure: String,
    pending: String,
}

#[derive(Serialize)]
struct MpPreference {
    items: Vec<MpItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    back_urls: Option<MpBackUrls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_return: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notification_url: Option<String>,
    external_reference: String,
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        serde_json::json!({ "error": msg }).to_string(),
    )
        .into_response()
}

async fn api_checkout(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CheckoutRequest>,
) -> Response {
    let code_norm = req.code.trim().to_ascii_lowercase();
    let book = state
        .books
        .iter()
        .find(|b| b.code.to_ascii_lowercase() == code_norm)
        .cloned();

    let Some(book) = book else {
        return json_err(StatusCode::NOT_FOUND, "Livro não encontrado.");
    };

    let Some(price) = book.price else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Este livro ainda não tem preço configurado.",
        );
    };

    if price <= 0.0 {
        return json_err(StatusCode::BAD_REQUEST, "Preço inválido para este livro.");
    }

    // O Mercado Pago descarta URLs apontando para localhost (back_urls e
    // notification_url). Só enviamos quando a URL base é pública.
    let is_local = state.base_url.contains("localhost") || state.base_url.contains("127.0.0.1");
    let (back_urls, auto_return, notification_url) = if is_local {
        (None, None, None)
    } else {
        (
            Some(MpBackUrls {
                success: format!("{}/obrigado", state.base_url),
                failure: format!("{}/obrigado?status=failure", state.base_url),
                pending: format!("{}/obrigado?status=pending", state.base_url),
            }),
            Some("approved".to_string()),
            Some(format!("{}/api/notifications", state.base_url)),
        )
    };

    let preference = MpPreference {
        items: vec![MpItem {
            title: format!("{} — {}", book.code, book.title),
            quantity: 1,
            currency_id: "BRL".to_string(),
            unit_price: price,
            description: format!("E-book (PDF) · {} · {}", book.serie_name, book.author),
        }],
        back_urls,
        auto_return,
        notification_url,
        external_reference: book.code.clone(),
    };

    let client = reqwest::Client::new();
    let resp = match client
        .post("https://api.mercadopago.com/checkout/preferences")
        .bearer_auth(&state.mp_token)
        .json(&preference)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_GATEWAY,
                &format!("Falha ao falar com o Mercado Pago: {e}"),
            )
        }
    };

    let status = resp.status();
    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => serde_json::Value::Null,
    };

    if !status.is_success() {
        let msg = body["message"]
            .as_str()
            .unwrap_or("Erro desconhecido do Mercado Pago.");
        return json_err(StatusCode::BAD_GATEWAY, &format!("Mercado Pago: {msg}"));
    }

    let init_point = body["init_point"].as_str().unwrap_or("");
    let preference_id = body["id"].as_str().unwrap_or("");

    if init_point.is_empty() {
        return json_err(
            StatusCode::BAD_GATEWAY,
            "Resposta do Mercado Pago sem init_point.",
        );
    }

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        Json(CheckoutResponse {
            init_point: init_point.to_string(),
            preference_id: preference_id.to_string(),
        }),
    )
        .into_response()
}

/// Consulta o Mercado Pago pelo status do pagamento e, se aprovado,
/// registra a compra (e-mail + livro + payment_id).
async fn record_payment(state: &Arc<AppState>, payment_id: &str) -> Option<Purchase> {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("https://api.mercadopago.com/v1/payments/{payment_id}"))
        .bearer_auth(&state.mp_token)
        .send()
        .await
        .ok()?;
    let payment: serde_json::Value = resp.json().await.ok()?;

    let status = payment["status"].as_str()?.to_string();
    let book_code = payment["external_reference"].as_str()?.to_string();
    let email = payment["payer"]["email"].as_str().unwrap_or("").to_string();

    let purchase = Purchase {
        payment_id: payment_id.to_string(),
        book_code,
        email,
        status: status.clone(),
        created_at: now_secs(),
    };

    if status == "approved" {
        let mut purchases = state.purchases.lock().await;
        if !purchases.iter().any(|p| p.payment_id == payment_id) {
            purchases.push(purchase.clone());
            save_purchases(&state.purchases_path, &purchases);
        }
    }

    Some(purchase)
}

/// Webhook do Mercado Pago: recebe { type, data.id } e registra o pagamento.
async fn api_notifications(State(state): State<Arc<AppState>>, body: String) -> Response {
    let json: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::OK.into_response(),
    };

    let Some(payment_id) = json["data"]["id"].as_str() else {
        return StatusCode::OK.into_response();
    };

    let _ = record_payment(&state, payment_id).await;

    // Sempre responde 200 para o MP não reenviar indefinidamente.
    StatusCode::OK.into_response()
}

fn render_download_card(book: &Book, payment_id: &str, base_url: &str) -> String {
    let url = format!("{}/download/{}?pay={}", base_url, book.code, payment_id);
    format!(
        r#"<div class="dl">
            <img src="{cover}" alt="">
            <div>
              <b>{title}</b>
              <small>{code} · {author}</small>
              <a class="btn" href="{url}">⬇ Baixar PDF</a>
            </div>
          </div>"#,
        cover = h(&book.cover_img),
        title = h(&book.title),
        code = h(&book.code),
        author = h(&book.author),
        url = h(&url),
    )
}

fn page_shell(inner: String) -> String {
    format!(
        r#"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Obrigado · Editora MDH</title>
<style>
  :root {{ --forest:#1F4B38; --gold:#A66E1E; --ink:#1E2420; --card:#FFFFFF; --bg:#F5F1E8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--ink); }}
  .wrap {{ max-width:640px; margin:0 auto; padding:40px 20px; }}
  .card {{ background:var(--card); border-radius:10px; padding:28px; box-shadow:0 4px 24px rgba(0,0,0,.06); }}
  h1 {{ font-size:24px; margin:0 0 8px; }}
  p {{ color:#444; line-height:1.6; }}
  .btn {{ display:inline-flex; align-items:center; gap:8px; background:var(--forest); color:#fff; text-decoration:none; font-weight:700; padding:12px 20px; border-radius:6px; margin-top:10px; }}
  .btn:hover {{ background:#163829; }}
  .dl {{ display:flex; gap:14px; align-items:center; border:1px solid #e4ddd0; border-radius:8px; padding:14px; margin-top:12px; }}
  .dl img {{ width:64px; height:92px; object-fit:cover; border-radius:4px; background:#eee; }}
  .dl b {{ display:block; margin-bottom:4px; }}
  .dl small {{ color:#777; display:block; margin-bottom:8px; }}
  .dl .btn {{ margin-top:0; padding:9px 14px; font-size:14px; }}
  form {{ margin-top:18px; }}
  input {{ width:100%; padding:12px; border:1px solid #ccc; border-radius:6px; font-size:16px; }}
  input[type=submit] {{ width:auto; background:var(--gold); color:#fff; border:none; font-weight:700; cursor:pointer; }}
  .badge {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; }}
  .ok {{ background:#e7f4ec; color:#1F4B38; }}
  .warn {{ background:#fdf3e2; color:#8a5a15; }}
  .err {{ background:#fdecec; color:#a33; }}
</style>
</head>
<body>
  <div class="wrap"><div class="card">{inner}</div></div>
</body>
</html>"#,
        inner = inner
    )
}

/// Página de retorno/obrigado: mostra o download após o pagamento aprovado,
/// ou um formulário para o comprador buscar suas compras pelo e-mail.
async fn page_obrigado(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    // 1) Redirecionamento do Mercado Pago com payment_id
    if let Some(payment_id) = params.get("payment_id") {
        match record_payment(&state, payment_id).await {
            Some(p) if p.status == "approved" => {
                let book = state.books.iter().find(|b| b.code == p.book_code);
                let content = match book {
                    Some(b) => format!(
                        r#"<span class="badge ok">Pagamento aprovado ✓</span>
                        <h1>Obrigado pela compra!</h1>
                        <p>Seu e-book já está liberado para download.</p>
                        {card}
                        <p><small>Enviaremos um e-mail de confirmação para <b>{email}</b> em breve.</small></p>"#,
                        card = render_download_card(b, &p.payment_id, &state.base_url),
                        email = h(&p.email),
                    ),
                    None => format!(
                        r#"<span class="badge ok">Pagamento aprovado ✓</span>
                        <h1>Obrigado!</h1><p>Sua compra foi confirmada.</p>"#
                    ),
                };
                return Html(page_shell(content));
            }
            Some(p) if p.status == "pending" || p.status == "in_process" => {
                return Html(page_shell(
                    r#"<span class="badge warn">Aguardando confirmação…</span>
                    <h1>Pagamento em processamento</h1>
                    <p>Assim que o pagamento for aprovado, seu e-book será liberado aqui. Guarde o link desta página.</p>"#
                        .to_string(),
                ));
            }
            _ => {
                return Html(page_shell(
                    r#"<span class="badge err">Pagamento não aprovado</span>
                    <h1>Não foi possível concluir</h1>
                    <p>Se o valor foi debitado, ele será estornado automaticamente. Tente novamente.</p>"#
                        .to_string(),
                ));
            }
        }
    }

    // 2) Busca por e-mail
    if let Some(email) = params.get("email") {
        let email_norm = email.trim().to_ascii_lowercase();
        let purchases = state.purchases.lock().await;
        let mut cards = String::new();
        for p in purchases.iter() {
            if p.email.to_ascii_lowercase() == email_norm && p.status == "approved" {
                if let Some(book) = state.books.iter().find(|b| b.code == p.book_code) {
                    cards.push_str(&render_download_card(book, &p.payment_id, &state.base_url));
                }
            }
        }
        let content = if cards.is_empty() {
            r#"<h1>Nenhuma compra encontrada</h1>
            <p>Não achamos compras aprovadas para esse e-mail. Confira se digitou o mesmo e-mail usado no pagamento.</p>"#
                .to_string()
        } else {
            format!(
                r#"<h1>Seus e-books</h1><p>Estes são os livros liberados para <b>{email}</b>:</p>{cards}"#,
                email = h(email),
                cards = cards
            )
        };
        return Html(page_shell(content));
    }

    // 3) Formulário de e-mail (fallback)
    let content = r#"<h1>Já pagou?</h1>
        <p>Digite o e-mail que você usou no pagamento para recuperar seus e-books.</p>
        <form method="get" action="/obrigado">
          <input type="email" name="email" placeholder="seu@email.com" required>
          <input type="submit" value="Buscar meus livros">
        </form>"#.to_string();
    Html(page_shell(content))
}

/// Download do PDF, liberado apenas para compra aprovada.
async fn download(
    State(state): State<Arc<AppState>>,
    Path(code): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let payment_id = params.get("pay").cloned().unwrap_or_default();

    let approved = {
        let purchases = state.purchases.lock().await;
        purchases.iter().any(|p| {
            p.book_code == code && p.payment_id == payment_id && p.status == "approved"
        })
    };

    if !approved {
        return json_err(
            StatusCode::FORBIDDEN,
            "Compra não encontrada ou pagamento ainda não aprovado.",
        );
    }

    let book = state.books.iter().find(|b| b.code == code).cloned();
    let Some(book) = book else {
        return json_err(StatusCode::NOT_FOUND, "Livro não encontrado.");
    };

    // Se o R2 estiver configurado, redireciona para uma URL pré-assinada (expira em 15 min).
    if let Some(r2) = &state.r2 {
        let url = presign_get(r2, &book.pdf_path, 900);
        return Redirect::temporary(&url).into_response();
    }

    let bytes = match tokio::fs::read(&book.pdf_path).await {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Falha ao ler o PDF."),
    };

    let safe_title = book
        .title
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>();
    let filename = format!("{}-{}.pdf", book.code, safe_title);

    let mut resp = bytes.into_response();
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", filename)) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    let raw = fs::read_to_string("catalogo_mdh.json")
        .expect("Falha ao ler catalogo_mdh.json na raiz do projeto");
    let books: Vec<Book> =
        serde_json::from_str(&raw).expect("Falha ao fazer parse de catalogo_mdh.json");

    let catalogo_json = serde_json::to_string(&books).expect("Falha ao serializar catálogo JSON");

    let mp_token = std::env::var("MERCADOPAGO_ACCESS_TOKEN").unwrap_or_default();
    let base_url =
        std::env::var("APP_BASE_URL").unwrap_or_else(|_| "http://localhost:3000".to_string());
    let purchases_path =
        std::env::var("PURCHASES_PATH").unwrap_or_else(|_| "purchases.json".to_string());

    let r2 = {
        let access_key = std::env::var("R2_ACCESS_KEY_ID").unwrap_or_default();
        let secret_key = std::env::var("R2_SECRET_ACCESS_KEY").unwrap_or_default();
        let endpoint = std::env::var("R2_ENDPOINT").unwrap_or_default();
        let bucket = std::env::var("R2_BUCKET").unwrap_or_default();
        if !access_key.is_empty() && !secret_key.is_empty() && !endpoint.is_empty() && !bucket.is_empty()
        {
            Some(R2Config {
                access_key,
                secret_key,
                endpoint,
                bucket,
            })
        } else {
            None
        }
    };

    let purchases = load_purchases(&purchases_path);

    println!("📚 Editora MDH — Catálogo carregado em Rust: {} obras", books.len());
    println!("🧾 Compras já registradas: {}", purchases.len());
    println!("☁️  R2: {}", if r2.is_some() { "configurado" } else { "não configurado (usando PDFs locais)" });

    let state = Arc::new(AppState {
        books,
        catalogo_json,
        mp_token,
        base_url,
        purchases: Mutex::new(purchases),
        purchases_path,
        r2,
    });

    let app = Router::new()
        .route("/", get(home))
        .route("/index.html", get(home))
        .route("/api/catalogo", get(api_catalogo))
        .route("/api/checkout", post(api_checkout))
        .route("/api/notifications", post(api_notifications))
        .route("/obrigado", get(page_obrigado))
        .route("/download/:code", get(download))
        .route("/CAPAS_COLECAO_CCC_MDH/{*key}", get(cover_redirect))
        .route("/CAPAS_EDITORA_MDH/{*key}", get(cover_redirect))
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    println!("🚀 Servidor Rust rodando em http://localhost:{}", port);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Falha ao abrir porta TCP");
    axum::serve(listener, app)
        .await
        .expect("Erro no servidor HTTP");
}
