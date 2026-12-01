//! Browser sign-in for AWS console users. Saves the session in the same
//! place and format as `aws login`, so the AWS SDK reuses and refreshes it.

use aws_config::{BehaviorVersion, Region};
use aws_sdk_sesv2::error::DisplayErrorContext;
use aws_sdk_sesv2::primitives::{DateTime, DateTimeFormat};
use aws_sdk_signin::config::endpoint::{DefaultResolver, Params, ResolveEndpoint};
use aws_sdk_signin::types::{CreateOAuth2TokenRequestBody, CreateOAuth2TokenResponseBody};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::SecretKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CLIENT_ID: &str = "arn:aws:signin:::devtools/same-device";
const CALLBACK_PATH: &str = "/oauth/callback";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const VERIFIER_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

/// Profile keys that mean the profile already gets credentials another way.
const OTHER_CREDENTIAL_KEYS: &[&str] = &[
	"aws_access_key_id",
	"sso_session",
	"sso_start_url",
	"credential_process",
	"role_arn",
	"source_profile",
	"web_identity_token_file",
];

fn b64url(bytes: &[u8]) -> String {
	base64_simd::URL_SAFE_NO_PAD.encode_to_string(bytes)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
	let mut b = [0u8; N];
	getrandom::fill(&mut b).map_err(|e| format!("couldn't get random bytes: {e}"))?;
	Ok(b)
}

/// PKCE code verifier: 64 characters from the RFC 7636 unreserved set.
fn code_verifier() -> Result<String, String> {
	let mut out = String::with_capacity(64);
	while out.len() < 64 {
		for b in random_bytes::<64>()? {
			// Rejection sampling keeps every character equally likely.
			if (b as usize) < VERIFIER_CHARS.len() * 3 && out.len() < 64 {
				out.push(VERIFIER_CHARS[b as usize % VERIFIER_CHARS.len()] as char);
			}
		}
	}
	Ok(out)
}

fn code_challenge(verifier: &str) -> String {
	b64url(&Sha256::digest(verifier.as_bytes()))
}

fn new_key() -> Result<SecretKey, String> {
	loop {
		if let Ok(k) = SecretKey::from_slice(&random_bytes::<32>()?) {
			return Ok(k);
		}
	}
}

/// RFC 9449 DPoP proof for a POST to `htu`, matching the AWS SDK's format.
fn dpop_proof(key: &SecretKey, htu: &str, now: SystemTime) -> Result<String, String> {
	let point = key.public_key().to_sec1_point(false);
	let (x, y) = match (point.x(), point.y()) {
		(Some(x), Some(y)) => (b64url(x), b64url(y)),
		_ => return Err("invalid DPoP key".into()),
	};
	let header = serde_json::json!({
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": { "kty": "EC", "x": x, "y": y, "crv": "P-256" }
	});
	let iat = now
		.duration_since(UNIX_EPOCH)
		.map_err(|_| "system clock is before 1970")?
		.as_secs();
	let payload = serde_json::json!({
		"jti": uuid::Uuid::new_v4().to_string(),
		"htm": "POST",
		"htu": htu,
		"iat": iat
	});
	let message = format!(
		"{}.{}",
		b64url(header.to_string().as_bytes()),
		b64url(payload.to_string().as_bytes())
	);
	let signature: Signature = SigningKey::from(key).sign(message.as_bytes());
	Ok(format!("{message}.{}", b64url(&signature.to_bytes())))
}

/// The `sub` claim of the ID token, which is the signed-in user's ARN.
fn session_arn(id_token: &str) -> Result<String, String> {
	let payload = id_token
		.split('.')
		.nth(1)
		.ok_or("AWS returned a malformed ID token")?;
	let bytes = base64_simd::URL_SAFE_NO_PAD
		.decode_to_vec(payload.trim_end_matches('='))
		.map_err(|_| "AWS returned a malformed ID token")?;
	let claims: serde_json::Value =
		serde_json::from_slice(&bytes).map_err(|_| "AWS returned a malformed ID token")?;
	claims["sub"]
		.as_str()
		.filter(|s| s.starts_with("arn:"))
		.map(str::to_string)
		.ok_or_else(|| "AWS ID token has no user ARN".to_string())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
	a.len() == b.len()
		&& a.bytes()
			.zip(b.bytes())
			.fold(0u8, |acc, (x, y)| acc | (x ^ y))
			== 0
}

fn home() -> Result<PathBuf, String> {
	std::env::var_os("HOME")
		.map(PathBuf::from)
		.ok_or_else(|| "HOME is not set".to_string())
}

fn config_path() -> Result<PathBuf, String> {
	match std::env::var_os("AWS_CONFIG_FILE") {
		Some(p) => Ok(PathBuf::from(p)),
		None => Ok(home()?.join(".aws/config")),
	}
}

fn credentials_path() -> Result<PathBuf, String> {
	match std::env::var_os("AWS_SHARED_CREDENTIALS_FILE") {
		Some(p) => Ok(PathBuf::from(p)),
		None => Ok(home()?.join(".aws/credentials")),
	}
}

fn cache_path(arn: &str) -> Result<PathBuf, String> {
	let dir = match std::env::var_os("AWS_LOGIN_CACHE_DIRECTORY") {
		Some(d) => PathBuf::from(d),
		None => home()?.join(".aws/login/cache"),
	};
	Ok(dir.join(format!(
		"{}.json",
		hex::encode(Sha256::digest(arn.trim().as_bytes()))
	)))
}

fn section_header(profile: &str) -> String {
	if profile == "default" {
		"[default]".into()
	} else {
		format!("[profile {profile}]")
	}
}

/// Lines of `header`'s section, if it exists: (header index, end index exclusive).
fn find_section(lines: &[&str], header: &str) -> Option<(usize, usize)> {
	let start = lines.iter().position(|l| l.trim() == header)?;
	let end = lines[start + 1..]
		.iter()
		.position(|l| l.trim_start().starts_with('['))
		.map(|i| start + 1 + i)
		.unwrap_or(lines.len());
	Some((start, end))
}

fn line_key(line: &str) -> Option<&str> {
	let (k, _) = line.split_once('=')?;
	Some(k.trim())
}

/// Why the CLI won't write a console session into this profile, if it shouldn't.
fn profile_conflict(config: &str, credentials: &str, profile: &str) -> Option<String> {
	let lines: Vec<&str> = config.lines().collect();
	if let Some((start, end)) = find_section(&lines, &section_header(profile)) {
		if let Some(key) = lines[start + 1..end]
			.iter()
			.filter_map(|l| line_key(l))
			.find(|k| OTHER_CREDENTIAL_KEYS.contains(k))
		{
			return Some(format!(
				"AWS profile '{profile}' already gets credentials another way ({key}). Use a different --aws-profile for console sign-in."
			));
		}
	}
	let cred_lines: Vec<&str> = credentials.lines().collect();
	if find_section(&cred_lines, &format!("[{profile}]")).is_some() {
		return Some(format!(
			"AWS profile '{profile}' has access keys in ~/.aws/credentials. Use a different --aws-profile for console sign-in."
		));
	}
	None
}

/// Set `login_session` (and `region` if missing) in the profile, keeping everything else.
fn upsert_profile(config: &str, profile: &str, arn: &str, region: &str) -> String {
	let header = section_header(profile);
	let mut lines: Vec<String> = config.lines().map(str::to_string).collect();
	let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();

	match find_section(&borrowed, &header) {
		None => {
			if lines.last().is_some_and(|l| !l.trim().is_empty()) {
				lines.push(String::new());
			}
			lines.push(header);
			lines.push(format!("login_session = {arn}"));
			lines.push(format!("region = {region}"));
		}
		Some((start, end)) => {
			let has_region = borrowed[start + 1..end]
				.iter()
				.any(|l| line_key(l) == Some("region"));
			match borrowed[start + 1..end]
				.iter()
				.position(|l| line_key(l) == Some("login_session"))
			{
				Some(i) => lines[start + 1 + i] = format!("login_session = {arn}"),
				None => lines.insert(start + 1, format!("login_session = {arn}")),
			}
			if !has_region {
				lines.insert(start + 2, format!("region = {region}"));
			}
		}
	}
	let mut out = lines.join("\n");
	out.push('\n');
	out
}

/// Whether console sign-in may write to this profile.
pub fn check_profile(profile: &str) -> Result<(), String> {
	let config = std::fs::read_to_string(config_path()?).unwrap_or_default();
	let credentials = std::fs::read_to_string(credentials_path()?).unwrap_or_default();
	match profile_conflict(&config, &credentials, profile) {
		Some(reason) => Err(reason),
		None => Ok(()),
	}
}

fn write_private(path: &PathBuf, contents: &[u8]) -> Result<(), String> {
	if let Some(dir) = path.parent() {
		std::fs::create_dir_all(dir)
			.map_err(|e| format!("couldn't create {}: {e}", dir.display()))?;
	}
	let mut opts = std::fs::OpenOptions::new();
	opts.write(true).create(true).truncate(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		opts.mode(0o600);
	}
	use std::io::Write;
	opts.open(path)
		.and_then(|mut f| f.write_all(contents))
		.map_err(|e| format!("couldn't write {}: {e}", path.display()))
}

async fn sign_in_base_url(region: &str) -> Result<String, String> {
	let params = Params::builder()
		.region(region)
		.is_control_plane(false)
		.use_fips(false)
		.use_dual_stack(false)
		.build()
		.map_err(|e| format!("invalid sign-in region: {e}"))?;
	let endpoint = DefaultResolver::new()
		.resolve_endpoint(&params)
		.await
		.map_err(|e| format!("no AWS sign-in endpoint for {region}: {e}"))?;
	Ok(endpoint.url().trim_end_matches('/').to_string())
}

fn open_browser(url: &str) -> bool {
	#[cfg(target_os = "macos")]
	let cmd = std::process::Command::new("open").arg(url).status();
	#[cfg(target_os = "windows")]
	let cmd = std::process::Command::new("cmd")
		.args(["/C", "start", "", url])
		.status();
	#[cfg(not(any(target_os = "macos", target_os = "windows")))]
	let cmd = std::process::Command::new("xdg-open").arg(url).status();
	cmd.map(|s| s.success()).unwrap_or(false)
}

async fn respond(sock: &mut TcpStream, status: &str, message: &str) {
	let body = format!(
		"<!doctype html><meta charset=utf-8><title>AWS sign-in</title><body style=\"font-family:sans-serif;margin:3em\"><p>{message}</p>"
	);
	let res = format!(
		"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
		body.len()
	);
	let _ = sock.write_all(res.as_bytes()).await;
}

/// Waits for the browser to come back to the local callback with a code.
async fn wait_for_code(listener: &TcpListener, state: &str) -> Result<String, String> {
	loop {
		let (mut sock, _) = listener
			.accept()
			.await
			.map_err(|e| format!("local sign-in callback failed: {e}"))?;
		let mut buf = vec![0u8; 16 * 1024];
		let n = match tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await {
			Ok(Ok(n)) => n,
			_ => continue,
		};
		let request = String::from_utf8_lossy(&buf[..n]);
		let target = request
			.lines()
			.next()
			.and_then(|l| l.split_whitespace().nth(1))
			.unwrap_or("");
		let (path, query) = target.split_once('?').unwrap_or((target, ""));
		if path != CALLBACK_PATH {
			respond(&mut sock, "404 Not Found", "Not found.").await;
			continue;
		}
		let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
			.into_owned()
			.collect();

		if let Some(error) = params.get("error") {
			respond(
				&mut sock,
				"400 Bad Request",
				"AWS sign-in failed. Check the terminal for details.",
			)
			.await;
			let detail = params
				.get("error_description")
				.map(|d| format!(": {d}"))
				.unwrap_or_default();
			return Err(format!("AWS sign-in failed ({error}{detail})"));
		}
		if !params
			.get("state")
			.is_some_and(|s| constant_time_eq(s, state))
		{
			respond(
				&mut sock,
				"400 Bad Request",
				"This sign-in response didn't match the request. Run the command again.",
			)
			.await;
			return Err(
				"the sign-in response didn't match this request; run the command again".into(),
			);
		}
		let Some(code) = params.get("code") else {
			respond(
				&mut sock,
				"400 Bad Request",
				"AWS sign-in returned no code.",
			)
			.await;
			return Err("AWS sign-in returned no authorization code".into());
		};
		respond(
			&mut sock,
			"200 OK",
			"Signed in to AWS. You can close this tab and go back to the terminal.",
		)
		.await;
		return Ok(code.clone());
	}
}

async fn exchange_code(
	region: &str,
	code: &str,
	verifier: &str,
	redirect_uri: &str,
	key: Arc<SecretKey>,
) -> Result<CreateOAuth2TokenResponseBody, String> {
	let sdk = aws_config::defaults(BehaviorVersion::latest())
		.region(Region::new(region.to_string()))
		.no_credentials()
		.load()
		.await;
	let client = aws_sdk_signin::Client::new(&sdk);
	let body = CreateOAuth2TokenRequestBody::builder()
		.client_id(CLIENT_ID)
		.grant_type("authorization_code")
		.code(code)
		.code_verifier(verifier)
		.redirect_uri(redirect_uri)
		.build()
		.map_err(|e| format!("couldn't build the token request: {e}"))?;

	let out = client
		.create_o_auth2_token()
		.token_input(body)
		.customize()
		.mutate_request(move |req| {
			if let Ok(proof) = dpop_proof(&key, req.uri(), SystemTime::now()) {
				req.headers_mut().insert("DPoP", proof);
			}
		})
		.send()
		.await
		.map_err(|e| format!("AWS sign-in couldn't finish: {}", DisplayErrorContext(&e)))?;
	out.token_output()
		.cloned()
		.ok_or_else(|| "AWS sign-in returned no token".to_string())
}

fn cache_json(
	arn: &str,
	token: &CreateOAuth2TokenResponseBody,
	key: &SecretKey,
	region: &str,
	now: SystemTime,
) -> Result<String, String> {
	let access = token
		.access_token()
		.ok_or("AWS sign-in returned no credentials")?;
	let account_id = arn
		.split(':')
		.nth(4)
		.filter(|a| !a.is_empty())
		.ok_or("couldn't read the account ID from the user ARN")?;
	let expires = now
		.duration_since(UNIX_EPOCH)
		.map_err(|_| "bad clock")?
		.as_secs() as i64
		+ i64::from(token.expires_in().max(0));
	let expires_at = DateTime::from_secs(expires)
		.fmt(DateTimeFormat::DateTime)
		.map_err(|e| format!("couldn't format expiry: {e}"))?;
	let pem = key
		.to_sec1_pem(p256::pkcs8::LineEnding::LF)
		.map_err(|e| format!("couldn't encode the DPoP key: {e}"))?;

	let mut doc = serde_json::json!({
		"accessToken": {
			"accessKeyId": access.access_key_id(),
			"secretAccessKey": access.secret_access_key(),
			"sessionToken": access.session_token(),
			"accountId": account_id,
			"expiresAt": expires_at,
		},
		"tokenType": token.token_type(),
		"refreshToken": token.refresh_token(),
		"clientId": CLIENT_ID,
		"dpopKey": pem.as_str(),
		"signInRegion": region,
	});
	if let Some(id) = token.id_token() {
		doc["idToken"] = serde_json::Value::String(id.to_string());
	}
	Ok(doc.to_string())
}

/// Opens the browser to sign in to AWS and saves the session for `profile`.
/// Returns the signed-in user's ARN.
pub async fn login(profile: &str, region: &str) -> Result<String, String> {
	check_profile(profile)?;

	let base = sign_in_base_url(region).await?;
	let verifier = code_verifier()?;
	let state = uuid::Uuid::new_v4().to_string();
	let listener = TcpListener::bind("127.0.0.1:0")
		.await
		.map_err(|e| format!("couldn't start the local sign-in callback: {e}"))?;
	let port = listener.local_addr().map_err(|e| e.to_string())?.port();
	let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");

	let query = url::form_urlencoded::Serializer::new(String::new())
		.append_pair("response_type", "code")
		.append_pair("client_id", CLIENT_ID)
		.append_pair("state", &state)
		.append_pair("code_challenge_method", "SHA-256")
		.append_pair("scope", "openid")
		.append_pair("redirect_uri", &redirect_uri)
		.append_pair("code_challenge", &code_challenge(&verifier))
		.finish();
	let url = format!("{base}/v1/authorize?{query}");

	eprintln!("Signing in to AWS for the SES suppression check (profile '{profile}').");
	if open_browser(&url) {
		eprintln!("Your browser should open. If it doesn't, open this link:\n  {url}");
	} else {
		eprintln!("Open this link to sign in:\n  {url}");
	}
	eprintln!("Waiting for you to finish signing in…");

	let code = tokio::time::timeout(LOGIN_TIMEOUT, wait_for_code(&listener, &state))
		.await
		.map_err(|_| "AWS sign-in timed out after 5 minutes".to_string())??;

	let key = Arc::new(new_key()?);
	let now = SystemTime::now();
	let token = exchange_code(region, &code, &verifier, &redirect_uri, key.clone()).await?;
	let id_token = token.id_token().ok_or("AWS sign-in returned no ID token")?;
	let arn = session_arn(id_token)?;

	write_private(
		&cache_path(&arn)?,
		cache_json(&arn, &token, &key, region, now)?.as_bytes(),
	)?;
	let config_file = config_path()?;
	let config = std::fs::read_to_string(&config_file).unwrap_or_default();
	write_private(
		&config_file,
		upsert_profile(&config, profile, &arn, region).as_bytes(),
	)?;

	eprintln!("Signed in as {arn}. Later runs reuse this session until it expires.\n");
	Ok(arn)
}

#[cfg(test)]
mod tests {
	use super::*;
	use p256::ecdsa::signature::Verifier;
	use p256::ecdsa::VerifyingKey;

	#[test]
	fn challenge_matches_rfc7636_vector() {
		assert_eq!(
			code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
			"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
		);
	}

	#[test]
	fn verifier_is_64_unreserved_chars() {
		let v = code_verifier().unwrap();
		assert_eq!(v.len(), 64);
		assert!(v.bytes().all(|b| VERIFIER_CHARS.contains(&b)));
	}

	#[test]
	fn dpop_proof_verifies_with_embedded_key() {
		let key = new_key().unwrap();
		let proof = dpop_proof(
			&key,
			"https://us-east-1.signin.aws.amazon.com/v1/token",
			SystemTime::now(),
		)
		.unwrap();
		let parts: Vec<&str> = proof.split('.').collect();
		assert_eq!(parts.len(), 3);
		let header: serde_json::Value = serde_json::from_slice(
			&base64_simd::URL_SAFE_NO_PAD
				.decode_to_vec(parts[0])
				.unwrap(),
		)
		.unwrap();
		assert_eq!(header["alg"], "ES256");
		let payload: serde_json::Value = serde_json::from_slice(
			&base64_simd::URL_SAFE_NO_PAD
				.decode_to_vec(parts[1])
				.unwrap(),
		)
		.unwrap();
		assert_eq!(payload["htm"], "POST");
		assert_eq!(
			payload["htu"],
			"https://us-east-1.signin.aws.amazon.com/v1/token"
		);

		let sig = Signature::from_slice(
			&base64_simd::URL_SAFE_NO_PAD
				.decode_to_vec(parts[2])
				.unwrap(),
		)
		.unwrap();
		let vk = VerifyingKey::from(key.public_key());
		vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
			.unwrap();
	}

	#[test]
	fn arn_comes_from_sub_claim() {
		let payload = b64url(br#"{"sub":"arn:aws:iam::123456789012:user/angel"}"#);
		assert_eq!(
			session_arn(&format!("eyJhbGciOiJub25lIn0.{payload}.sig")).unwrap(),
			"arn:aws:iam::123456789012:user/angel"
		);
		assert!(session_arn("not-a-jwt").is_err());
	}

	#[test]
	fn adds_new_profile_without_touching_others() {
		let config = "[default]\nregion = us-west-2\n";
		let out = upsert_profile(
			config,
			"email-supertool",
			"arn:aws:iam::1:user/a",
			"us-east-1",
		);
		assert_eq!(
			out,
			"[default]\nregion = us-west-2\n\n[profile email-supertool]\nlogin_session = arn:aws:iam::1:user/a\nregion = us-east-1\n"
		);
	}

	#[test]
	fn replaces_login_session_and_keeps_region() {
		let config = "[profile email-supertool]\nregion = eu-west-1\nlogin_session = arn:old\n[profile other]\nregion = us-east-1\n";
		let out = upsert_profile(config, "email-supertool", "arn:new", "us-east-1");
		assert_eq!(
			out,
			"[profile email-supertool]\nregion = eu-west-1\nlogin_session = arn:new\n[profile other]\nregion = us-east-1\n"
		);
	}

	#[test]
	fn refuses_profiles_with_other_credentials() {
		let sso = "[profile work]\nsso_session = corp\n";
		assert!(profile_conflict(sso, "", "work").is_some());
		assert!(profile_conflict("", "[work]\naws_access_key_id = x\n", "work").is_some());
		assert!(profile_conflict("[profile work]\nlogin_session = arn:x\n", "", "work").is_none());
		assert!(profile_conflict("", "", "email-supertool").is_none());
	}

	#[test]
	fn cache_file_name_is_sha256_of_arn() {
		std::env::set_var("AWS_LOGIN_CACHE_DIRECTORY", "/tmp/cache");
		let p = cache_path("arn:aws:iam::0123456789012:user/Admin").unwrap();
		assert_eq!(
			p.file_name().unwrap().to_str().unwrap(),
			format!(
				"{}.json",
				hex::encode(Sha256::digest(b"arn:aws:iam::0123456789012:user/Admin"))
			)
		);
	}
}
