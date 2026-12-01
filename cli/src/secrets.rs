use std::fmt;

pub const INTERCOM_KEYCHAIN_SERVICE: &str = "email-supertool-intercom";

/// A credential that never shows up in Debug output or logs.
pub struct Secret(String);

impl Secret {
	pub fn expose(&self) -> &str {
		&self.0
	}
}

impl fmt::Debug for Secret {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Secret(***)")
	}
}

/// Intercom access token: macOS Keychain first, then the INTERCOM_TOKEN env var.
pub fn intercom_token() -> Option<Secret> {
	keychain(INTERCOM_KEYCHAIN_SERVICE)
		.or_else(|| std::env::var("INTERCOM_TOKEN").ok())
		.map(|t| t.trim().to_string())
		.filter(|t| !t.is_empty())
		.map(Secret)
}

#[cfg(target_os = "macos")]
fn keychain(service: &str) -> Option<String> {
	let account = std::env::var("USER").ok()?;
	let bytes = security_framework::passwords::get_generic_password(service, &account).ok()?;
	String::from_utf8(bytes).ok()
}

#[cfg(not(target_os = "macos"))]
fn keychain(_service: &str) -> Option<String> {
	None
}

#[cfg(test)]
mod tests {
	use super::Secret;

	#[test]
	fn debug_redacts_secret() {
		let s = Secret("tok_live_abc".into());
		assert_eq!(format!("{s:?}"), "Secret(***)");
	}
}
