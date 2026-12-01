use aws_config::{BehaviorVersion, Region};
use aws_sdk_sesv2::error::DisplayErrorContext;
use aws_sdk_sesv2::primitives::DateTimeFormat;
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SesStatus {
	NotSuppressed,
	Suppressed {
		reason: String,
		last_update_time: Option<String>,
	},
	NotChecked {
		reason: String,
	},
}

pub struct Ses {
	client: aws_sdk_sesv2::Client,
	conf: aws_config::SdkConfig,
}

impl Ses {
	pub async fn new(profile: &str, region: &str) -> Self {
		let conf = aws_config::defaults(BehaviorVersion::latest())
			.profile_name(profile)
			.region(Region::new(region.to_string()))
			.load()
			.await;
		Self {
			client: aws_sdk_sesv2::Client::new(&conf),
			conf,
		}
	}

	/// Whether the profile currently yields AWS credentials (an active session).
	pub async fn check_credentials(&self) -> Result<(), String> {
		use aws_credential_types::provider::ProvideCredentials;
		let provider = self
			.conf
			.credentials_provider()
			.ok_or("no AWS credentials provider")?;
		provider
			.provide_credentials()
			.await
			.map(|_| ())
			.map_err(|e| DisplayErrorContext(&e).to_string())
	}

	pub async fn lookup(&self, email: &str) -> SesStatus {
		let call = self
			.client
			.get_suppressed_destination()
			.email_address(email)
			.send();
		let res = match tokio::time::timeout(Duration::from_secs(10), call).await {
			Ok(res) => res,
			Err(_) => {
				return SesStatus::NotChecked {
					reason: "SES didn't answer within 10s".into(),
				}
			}
		};

		match res {
			Ok(out) => match out.suppressed_destination() {
				Some(d) => SesStatus::Suppressed {
					reason: d.reason().as_str().to_string(),
					last_update_time: d.last_update_time().fmt(DateTimeFormat::DateTime).ok(),
				},
				None => SesStatus::NotSuppressed,
			},
			Err(err) => match err.as_service_error() {
				Some(se) if se.is_not_found_exception() => SesStatus::NotSuppressed,
				Some(se) => SesStatus::NotChecked {
					reason: format!("SES refused the lookup: {}", DisplayErrorContext(se)),
				},
				None => SesStatus::NotChecked {
					reason: format!(
						"couldn't reach SES. If your AWS session expired, run `check_if_email_exists --aws-login`. ({})",
						DisplayErrorContext(&err)
					),
				},
			},
		}
	}
}
