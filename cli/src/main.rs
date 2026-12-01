mod intercom;
mod report;
mod secrets;
mod ses;

use check_if_email_exists::{
	check_email,
	smtp::verif_method::{EverythingElseVerifMethod, VerifMethod, YahooVerifMethod},
	CheckEmailInputBuilder, CheckEmailInputProxy,
};
use clap::Parser;
use futures::stream::{self, StreamExt};
use intercom::{Intercom, IntercomStatus};
use once_cell::sync::Lazy;
use report::EmailResult;
use ses::{Ses, SesStatus};
use std::io::{IsTerminal, Read};
use std::time::{Duration, Instant};

/// Select how to verify Yahoo email addresses.
#[derive(clap::ArgEnum, Clone, Debug)]
pub enum YahooVerifMethodArg {
	/// Use Yahoo's signup-validation endpoint to check if an email exists.
	Api,
	/// Use Yahoo's password recovery page, via a local WebDriver (e.g.
	/// chromedriver listening on http://localhost:9515), to check if an
	/// email exists.
	Headless,
	/// Use Yahoo's SMTP servers to check if an email exists.
	Smtp,
}

/// CLI options of this binary.
#[derive(Parser, Debug)]
#[clap(version, about)]
pub struct Cli {
	/// The email to use in the `MAIL FROM:` SMTP command.
	#[clap(long, env, default_value = "reacher.email@gmail.com")]
	pub from_email: String,

	/// The name to use in the `EHLO:` SMTP command.
	#[clap(long, env, default_value = "gmail.com")]
	pub hello_name: String,

	/// Use the specified SOCKS5 proxy host to perform email verification.
	#[clap(long, env)]
	pub proxy_host: Option<String>,

	/// Use the specified SOCKS5 proxy port to perform email verification.
	/// Only used when `--proxy-host` flag is set.
	#[clap(long, env, default_value = "1080")]
	pub proxy_port: u16,

	/// Username passed to the specified SOCKS5 proxy port to perform email verification.
	/// Only used when `--proxy-host` flag is set.
	#[clap(long, env)]
	pub proxy_username: Option<String>,

	/// Username passed to the specified SOCKS5 proxy port to perform email verification.
	/// Only used when `--proxy-host` flag is set.
	#[clap(long, env)]
	pub proxy_password: Option<String>,

	/// The port to use for the SMTP request.
	#[clap(long, env, default_value = "25")]
	pub smtp_port: u16,

	/// Give up on the mail server after this many seconds.
	#[clap(long, env, default_value = "10")]
	pub smtp_timeout: u64,

	/// Whether to check if a gravatar image is existing for the given email.
	#[clap(long, env, default_value = "false", parse(try_from_str))]
	pub check_gravatar: bool,

	/// HaveIBeenPnwed API key, ignore if not provided.
	#[clap(long, env, parse(try_from_str))]
	pub haveibeenpwned_api_key: Option<String>,

	/// Select how to verify Yahoo email addresses: api, headless or smtp.
	#[clap(long, arg_enum, env, default_value = "api")]
	pub yahoo_verif_method: YahooVerifMethodArg,

	/// AWS profile used to check the SES suppression list (e.g. an SSO profile).
	#[clap(long, env = "AWS_PROFILE")]
	pub aws_profile: Option<String>,

	/// AWS region of the SES account.
	#[clap(long, default_value = "us-east-1")]
	pub aws_region: String,

	/// Read emails from a file, one per line (use - for stdin).
	#[clap(long, short = 'f')]
	pub file: Option<String>,

	/// How many emails to check at the same time.
	#[clap(long, default_value = "5")]
	pub concurrency: usize,

	/// Print raw JSON instead of the readable report.
	#[clap(long)]
	pub json: bool,

	/// With several emails, print only the summary table.
	#[clap(long)]
	pub summary: bool,

	/// The emails to check.
	#[clap(value_name = "TO_EMAIL")]
	pub to_emails: Vec<String>,
}

/// Global config of this application.
pub(crate) static CONF: Lazy<Cli> = Lazy::new(Cli::parse);

fn collect_emails() -> anyhow::Result<Vec<String>> {
	let mut emails = CONF.to_emails.clone();
	if let Some(path) = &CONF.file {
		let text = if path == "-" {
			let mut s = String::new();
			std::io::stdin().read_to_string(&mut s)?;
			s
		} else {
			std::fs::read_to_string(path)?
		};
		emails.extend(
			text.lines()
				.map(str::trim)
				.filter(|l| !l.is_empty() && !l.starts_with('#'))
				.map(str::to_string),
		);
	}
	if emails.is_empty() {
		anyhow::bail!("no email given: pass one or more emails, or --file <path>");
	}
	Ok(emails)
}

fn build_verif_method() -> VerifMethod {
	let proxy = CONF
		.proxy_host
		.as_ref()
		.map(|proxy_host| CheckEmailInputProxy {
			host: proxy_host.clone(),
			port: CONF.proxy_port,
			username: CONF.proxy_username.clone(),
			password: CONF.proxy_password.clone(),
			timeout_ms: Some(CONF.smtp_timeout * 1000),
		});
	let mut verif_method = VerifMethod::new_with_same_config_for_all(
		proxy,
		CONF.hello_name.clone(),
		CONF.from_email.clone(),
		CONF.smtp_port,
		Some(Duration::from_secs(CONF.smtp_timeout)),
		1,
	);
	verif_method.yahoo = match CONF.yahoo_verif_method {
		YahooVerifMethodArg::Api => YahooVerifMethod::Api,
		YahooVerifMethodArg::Headless => YahooVerifMethod::Headless,
		YahooVerifMethodArg::Smtp => match &verif_method.everything_else {
			EverythingElseVerifMethod::Smtp(cfg) => YahooVerifMethod::Smtp(cfg.clone()),
		},
	};
	verif_method
}

async fn check_one(
	email: String,
	verif_method: VerifMethod,
	ses: Option<&Ses>,
	intercom: Option<&Intercom>,
) -> anyhow::Result<EmailResult> {
	let start = Instant::now();
	let input = CheckEmailInputBuilder::default()
		.to_email(email.clone())
		.verif_method(verif_method)
		.check_gravatar(CONF.check_gravatar)
		.haveibeenpwned_api_key(CONF.haveibeenpwned_api_key.clone())
		.backend_name("reacher-cli".to_string())
		.build()?;

	let ses_lookup = async {
		match ses {
			Some(s) => s.lookup(&email).await,
			None => SesStatus::NotChecked {
				reason: "no AWS profile set; pass --aws-profile or set AWS_PROFILE".into(),
			},
		}
	};
	let intercom_lookup = async {
		match intercom {
			Some(i) => i.lookup(&email).await,
			None => IntercomStatus::NotChecked {
				reason: format!(
					"no token in Keychain item '{}' (or INTERCOM_TOKEN)",
					secrets::INTERCOM_KEYCHAIN_SERVICE
				),
			},
		}
	};

	let (output, ses_status, intercom_status) =
		tokio::join!(check_email(&input), ses_lookup, intercom_lookup);

	Ok(EmailResult {
		check: serde_json::to_value(&output)?,
		ses: ses_status,
		intercom: intercom_status,
		elapsed: start.elapsed(),
	})
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
	tracing_subscriber::fmt::init();

	let emails = collect_emails()?;
	let verif_method = build_verif_method();

	let ses = match &CONF.aws_profile {
		Some(profile) => Some(Ses::new(profile, &CONF.aws_region).await),
		None => None,
	};
	let intercom = secrets::intercom_token().map(Intercom::new);

	let results: Vec<EmailResult> = stream::iter(emails)
		.map(|email| check_one(email, verif_method.clone(), ses.as_ref(), intercom.as_ref()))
		.buffered(CONF.concurrency.max(1))
		.collect::<Vec<_>>()
		.await
		.into_iter()
		.collect::<anyhow::Result<_>>()?;

	if CONF.json {
		let json = match results.as_slice() {
			[one] => one.to_json(),
			many => serde_json::Value::Array(many.iter().map(EmailResult::to_json).collect()),
		};
		println!("{}", serde_json::to_string_pretty(&json)?);
		return Ok(());
	}

	let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
	if !(CONF.summary && results.len() > 1) {
		for r in &results {
			println!("{}", report::render(r, color));
		}
	}
	if results.len() > 1 {
		print!("{}", report::render_summary(&results, color));
	}

	Ok(())
}
