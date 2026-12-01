use crate::intercom::IntercomStatus;
use crate::ses::SesStatus;
use serde_json::Value;
use std::time::Duration;

pub struct EmailResult {
	pub check: Value,
	pub ses: SesStatus,
	pub intercom: IntercomStatus,
	pub elapsed: Duration,
}

impl EmailResult {
	/// The original check output plus `ses` and `intercom` keys.
	pub fn to_json(&self) -> Value {
		let mut v = self.check.clone();
		if let Value::Object(map) = &mut v {
			map.insert(
				"ses".into(),
				serde_json::to_value(&self.ses).unwrap_or(Value::Null),
			);
			map.insert(
				"intercom".into(),
				serde_json::to_value(&self.intercom).unwrap_or(Value::Null),
			);
		}
		v
	}

	fn email(&self) -> &str {
		self.check["input"].as_str().unwrap_or("")
	}

	fn verdict(&self) -> &str {
		self.check["is_reachable"].as_str().unwrap_or("unknown")
	}
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mark {
	Pass,
	Warn,
	Fail,
	Skip,
}

pub struct Row {
	pub mark: Mark,
	pub label: &'static str,
	pub detail: String,
}

fn row(mark: Mark, label: &'static str, detail: impl Into<String>) -> Row {
	Row {
		mark,
		label,
		detail: detail.into(),
	}
}

fn syntax_valid(c: &Value) -> bool {
	c["syntax"]["is_valid_syntax"].as_bool().unwrap_or(false)
}

/// Core marks blocklisted domains as invalid syntax; this tells a correctly shaped address apart.
fn well_formed(c: &Value) -> bool {
	let input = c["input"].as_str().unwrap_or("");
	match input.split_once('@') {
		Some((user, domain)) => {
			!user.is_empty()
				&& domain.contains('.')
				&& !domain.contains('@')
				&& !input.contains(char::is_whitespace)
		}
		None => false,
	}
}

fn mx_ok(c: &Value) -> bool {
	c["mx"].get("error").is_none() && c["mx"]["accepts_mail"].as_bool() == Some(true)
}

fn mailbox_checked(c: &Value) -> bool {
	syntax_valid(c) && mx_ok(c)
}

fn smtp_ok(c: &Value) -> bool {
	mailbox_checked(c) && c["smtp"].get("error").is_none()
}

fn flag(v: &Value) -> bool {
	v.as_bool().unwrap_or(false)
}

/// A "did you mean" suggestion, only when it differs from what was typed.
fn suggestion(c: &Value) -> Option<String> {
	let s = c["syntax"]["suggestion"].as_str()?;
	let input = c["input"].as_str().unwrap_or("");
	(!s.eq_ignore_ascii_case(input)).then(|| s.to_string())
}

fn method_name(c: &Value) -> Option<&'static str> {
	match c["debug"]["smtp"]["verif_method"]["type"].as_str()? {
		"Smtp" => Some("SMTP"),
		"Api" => Some("provider API"),
		"Headless" => Some("headless browser"),
		_ => None,
	}
}

fn json_text(v: &Value) -> String {
	v.as_str()
		.map(str::to_string)
		.unwrap_or_else(|| v.to_string())
}

pub fn rows(r: &EmailResult) -> Vec<Row> {
	let c = &r.check;
	let mut out = Vec::new();

	let valid = syntax_valid(c);
	out.push(match (valid, suggestion(c)) {
		(true, None) => row(Mark::Pass, "Syntax", "valid"),
		(true, Some(s)) => row(
			Mark::Warn,
			"Syntax",
			format!("valid, but did you mean {s}?"),
		),
		(false, Some(s)) => row(Mark::Fail, "Syntax", format!("invalid (did you mean {s}?)")),
		(false, None) if well_formed(c) => {
			row(Mark::Fail, "Syntax", "rejected (throwaway or typo domain)")
		}
		(false, None) => row(Mark::Fail, "Syntax", "invalid"),
	});

	out.push(if !valid {
		row(Mark::Skip, "Domain (MX)", "not checked")
	} else if let Some(e) = c["mx"].get("error") {
		row(
			Mark::Fail,
			"Domain (MX)",
			format!("DNS lookup failed ({})", json_text(e)),
		)
	} else if !mx_ok(c) {
		row(Mark::Fail, "Domain (MX)", "domain has no mail servers")
	} else {
		let records = c["mx"]["records"].as_array().cloned().unwrap_or_default();
		let first = records
			.first()
			.and_then(Value::as_str)
			.unwrap_or("")
			.trim_end_matches('.');
		let n = records.len();
		row(
			Mark::Pass,
			"Domain (MX)",
			format!("{n} mail server{} ({first})", if n == 1 { "" } else { "s" }),
		)
	});

	let via = method_name(c)
		.map(|m| format!(" (via {m})"))
		.unwrap_or_default();
	if !mailbox_checked(c) {
		out.push(row(Mark::Skip, "Mailbox", "not checked"));
		return with_external_rows(out, r);
	}
	let smtp = &c["smtp"];
	out.push(if smtp.get("error").is_some() {
		row(Mark::Warn, "Mailbox", format!("couldn't verify{via}"))
	} else if flag(&smtp["is_disabled"]) {
		row(
			Mark::Fail,
			"Mailbox",
			format!("disabled by the provider{via}"),
		)
	} else if !flag(&smtp["is_deliverable"]) {
		row(Mark::Fail, "Mailbox", format!("does not exist{via}"))
	} else {
		row(
			Mark::Pass,
			"Mailbox",
			format!("exists and accepts mail{via}"),
		)
	});

	if smtp_ok(c) {
		out.push(if flag(&smtp["is_catch_all"]) {
			row(Mark::Warn, "Catch-all", "yes, domain accepts any address")
		} else {
			row(Mark::Pass, "Catch-all", "no")
		});
		out.push(if flag(&smtp["has_full_inbox"]) {
			row(Mark::Warn, "Full inbox", "yes")
		} else {
			row(Mark::Pass, "Full inbox", "no")
		});
	}
	let misc = &c["misc"];
	out.push(if flag(&misc["is_disposable"]) {
		row(Mark::Warn, "Disposable", "yes, temporary address service")
	} else {
		row(Mark::Pass, "Disposable", "no")
	});
	out.push(if flag(&misc["is_role_account"]) {
		row(Mark::Warn, "Role account", "yes, shared team inbox")
	} else {
		row(Mark::Pass, "Role account", "no")
	});

	with_external_rows(out, r)
}

fn with_external_rows(mut out: Vec<Row>, r: &EmailResult) -> Vec<Row> {
	out.push(match &r.ses {
		SesStatus::NotSuppressed => row(Mark::Pass, "SES suppression", "not on the list"),
		SesStatus::Suppressed {
			reason,
			last_update_time,
		} => row(
			Mark::Fail,
			"SES suppression",
			match last_update_time {
				Some(t) => format!("SUPPRESSED ({reason}, since {t})"),
				None => format!("SUPPRESSED ({reason})"),
			},
		),
		SesStatus::NotChecked { .. } => row(Mark::Skip, "SES suppression", "not checked"),
	});
	out.push(match &r.intercom {
		IntercomStatus::NoContact => row(Mark::Pass, "Intercom", "no contact with this email"),
		IntercomStatus::Contacts { contacts } => {
			let problems = r.intercom.problems();
			let n = contacts.len();
			let found = format!("{n} contact{}", if n == 1 { "" } else { "s" });
			let opted_out = r.intercom.contacts_with_opt_outs();
			if problems.is_empty() && opted_out > 0 {
				row(
					Mark::Warn,
					"Intercom",
					format!("{found}, {opted_out} opted out of some subscription types"),
				)
			} else if problems.is_empty() {
				row(Mark::Pass, "Intercom", format!("{found}, no email blocks"))
			} else {
				row(
					Mark::Fail,
					"Intercom",
					format!("{found}: {}", problems.join(", ")),
				)
			}
		}
		IntercomStatus::NotChecked { .. } => row(Mark::Skip, "Intercom", "not checked"),
	});
	out
}

const PORT_25_BLOCKED: &str = "We couldn't reach the domain's mail server on port 25. Most home, office and VPN networks block outbound port 25, so this is almost always our network, not the address. Run from a server with port 25 open, or use --proxy-host.";

fn explain_smtp_error(smtp: &Value) -> String {
	match smtp["description"].as_str() {
		Some("IpBlacklisted") => return "The receiving mail server refused us because our IP address is on a spam blocklist. This says nothing about the address itself. Run from a server with a clean IP, or use --proxy-host.".into(),
		Some("NeedsRDNS") => return "The receiving mail server refused us because this machine's IP has no reverse DNS name. This is about our network, not the address. Run from a server with reverse DNS, or use --proxy-host.".into(),
		_ => {}
	}

	let err = &smtp["error"];
	let ty = err["type"].as_str().unwrap_or("");
	let msg = &err["message"];
	let msg_text = json_text(msg);
	let lower = msg_text.to_lowercase();

	match ty {
		"IOError" => {
			let network = ["no route to host", "network is unreachable", "timed out", "connection refused"];
			if network.iter().any(|n| lower.contains(n)) {
				format!("{PORT_25_BLOCKED} (Error: {msg_text})")
			} else {
				format!("We couldn't connect to the mail server: {msg_text}.")
			}
		}
		"Timeout" => {
			let secs = msg["secs"].as_u64().unwrap_or(0);
			format!("The mail server didn't respond within {secs}s. Outbound port 25 is usually blocked on home and office networks, which causes this. Run from a server with port 25 open, use --proxy-host, or raise --smtp-timeout if the server is just slow.")
		}
		"HeadlessError" if msg.get("NewSession").is_some() => "This provider is checked with a headless Chrome browser, which needs chromedriver running on http://localhost:9515. Start chromedriver and retry (for Yahoo, --yahoo-verif-method api needs no browser).".into(),
		"HeadlessError" => "The provider's web page didn't respond as expected; it may have changed or shown a bot check. Retry later (for Yahoo, use --yahoo-verif-method api).".into(),
		"YahooError" if msg.get("Rejected").is_some() => "Yahoo rejected the check, usually bot protection or rate limiting. Wait a few minutes and retry.".into(),
		"YahooError" => format!("Yahoo's check failed: {msg_text}. Retry in a few minutes."),
		"AsyncSmtpError" if lower.contains("greylist") || lower.contains("try again") || lower.starts_with("transient") => {
			format!("The mail server temporarily deferred us (often greylisting). Retrying in a few minutes usually works. Server said: {msg_text}")
		}
		"AsyncSmtpError" => format!("The mail server returned an error we couldn't interpret: {msg_text}"),
		"Socks5" => format!("The SOCKS5 proxy failed: {msg_text}. Check --proxy-host, --proxy-port and the proxy credentials."),
		_ => format!("The mailbox check failed ({ty}): {msg_text}"),
	}
}

/// Problems found, worst first, each with a plain-English explanation.
pub fn issues(r: &EmailResult) -> Vec<(Mark, String)> {
	let c = &r.check;
	let mut out = Vec::new();
	let domain = c["syntax"]["domain"].as_str().unwrap_or("the domain");

	if let SesStatus::Suppressed { reason, .. } = &r.ses {
		let why = match reason.as_str() {
			"BOUNCE" => "it hard-bounced before",
			"COMPLAINT" => "the recipient marked our email as spam",
			_ => "of a past delivery problem",
		};
		out.push((Mark::Fail, format!("On DoorLoop's SES suppression list because {why}. SES drops every email we send to it until it's removed from the list.")));
	}
	for p in r.intercom.problems() {
		out.push((
			Mark::Fail,
			match p {
				"hard bounced" => {
					"Intercom recorded a hard bounce for this contact and stops emailing it."
						.to_string()
				}
				"marked our email as spam" => {
					"This contact marked an Intercom email as spam, so Intercom won't email them."
						.to_string()
				}
				_ => "This contact unsubscribed in Intercom, so they won't get Intercom email."
					.to_string(),
			},
		));
	}
	let opted_out = r.intercom.contacts_with_opt_outs();
	if opted_out > 0 && r.intercom.problems().is_empty() {
		out.push((
			Mark::Warn,
			format!("{opted_out} Intercom contact{} for this address opted out of specific subscription types, so Intercom messages of those types won't be sent to them. Other email still goes through.", if opted_out == 1 { "" } else { "s" }),
		));
	}

	if !syntax_valid(c) {
		let tip = suggestion(c)
			.map(|s| format!(" Did you mean {s}?"))
			.unwrap_or_default();
		let text = if well_formed(c) {
			"This address is rejected because its domain is on a list of known throwaway or typo domains (like gmial.com), even though it's formatted correctly."
		} else {
			"This isn't a valid email address format."
		};
		out.push((Mark::Fail, format!("{text}{tip}")));
		return out;
	}
	if let Some(s) = suggestion(c) {
		out.push((Mark::Warn, format!("Possible typo: did you mean {s}?")));
	}
	if c["mx"].get("error").is_some() {
		out.push((Mark::Fail, format!("We couldn't look up {domain}'s mail servers (DNS error). Check the domain spelling; if it's right, retry, as DNS errors can be temporary.")));
		return out;
	}
	if !mx_ok(c) {
		out.push((Mark::Fail, format!("{domain} has no mail servers, so nothing sent to it can be delivered. Check the domain for a typo.")));
		return out;
	}

	let smtp = &c["smtp"];
	if smtp.get("error").is_some() {
		out.push((Mark::Warn, explain_smtp_error(smtp)));
	} else if flag(&smtp["is_disabled"]) {
		out.push((
			Mark::Fail,
			"The provider has disabled this mailbox, so mail to it will bounce.".into(),
		));
	} else if !flag(&smtp["is_deliverable"]) {
		out.push((
			Mark::Fail,
			"The mail server says this mailbox doesn't exist, so mail to it will bounce.".into(),
		));
	} else {
		if flag(&smtp["is_catch_all"]) {
			out.push((Mark::Warn, format!("{domain} accepts mail for any address (catch-all), so the server can't confirm this specific mailbox exists. Mail may bounce later or go unread.")));
		}
		if flag(&smtp["has_full_inbox"]) {
			out.push((
				Mark::Warn,
				"The mailbox is full; mail will bounce until the owner clears space.".into(),
			));
		}
	}
	if flag(&c["misc"]["is_disposable"]) {
		out.push((Mark::Warn, "This is a disposable (temporary) address service; the owner probably won't read mail for long.".into()));
	}
	if flag(&c["misc"]["is_role_account"]) {
		out.push((
			Mark::Warn,
			"This is a role address (like info@ or support@) shared by a team, not one person."
				.into(),
		));
	}
	out
}

/// Lookups that couldn't run, with what to do about it.
pub fn notes(r: &EmailResult) -> Vec<String> {
	let mut out = Vec::new();
	if let SesStatus::NotChecked { reason } = &r.ses {
		out.push(format!("SES: {reason}"));
	}
	if let IntercomStatus::NotChecked { reason } = &r.intercom {
		out.push(format!("Intercom: {reason}"));
	}
	if !matches!(r.intercom, IntercomStatus::NotChecked { .. }) {
		out.push("Intercom: whether a contact is blocked in the inbox isn't exposed by Intercom's API, so it can't be checked here.".into());
	}
	out
}

/// Whether DoorLoop can email this address, combining every check.
pub fn can_email(r: &EmailResult) -> (Mark, String) {
	if matches!(r.ses, SesStatus::Suppressed { .. }) {
		return (Mark::Fail, "NO, on the SES suppression list".into());
	}
	let ic = r.intercom.problems();
	if !ic.is_empty() {
		return (Mark::Fail, format!("NO, Intercom: {}", ic.join(", ")));
	}
	match r.verdict() {
		"safe" => (Mark::Pass, "YES".into()),
		"risky" => (Mark::Warn, "YES, with caution".into()),
		"invalid" => (Mark::Fail, "NO, the address is invalid".into()),
		_ => (
			Mark::Warn,
			"UNKNOWN, the mailbox couldn't be verified".into(),
		),
	}
}

fn verdict_mark(verdict: &str) -> Mark {
	match verdict {
		"safe" => Mark::Pass,
		"invalid" => Mark::Fail,
		_ => Mark::Warn,
	}
}

fn symbol(m: Mark) -> &'static str {
	match m {
		Mark::Pass => "✓",
		Mark::Warn => "⚠",
		Mark::Fail => "✗",
		Mark::Skip => "–",
	}
}

fn paint(s: &str, m: Mark, color: bool) -> String {
	if !color {
		return s.to_string();
	}
	let code = match m {
		Mark::Pass => "32",
		Mark::Warn => "33",
		Mark::Fail => "31",
		Mark::Skip => "2",
	};
	format!("\x1b[{code}m{s}\x1b[0m")
}

fn bold(s: &str, color: bool) -> String {
	if color {
		format!("\x1b[1m{s}\x1b[0m")
	} else {
		s.to_string()
	}
}

pub fn render(r: &EmailResult, color: bool) -> String {
	let verdict = r.verdict();
	let (can_mark, can_text) = can_email(r);
	let mut s = String::new();

	s.push_str(&format!("{}\n", bold(r.email(), color)));
	s.push_str(&format!(
		"  Mailbox: {}    Can DoorLoop email it: {}\n\n",
		paint(&verdict.to_uppercase(), verdict_mark(verdict), color),
		paint(&can_text, can_mark, color)
	));
	for row in rows(r) {
		s.push_str(&format!(
			"  {} {:<16}{}\n",
			paint(symbol(row.mark), row.mark, color),
			row.label,
			row.detail
		));
	}

	let issues = issues(r);
	if !issues.is_empty() {
		s.push_str(&format!("\n  {}\n", bold("Issues", color)));
		for (m, text) in issues {
			s.push_str(&format!("  {} {text}\n", paint(symbol(m), m, color)));
		}
	}
	let notes = notes(r);
	if !notes.is_empty() {
		s.push_str(&format!("\n  {}\n", bold("Not checked", color)));
		for n in notes {
			s.push_str(&format!(
				"  {} {n}\n",
				paint(symbol(Mark::Skip), Mark::Skip, color)
			));
		}
	}
	s.push_str(&format!(
		"\n  {}\n",
		paint(
			&format!("Checked in {:.1}s", r.elapsed.as_secs_f64()),
			Mark::Skip,
			color
		)
	));
	s
}

fn truncate(s: &str, max: usize) -> String {
	if s.chars().count() <= max {
		s.to_string()
	} else {
		format!("{}…", s.chars().take(max - 1).collect::<String>())
	}
}

pub fn render_summary(results: &[EmailResult], color: bool) -> String {
	let email_w = results
		.iter()
		.map(|r| r.email().chars().count())
		.max()
		.unwrap_or(5)
		.max(5);
	let can_w = results
		.iter()
		.map(|r| can_email(r).1.chars().count())
		.max()
		.unwrap_or(9)
		.max(9);

	let mut s = format!(
		"{}\n",
		bold(
			&format!(
				"{:<email_w$}  {:<8}  {:<can_w$}  TOP ISSUE",
				"EMAIL", "MAILBOX", "CAN EMAIL"
			),
			color
		)
	);
	for r in results {
		let verdict = r.verdict();
		let (can_mark, can_text) = can_email(r);
		let top = issues(r)
			.into_iter()
			.next()
			.map(|(_, t)| truncate(&t, 70))
			.unwrap_or_else(|| "-".into());
		s.push_str(&format!(
			"{:<email_w$}  {}  {}  {top}\n",
			r.email(),
			paint(
				&format!("{:<8}", verdict.to_uppercase()),
				verdict_mark(verdict),
				color
			),
			paint(&format!("{can_text:<can_w$}"), can_mark, color),
		));
	}
	s
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::intercom::{IntercomContact, ListCount};

	fn result(json: &str) -> EmailResult {
		EmailResult {
			check: serde_json::from_str(json).unwrap(),
			ses: SesStatus::NotSuppressed,
			intercom: IntercomStatus::NoContact,
			elapsed: Duration::from_millis(800),
		}
	}

	const DEBUG: &str = r#""debug":{"smtp":{"verif_method":{"type":"Smtp"}}}"#;
	const MISC: &str = r#""misc":{"is_disposable":false,"is_role_account":false,"is_b2c":true}"#;
	const MX: &str = r#""mx":{"accepts_mail":true,"records":["aspmx.l.google.com."]}"#;
	const SYNTAX: &str = r#""syntax":{"address":"a@doorloop.com","domain":"doorloop.com","is_valid_syntax":true,"username":"a","suggestion":null}"#;

	fn with_smtp(reachable: &str, smtp: &str) -> EmailResult {
		result(&format!(
			r#"{{"input":"a@doorloop.com","is_reachable":"{reachable}",{MISC},{MX},"smtp":{smtp},{SYNTAX},{DEBUG}}}"#
		))
	}

	fn first_issue(r: &EmailResult) -> String {
		issues(r)
			.into_iter()
			.next()
			.map(|(_, t)| t)
			.unwrap_or_default()
	}

	#[test]
	fn safe_address_has_no_issues() {
		let r = with_smtp(
			"safe",
			r#"{"can_connect_smtp":true,"has_full_inbox":false,"is_catch_all":false,"is_deliverable":true,"is_disabled":false}"#,
		);
		assert!(issues(&r).is_empty());
		assert_eq!(can_email(&r), (Mark::Pass, "YES".into()));
	}

	#[test]
	fn no_route_to_host_explains_port_25() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"IOError","message":"No route to host (os error 65)"}}"#,
		);
		assert!(first_issue(&r).contains("port 25"));
		assert_eq!(can_email(&r).0, Mark::Warn);
	}

	#[test]
	fn timeout_mentions_seconds_and_flag() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"Timeout","message":{"secs":10,"nanos":0}}}"#,
		);
		let t = first_issue(&r);
		assert!(t.contains("10s") && t.contains("--smtp-timeout"));
	}

	#[test]
	fn missing_chromedriver_is_explained() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"HeadlessError","message":{"NewSession":"webdriver server did not respond (legacy client): client error (Connect)"}}}"#,
		);
		assert!(first_issue(&r).contains("chromedriver"));
	}

	#[test]
	fn headless_page_timeout_suggests_api() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"HeadlessError","message":{"Cmd":"timeout waiting on condition: "}}}"#,
		);
		assert!(first_issue(&r).contains("--yahoo-verif-method api"));
	}

	#[test]
	fn yahoo_rejected_is_bot_protection() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"YahooError","message":{"Rejected":"https://login.yahoo.com/account/challenge/fail"}}}"#,
		);
		assert!(first_issue(&r).contains("bot protection"));
	}

	#[test]
	fn blacklisted_ip_is_about_our_network() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"AsyncSmtpError","message":"transient: blacklist"},"description":"IpBlacklisted"}"#,
		);
		assert!(first_issue(&r).contains("blocklist"));
	}

	#[test]
	fn catch_all_is_risky() {
		let r = with_smtp(
			"risky",
			r#"{"can_connect_smtp":true,"has_full_inbox":false,"is_catch_all":true,"is_deliverable":true,"is_disabled":false}"#,
		);
		assert!(first_issue(&r).contains("catch-all"));
		assert_eq!(can_email(&r).1, "YES, with caution");
	}

	#[test]
	fn nonexistent_mailbox_is_invalid() {
		let r = with_smtp(
			"invalid",
			r#"{"can_connect_smtp":true,"has_full_inbox":false,"is_catch_all":false,"is_deliverable":false,"is_disabled":false}"#,
		);
		assert!(first_issue(&r).contains("doesn't exist"));
		assert_eq!(can_email(&r).0, Mark::Fail);
	}

	#[test]
	fn invalid_syntax_with_suggestion() {
		let r = result(
			r#"{"input":"bob@gmial.com","is_reachable":"invalid","misc":{},"mx":{"accepts_mail":false,"records":[]},"smtp":{},
			"syntax":{"address":null,"domain":"","is_valid_syntax":false,"username":"","suggestion":"bob@gmail.com"},"debug":{}}"#,
		);
		assert!(first_issue(&r).contains("Did you mean bob@gmail.com?"));
		assert_eq!(rows(&r)[1].mark, Mark::Skip);
	}

	fn rejected_syntax(input: &str) -> EmailResult {
		result(&format!(
			r#"{{"input":"{input}","is_reachable":"invalid","misc":{{}},"mx":{{"accepts_mail":false,"records":[]}},"smtp":{{}},
			"syntax":{{"address":null,"domain":"","is_valid_syntax":false,"username":"","suggestion":null}},"debug":{{}}}}"#
		))
	}

	#[test]
	fn blocklisted_domain_is_not_called_malformed() {
		assert!(
			first_issue(&rejected_syntax("bob@gmial.com")).contains("throwaway or typo domains")
		);
	}

	#[test]
	fn malformed_address_is_a_format_problem() {
		assert!(first_issue(&rejected_syntax("not an email"))
			.contains("isn't a valid email address format"));
	}

	#[test]
	fn domain_without_mx() {
		let r = result(&format!(
			r#"{{"input":"a@doorloop.com","is_reachable":"invalid",{MISC},"mx":{{"accepts_mail":false,"records":[]}},"smtp":{{}},{SYNTAX},{DEBUG}}}"#
		));
		assert!(first_issue(&r).contains("no mail servers"));
	}

	#[test]
	fn ses_suppression_wins() {
		let mut r = with_smtp(
			"safe",
			r#"{"can_connect_smtp":true,"has_full_inbox":false,"is_catch_all":false,"is_deliverable":true,"is_disabled":false}"#,
		);
		r.ses = SesStatus::Suppressed {
			reason: "BOUNCE".into(),
			last_update_time: Some("2026-01-02T00:00:00Z".into()),
		};
		assert_eq!(can_email(&r).1, "NO, on the SES suppression list");
		assert!(first_issue(&r).contains("hard-bounced"));
	}

	#[test]
	fn intercom_unsubscribe_blocks() {
		let mut r = with_smtp(
			"safe",
			r#"{"can_connect_smtp":true,"has_full_inbox":false,"is_catch_all":false,"is_deliverable":true,"is_disabled":false}"#,
		);
		r.intercom = IntercomStatus::Contacts {
			contacts: vec![IntercomContact {
				id: "1".into(),
				role: None,
				unsubscribed_from_emails: true,
				marked_email_as_spam: false,
				has_hard_bounced: false,
				opted_out_subscription_types: ListCount::default(),
			}],
		};
		assert_eq!(can_email(&r).1, "NO, Intercom: unsubscribed from emails");
	}

	#[test]
	fn intercom_subscription_opt_out_is_a_warning() {
		let mut r = with_smtp(
			"safe",
			r#"{"can_connect_smtp":true,"has_full_inbox":false,"is_catch_all":false,"is_deliverable":true,"is_disabled":false}"#,
		);
		r.intercom = IntercomStatus::Contacts {
			contacts: vec![IntercomContact {
				id: "1".into(),
				role: None,
				unsubscribed_from_emails: false,
				marked_email_as_spam: false,
				has_hard_bounced: false,
				opted_out_subscription_types: ListCount { total_count: 2 },
			}],
		};
		assert_eq!(can_email(&r).1, "YES");
		let intercom_row = rows(&r)
			.into_iter()
			.find(|row| row.label == "Intercom")
			.unwrap();
		assert_eq!(intercom_row.mark, Mark::Warn);
		assert!(first_issue(&r).contains("opted out of specific subscription types"));
	}

	#[test]
	fn json_keeps_original_keys() {
		let r = with_smtp("safe", r#"{"is_deliverable":true}"#);
		let v = r.to_json();
		for key in [
			"input",
			"is_reachable",
			"misc",
			"mx",
			"smtp",
			"syntax",
			"debug",
			"ses",
			"intercom",
		] {
			assert!(v.get(key).is_some(), "missing {}", key);
		}
		assert_eq!(v["ses"]["status"], "not_suppressed");
	}

	#[test]
	fn plain_render_has_no_ansi_codes() {
		let r = with_smtp(
			"unknown",
			r#"{"error":{"type":"IOError","message":"No route to host (os error 65)"}}"#,
		);
		let out = render(&r, false);
		assert!(!out.contains('\x1b'));
		assert!(out.contains("Mailbox: UNKNOWN"));
	}
}
