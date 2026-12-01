use crate::secrets::Secret;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const SEARCH_URL: &str = "https://api.intercom.io/contacts/search";
const API_VERSION: &str = "2.18";

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntercomStatus {
	Contacts { contacts: Vec<IntercomContact> },
	NoContact,
	NotChecked { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntercomContact {
	pub id: String,
	#[serde(default)]
	pub role: Option<String>,
	#[serde(default)]
	pub unsubscribed_from_emails: bool,
	#[serde(default)]
	pub marked_email_as_spam: bool,
	#[serde(default)]
	pub has_hard_bounced: bool,
}

impl IntercomContact {
	/// Plain-English reasons Intercom won't email this contact.
	pub fn problems(&self) -> Vec<&'static str> {
		let mut p = Vec::new();
		if self.has_hard_bounced {
			p.push("hard bounced");
		}
		if self.marked_email_as_spam {
			p.push("marked our email as spam");
		}
		if self.unsubscribed_from_emails {
			p.push("unsubscribed from emails");
		}
		p
	}
}

impl IntercomStatus {
	pub fn problems(&self) -> Vec<&'static str> {
		match self {
			IntercomStatus::Contacts { contacts } => {
				let mut all: Vec<&'static str> = Vec::new();
				for p in contacts.iter().flat_map(|c| c.problems()) {
					if !all.contains(&p) {
						all.push(p);
					}
				}
				all
			}
			_ => Vec::new(),
		}
	}
}

#[derive(Deserialize)]
struct SearchResponse {
	data: Vec<IntercomContact>,
}

pub fn parse_search(body: &str) -> Result<Vec<IntercomContact>, String> {
	serde_json::from_str::<SearchResponse>(body)
		.map(|r| r.data)
		.map_err(|e| format!("unexpected Intercom response: {e}"))
}

pub struct Intercom {
	client: reqwest::Client,
	token: Secret,
}

impl Intercom {
	pub fn new(token: Secret) -> Self {
		Self {
			client: reqwest::Client::new(),
			token,
		}
	}

	pub async fn lookup(&self, email: &str) -> IntercomStatus {
		match self.search(email).await {
			Ok(contacts) if contacts.is_empty() => IntercomStatus::NoContact,
			Ok(contacts) => IntercomStatus::Contacts { contacts },
			Err(reason) => IntercomStatus::NotChecked { reason },
		}
	}

	async fn search(&self, email: &str) -> Result<Vec<IntercomContact>, String> {
		let body = serde_json::json!({
			"query": { "field": "email", "operator": "=", "value": email },
			"pagination": { "per_page": 5 }
		});
		let res = self
			.client
			.post(SEARCH_URL)
			.bearer_auth(self.token.expose())
			.header("Intercom-Version", API_VERSION)
			.header("Accept", "application/json")
			.json(&body)
			.timeout(Duration::from_secs(10))
			.send()
			.await
			.map_err(|e| format!("couldn't reach Intercom: {e}"))?;

		let status = res.status();
		if status == reqwest::StatusCode::UNAUTHORIZED {
			return Err("Intercom rejected the token (HTTP 401)".into());
		}
		if !status.is_success() {
			return Err(format!("Intercom returned HTTP {status}"));
		}
		let text = res
			.text()
			.await
			.map_err(|e| format!("couldn't read Intercom response: {e}"))?;
		parse_search(&text)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_contact_flags() {
		let body = r#"{"type":"list","data":[{"type":"contact","id":"abc","role":"user",
			"email":"a@b.com","unsubscribed_from_emails":true,"marked_email_as_spam":false,
			"has_hard_bounced":true}],"total_count":1}"#;
		let contacts = parse_search(body).unwrap();
		assert_eq!(contacts.len(), 1);
		assert_eq!(
			contacts[0].problems(),
			vec!["hard bounced", "unsubscribed from emails"]
		);
	}

	#[test]
	fn parses_empty_result() {
		let body = r#"{"type":"list","data":[],"total_count":0}"#;
		assert!(parse_search(body).unwrap().is_empty());
	}
}
