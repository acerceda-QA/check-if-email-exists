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
	#[serde(default)]
	pub opted_out_subscription_types: ListCount,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ListCount {
	#[serde(default)]
	pub total_count: u64,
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

	/// Contacts that opted out of at least one subscription type.
	pub fn contacts_with_opt_outs(&self) -> usize {
		match self {
			IntercomStatus::Contacts { contacts } => contacts
				.iter()
				.filter(|c| c.opted_out_subscription_types.total_count > 0)
				.count(),
			_ => 0,
		}
	}
}

#[derive(Deserialize)]
struct SearchResponse {
	data: Vec<IntercomContact>,
	#[serde(default)]
	pages: Option<Pages>,
}

#[derive(Deserialize)]
struct Pages {
	#[serde(default)]
	next: Option<NextPage>,
}

#[derive(Deserialize)]
struct NextPage {
	starting_after: Option<String>,
}

pub struct SearchPage {
	pub contacts: Vec<IntercomContact>,
	pub next: Option<String>,
}

pub fn parse_search(body: &str) -> Result<SearchPage, String> {
	let r = serde_json::from_str::<SearchResponse>(body)
		.map_err(|e| format!("unexpected Intercom response: {e}"))?;
	Ok(SearchPage {
		contacts: r.data,
		next: r.pages.and_then(|p| p.next).and_then(|n| n.starting_after),
	})
}

const PER_PAGE: u32 = 150;
const MAX_PAGES: usize = 20;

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
		let mut contacts = Vec::new();
		let mut cursor: Option<String> = None;
		for _ in 0..MAX_PAGES {
			let page = self.search_page(email, cursor.as_deref()).await?;
			contacts.extend(page.contacts);
			match page.next {
				Some(next) => cursor = Some(next),
				None => return Ok(contacts),
			}
		}
		Err(format!(
			"more than {} Intercom contacts share this email; only the first {} were read",
			MAX_PAGES * PER_PAGE as usize,
			contacts.len()
		))
	}

	async fn search_page(&self, email: &str, cursor: Option<&str>) -> Result<SearchPage, String> {
		let mut pagination = serde_json::json!({ "per_page": PER_PAGE });
		if let Some(c) = cursor {
			pagination["starting_after"] = serde_json::Value::String(c.to_string());
		}
		let body = serde_json::json!({
			"query": { "field": "email", "operator": "=", "value": email },
			"pagination": pagination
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
		let page = parse_search(body).unwrap();
		assert_eq!(page.contacts.len(), 1);
		assert_eq!(
			page.contacts[0].problems(),
			vec!["hard bounced", "unsubscribed from emails"]
		);
		assert_eq!(page.next, None);
	}

	#[test]
	fn parses_empty_result() {
		let body = r#"{"type":"list","data":[],"total_count":0}"#;
		assert!(parse_search(body).unwrap().contacts.is_empty());
	}

	#[test]
	fn reads_next_page_cursor() {
		let body = r#"{"type":"list","data":[{"id":"a"}],"total_count":25,
			"pages":{"type":"pages","next":{"page":2,"starting_after":"WzE3OF0="},"page":1,"per_page":5,"total_pages":5}}"#;
		assert_eq!(
			parse_search(body).unwrap().next.as_deref(),
			Some("WzE3OF0=")
		);
	}

	#[test]
	fn subscription_opt_outs_warn_without_blocking() {
		let body = r#"{"type":"list","data":[
			{"id":"a","opted_out_subscription_types":{"type":"list","data":[{"id":"1","type":"subscription"}],"total_count":1}},
			{"id":"b","opted_out_subscription_types":{"type":"list","data":[],"total_count":0}}]}"#;
		let status = IntercomStatus::Contacts {
			contacts: parse_search(body).unwrap().contacts,
		};
		assert!(status.problems().is_empty());
		assert_eq!(status.contacts_with_opt_outs(), 1);
	}
}
