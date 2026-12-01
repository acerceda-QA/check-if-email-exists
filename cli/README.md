<br /><br /><br />

<h1 align="center">check-if-email-exists CLI</h1>
<h4 align="center">Email verification from your terminal.</h4>

<br /><br /><br />

> Note: The CLI binary doesn't connect to any backend, it checks the email directly from your computer.

## Usage

```bash
check_if_email_exists someone@example.com
check_if_email_exists a@example.com b@example.com c@example.com
check_if_email_exists --file emails.txt          # one email per line, # for comments
cat emails.txt | check_if_email_exists --file -
check_if_email_exists --json someone@example.com # raw JSON for scripts
```

The default output is a readable report:

```
someone@yahoo.com
  Mailbox: SAFE    Can DoorLoop email it: YES

  ✓ Syntax          valid
  ✓ Domain (MX)     3 mail servers (mta6.am0.yahoodns.net)
  ✓ Mailbox         exists and accepts mail (via provider API)
  ✓ Catch-all       no
  ✓ Full inbox      no
  ✓ Disposable      no
  ✓ Role account    no
  ✓ SES suppression not on the list
  ✓ Intercom        no contact with this email

  Checked in 0.5s
```

Every problem found is listed under **Issues** in plain English, with what to do about it. Lookups that couldn't run are listed under **Not checked**. With several emails, a summary table follows the reports (`--summary` prints only the table).

`--json` prints the library's original output plus two keys, `ses` and `intercom`. With several emails it prints an array.

### Options

| Flag | Default | What it does |
| --- | --- | --- |
| `--smtp-timeout <secs>` | 10 | Give up on the mail server after this many seconds. |
| `--yahoo-verif-method <api\|headless\|smtp>` | api | `headless` needs chromedriver on `http://localhost:9515`. |
| `--aws-profile <name>` | email-supertool | AWS profile for the SES suppression list check (or `AWS_PROFILE`). |
| `--aws-region <region>` | us-east-1 | Region of the SES account. |
| `--aws-login` | | Sign in to AWS in the browser now. |
| `--no-ses` | | Skip the SES check and AWS sign-in. |
| `-f, --file <path>` | | Read emails from a file (`-` for stdin). |
| `--concurrency <n>` | 5 | How many emails to check at the same time. |
| `--json` | | Raw JSON instead of the report. |
| `--summary` | | With several emails, print only the summary table. |
| `--proxy-host`, `--proxy-port`, `--proxy-username`, `--proxy-password` | | Send SMTP through a SOCKS5 proxy. |
| `--from-email`, `--hello-name`, `--smtp-port` | | SMTP conversation settings. |
| `--check-gravatar`, `--haveibeenpwned-api-key` | | Extra lookups. |

Run `check_if_email_exists --help` for the full list and matching environment variables.

### Port 25

Checking a mailbox over SMTP needs outbound port 25, which most home, office and VPN networks block. When it's blocked, the check stops after `--smtp-timeout` and the report says so. Run from a server with port 25 open, or use `--proxy-host`. Yahoo addresses use Yahoo's API by default and don't need port 25.

### SES suppression list

The report checks whether the address is on the Amazon SES account-level suppression list. It only reads the list, and needs no AWS CLI.

The first time you run a check at a terminal, the CLI opens your browser to the AWS console sign-in page. Sign in with your usual IAM user (account ID or alias, username, password, MFA). The CLI saves the session in the same place `aws login` does: `~/.aws/login/cache/`, plus a `login_session` line in the `email-supertool` profile in `~/.aws/config`. Later runs reuse and refresh that session, so the browser only opens again when it can no longer be refreshed.

- `--aws-login` signs in again now, for example to switch users. It works without an email: `check_if_email_exists --aws-login`.
- `--aws-profile <name>` (or `AWS_PROFILE`) uses another profile. Profiles that already get credentials another way (SSO, access keys, roles) are used as they are, and never overwritten.
- `--no-ses` skips the check and the sign-in.
- When there's no terminal (scripts, pipes), the CLI never opens a browser. The report says to run `--aws-login` instead.

Your IAM user needs `ses:GetSuppressedDestination` on the SES account (us-east-1 unless you pass `--aws-region`), plus whatever your AWS admin grants for console sign-in from developer tools (the same permission `aws login` needs).

### Intercom

The report checks every Intercom contact with this email (one address often matches several user, tenant and prospect contacts). It fails the check if any of them hard bounced, marked an email as spam, or unsubscribed from emails, and warns if any opted out of specific subscription types. Intercom's API doesn't expose whether a contact is blocked in the inbox, so that isn't checked.

If you use Claude Code with the Intercom connector, you can skip the token and use the [email-check skill](#use-it-from-claude-code-email-check-skill) instead.

Store an Intercom access token (scope `read_users_companies`) in the macOS Keychain once. This prompts for the token without showing it:

```bash
security add-generic-password -s email-supertool-intercom -a "$USER" -w
```

On other platforms, set `INTERCOM_TOKEN` instead. The token is never printed.

**💡 PRO TIP:** To show debug logs when running the binary, run:

```bash
RUST_LOG=debug check_if_email_exists someone@example.com
```

## Use it from Claude Code (email-check skill)

The `email-check` skill runs the same checks from a Claude Code chat, so you don't need a terminal. It uses the CLI for the mailbox checks and your Claude Intercom connector for the Intercom checks, so no Intercom token is needed. It only reads data and never changes Intercom.

### Set up (once)

1. Build the CLI and put it on your PATH (see [Build From Source](#build-from-source)). The skill runs `~/.cargo/bin/check_if_email_exists`, so link it there:
   ```bash
   ln -sf "$PWD/target/release/check_if_email_exists" ~/.cargo/bin/check_if_email_exists
   ```
2. Install the skill for your user:
   ```bash
   mkdir -p ~/.claude/skills/email-check
   cp cli/claude-skill/email-check/SKILL.md ~/.claude/skills/email-check/
   ```
3. Connect Intercom in Claude (Settings → Connectors) if it isn't connected already.
4. Start a new Claude Code session so it picks up the skill.

### Use it

Type the command, or just ask:

```
/email-check jane@example.com
/email-check jane@example.com bob@gmial.com tenant@yahoo.com
can we email jane@example.com?
why isn't tenant@yahoo.com getting our emails?
```

For each address you get the CLI's report, with these changes:

- The **Intercom** line counts every matching contact and shows any block (hard bounce, spam complaint, unsubscribe) or subscription opt-out.
- **Can DoorLoop email it** turns to **NO** if Intercom blocks the address, even when the mailbox exists.
- **SES suppression** shows as not checked for now, with a link to check it by hand in the AWS console.

Several addresses get a summary table. Every report ends with a one-line answer, and suggests the likely fix when the domain is a typo (gmial.com → gmail.com).

To keep personal data out of the chat, the Intercom lookup runs in a helper agent. The report shows only counts, flags, and links to the contacts that are flagged. Open a link to see the contact in Intercom with your own access.

### Reading the result

| You see | It means |
| --- | --- |
| `Mailbox: SAFE`, `Can DoorLoop email it: YES` | The mailbox exists and nothing is blocking it. |
| `Mailbox: UNKNOWN` with a port 25 issue | This network couldn't reach the mail server. It says nothing about the address, so check from a server with port 25 open. |
| `✗ Syntax rejected (throwaway or typo domain)` | The domain is a known typo or throwaway domain. Use the suggested correction. |
| `✗ Intercom … hard bounced / unsubscribed / marked our email as spam` | Intercom won't email this person. Open the linked contact to see which record has the flag. |
| `⚠ Intercom … opted out of some subscription types` | Only some kinds of Intercom message are blocked; other email still goes through. |

To update the skill after pulling changes, copy `cli/claude-skill/email-check/SKILL.md` again.

## Build From Source

First, [install Rust](https://www.rust-lang.org/tools/install). Then, run the following commands:

```bash
# Download the code
$ git clone https://github.com/reacherhq/check-if-email-exists
$ cd check-if-email-exists

# Build in release mode
$ cargo build --release -p check-if-email-exists-cli

# Run the binary
$ ./target/release/check_if_email_exists --help
```

## Legacy Bash Script

The 1st version of this tool was a simple bash script that made a telnet call. If you would like to use that simpler version, have a look at the [`legacy`](https://github.com/reacherhq/check-if-email-exists/tree/legacy) branch. The reasons for porting the bash script to the current codebase are explained [in issue #4](https://github.com/reacherhq/check-if-email-exists/issues/4).
