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
| `--aws-profile <name>` | `$AWS_PROFILE` | AWS profile for the SES suppression list check. |
| `--aws-region <region>` | us-east-1 | Region of the SES account. |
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

The report checks whether the address is on the Amazon SES account-level suppression list. It only reads the list. One-time setup:

```bash
brew install awscli
aws configure sso          # create a profile, e.g. "doorloop"
aws sso login --profile doorloop
```

Then pass `--aws-profile doorloop` or set `AWS_PROFILE=doorloop`. The role needs `ses:GetSuppressedDestination`. When the SSO session expires, the report says to run `aws sso login` again.

### Intercom

The report checks whether any Intercom contact with this email has hard bounced, marked an email as spam, or unsubscribed from emails. Intercom's API doesn't expose whether a contact is blocked in the inbox, so that isn't checked.

Store an Intercom access token (scope `read_users_companies`) in the macOS Keychain once. This prompts for the token without showing it:

```bash
security add-generic-password -s email-supertool-intercom -a "$USER" -w
```

On other platforms, set `INTERCOM_TOKEN` instead. The token is never printed.

**💡 PRO TIP:** To show debug logs when running the binary, run:

```bash
RUST_LOG=debug check_if_email_exists someone@example.com
```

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
