//! The client's side of accounts.
//!
//! Signing in, enrolling this machine, and asking how much bandwidth is left. All of it lives in
//! the **service**, never in the UI: the UI has no credentials, no network access to the control
//! plane, and no way to enrol a device — it asks the service, exactly as it does for everything
//! else (`docs/03-windows-client.md` §7).
//!
//! # Enrolment
//!
//! The device already has an X25519 keypair, generated on first run and used for every
//! handshake. Enrolling sends the **public** half to the control plane, which records whose it
//! is. The private half never leaves the machine and is never sent anywhere, so the account
//! system learns who a device belongs to without ever being able to impersonate it.
//!
//! That is why signing in on a second machine does not move the account there: it enrols a
//! second device, against the account's device limit.

use std::fmt;
use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// One quota period as the control plane reports it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PeriodUsage {
    /// Bytes consumed, both directions together.
    #[serde(default)]
    pub bytes: u64,
    /// `null` for unlimited.
    #[serde(rename = "limitBytes")]
    pub limit_bytes: Option<u64>,
    /// Whether the limit is reached.
    #[serde(default)]
    pub exceeded: bool,
    /// When the period rolls over, as an RFC 3339 timestamp.
    #[serde(rename = "resetsAt", default)]
    pub resets_at: String,
}

/// What the client knows about the signed-in account.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Account {
    /// The address they signed in with.
    pub email: String,
    /// Their timezone, which decides when limits reset.
    #[serde(default)]
    pub timezone: String,
    /// How many devices the account allows.
    #[serde(rename = "deviceLimit", default)]
    pub device_limit: u32,
    /// Whether the address has been confirmed.
    #[serde(rename = "emailVerified", default)]
    pub email_verified: bool,
    /// Whether the account is blocked.
    #[serde(default)]
    pub blocked: bool,
    /// Why, when the control plane said.
    #[serde(rename = "blockedReason", default)]
    pub blocked_reason: Option<String>,
}

/// The whole answer to "what is my account doing".
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AccountState {
    /// The account.
    pub user: Account,
    /// Today, this week, this month.
    pub daily: PeriodUsage,
    /// This week.
    pub weekly: PeriodUsage,
    /// This month.
    pub monthly: PeriodUsage,
    /// Whether this machine's key is enrolled to the account.
    pub enrolled: bool,
}

/// Why an account operation failed, in terms the UI can act on.
#[derive(Debug)]
pub enum AccountError {
    /// The control plane said no, with a message meant for the user.
    Refused {
        /// Machine-readable code, e.g. `invalid_credentials`.
        code: String,
        /// Text to show.
        message: String,
    },
    /// The control plane could not be reached, or answered nonsense.
    Unreachable(io::Error),
    /// No control plane is configured, so there is no account system to talk to.
    NotConfigured,
    /// There is no signed-in session.
    SignedOut,
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { message, .. } => f.write_str(message),
            Self::Unreachable(e) => write!(f, "could not reach the account service: {e}"),
            Self::NotConfigured => f.write_str("no account service is configured for this client"),
            Self::SignedOut => f.write_str("sign in first"),
        }
    }
}

impl AccountError {
    /// The code a UI can switch on.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Refused { code, .. } => code,
            Self::Unreachable(_) => "unreachable",
            Self::NotConfigured => "not_configured",
            Self::SignedOut => "signed_out",
        }
    }
}

/// A client for the control plane's user-facing API.
pub struct AccountClient {
    base: String,
    agent: ureq::Agent,
}

impl fmt::Debug for AccountClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountClient").field("base", &self.base).finish()
    }
}

#[derive(Serialize)]
struct Credentials<'a> {
    email: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: Option<&'a str>,
}

#[derive(Deserialize)]
struct SignedIn {
    token: String,
}

#[derive(Deserialize)]
struct Failure {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Serialize)]
struct EnrolBody<'a> {
    #[serde(rename = "publicKey")]
    public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Deserialize)]
struct MeAnswer {
    user: MeUser,
    usage: MeUsage,
    #[serde(default)]
    devices: Vec<MeDevice>,
}

#[derive(Deserialize)]
struct MeUser {
    email: String,
    #[serde(rename = "emailVerified", default)]
    email_verified: bool,
    #[serde(default)]
    timezone: String,
    #[serde(rename = "deviceLimit", default)]
    device_limit: u32,
    #[serde(default)]
    blocked: bool,
    #[serde(rename = "blockedReason", default)]
    blocked_reason: Option<String>,
}

#[derive(Deserialize)]
struct MeUsage {
    daily: PeriodUsage,
    weekly: PeriodUsage,
    monthly: PeriodUsage,
}

#[derive(Deserialize)]
struct MeDevice {
    #[serde(rename = "publicKey")]
    public_key: String,
}

impl AccountClient {
    /// A client for `base`, e.g. `https://admin.example.com`.
    #[must_use]
    pub fn new(base: &str) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            // Bounded, so a control plane that accepts a connection and stalls cannot hang the
            // request the user is waiting on.
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .into();
        Self { base: base.trim_end_matches('/').to_owned(), agent }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Turn a failed response into something the UI can show.
    ///
    /// The control plane already writes messages meant for people — "that email and password do
    /// not match", "this account allows 1 device" — so they are passed through rather than
    /// replaced with something vaguer.
    fn refusal(response: &mut ureq::http::Response<ureq::Body>) -> AccountError {
        let parsed: Failure = response.body_mut().read_json().unwrap_or(Failure {
            error: None,
            message: None,
        });
        AccountError::Refused {
            code: parsed.error.unwrap_or_else(|| "refused".to_owned()),
            message: parsed
                .message
                .unwrap_or_else(|| "the account service refused the request".to_owned()),
        }
    }

    fn post<B: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        token: Option<&str>,
        body: &B,
    ) -> Result<R, AccountError> {
        let mut request = self.agent.post(self.url(path));
        if let Some(token) = token {
            request = request.header("authorization", &format!("Bearer {token}"));
        }
        let mut response = request.send_json(body).map_err(to_unreachable)?;
        if response.status().is_success() {
            response.body_mut().read_json().map_err(|e| AccountError::Unreachable(io::Error::other(e)))
        } else {
            Err(Self::refusal(&mut response))
        }
    }

    /// Create an account and sign in. Returns the session token.
    ///
    /// # Errors
    /// [`AccountError::Refused`] when the email is taken or the password is too short.
    pub fn register(
        &self,
        email: &str,
        password: &str,
        timezone: Option<&str>,
    ) -> Result<String, AccountError> {
        let answer: SignedIn =
            self.post("/api/auth/register", None, &Credentials { email, password, timezone })?;
        Ok(answer.token)
    }

    /// Sign in. Returns the session token.
    ///
    /// # Errors
    /// [`AccountError::Refused`] for wrong credentials or too many attempts.
    pub fn login(&self, email: &str, password: &str) -> Result<String, AccountError> {
        let answer: SignedIn =
            self.post("/api/auth/login", None, &Credentials { email, password, timezone: None })?;
        Ok(answer.token)
    }

    /// End this session on the control plane.
    ///
    /// # Errors
    /// Transport failures. A refusal is treated as success: the goal is for the token to stop
    /// working, and a token the server will not accept has already achieved that.
    pub fn logout(&self, token: &str) -> Result<(), AccountError> {
        let response = self
            .agent
            .post(self.url("/api/auth/logout"))
            .header("authorization", &format!("Bearer {token}"))
            .send_empty()
            .map_err(to_unreachable)?;
        let _ = response;
        Ok(())
    }

    /// Register this machine's key against the account.
    ///
    /// # Errors
    /// [`AccountError::Refused`] with `device_limit_reached` when the account is full.
    pub fn enrol(
        &self,
        token: &str,
        public_key_hex: &str,
        name: Option<&str>,
    ) -> Result<(), AccountError> {
        #[derive(Deserialize)]
        struct Ignored {}
        let _: Ignored =
            self.post("/api/auth/devices", Some(token), &EnrolBody { public_key: public_key_hex, name })?;
        Ok(())
    }

    /// Ask for another confirmation email.
    ///
    /// # Errors
    /// [`AccountError::Refused`] with `rate_limited` when one was sent moments ago.
    pub fn resend_verification(&self, token: &str) -> Result<(), AccountError> {
        #[derive(Deserialize)]
        struct Ignored {}
        #[derive(Serialize)]
        struct Empty {}
        let _: Ignored = self.post("/api/auth/resend", Some(token), &Empty {})?;
        Ok(())
    }

    /// Submit the confirmation code.
    ///
    /// # Errors
    /// [`AccountError::Refused`] with the control plane's own wording — which counts down the
    /// remaining attempts, so it is worth showing verbatim.
    pub fn verify_email(&self, token: &str, code: &str) -> Result<(), AccountError> {
        #[derive(Deserialize)]
        struct Ignored {}
        #[derive(Serialize)]
        struct Code<'a> {
            code: &'a str,
        }
        let _: Ignored = self.post("/api/auth/verify", Some(token), &Code { code })?;
        Ok(())
    }

    /// The account, its usage, and whether this device is enrolled.
    ///
    /// # Errors
    /// [`AccountError::Refused`] with `unauthorized` when the token has expired or been revoked
    /// — which is what an admin blocking the account looks like from here.
    pub fn state(&self, token: &str, public_key_hex: &str) -> Result<AccountState, AccountError> {
        let mut response = self
            .agent
            .get(self.url("/api/auth/me"))
            .header("authorization", &format!("Bearer {token}"))
            .call()
            .map_err(to_unreachable)?;

        if !response.status().is_success() {
            return Err(Self::refusal(&mut response));
        }

        let answer: MeAnswer = response
            .body_mut()
            .read_json()
            .map_err(|e| AccountError::Unreachable(io::Error::other(e)))?;

        Ok(AccountState {
            enrolled: answer.devices.iter().any(|d| d.public_key == public_key_hex),
            user: Account {
                email: answer.user.email,
                email_verified: answer.user.email_verified,
                timezone: answer.user.timezone,
                device_limit: answer.user.device_limit,
                blocked: answer.user.blocked,
                blocked_reason: answer.user.blocked_reason,
            },
            daily: answer.usage.daily,
            weekly: answer.usage.weekly,
            monthly: answer.usage.monthly,
        })
    }
}

fn to_unreachable(e: ureq::Error) -> AccountError {
    AccountError::Unreachable(io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_keeps_the_code_the_ui_switches_on() {
        let err = AccountError::Refused {
            code: "device_limit_reached".into(),
            message: "this account allows 1 device".into(),
        };
        assert_eq!(err.code(), "device_limit_reached");
        // The message is shown verbatim: the control plane already writes for people, and
        // replacing it here would only make it vaguer.
        assert_eq!(err.to_string(), "this account allows 1 device");
    }

    #[test]
    fn every_failure_has_a_code_and_reads_as_a_sentence() {
        for err in [
            AccountError::Unreachable(io::Error::other("dns")),
            AccountError::NotConfigured,
            AccountError::SignedOut,
        ] {
            assert!(!err.code().is_empty());
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn usage_parses_with_an_absent_limit_meaning_unlimited() {
        // `null` and "the field is missing" must both mean unlimited, not zero — zero would
        // read as "may use nothing".
        let json = r#"{"bytes":1024,"limitBytes":null,"exceeded":false,"resetsAt":"2026-03-11T18:00:00.000Z"}"#;
        let parsed: PeriodUsage = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.bytes, 1024);
        assert!(parsed.limit_bytes.is_none());

        let sparse: PeriodUsage = serde_json::from_str("{}").unwrap();
        assert_eq!(sparse.bytes, 0);
        assert!(sparse.limit_bytes.is_none());
        assert!(!sparse.exceeded);
    }

    #[test]
    fn a_trailing_slash_in_the_base_url_does_not_double_up() {
        let client = AccountClient::new("https://admin.example.com/");
        assert_eq!(client.url("/api/auth/me"), "https://admin.example.com/api/auth/me");
    }
}
