//! The service's account state, and the operations the UI drives.
//!
//! Sits between [`crate::account::AccountClient`] (which speaks HTTP) and the supervisor (which
//! owns everything else). Its job is to hold one coherent answer to "what is this machine's
//! account doing", so the UI never has to assemble that from three separate calls that can
//! disagree with each other.
//!
//! # Enrolment happens here, not in the UI
//!
//! Signing in and enrolling this machine's key are one action as far as a person is concerned,
//! but two requests — and the second can fail on its own, when the account is already at its
//! device limit. Doing both here means the UI gets one result describing what actually
//! happened, rather than a success followed by a mysterious refusal at connect time.

use std::sync::Mutex;

use aegis_ipc::{AccountView, PeriodView};

use crate::account::{AccountClient, AccountError, AccountState, PeriodUsage};

/// The account, and how to change it.
#[derive(Debug)]
pub struct Accounts {
    client: Option<AccountClient>,
    /// This machine's public key, hex-encoded — what gets enrolled.
    device_key: String,
    view: Mutex<AccountView>,
}

fn to_period(usage: &PeriodUsage) -> PeriodView {
    PeriodView {
        bytes: usage.bytes,
        limit_bytes: usage.limit_bytes,
        exceeded: usage.exceeded,
        resets_at: usage.resets_at.clone(),
    }
}

impl Accounts {
    /// Build from configuration. `None` for the control URL runs standalone.
    #[must_use]
    pub fn new(control_url: Option<&str>, device_key: String) -> Self {
        let configured = control_url.is_some();
        Self {
            client: control_url.map(AccountClient::new),
            device_key,
            view: Mutex::new(AccountView { configured, ..Default::default() }),
        }
    }

    /// The current view, for the UI.
    #[must_use]
    pub fn view(&self) -> AccountView {
        self.view.lock().expect("account view").clone()
    }

    fn client(&self) -> Result<&AccountClient, AccountError> {
        self.client.as_ref().ok_or(AccountError::NotConfigured)
    }

    /// Create an account, sign in, and enrol this machine.
    ///
    /// # Errors
    /// Whatever the control plane said, unchanged — its messages are written for people.
    pub fn sign_up(
        &self,
        email: &str,
        password: &str,
        timezone: Option<&str>,
    ) -> Result<AccountView, AccountError> {
        let token = self.client()?.register(email, password, timezone)?;
        self.finish_sign_in(&token)
    }

    /// Sign in and enrol this machine.
    ///
    /// # Errors
    /// Whatever the control plane said.
    pub fn sign_in(&self, email: &str, password: &str) -> Result<AccountView, AccountError> {
        let token = self.client()?.login(email, password)?;
        self.finish_sign_in(&token)
    }

    /// Store the token, enrol, and read the account back.
    fn finish_sign_in(&self, token: &str) -> Result<AccountView, AccountError> {
        let client = self.client()?;

        // Stored before enrolling. If enrolment fails — a full account, a flaky network — the
        // person is still signed in and the UI can explain the one thing that went wrong,
        // rather than making them type their password again to find out.
        crate::credentials::store(token).map_err(AccountError::Unreachable)?;

        let enrol = client.enrol(token, &self.device_key, Some(&device_name()));
        let enrol_error = match enrol {
            Ok(()) => None,
            // A device already enrolled to this account is success, not failure.
            Err(AccountError::Refused { ref code, .. }) if code == "device_limit_reached" => {
                Some(enrol.unwrap_err().to_string())
            }
            Err(e) => Some(e.to_string()),
        };

        let mut view = self.refresh_with(token)?;
        if view.last_error.is_none() {
            view.last_error = enrol_error;
        }
        Ok(view)
    }

    /// Re-read the account from the control plane.
    ///
    /// # Errors
    /// [`AccountError::SignedOut`] when there is no stored token, or whatever the control plane
    /// said.
    pub fn refresh(&self) -> Result<AccountView, AccountError> {
        let token = crate::credentials::load().ok_or(AccountError::SignedOut)?;
        self.refresh_with(&token)
    }

    fn refresh_with(&self, token: &str) -> Result<AccountView, AccountError> {
        let client = self.client()?;
        match client.state(token, &self.device_key) {
            Ok(state) => {
                let view = self.build(&state);
                *self.view.lock().expect("account view") = view.clone();
                Ok(view)
            }
            Err(AccountError::Refused { code, message }) if code == "unauthorized" => {
                // The token is dead: expired, revoked, or the account was blocked, which ends
                // every session. Forgetting it locally is what turns that into "sign in again"
                // rather than an error the user cannot act on.
                let _ = crate::credentials::clear();
                let mut view = self.view.lock().expect("account view");
                *view = AccountView {
                    configured: true,
                    last_error: Some(message.clone()),
                    ..Default::default()
                };
                Err(AccountError::Refused { code, message })
            }
            Err(e) => {
                // A network failure must not read as "signed out" — the token is still good and
                // the tunnel may still be up.
                let mut view = self.view.lock().expect("account view");
                view.last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    fn build(&self, state: &AccountState) -> AccountView {
        AccountView {
            configured: true,
            signed_in: true,
            email: Some(state.user.email.clone()),
            email_verified: state.user.email_verified,
            blocked: state.user.blocked,
            blocked_reason: state.user.blocked_reason.clone(),
            enrolled: state.enrolled,
            device_limit: state.user.device_limit,
            daily: Some(to_period(&state.daily)),
            weekly: Some(to_period(&state.weekly)),
            monthly: Some(to_period(&state.monthly)),
            last_error: None,
        }
    }

    /// Ask for another confirmation email.
    ///
    /// # Errors
    /// [`AccountError::SignedOut`] with no session, or whatever the control plane said.
    pub fn resend_verification(&self) -> Result<(), AccountError> {
        let token = crate::credentials::load().ok_or(AccountError::SignedOut)?;
        self.client()?.resend_verification(&token)
    }

    /// Submit the confirmation code, then re-read the account.
    ///
    /// # Errors
    /// [`AccountError::SignedOut`] with no session, or whatever the control plane said.
    pub fn verify_email(&self, code: &str) -> Result<AccountView, AccountError> {
        let token = crate::credentials::load().ok_or(AccountError::SignedOut)?;
        self.client()?.verify_email(&token, code)?;
        // Read it back rather than assuming: the view the UI renders should be what the server
        // says, not what we hoped the call did.
        self.refresh_with(&token)
    }

    /// Forget the token, here and on the control plane.
    ///
    /// The local token is cleared first and unconditionally. Telling the server is best effort:
    /// if it cannot be reached, the user has still signed out of *this machine*, which is what
    /// they asked for.
    pub fn sign_out(&self) -> AccountView {
        let token = crate::credentials::load();
        let _ = crate::credentials::clear();
        if let (Some(client), Some(token)) = (self.client.as_ref(), token) {
            let _ = client.logout(&token);
        }
        let view = AccountView { configured: self.client.is_some(), ..Default::default() };
        *self.view.lock().expect("account view") = view.clone();
        view
    }

    /// Whether a stored token exists, without asking the control plane.
    #[must_use]
    pub fn has_token(&self) -> bool {
        crate::credentials::load().is_some()
    }
}

/// A name for this machine, so the account page is readable rather than a list of key prefixes.
fn device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "This device".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_standalone_build_offers_nothing_to_sign_in_to() {
        // `configured: false` is what tells the UI to hide the account screen entirely, rather
        // than showing a sign-in box that could never work.
        let accounts = Accounts::new(None, "ab".repeat(32));
        let view = accounts.view();
        assert!(!view.configured);
        assert!(!view.signed_in);

        assert!(matches!(accounts.sign_in("a@b.c", "x"), Err(AccountError::NotConfigured)));
        assert!(matches!(accounts.refresh(), Err(AccountError::SignedOut | AccountError::NotConfigured)));
    }

    #[test]
    fn a_configured_build_starts_signed_out_rather_than_unknown() {
        let accounts = Accounts::new(Some("https://example.test"), "ab".repeat(32));
        let view = accounts.view();
        assert!(view.configured);
        assert!(!view.signed_in);
        assert!(view.email.is_none());
        assert!(view.daily.is_none(), "no usage until somebody signs in");
    }

    #[test]
    fn usage_maps_across_without_losing_unlimited() {
        // `None` must stay `None`. Turning it into `0` would read as "may use nothing".
        let unlimited = PeriodUsage {
            bytes: 42,
            limit_bytes: None,
            exceeded: false,
            resets_at: "2026-03-11T18:00:00.000Z".into(),
        };
        let mapped = to_period(&unlimited);
        assert_eq!(mapped.bytes, 42);
        assert!(mapped.limit_bytes.is_none());
        assert!(!mapped.exceeded);
        assert_eq!(mapped.resets_at, "2026-03-11T18:00:00.000Z");
    }

    #[test]
    fn a_device_name_is_always_produced() {
        // It ends up in the admin panel's device list; an empty string there is a row nobody
        // can identify.
        assert!(!device_name().is_empty());
    }
}
