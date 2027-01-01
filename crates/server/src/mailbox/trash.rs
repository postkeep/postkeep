//! Which destinations a move refuses, so that mail stays out of the trash.

use postkeep_auth::{Refusal, ToolErrorCode};
use postkeep_mail::Fate;

use super::{MailboxError, MailboxResult};

const BULK_REFUSAL: &str = "Not moved: where the user confirms deletes, use \
    delete_message with the same ids or selection to move many messages to the trash.";

/// Follows the hook's own words when the mailbox leaves the destination in doubt.
const UNKNOWN: &str = "This mailbox doesn't show which of its folders are the trash and spam, so \
    mail can be moved only to the inbox or the archive.";

/// Which destinations a move refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrashGuard {
    /// None.
    Off,
    /// The trash: a bulk move where the user confirms deletes.
    Bulk,
    /// Every folder that doesn't surely keep the mail, with the refusal of
    /// [`UsageHook::before_trash`](postkeep_auth::UsageHook::before_trash).
    Keep(Refusal),
}

impl TrashGuard {
    /// Refuses a destination with this `fate` if the guard covers it.
    pub(super) fn check(&self, fate: Fate) -> MailboxResult<()> {
        match (self, fate) {
            (Self::Bulk, Fate::Trash) => Err(MailboxError::coded(
                ToolErrorCode::InvalidInput,
                BULK_REFUSAL,
            )),
            (Self::Off | Self::Bulk, _) | (Self::Keep(_), Fate::Kept) => Ok(()),
            (Self::Keep(refusal), Fate::Unknown)
                if !refusal.code().is_some_and(ToolErrorCode::retryable) =>
            {
                let code = refusal.code().unwrap_or(ToolErrorCode::PermissionDenied);
                let told = Refusal::new(format!("{refusal} {UNKNOWN}")).with_code(code);
                Err(MailboxError::Refused(told))
            }
            (Self::Keep(refusal), _) => Err(MailboxError::Refused(refusal.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_guard_refuses_its_own_fates_in_its_own_words() {
        let refused = |guard: &TrashGuard| {
            [Fate::Trash, Fate::Lost, Fate::Unknown, Fate::Kept].map(|fate| {
                let error = guard.check(fate).err()?;
                Some((error.to_string(), error.classify()))
            })
        };
        assert_eq!(refused(&TrashGuard::Off), [None, None, None, None]);
        let invalid = (ToolErrorCode::InvalidInput, None);
        let bulk = Some((BULK_REFUSAL.to_owned(), invalid));
        assert_eq!(refused(&TrashGuard::Bulk), [bulk, None, None, None]);

        let denied = (ToolErrorCode::PermissionDenied, None);
        let no = Some(("No.".to_owned(), denied));
        let unknown = Some((format!("No. {UNKNOWN}"), denied));
        let keep = TrashGuard::Keep(Refusal::new("No."));
        assert_eq!(refused(&keep), [no.clone(), no, unknown, None]);

        let busy = Refusal::new("Later.").with_code(ToolErrorCode::Busy);
        let later = Some(("Later.".to_owned(), (ToolErrorCode::Busy, Some(5))));
        let keep = TrashGuard::Keep(busy.with_retry_after(5));
        assert_eq!(refused(&keep), [later.clone(), later.clone(), later, None]);
    }
}
