//! Accounts: IMAP accounts with an encrypted app password, and OAuth
//! accounts (Microsoft Graph, Gmail) identified by provider and subject.

use secrecy::{ExposeSecret, SecretString};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::crypto::{PASSWORD_SLOT, constant_time_eq, password_context};
use crate::db::{now, rollback_then};
use crate::sessions::delete_account_sessions;
use crate::upstream::{self, UpstreamTokens};
use crate::{Result, Store, StoreError};

/// Identifier of a stored account.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccountId(pub String);

impl std::fmt::Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How postkeep reaches an account's mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    /// IMAP and SMTP with an app password.
    Imap,
    /// Microsoft Graph (Outlook.com, Microsoft 365).
    Graph,
    /// The Gmail API.
    Gmail,
}

impl Provider {
    /// The value stored in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Graph => "graph",
            Self::Gmail => "gmail",
        }
    }

    /// Parses a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "imap" => Some(Self::Imap),
            "graph" => Some(Self::Graph),
            "gmail" => Some(Self::Gmail),
            _ => None,
        }
    }

    /// Whether accounts of this provider sign in with OAuth.
    #[must_use]
    pub const fn is_oauth(self) -> bool {
        !matches!(self, Self::Imap)
    }
}

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A stored account without its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Account identifier.
    pub id: AccountId,
    /// Email address (lowercase).
    pub email: String,
    /// How the mailbox is reached.
    pub provider: Provider,
    /// IMAP accounts: the server preset name, `None` for the server's
    /// default (accounts created before presets existed).
    pub imap_server: Option<String>,
}

/// Decrypted credentials of an IMAP account.
#[derive(Debug, Clone)]
pub struct StoredCredentials {
    /// Email address, used as the IMAP and SMTP user name.
    pub email: String,
    /// The app-specific password.
    pub password: SecretString,
    /// The server preset name; `None` for the server's default.
    pub imap_server: Option<String>,
}

/// Result of [`Store::upsert_imap_account_ending_sessions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertedImapAccount {
    /// The account after the write.
    pub account: Account,
    /// Whether an existing IMAP password was replaced with a different one.
    ///
    /// `false` for a new account and when the plaintext matched. A stored
    /// password that no configured key can decrypt counts as changed: it is
    /// overwritten, and it cannot be shown to be the same.
    pub password_changed: bool,
}

#[derive(PartialEq, Eq)]
struct ImapPasswordRow {
    id: String,
    ciphertext: String,
}

enum ImapSessions<'a> {
    Keep,
    EndOnChange,
    EndExcept(&'a str),
}

/// An OAuth account to create or update after a sign-in at its provider.
#[derive(Debug, Clone)]
pub struct OAuthAccount<'a> {
    /// [`Provider::Graph`] or [`Provider::Gmail`].
    pub provider: Provider,
    /// The provider's stable user identifier.
    pub subject: &'a str,
    /// The mailbox address.
    pub email: &'a str,
}

pub fn account_from_row(row: &AnyRow) -> Result<Account> {
    let provider: String = row.try_get("provider")?;
    Ok(Account {
        id: AccountId(row.try_get("id")?),
        email: row.try_get("email")?,
        provider: Provider::parse(&provider).ok_or(StoreError::InvalidInput("unknown provider"))?,
        imap_server: row.try_get("imap_server")?,
    })
}

fn normalize_email(email: &str) -> Result<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Err(StoreError::InvalidInput("email must not be empty"));
    }
    Ok(email)
}

impl Store {
    /// Creates the IMAP account for `email` on the server's default IMAP
    /// server, or replaces its password. See
    /// [`Store::upsert_imap_account`].
    ///
    /// # Errors
    ///
    /// As [`Store::upsert_imap_account`].
    pub async fn upsert_account(&self, email: &str, password: &SecretString) -> Result<Account> {
        self.upsert_imap_account(email, password, None).await
    }

    /// Creates the IMAP account for `email` or replaces its password and
    /// server preset, returning the account. Email addresses are compared
    /// case-insensitively. `imap_server` names a preset; `None` keeps the
    /// server's default.
    ///
    /// Account-page sessions are left as they are. To end them when the
    /// password changes, use [`Store::upsert_imap_account_ending_sessions`].
    /// Either way, storing a password clears the record that the mail server
    /// rejected the old one ([`Store::password_rejected_at`]).
    ///
    /// The password is stored under the data key that [`Store::data_key`] finds
    /// or makes for this store's tenant.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AccountConflict`] if the address belongs to an
    /// OAuth account, or an error if encryption or the query fails. A key
    /// wrapper that does not answer is [`StoreError::KeyWrap`] and nothing is
    /// written.
    pub async fn upsert_imap_account(
        &self,
        email: &str,
        password: &SecretString,
        imap_server: Option<&str>,
    ) -> Result<Account> {
        Ok(self
            .write_imap_account(email, password, imap_server, ImapSessions::Keep, None)
            .await?
            .account)
    }

    /// As [`Store::upsert_imap_account`], but only updates `id` and never
    /// creates an account. Existing sessions are kept.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AccountDeleted`] if `id` is absent from this
    /// tenant, or [`StoreError::AccountConflict`] if it is not the IMAP
    /// account for `email`. The other upsert errors still apply.
    pub async fn reconnect_imap_account(
        &self,
        id: &AccountId,
        email: &str,
        password: &SecretString,
        imap_server: Option<&str>,
    ) -> Result<Account> {
        Ok(self
            .write_imap_account(email, password, imap_server, ImapSessions::Keep, Some(id))
            .await?
            .account)
    }

    /// As [`Store::upsert_imap_account`], and reports whether the stored
    /// password changed.
    ///
    /// When it did, every account-page session for that account is deleted
    /// in the same transaction as the password write. OAuth grants and
    /// tokens are left as they are. A new account, and a sign-in with the
    /// same password, do not end sessions. An address that belongs to an
    /// OAuth account is still [`StoreError::AccountConflict`], and its
    /// sessions are kept.
    ///
    /// A stored password that no configured key can decrypt counts as
    /// changed: it is overwritten and cannot be shown to be the same. One that
    /// a key wrapper failed to open, because it does not answer, does not:
    /// that is [`StoreError::KeyWrap`] and nothing is written.
    ///
    /// A stored password in a format newer than this version reads is not
    /// overwritten either: that is [`StoreError::NewerFormat`] and nothing is
    /// written.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AccountConflict`] if the address belongs to an
    /// OAuth account, or an error if encryption or a query fails.
    pub async fn upsert_imap_account_ending_sessions(
        &self,
        email: &str,
        password: &SecretString,
        imap_server: Option<&str>,
    ) -> Result<UpsertedImapAccount> {
        self.write_imap_account(
            email,
            password,
            imap_server,
            ImapSessions::EndOnChange,
            None,
        )
        .await
    }

    /// As [`Store::reconnect_imap_account`], but reports whether the password
    /// changed and ends account-page sessions in the same transaction if so,
    /// as in [`Store::upsert_imap_account_ending_sessions`].
    ///
    /// # Errors
    ///
    /// The same errors as [`Store::reconnect_imap_account`] apply, including
    /// [`StoreError::AccountDeleted`] if `id` is absent from this tenant.
    pub async fn reconnect_imap_account_ending_sessions(
        &self,
        id: &AccountId,
        email: &str,
        password: &SecretString,
        imap_server: Option<&str>,
    ) -> Result<UpsertedImapAccount> {
        self.write_imap_account(
            email,
            password,
            imap_server,
            ImapSessions::EndOnChange,
            Some(id),
        )
        .await
    }

    /// Replaces the IMAP password of `id` and ends every account-page session
    /// of that account except the one with token `keep`, in one transaction.
    /// Connected apps keep their grants and tokens.
    ///
    /// # Errors
    ///
    /// As [`Store::reconnect_imap_account`], or if ending sessions fails.
    pub async fn reconnect_imap_account_keeping_session(
        &self,
        id: &AccountId,
        email: &str,
        password: &SecretString,
        imap_server: Option<&str>,
        keep: &str,
    ) -> Result<Account> {
        Ok(self
            .write_imap_account(
                email,
                password,
                imap_server,
                ImapSessions::EndExcept(keep),
                Some(id),
            )
            .await?
            .account)
    }

    async fn write_imap_account(
        &self,
        email: &str,
        password: &SecretString,
        imap_server: Option<&str>,
        sessions: ImapSessions<'_>,
        target: Option<&AccountId>,
    ) -> Result<UpsertedImapAccount> {
        const SET_PASSWORD: &str = "password_ciphertext = $3, imap_server = $4, \
            updated_at = $5, password_rejected_at = NULL";
        let email = normalize_email(email)?;
        let mut observed = self.imap_password_row(&email, target).await?;
        let mut differs = self
            .imap_password_differs(&email, password, observed.as_ref())
            .await?;
        // Opening an old key can use another pool connection; neither that
        // nor making a key for the new password belongs under the write lock.
        let ciphertext =
            self.sealer(self.tenant())
                .await?
                .seal_secret(PASSWORD_SLOT, &email, password)?;
        let new_id = uuid::Uuid::new_v4().to_string();
        let sql = if target.is_some() {
            format!(
                "UPDATE accounts SET {SET_PASSWORD} \
                 WHERE id = $1 AND email = $2 AND tenant = $6 AND provider = 'imap' \
                   AND id = $7 AND password_ciphertext = $8 RETURNING id"
            )
        } else {
            format!(
                "INSERT INTO accounts (id, email, password_ciphertext, provider, imap_server, created_at, updated_at, tenant) \
                 VALUES ($1, $2, $3, 'imap', $4, $5, $5, $6) \
                 ON CONFLICT (tenant, email) DO UPDATE SET {SET_PASSWORD} \
                 WHERE accounts.provider = 'imap' AND accounts.id = $7 \
                   AND accounts.password_ciphertext = $8 RETURNING id"
            )
        };
        // The write still has to match the observed row after waiting for its lock.
        loop {
            let mut tx = self.begin_write().await?;
            // Both statements interpolate only the constant column assignments.
            let written = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(target.map_or(&new_id, |id| &id.0))
                .bind(&email)
                .bind(&ciphertext)
                .bind(imap_server)
                .bind(now())
                .bind(self.tenant())
                .bind(observed.as_ref().map(|row| row.id.as_str()))
                .bind(observed.as_ref().map(|row| row.ciphertext.as_str()))
                .fetch_optional(&mut *tx)
                .await;
            let row = match written {
                Ok(row) => row,
                // Includes SQLite's global email index, which is not the conflict target.
                Err(err) => return rollback_then(tx, conflict_on_unique(err)).await,
            };
            let Some(row) = row else {
                tx.rollback().await?;
                let current = self.imap_password_row(&email, target).await?;
                if current == observed {
                    return Err(StoreError::AccountConflict);
                }
                differs = self
                    .imap_password_differs(&email, password, current.as_ref())
                    .await?;
                observed = current;
                continue;
            };
            let id = AccountId(row.try_get("id")?);
            let password_changed = id.0 != new_id && differs;
            let end_sessions_keeping = match sessions {
                ImapSessions::Keep => None,
                ImapSessions::EndOnChange => password_changed.then_some(None),
                ImapSessions::EndExcept(keep) => Some(Some(keep)),
            };
            if let Some(keep) = end_sessions_keeping {
                delete_account_sessions(&mut *tx, &id, keep).await?;
            }
            tx.commit().await?;
            return Ok(UpsertedImapAccount {
                account: Account {
                    id,
                    email,
                    provider: Provider::Imap,
                    imap_server: imap_server.map(str::to_owned),
                },
                password_changed,
            });
        }
    }

    /// Reads the values that the write must still match after comparison.
    async fn imap_password_row(
        &self,
        email: &str,
        target: Option<&AccountId>,
    ) -> Result<Option<ImapPasswordRow>> {
        let sql = if target.is_some() {
            "SELECT id, email, provider, password_ciphertext FROM accounts WHERE id = $1 AND tenant = $2"
        } else {
            "SELECT id, email, provider, password_ciphertext FROM accounts WHERE email = $1 AND tenant = $2"
        };
        let row = sqlx::query(sql)
            .bind(target.map_or(email, |id| id.0.as_str()))
            .bind(self.tenant())
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return if target.is_some() {
                Err(StoreError::AccountDeleted)
            } else {
                Ok(None)
            };
        };
        if row.try_get::<&str, _>("provider")? != Provider::Imap.as_str()
            || row.try_get::<&str, _>("email")? != email
        {
            return Err(StoreError::AccountConflict);
        }
        Ok(Some(ImapPasswordRow {
            id: row.try_get("id")?,
            ciphertext: row.try_get("password_ciphertext")?,
        }))
    }

    async fn imap_password_differs(
        &self,
        email: &str,
        password: &SecretString,
        observed: Option<&ImapPasswordRow>,
    ) -> Result<bool> {
        let Some(observed) = observed else {
            return Ok(false);
        };
        let legacy = password_context(email);
        let open = self.open_secret(
            self.tenant(),
            PASSWORD_SLOT,
            email,
            &legacy,
            &observed.ciphertext,
        );
        match open.await {
            Ok(current) => Ok(!constant_time_eq(
                current.expose_secret(),
                password.expose_secret(),
            )),
            // Only a password that can never be read is overwritten on error.
            Err(StoreError::Decrypt) => Ok(true),
            Err(err) => Err(err),
        }
    }

    /// Creates or updates an OAuth account after a successful sign-in and
    /// stores its tokens, returning the account.
    ///
    /// The account is found by provider and subject. A new account is only
    /// created when no other account uses the address, so signing in with
    /// a provider can never take over an account created another way, nor
    /// one belonging to a different user of the same provider. When the
    /// provider reports a new address for a known subject, the address is
    /// updated if it is free. Tokens that can no longer be read are replaced.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AccountConflict`] if the address belongs to a
    /// different account, or an error if encryption or a query fails. A key
    /// wrapper that does not answer is [`StoreError::KeyWrap`]: nothing is
    /// written. An account that was deleted while this call waited to
    /// update it is [`StoreError::AccountDeleted`], and nothing is written
    /// either: signing in again adds it anew.
    pub async fn upsert_oauth_account(
        &self,
        account: &OAuthAccount<'_>,
        tokens: &UpstreamTokens,
    ) -> Result<Account> {
        self.write_oauth_account(account, tokens, None).await
    }

    /// As [`Store::upsert_oauth_account`], but only updates `id` and never
    /// creates an account.
    ///
    /// # Errors
    ///
    /// The upsert errors still apply, including [`StoreError::AccountConflict`]
    /// if another account holds the address. If the provider and subject no
    /// longer identify `id` in this tenant, returns [`StoreError::AccountDeleted`]
    /// and writes no account or tokens.
    pub async fn reconnect_oauth_account(
        &self,
        id: &AccountId,
        account: &OAuthAccount<'_>,
        tokens: &UpstreamTokens,
    ) -> Result<Account> {
        self.write_oauth_account(account, tokens, Some(id)).await
    }

    /// Stores OAuth tokens, updating only `target` when one was found at admission.
    async fn write_oauth_account(
        &self,
        account: &OAuthAccount<'_>,
        tokens: &UpstreamTokens,
        target: Option<&AccountId>,
    ) -> Result<Account> {
        if !account.provider.is_oauth() {
            return Err(StoreError::InvalidInput("not an OAuth provider"));
        }
        if account.subject.is_empty() {
            return Err(StoreError::InvalidInput("subject must not be empty"));
        }
        let email = normalize_email(account.email)?;
        // The account is in this store's tenant, but its ID, which binds the
        // tokens, is learned inside the transaction. So the key is found, or
        // made, now, and the tokens are sealed with it once the ID is known.
        let sealer = self.sealer(self.tenant()).await?;
        let now = now();
        let mut tx = self.begin_write().await?;
        let existing = sqlx::query(
            "SELECT id FROM accounts WHERE provider = $1 AND subject = $2 AND tenant = $3",
        )
        .bind(account.provider.as_str())
        .bind(account.subject)
        .bind(self.tenant())
        .fetch_optional(&mut *tx)
        .await?;
        let by_email = sqlx::query("SELECT id FROM accounts WHERE email = $1 AND tenant = $2")
            .bind(&email)
            .bind(self.tenant())
            .fetch_optional(&mut *tx)
            .await?
            .map(|row| row.try_get::<String, _>("id"))
            .transpose()?;
        let id = if let Some(row) = existing {
            let id: String = row.try_get("id")?;
            if by_email.as_ref().is_some_and(|other| *other != id) {
                return rollback_then(tx, StoreError::AccountConflict).await;
            }
            if target.is_some_and(|target| target.0 != id) {
                return rollback_then(tx, StoreError::AccountDeleted).await;
            }
            let updated =
                sqlx::query("UPDATE accounts SET email = $1, updated_at = $2 WHERE id = $3")
                    .bind(&email)
                    .bind(now)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await;
            match updated {
                // The account's deletion held the row and has committed: the
                // tokens would have no account to belong to.
                Ok(done) if done.rows_affected() == 0 => {
                    return rollback_then(tx, StoreError::AccountDeleted).await;
                }
                Ok(_) => {}
                Err(err) => return rollback_then(tx, conflict_on_unique(err)).await,
            }
            id
        } else {
            if by_email.is_some() {
                return rollback_then(tx, StoreError::AccountConflict).await;
            }
            if target.is_some() {
                return rollback_then(tx, StoreError::AccountDeleted).await;
            }
            let id = uuid::Uuid::new_v4().to_string();
            if let Err(err) = sqlx::query(
                "INSERT INTO accounts (id, email, password_ciphertext, provider, subject, created_at, updated_at, tenant) \
                 VALUES ($1, $2, '', $3, $4, $5, $5, $6)",
            )
            .bind(&id)
            .bind(&email)
            .bind(account.provider.as_str())
            .bind(account.subject)
            .bind(now)
            .bind(self.tenant())
            .execute(&mut *tx)
            .await
            {
                return rollback_then(tx, conflict_on_unique(err)).await;
            }
            id
        };
        let id = AccountId(id);
        upstream::write_tokens(&sealer, &mut tx, &id, tokens).await?;
        tx.commit()
            .await
            .map_err(StoreError::OAuthCommitUnconfirmed)?;
        Ok(Account {
            id,
            email,
            provider: account.provider,
            imap_server: None,
        })
    }

    /// Returns an account, if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn account(&self, id: &AccountId) -> Result<Option<Account>> {
        let row =
            sqlx::query("SELECT id, email, provider, imap_server FROM accounts WHERE id = $1")
                .bind(&id.0)
                .fetch_optional(&self.pool)
                .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    /// The tenant of an account, if it exists. A value stored for an account is
    /// bound to the tenant of its row, which is not always this store's:
    /// lookups by ID are not scoped.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn account_tenant(&self, account: &AccountId) -> Result<Option<String>> {
        let row = sqlx::query("SELECT tenant FROM accounts WHERE id = $1")
            .bind(&account.0)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| row.try_get("tenant")).transpose()?)
    }

    /// `err`, of a write for the account `id`, or
    /// [`StoreError::AccountDeleted`] if that account is gone: its deletion
    /// committed first, and the write failed on its foreign key.
    pub(crate) async fn unless_deleted(&self, id: &str, err: sqlx::Error) -> StoreError {
        let gone = sqlx::query("SELECT 1 FROM accounts WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .is_ok_and(|row| row.is_none());
        if gone {
            StoreError::AccountDeleted
        } else {
            StoreError::Database(err)
        }
    }

    /// Finds the account with an address and provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn account_by_email(
        &self,
        email: &str,
        provider: Provider,
    ) -> Result<Option<Account>> {
        let row = sqlx::query(
            "SELECT id, email, provider, imap_server FROM accounts \
             WHERE email = $1 AND provider = $2 AND tenant = $3",
        )
        .bind(email.trim().to_lowercase())
        .bind(provider.as_str())
        .bind(self.tenant())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    /// Finds an OAuth account by provider and subject.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn account_by_subject(
        &self,
        provider: Provider,
        subject: &str,
    ) -> Result<Option<Account>> {
        let row = sqlx::query(
            "SELECT id, email, provider, imap_server FROM accounts \
             WHERE provider = $1 AND subject = $2 AND tenant = $3",
        )
        .bind(provider.as_str())
        .bind(subject)
        .bind(self.tenant())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    /// Finds the account in this store's tenant whose address (compared
    /// without case) or, for a key without `@`, whose ID is `key`.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn find_account(&self, key: &str) -> Result<Option<Account>> {
        let key = key.trim();
        let query = if key.contains('@') {
            sqlx::query(
                "SELECT id, email, provider, imap_server FROM accounts \
                 WHERE email = $1 AND tenant = $2",
            )
            .bind(key.to_lowercase())
        } else {
            sqlx::query(
                "SELECT id, email, provider, imap_server FROM accounts \
                 WHERE id = $1 AND tenant = $2",
            )
            .bind(key.to_owned())
        };
        let row = query.bind(self.tenant()).fetch_optional(&self.pool).await?;
        row.as_ref().map(account_from_row).transpose()
    }

    /// Every account in this store's tenant, ordered by address.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn accounts_in_tenant(&self) -> Result<Vec<Account>> {
        let rows = sqlx::query(
            "SELECT id, email, provider, imap_server FROM accounts WHERE tenant = $1 \
             ORDER BY email, id",
        )
        .bind(self.tenant())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(account_from_row).collect()
    }

    /// Returns the decrypted credentials of an IMAP account, if it exists.
    /// OAuth accounts have none: see [`Store::upstream_tokens`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Decrypt`] if the password cannot be decrypted
    /// with the configured keys, and another error if the database fails or
    /// the key wrapper does not answer.
    /// A password in a format newer than this version reads is
    /// [`StoreError::NewerFormat`].
    pub async fn credentials(&self, id: &AccountId) -> Result<Option<StoredCredentials>> {
        let row = sqlx::query(
            "SELECT email, password_ciphertext, imap_server, tenant FROM accounts \
             WHERE id = $1 AND provider = 'imap'",
        )
        .bind(&id.0)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let email: String = row.try_get("email")?;
        let ciphertext: String = row.try_get("password_ciphertext")?;
        // Lookups by ID are not scoped, so the tenant is the row's, not this
        // store's.
        let tenant: String = row.try_get("tenant")?;
        let legacy = password_context(&email);
        let password = self
            .open_secret(&tenant, PASSWORD_SLOT, &email, &legacy, &ciphertext)
            .await?;
        Ok(Some(StoredCredentials {
            email,
            password,
            imap_server: row.try_get("imap_server")?,
        }))
    }

    /// When the mail server last rejected the account's stored password
    /// (Unix seconds), or `None` if it has not since the password was stored
    /// or last worked. The watcher records it when it gives up on the
    /// password, and a tool call when its login is rejected. The account page
    /// and `get_webhook_status` show it; an embedding that turns the page off
    /// can read it for its own.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn password_rejected_at(&self, id: &AccountId) -> Result<Option<i64>> {
        let row = sqlx::query("SELECT password_rejected_at FROM accounts WHERE id = $1")
            .bind(&id.0)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row
            .map(|row| row.try_get("password_rejected_at"))
            .transpose()?
            .flatten())
    }

    /// Records that the mail server rejected the account's stored password now.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn mark_password_rejected(&self, id: &AccountId) -> Result<()> {
        sqlx::query("UPDATE accounts SET password_rejected_at = $2 WHERE id = $1")
            .bind(&id.0)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Clears the record of a rejected password, because a login with it
    /// worked. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn clear_password_rejected(&self, id: &AccountId) -> Result<bool> {
        let cleared = sqlx::query(
            "UPDATE accounts SET password_rejected_at = NULL \
             WHERE id = $1 AND password_rejected_at IS NOT NULL",
        )
        .bind(&id.0)
        .execute(&self.pool)
        .await?;
        Ok(cleared.rows_affected() > 0)
    }

    /// Sets the server of IMAP accounts that name none (accounts created
    /// before servers were recorded) to `server`. Returns how many changed.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails.
    pub async fn pin_imap_server(&self, server: &str) -> Result<u64> {
        let result = sqlx::query(
            "UPDATE accounts SET imap_server = $1 WHERE provider = 'imap' AND imap_server IS NULL",
        )
        .bind(server)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Deletes an account together with its codes, grants, tokens,
    /// sessions, webhook, filter rules, events and upstream state. Returns
    /// whether an account was deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if a query fails.
    pub async fn delete_account(&self, id: &AccountId) -> Result<bool> {
        Ok(self.delete_account_rows(id).await?.0)
    }

    /// Deletes an account as [`Store::delete_account`] does, and returns the
    /// refresh token that the deletion removed, if the account had one. The
    /// deletion reads it in the statement that removes it, so it is the
    /// latest one: also one that a reconnect stored after the caller last read
    /// the tokens.
    ///
    /// # Errors
    ///
    /// Returns an error if a query fails: nothing is deleted then.
    pub async fn delete_account_returning_refresh_token(
        &self,
        id: &AccountId,
    ) -> Result<Option<RemovedRefreshToken>> {
        Ok(self.delete_account_rows(id).await?.1)
    }

    /// Reads a refresh token that an account's deletion removed, under the
    /// key of the account's tenant.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Decrypt`] if it can't be decrypted, and another
    /// error if the database fails or the key wrapper does not answer.
    pub async fn open_removed_refresh_token(
        &self,
        removed: &RemovedRefreshToken,
    ) -> Result<SecretString> {
        let (account, sealed) = (&removed.account, &removed.ciphertext);
        let legacy = upstream::refresh_context(account);
        let slot = upstream::REFRESH_SLOT;
        self.open_secret(&removed.tenant, slot, &account.0, &legacy, sealed)
            .await
    }

    /// Whether there was an account to delete, and the refresh token that
    /// its deletion removed.
    async fn delete_account_rows(
        &self,
        id: &AccountId,
    ) -> Result<(bool, Option<RemovedRefreshToken>)> {
        let mut tx = self.begin_write().await?;
        // The webhook's row first, as every writer of the webhook's rows takes
        // it. Then the account's row, which a reconnect updates before it ends
        // the sessions or saves the tokens, and `save_upstream_tokens` before
        // it saves them. The update changes nothing, and on PostgreSQL an
        // insert's foreign-key lock gets past its lock. Then the codes, the
        // tokens and the grants, in the order that every writer of them keeps.
        // The row itself is deleted last.
        for statement in [
            "DELETE FROM webhooks WHERE account_id = $1",
            "UPDATE accounts SET updated_at = updated_at WHERE id = $1",
            "DELETE FROM authorization_codes WHERE account_id = $1",
            "DELETE FROM access_tokens WHERE grant_id IN (SELECT id FROM grants WHERE account_id = $1)",
            "DELETE FROM refresh_tokens WHERE grant_id IN (SELECT id FROM grants WHERE account_id = $1)",
            "DELETE FROM grants WHERE account_id = $1",
        ] {
            sqlx::query(statement).bind(&id.0).execute(&mut *tx).await?;
        }
        delete_account_sessions(&mut *tx, id, None).await?;
        for statement in [
            "DELETE FROM held_sends WHERE account_id = $1",
            "DELETE FROM uploads WHERE account_id = $1",
            "DELETE FROM webhook_deliveries WHERE account_id = $1",
            "DELETE FROM mail_events WHERE account_id = $1",
            "DELETE FROM webhook_filter_rules WHERE account_id = $1",
            "DELETE FROM push_subscriptions WHERE account_id = $1",
        ] {
            sqlx::query(statement).bind(&id.0).execute(&mut *tx).await?;
        }
        // Read as it is removed, so that a caller can revoke the latest grant.
        let sealed: Option<String> = sqlx::query_scalar(
            "DELETE FROM upstream_tokens WHERE account_id = $1 RETURNING refresh_token_ciphertext",
        )
        .bind(&id.0)
        .fetch_optional(&mut *tx)
        .await?;
        let tenant: Option<String> =
            sqlx::query_scalar("DELETE FROM accounts WHERE id = $1 RETURNING tenant")
                .bind(&id.0)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        let deleted = tenant.is_some();
        let removed = tenant
            .zip(sealed)
            .map(|(tenant, ciphertext)| RemovedRefreshToken {
                tenant,
                account: id.clone(),
                ciphertext,
            });
        Ok((deleted, removed))
    }
}

/// A refresh token that an account's deletion removed, still sealed.
/// [`Store::open_removed_refresh_token`] reads it once the deletion has
/// committed.
#[derive(Debug)]
pub struct RemovedRefreshToken {
    tenant: String,
    account: AccountId,
    ciphertext: String,
}

/// A unique-constraint failure on an account write is the address or
/// provider identity being taken. On SQLite, which keeps one global tenant
/// per address, that includes another tenant holding it.
fn conflict_on_unique(err: sqlx::Error) -> StoreError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => StoreError::AccountConflict,
        _ => StoreError::Database(err),
    }
}
