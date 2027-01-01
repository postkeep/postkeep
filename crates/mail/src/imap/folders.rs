//! Folder listing and special-use folder detection.

use async_imap::types::{Name, NameAttribute};
use futures::TryStreamExt;

use super::{Conn, WritePhase};
use crate::{Error, Result, utf7};

/// A mail folder (IMAP mailbox).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// Full folder name in UTF-8, as accepted by every operation.
    pub name: String,
    /// Hierarchy delimiter, for example `/`.
    pub delimiter: Option<String>,
    /// The folder's role: advertised by the server (RFC 6154), or inferred
    /// from a conventional name such as "Junk" when the server advertises
    /// no folder with that role.
    pub special_use: Option<SpecialUse>,
    /// Every role the server advertised, never one inferred from a name.
    pub marked: Vec<SpecialUse>,
    /// Whether the folder can hold messages.
    pub selectable: bool,
}

impl Folder {
    fn from_name(name: &Name) -> Self {
        let raw = name.name();
        let attributes = name.attributes();
        let marked: Vec<_> = attributes
            .iter()
            .filter_map(SpecialUse::from_attribute)
            .collect();
        Self {
            name: utf7::decode(raw).unwrap_or_else(|| raw.to_owned()),
            delimiter: name.delimiter().map(str::to_owned),
            special_use: marked.first().copied(),
            marked,
            selectable: !attributes
                .iter()
                .any(|attr| matches!(attr, NameAttribute::NoSelect)),
        }
    }

    /// What becomes of mail moved to this folder, one of `folders`, which are
    /// all of the account's.
    ///
    /// A conventional name is enough to call the mail lost. Only the server's
    /// marks show that it is kept: anyone can create a folder called "Trash".
    #[must_use]
    pub fn fate(&self, folders: &[Self], configured_trash: Option<&str>) -> Fate {
        let trash = SpecialUse::Trash.resolve_in(folders, configured_trash);
        let is_trash = |name: &str| trash.is_some_and(|trash| same_folder(name, trash));
        if self.special_use == Some(SpecialUse::Trash) || is_trash(&self.name) {
            return Fate::Trash;
        }
        let delimiter = self.delimiter.as_deref().filter(|text| !text.is_empty());
        // The folder itself, then each folder it is inside.
        let mut path = Some(self.name.as_str());
        while let Some(name) = path {
            let parent = delimiter.and_then(|delimiter| name.rsplit_once(delimiter));
            let has_lost_role = folders.iter().any(|folder| {
                let mut roles = folder.special_use.iter().chain(&folder.marked);
                roles.any(|role| matches!(role, SpecialUse::Trash | SpecialUse::Junk))
                    && same_folder(&folder.name, name)
            });
            let own_name = parent.map_or(name, |(_, own_name)| own_name);
            if has_lost_role || is_trash(name) || is_lost_name(own_name) {
                return Fate::Lost;
            }
            path = parent.map(|(parent, _)| parent);
        }
        if same_folder(&self.name, "INBOX")
            || matches!(
                self.special_use,
                Some(SpecialUse::Archive | SpecialUse::All)
            )
            || shows_trash_and_spam(folders)
        {
            Fate::Kept
        } else {
            Fate::Unknown
        }
    }
}

/// What becomes of mail moved to a folder, as far as its mailbox shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// The folder is the mailbox's trash.
    Trash,
    /// Mail there can be emptied too: the folder is spam, has a conventional
    /// name for trash or spam, or is inside such a folder or the trash.
    Lost,
    /// The mailbox doesn't show which folders are its trash and spam, so this
    /// can be one.
    Unknown,
    /// The mail stays.
    Kept,
}

/// Special folder roles from RFC 6154.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpecialUse {
    /// Virtual folder containing all messages.
    All,
    /// Archive folder.
    Archive,
    /// Drafts folder.
    Drafts,
    /// Virtual folder containing flagged messages.
    Flagged,
    /// Junk / spam folder.
    Junk,
    /// Sent messages folder.
    Sent,
    /// Trash folder (iCloud: "Deleted Messages").
    Trash,
}

impl SpecialUse {
    const fn from_attribute(attribute: &NameAttribute<'_>) -> Option<Self> {
        match attribute {
            NameAttribute::All => Some(Self::All),
            NameAttribute::Archive => Some(Self::Archive),
            NameAttribute::Drafts => Some(Self::Drafts),
            NameAttribute::Flagged => Some(Self::Flagged),
            NameAttribute::Junk => Some(Self::Junk),
            NameAttribute::Sent => Some(Self::Sent),
            NameAttribute::Trash => Some(Self::Trash),
            _ => None,
        }
    }

    /// Roles that can be inferred from a folder name.
    const INFERABLE: [Self; 5] = [
        Self::Sent,
        Self::Trash,
        Self::Drafts,
        Self::Junk,
        Self::Archive,
    ];

    /// The role in lowercase, for example `"sent"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Archive => "archive",
            Self::Drafts => "drafts",
            Self::Flagged => "flagged",
            Self::Junk => "junk",
            Self::Sent => "sent",
            Self::Trash => "trash",
        }
    }

    /// Chooses a configured name, or the selectable folder for this role in a LIST result.
    #[must_use]
    pub fn resolve_in<'a>(
        self,
        folders: &'a [Folder],
        configured: Option<&'a str>,
    ) -> Option<&'a str> {
        configured.or_else(|| pick(folders, self).map(|folder| folder.name.as_str()))
    }

    /// Conventional folder names, used when the server does not advertise
    /// special-use attributes. iCloud's names come first.
    const fn fallback_names(self) -> &'static [&'static str] {
        match self {
            Self::All | Self::Flagged => &[],
            Self::Archive => &["Archive", "Archives"],
            Self::Drafts => &["Drafts", "Draft"],
            Self::Junk => &["Junk", "Spam", "Junk E-mail", "Junk Email", "Bulk Mail"],
            Self::Sent => &["Sent Messages", "Sent", "Sent Items", "Sent Mail"],
            Self::Trash => &["Deleted Messages", "Trash", "Deleted Items", "Deleted"],
        }
    }
}

impl std::fmt::Display for SpecialUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lists every folder of the account, with roles inferred by name where the
/// server does not advertise them.
pub(super) async fn list(conn: &mut Conn) -> Result<Vec<Folder>> {
    let names: Vec<Name> = conn.list(Some(""), Some("*")).await?.try_collect().await?;
    let mut folders: Vec<Folder> = names.iter().map(Folder::from_name).collect();
    infer_roles(&mut folders);
    Ok(folders)
}

/// Assigns each role the server did not advertise to the first selectable
/// folder with a conventional name for it. iCloud, for example, advertises
/// `\Sent` and `\Trash` but not Archive, Junk or Drafts.
fn infer_roles(folders: &mut [Folder]) {
    for role in SpecialUse::INFERABLE {
        if folders
            .iter()
            .any(|folder| folder.special_use == Some(role))
        {
            continue;
        }
        let found = role.fallback_names().iter().find_map(|candidate| {
            folders.iter().position(|folder| {
                folder.selectable
                    && folder.special_use.is_none()
                    && folder.name.eq_ignore_ascii_case(candidate)
            })
        });
        if let Some(index) = found {
            folders[index].special_use = Some(role);
        }
    }
}

/// Whether `name`, without its parents, is a conventional one for trash or spam.
fn is_lost_name(name: &str) -> bool {
    [SpecialUse::Trash, SpecialUse::Junk]
        .iter()
        .flat_map(|role| role.fallback_names())
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether the server marks both the trash and the spam among the folders that
/// can hold mail. iCloud marks only its trash; its spam folder is "Junk".
fn shows_trash_and_spam(folders: &[Folder]) -> bool {
    let mut usable = folders.iter().filter(|folder| folder.selectable);
    let marks_spam = usable
        .clone()
        .any(|folder| folder.marked.contains(&SpecialUse::Junk));
    let has_junk = usable.clone().any(|folder| folder.name == "Junk");
    usable.any(|folder| {
        folder.marked.contains(&SpecialUse::Trash)
            && (marks_spam || has_junk && folder.name == "Deleted Messages")
    })
}

/// Creates a folder named `name`.
pub(super) async fn create(conn: &mut Conn, name: &str, phase: &mut WritePhase) -> Result<()> {
    if name.trim().is_empty() {
        return Err(Error::invalid("folder names must not be empty"));
    }
    *phase = WritePhase::Started;
    conn.create(utf7::encode(name)).await?;
    Ok(())
}

/// Resolves the folder for `role`, preferring an explicitly configured name.
pub(super) async fn resolve(
    conn: &mut Conn,
    role: SpecialUse,
    configured: Option<&str>,
) -> Result<String> {
    let folders = if configured.is_some() {
        Vec::new()
    } else {
        list(conn).await?
    };
    role.resolve_in(&folders, configured)
        .map(str::to_owned)
        .ok_or_else(|| Error::FolderNotFound(format!("no {role:?} folder found")))
}

/// Compares exact folder names, except that INBOX is case-insensitive.
#[must_use]
pub fn same_folder(a: &str, b: &str) -> bool {
    a == b || (a.eq_ignore_ascii_case("INBOX") && b.eq_ignore_ascii_case("INBOX"))
}

/// Whether a selectable folder called `name` exists.
pub(super) async fn exists(conn: &mut Conn, name: &str) -> Result<bool> {
    Ok(list(conn)
        .await?
        .iter()
        .any(|folder| folder.selectable && same_folder(&folder.name, name)))
}

/// Picks the folder for `role` by special-use attribute, then by name.
fn pick(folders: &[Folder], role: SpecialUse) -> Option<&Folder> {
    folders
        .iter()
        .find(|folder| folder.selectable && folder.special_use == Some(role))
        .or_else(|| {
            role.fallback_names().iter().find_map(|candidate| {
                folders
                    .iter()
                    .find(|folder| folder.selectable && folder.name.eq_ignore_ascii_case(candidate))
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str, special_use: Option<SpecialUse>) -> Folder {
        Folder {
            name: name.to_owned(),
            delimiter: Some("/".to_owned()),
            special_use,
            marked: special_use.into_iter().collect(),
            selectable: true,
        }
    }

    /// Checks the fate of a move to each folder of a mailbox, given with the
    /// server's marks for it.
    fn assert_fates(configured: Option<&str>, expected: &[(&str, &[SpecialUse], Fate)]) {
        let mut folders: Vec<_> = expected
            .iter()
            .map(|(name, marks, _)| Folder {
                marked: marks.to_vec(),
                ..folder(name, marks.first().copied())
            })
            .collect();
        infer_roles(&mut folders);
        for (folder, (name, _, fate)) in folders.iter().zip(expected) {
            assert_eq!(folder.fate(&folders, configured), *fate, "{name}");
        }
    }

    #[test]
    fn prefers_special_use_attribute() {
        let folders = [
            folder("Trash", None),
            folder("Papierkorb", Some(SpecialUse::Trash)),
        ];
        assert_eq!(
            pick(&folders, SpecialUse::Trash).unwrap().name,
            "Papierkorb"
        );
    }

    #[test]
    fn falls_back_to_icloud_names_first() {
        let folders = [
            folder("INBOX", None),
            folder("Sent", None),
            folder("Sent Messages", None),
            folder("deleted messages", None),
        ];
        assert_eq!(
            pick(&folders, SpecialUse::Sent).unwrap().name,
            "Sent Messages"
        );
        assert_eq!(
            pick(&folders, SpecialUse::Trash).unwrap().name,
            "deleted messages"
        );
        assert_eq!(pick(&folders, SpecialUse::Archive), None);
    }

    #[test]
    fn infers_missing_roles_like_icloud() {
        // What iCloud returns: only Sent and Trash carry special-use flags.
        let mut folders = vec![
            folder("INBOX", None),
            folder("Sent Messages", Some(SpecialUse::Sent)),
            folder("Deleted Messages", Some(SpecialUse::Trash)),
            folder("Archive", None),
            folder("Junk", None),
            folder("Drafts", None),
            folder("Projects", None),
        ];
        infer_roles(&mut folders);
        let roles: Vec<(&str, Option<&str>)> = folders
            .iter()
            .map(|f| (f.name.as_str(), f.special_use.map(SpecialUse::as_str)))
            .collect();
        assert_eq!(
            roles,
            [
                ("INBOX", None),
                ("Sent Messages", Some("sent")),
                ("Deleted Messages", Some("trash")),
                ("Archive", Some("archive")),
                ("Junk", Some("junk")),
                ("Drafts", Some("drafts")),
                ("Projects", None),
            ]
        );
    }

    #[test]
    fn advertised_roles_win_over_names() {
        let mut folders = vec![
            folder("Sent", None),
            folder("Gesendet", Some(SpecialUse::Sent)),
            folder("trash", None),
        ];
        infer_roles(&mut folders);
        assert_eq!(folders[0].special_use, None);
        assert_eq!(folders[1].special_use, Some(SpecialUse::Sent));
        assert_eq!(folders[2].special_use, Some(SpecialUse::Trash));
    }

    #[test]
    fn infers_each_role_once() {
        let mut folders = vec![folder("Junk", None), folder("Spam", None)];
        infer_roles(&mut folders);
        assert_eq!(folders[0].special_use, Some(SpecialUse::Junk));
        assert_eq!(folders[1].special_use, None);
    }

    #[test]
    fn ignores_unselectable_folders() {
        let mut trash = folder("Trash", Some(SpecialUse::Trash));
        trash.selectable = false;
        assert_eq!(pick(&[trash], SpecialUse::Trash), None);
    }

    #[test]
    fn only_marks_show_that_moved_mail_is_kept() {
        use Fate::{Kept, Lost, Trash, Unknown};
        const TRASH: &[SpecialUse] = &[SpecialUse::Trash];
        const JUNK: &[SpecialUse] = &[SpecialUse::Junk];
        const NONE: &[SpecialUse] = &[];
        assert_fates(
            Some("Old mail"),
            &[
                ("INBOX", NONE, Kept),
                ("Papierkorb", TRASH, Trash),
                ("Papierkorb/2026", NONE, Lost),
                ("Old mail", NONE, Trash),
                ("Old mail/2026", NONE, Lost),
                ("Old mailbox", NONE, Kept),
                ("Werbung", JUNK, Lost),
                ("Werbung/2026/May", NONE, Lost),
                ("Projects", NONE, Kept),
                ("Projects/SPAM", NONE, Lost),
                ("Archive", NONE, Kept),
                ("Trash", NONE, Lost),
                ("Ablage", &[SpecialUse::Archive, SpecialUse::Trash], Lost),
                ("Ablage/2026", NONE, Lost),
                ("Alles", &[SpecialUse::All, SpecialUse::Junk], Lost),
            ],
        );
        // Nothing is marked, or only the trash is.
        let unmarked = [
            ("INBOX", NONE, Kept),
            ("Archive", NONE, Kept),
            ("Trash", NONE, Trash),
            ("Spam", NONE, Lost),
            ("Papierkorb", NONE, Unknown),
        ];
        assert_fates(None, &unmarked);
        assert_fates(
            None,
            &[
                ("Papierkorb", TRASH, Trash),
                ("Spam", NONE, Lost),
                ("All", &[SpecialUse::All], Kept),
                ("Projects", NONE, Unknown),
            ],
        );
        // Only the spam is marked, so a folder named "Trash" proves nothing.
        let spam_only = [
            ("Werbung", JUNK, Lost),
            ("Trash", NONE, Trash),
            ("Papierkorb", NONE, Unknown),
        ];
        assert_fates(None, &spam_only);
        let icloud = [
            ("Deleted Messages", TRASH, Trash),
            ("Projects", NONE, Kept),
            ("Trash", NONE, Lost),
            ("Junk", NONE, Lost),
        ];
        assert_fates(None, &icloud);
        let without_junk = [icloud[0], ("Projects", NONE, Unknown)];
        assert_fates(None, &without_junk);
        assert_fates(
            None,
            &[
                ("Papierkorb", &[SpecialUse::Trash, SpecialUse::Junk], Trash),
                ("Projects", NONE, Kept),
            ],
        );
    }

    #[test]
    fn a_mark_on_a_folder_that_holds_no_mail_shows_nothing() {
        let mut folders = [
            folder("Papierkorb", Some(SpecialUse::Trash)),
            folder("Werbung", Some(SpecialUse::Junk)),
            folder("Projects", None),
        ];
        assert_eq!(folders[2].fate(&folders, None), Fate::Kept);
        folders[1].selectable = false;
        assert_eq!(folders[2].fate(&folders, None), Fate::Unknown);
        folders[1].selectable = true;
        folders[0].selectable = false;
        assert_eq!(folders[2].fate(&folders, None), Fate::Unknown);
        // A server can report an empty delimiter.
        folders[2].delimiter = Some(String::new());
        assert_eq!(folders[2].fate(&folders, None), Fate::Unknown);
    }
}
