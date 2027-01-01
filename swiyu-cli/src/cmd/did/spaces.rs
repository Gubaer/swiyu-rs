use swiyu_registries::common::RegistryError;
use swiyu_registries::identifier::IdentifierEntry;

use super::{RegistryArgsError, require_registry_credentials};
use crate::cmd::block_on;
use crate::swiyu::{self, SwiyuError};
use crate::terminal;

const NONE_MARKER: &str = "-";

#[derive(Debug, thiserror::Error)]
pub enum SpacesError {
    #[error(transparent)]
    RegistryArgs(#[from] RegistryArgsError),
    #[error(transparent)]
    Swiyu(#[from] SwiyuError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

pub fn cmd_spaces(
    partner_id: Option<String>,
    registry_url: Option<String>,
) -> Result<(), SpacesError> {
    let (partner_id, registry_url) = require_registry_credentials(partner_id, registry_url, false)?;
    let (client, token) = swiyu::connect_identifier_registry(&registry_url)?;
    let mut entries = block_on(client.list_identifier_entries(&token, &partner_id))?;
    entries.sort_by(IdentifierEntry::cmp_by_creation);
    print!("{}", render_spaces(&entries));
    Ok(())
}

// One row per DID space, oldest first, followed by how many of them can take a new DID.
fn render_spaces(entries: &[IdentifierEntry]) -> String {
    if entries.is_empty() {
        return "No DID spaces found for this business partner.\n".to_string();
    }

    let header = ["DID-SPACE", "STATUS", "CREATED", "DID"];
    let mut rows = Vec::new();
    for entry in entries {
        let cells = [
            &entry.id,
            &entry.status,
            entry.created_at.as_deref().unwrap_or(NONE_MARKER),
            entry.did.as_deref().unwrap_or(NONE_MARKER),
        ];
        rows.push(cells.map(terminal::escape));
    }

    let mut widths = header.map(str::len);
    for row in &rows {
        for (column, cell) in row.iter().enumerate() {
            widths[column] = widths[column].max(cell.len());
        }
    }

    let mut text = String::new();
    for row in [header.map(str::to_string)].iter().chain(&rows) {
        // The last column is not padded, so lines carry no trailing spaces.
        let line = format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {}",
            row[0],
            row[1],
            row[2],
            row[3],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
        );
        text.push_str(&line);
        text.push('\n');
    }

    let free = entries
        .iter()
        .filter(|entry| entry.is_not_initialized())
        .count();
    text.push('\n');
    if free == 0 {
        text.push_str(
            "No DID space is free; `did create --allocate` creates a new one (counts against \
             the DID quota).\n",
        );
    } else {
        text.push_str(&format!(
            "{free} of {} DID space(s) hold no DID yet (NOT_INITIALIZED); `did create` uses \
             the oldest of them.\n",
            entries.len()
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        id: &str,
        status: &str,
        created_at: Option<&str>,
        did: Option<&str>,
    ) -> IdentifierEntry {
        IdentifierEntry {
            id: id.to_string(),
            status: status.to_string(),
            did: did.map(str::to_string),
            description: None,
            identifier_registry_url: format!("https://identifier-reg.example/api/v1/did/{id}"),
            created_at: created_at.map(str::to_string),
        }
    }

    #[test]
    fn lists_each_space_with_status_and_did_and_counts_the_free_ones() {
        let entries = [
            entry(
                "2b8e9049-1505-49a7-bcc1-a2bc73a987b8",
                "INITIALIZED",
                Some("2026-12-14T12:30:00Z"),
                Some(
                    "did:webvh:QmScidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:identifier-reg.example:api:v1:did:2b8e9049",
                ),
            ),
            entry("e1", "NOT_INITIALIZED", None, None),
        ];

        let text = render_spaces(&entries);

        assert_eq!(
            text,
            "DID-SPACE                             STATUS           CREATED               DID\n\
             2b8e9049-1505-49a7-bcc1-a2bc73a987b8  INITIALIZED      2026-12-14T12:30:00Z  \
             did:webvh:QmScidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:identifier-reg.example:api:v1:did:2b8e9049\n\
             e1                                    NOT_INITIALIZED  -                     -\n\
             \n\
             1 of 2 DID space(s) hold no DID yet (NOT_INITIALIZED); `did create` uses \
             the oldest of them.\n"
        );
    }

    #[test]
    fn points_to_allocate_when_no_space_is_free() {
        let entries = [entry(
            "17d4baef-47ac-4193-913d-f8a36ec901e3",
            "USER_DEACTIVATED",
            Some("2026-12-17T10:21:57.979604Z"),
            Some(
                "did:webvh:QmScidxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:identifier-reg.example:api:v1:did:17d4baef",
            ),
        )];

        let text = render_spaces(&entries);

        assert!(
            text.ends_with(
                "\nNo DID space is free; `did create --allocate` creates a new one (counts \
                 against the DID quota).\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn control_characters_of_the_registry_are_escaped() {
        let entries = [entry("e1\n\u{1b}[2J", "INITIALIZED", None, None)];

        let text = render_spaces(&entries);

        assert!(text.contains("\ne1\\n\\u001b[2J  INITIALIZED  -"), "{text}");
    }

    #[test]
    fn says_so_when_there_are_no_spaces() {
        assert_eq!(
            render_spaces(&[]),
            "No DID spaces found for this business partner.\n"
        );
    }
}
