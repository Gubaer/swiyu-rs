use std::fmt::Write as _;

// Prints one line to stdout. For text with parts from a server or a JWT: their control characters
// could rewrite what the terminal shows, and a line break could fake a line such as a verdict.
pub(crate) fn print_line(line: &str) {
    println!("{}", escape(line));
}

// Replaces control characters and the characters that reorder bidirectional text by their JSON
// escape sequences, so that escaped JSON keeps its meaning.
pub(crate) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            _ if character.is_control() || is_bidirectional_control(character) => {
                // Writing to a String cannot fail.
                let _ = write!(escaped, "\\u{:04x}", u32::from(character));
            }
            _ => escaped.push(character),
        }
    }
    escaped
}

// Like `escape`, but keeps the line breaks. For JSON, where a line break is never part of a value.
pub(crate) fn escape_lines(text: &str) -> String {
    let lines: Vec<String> = text.split('\n').map(escape).collect();
    lines.join("\n")
}

fn is_bidirectional_control(character: char) -> bool {
    matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn ordinary_text_is_unchanged() {
        let text = "Müller & Söhne AG — \"Bäckerei\" 日本 C:\\temp";
        assert_eq!(escape(text), text);
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(escape("\u{1b}[2J"), "\\u001b[2J");
        assert_eq!(escape("\u{9b}2J\u{7f}"), "\\u009b2J\\u007f");
        assert_eq!(escape("a\r\n\tb"), "a\\r\\n\\tb");
        assert_eq!(escape("\u{202e}gpj"), "\\u202egpj");
        assert_eq!(escape("\u{2066}x\u{2069}"), "\\u2066x\\u2069");
    }

    #[test]
    fn escaped_json_keeps_its_lines_and_its_meaning() {
        let value = json!({ "name": "\u{1b}]0;x\u{7}\u{9b}31m\u{202e}\n", "other": 1 });
        let pretty = serde_json::to_string_pretty(&value).unwrap();

        let escaped = escape_lines(&pretty);

        assert_eq!(escaped.lines().count(), pretty.lines().count());
        assert!(!escaped.contains(['\u{1b}', '\u{9b}', '\u{202e}']));
        assert_eq!(serde_json::from_str::<Value>(&escaped).unwrap(), value);
    }
}
