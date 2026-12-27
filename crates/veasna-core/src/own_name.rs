//! The rule for a name a person gives themselves: no emoji (PROTOCOL §4.6).

use crate::{Error, Result};
use unicode_properties::UnicodeEmoji;

/// Checks a name a person is about to use. `current` is the name they have now, if any: keeping
/// it is always fine, so an account named before this rule can still change its picture.
pub fn check_own_name(name: &str, current: Option<&str>) -> Result<()> {
    let kept = current.is_some_and(|c| c.trim() == name.trim());
    if !kept && name.chars().any(is_emoji) { Err(Error::EmojiInName) } else { Ok(()) }
}

/// Whether a character shows as a picture, or turns the one before it into a picture.
fn is_emoji(c: char) -> bool {
    match c {
        // The combining keycap, and the selector that shows the sign before it as an emoji.
        '\u{20E3}' | '\u{FE0F}' => true,
        // Whole blocks of pictures, so a later Unicode version's emoji are covered too: game
        // tiles and cards, squared letters and flags up to Symbols and Pictographs Extended-A,
        // and the space reserved after them.
        '\u{1F000}'..='\u{1F0FF}' | '\u{1F170}'..='\u{1FAFF}' | '\u{1FC00}'..='\u{1FFFD}' => true,
        _ => c.is_emoji_char() && !is_text_sign(c),
    }
}

/// Characters Unicode lists as emoji that people write as text: digits, `#` and `*`, © ® ™ ℹ,
/// ‼ ⁉, Ⓜ, and the Japanese signs 〰 〽 ㊗ ㊙. Blocks below the arrows, circled letters, and CJK
/// punctuation and letters hold no other emoji.
fn is_text_sign(c: char) -> bool {
    matches!(c, '\0'..='\u{218F}' | '\u{2460}'..='\u{24FF}' | '\u{3000}'..='\u{33FF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_any_script_are_fine() {
        for name in [
            "Dara",
            "Jean-Luc O'Neil Jr.",
            "Zoë Nuñez",
            "Agent 007 #1 *",
            "សុខ ដារ៉ា",
            "ស្រី\u{200B}មុំ",
            "क्\u{200D}ष",
            "می\u{200C}خواهم",
            "李小龍",
            "葛\u{E0100}城",
            "สมชาย",
            "Веасна",
            "Acme™ © ® ℹ",
            "Dara ★ ♡ ♪ ✓",
        ] {
            assert!(check_own_name(name, None).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn emoji_are_refused_wherever_they_stand() {
        for name in [
            "😀",
            "Dara 😀",
            "🌸Srey",
            "Da❤ra",
            "Dara ❤\u{FE0F}",
            "Dara ⭐",
            "Dara ☺",
            "👍🏽",
            "👩\u{200D}💻",
            "🇰🇭",
            "1\u{FE0F}\u{20E3}",
            "2\u{20E3}",
            "Acme ©\u{FE0F}",
            "🏴\u{E0067}\u{E0062}\u{E007F}",
            "🀄",
            "\u{1FAFF}",
        ] {
            assert!(matches!(check_own_name(name, None), Err(Error::EmojiInName)), "{name:?}");
        }
    }

    #[test]
    fn a_name_someone_already_has_may_stay() {
        assert!(check_own_name("Dara 😀", Some("Dara 😀")).is_ok());
        assert!(check_own_name(" Dara 😀 ", Some("Dara 😀")).is_ok());
        assert!(check_own_name("Dara", Some("Dara 😀")).is_ok());
        assert!(check_own_name("Dara 🎉", Some("Dara 😀")).is_err());
        assert!(check_own_name("Dara 😀", Some("Dara")).is_err());
    }
}
