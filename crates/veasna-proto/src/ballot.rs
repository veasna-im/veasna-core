//! Polls: what makes one valid, which votes count and which close decides. PROTOCOL §4.9.
//!
//! All of it is a pure function of the envelopes, so every app gets the same result in any order.
//! A poll, vote or close that breaks a rule of its own form, or has a `format` this app doesn't
//! know, reads as absent; what depends on the poll is checked when counting.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

/// The format this app writes and reads.
pub const FORMAT: u64 = 1;
/// Longest question and answer, in characters (Unicode scalar values).
pub const MAX_ASK: usize = 300;
pub const MAX_ANSWER: usize = 100;
/// How many answers a poll has.
pub const MIN_ANSWERS: usize = 2;
pub const MAX_ANSWERS: usize = 10;
/// People in the list of a close, at most.
pub const MAX_COUNTED: usize = 200;
/// The greatest `at_ms`: the end of the year 9999.
pub const MAX_AT_MS: i64 = 253_402_300_799_999;
/// The name in `device_caps` (§4.8.10) of an app that shows polls.
pub const CAP_BALLOTS: &str = "ballots";
/// Starts the text that other apps show: U+1F5F3 without a variation selector, and a space.
const SIGN: &str = "\u{1F5F3} ";
/// Ends it.
const LAST_LINE: &str = "Voting needs a newer version of the app.";

/// Each person whose vote counts (root key, hex), with their answers.
pub type Counted = Vec<(String, Vec<u32>)>;

/// A poll, on a `message` with the same words as `text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Ballot {
    format: u64,
    pub ask: String,
    pub answers: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pick_many: bool,
}

/// A vote. Alone in a note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BallotChoice {
    format: u64,
    /// Who made the poll, and the `random_id` of its message as a decimal string (§4.5).
    pub asker_hex: String,
    pub message_id: String,
    /// The chosen answers, from 0. Empty takes the vote back.
    pub picks: Vec<u32>,
    pub at_ms: i64,
}

/// The author closes the poll. Alone in a note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BallotResult {
    format: u64,
    pub message_id: String,
    pub counted: Counted,
    pub at_ms: i64,
}

/// A whole number, written with digits only.
fn whole(v: &Value) -> Option<u64> {
    v.as_u64()
}

fn is_format(o: &serde_json::Map<String, Value>) -> bool {
    o.get("format").and_then(whole) == Some(FORMAT)
}

fn at_ms(o: &serde_json::Map<String, Value>) -> Option<i64> {
    let at = i64::try_from(whole(o.get("at_ms")?)?).ok()?;
    (1..=MAX_AT_MS).contains(&at).then_some(at)
}

/// 64 lowercase hex characters.
fn is_key(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The `random_id` of a message, as this app writes it.
fn message_id(o: &serde_json::Map<String, Value>) -> Option<String> {
    let s = o.get("message_id")?.as_str()?;
    (s.parse::<i64>().ok()?.to_string() == s).then(|| s.to_owned())
}

fn picks(v: &Value) -> Option<Vec<u32>> {
    let list = v.as_array()?;
    if list.len() > MAX_ANSWERS {
        return None;
    }
    let picks: Vec<u32> = list.iter().map(|n| u32::try_from(whole(n)?).ok()).collect::<Option<_>>()?;
    let twice = picks.iter().enumerate().any(|(i, p)| picks[..i].contains(p));
    (!twice).then_some(picks)
}

/// One line that doesn't begin or end with a space.
fn is_line(s: &str, max: usize) -> bool {
    let odd = |c: char| matches!(c, '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}');
    !s.is_empty()
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.chars().take(max + 1).count() <= max
        && !s.chars().any(odd)
}

impl Ballot {
    /// A poll, or `None` when it breaks a rule.
    pub fn new(ask: &str, answers: &[String], pick_many: bool) -> Option<Self> {
        let good = is_line(ask, MAX_ASK)
            && (MIN_ANSWERS..=MAX_ANSWERS).contains(&answers.len())
            && answers.iter().all(|a| is_line(a, MAX_ANSWER))
            && !answers.iter().enumerate().any(|(i, a)| answers[..i].contains(a));
        good.then(|| Self { format: FORMAT, ask: ask.to_owned(), answers: answers.to_vec(), pick_many })
    }

    fn read(v: &Value) -> Option<Self> {
        let o = v.as_object().filter(|o| is_format(o))?;
        let answers: Vec<String> = o
            .get("answers")?
            .as_array()?
            .iter()
            .take(MAX_ANSWERS + 1)
            .map(|a| a.as_str().map(str::to_owned))
            .collect::<Option<_>>()?;
        let pick_many = match o.get("pick_many") {
            None => false,
            Some(v) => v.as_bool()?,
        };
        Self::new(o.get("ask")?.as_str()?, &answers, pick_many)
    }

    /// What an app that doesn't know polls shows.
    pub fn text(&self) -> String {
        let mut out = format!("{SIGN}{}\n", self.ask);
        for (n, a) in self.answers.iter().enumerate() {
            out.push_str(&format!("{}) {a}\n", n + 1));
        }
        out.push('\n');
        out.push_str(LAST_LINE);
        out
    }

    /// Whether these are answers a vote for this poll can have, or none of them.
    pub fn allows(&self, picks: &[u32]) -> bool {
        picks.iter().all(|p| (*p as usize) < self.answers.len())
            && !picks.iter().enumerate().any(|(i, p)| picks[..i].contains(p))
            && (self.pick_many || picks.len() <= 1)
    }

    /// Of one person's votes (envelope id, vote), the one that counts. It may be empty: taken back.
    pub fn best_vote<'a>(
        &self,
        votes: impl IntoIterator<Item = (&'a str, &'a BallotChoice)>,
    ) -> Option<(&'a str, &'a BallotChoice)> {
        votes.into_iter().filter(|(_, v)| self.allows(&v.picks)).max_by_key(|(id, v)| (v.at_ms, *id))
    }

    /// The votes that count, without those taken back, as a close lists them. Each vote comes with its
    /// sender's root key (hex) and its envelope id.
    pub fn count<'a>(
        &self,
        votes: impl IntoIterator<Item = (&'a str, &'a str, &'a BallotChoice)>,
    ) -> Counted {
        let mut by: std::collections::BTreeMap<&str, Vec<(&str, &BallotChoice)>> = Default::default();
        for (who, id, v) in votes {
            by.entry(who).or_default().push((id, v));
        }
        by.into_iter()
            .filter_map(|(who, all)| {
                let mut picks = self.best_vote(all)?.1.picks.clone();
                picks.sort_unstable();
                (!picks.is_empty()).then(|| (who.to_owned(), picks))
            })
            .collect()
    }

    /// Whether this close is valid for the poll. `chat`: the two people of a 1:1 chat.
    fn takes(&self, r: &BallotResult, chat: Option<&[String; 2]>) -> bool {
        r.counted
            .iter()
            .all(|(who, picks)| self.allows(picks) && chat.is_none_or(|two| two.iter().any(|p| p == who)))
    }

    /// Of the author's closes, the one that decides. Each comes with whether the author has removed
    /// the device that signed it.
    pub fn best_close<'a>(
        &self,
        closes: impl IntoIterator<Item = (bool, &'a BallotResult)>,
        chat: Option<&[String; 2]>,
    ) -> Option<(bool, &'a BallotResult)> {
        closes
            .into_iter()
            .filter(|(_, r)| self.takes(r, chat))
            .min_by_key(|(removed, r)| (*removed, r.at_ms, r.list_json()))
    }
}

impl BallotChoice {
    pub fn new(asker_hex: &str, message_id: i64, picks: Vec<u32>, at_ms: i64) -> Self {
        Self {
            format: FORMAT,
            asker_hex: asker_hex.to_owned(),
            message_id: message_id.to_string(),
            picks,
            at_ms,
        }
    }

    fn read(v: &Value) -> Option<Self> {
        let o = v.as_object().filter(|o| is_format(o))?;
        Some(Self {
            format: FORMAT,
            asker_hex: o.get("asker_hex")?.as_str().filter(|k| is_key(k))?.to_owned(),
            message_id: message_id(o)?,
            picks: picks(o.get("picks")?)?,
            at_ms: at_ms(o)?,
        })
    }
}

impl BallotResult {
    pub fn new(message_id: i64, counted: Counted, at_ms: i64) -> Self {
        Self { format: FORMAT, message_id: message_id.to_string(), counted, at_ms }
    }

    /// `counted` as JSON without spaces: decides between two closes of one time.
    fn list_json(&self) -> String {
        serde_json::to_string(&self.counted).unwrap_or_default()
    }

    fn read(v: &Value) -> Option<Self> {
        let o = v.as_object().filter(|o| is_format(o))?;
        let list = o.get("counted")?.as_array().filter(|l| l.len() <= MAX_COUNTED)?;
        let mut counted: Counted = Vec::with_capacity(list.len());
        for entry in list {
            let [who, chosen] = entry.as_array()?.as_slice() else { return None };
            let who = who.as_str().filter(|k| is_key(k))?;
            let chosen = picks(chosen)?;
            // Rising keys, so nobody is there twice, and rising answers.
            let rising = counted.last().is_none_or(|(last, _)| last.as_str() < who)
                && !chosen.is_empty()
                && chosen.windows(2).all(|w| w[0] < w[1]);
            if !rising {
                return None;
            }
            counted.push((who.to_owned(), chosen));
        }
        Some(Self { format: FORMAT, message_id: message_id(o)?, counted, at_ms: at_ms(o)? })
    }
}

/// Takes the field as it is written and reads it on its own. What can't be read in it (`1e999`, half a
/// surrogate pair, very deep nesting) makes the field absent, and never costs the rest of the body.
fn read_with<'de, D, T>(d: D, read: fn(&Value) -> Option<T>) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Box::<RawValue>::deserialize(d)?;
    Ok(serde_json::from_str(raw.get()).ok().and_then(|v| read(&v)))
}

pub(crate) fn read_ballot<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Ballot>, D::Error> {
    read_with(d, Ballot::read)
}

pub(crate) fn read_choice<'de, D: Deserializer<'de>>(d: D) -> Result<Option<BallotChoice>, D::Error> {
    read_with(d, BallotChoice::read)
}

pub(crate) fn read_result<'de, D: Deserializer<'de>>(d: D) -> Result<Option<BallotResult>, D::Error> {
    read_with(d, BallotResult::read)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll(pick_many: bool) -> Ballot {
        Ballot::new("Where?", &["Noodles".into(), "Rice".into()], pick_many).expect("valid")
    }

    #[test]
    fn the_longest_close_fits_into_an_envelope() {
        let all: Vec<u32> = (0..MAX_ANSWERS as u32).collect();
        let counted = (0..MAX_COUNTED).map(|i| (format!("{i:064x}"), all.clone())).collect();
        let json = serde_json::to_string(&BallotResult::new(i64::MIN, counted, MAX_AT_MS)).expect("json");
        // Hex doubles it. The rest is the certificate, two signatures and the envelope around them.
        assert!(json.len() * 2 + 18 * 1024 < crate::envelope::MAX_ENVELOPE, "{}", json.len());
        assert!(BallotResult::read(&serde_json::from_str(&json).expect("value")).is_some());
    }

    #[test]
    fn the_longest_poll_is_one_message() {
        let answers: Vec<String> = (0..MAX_ANSWERS).map(|i| format!("{i}{}", "ស".repeat(99))).collect();
        let b = Ballot::new(&"ស".repeat(MAX_ASK), &answers, true).expect("valid");
        assert!(b.text().chars().count() <= crate::body::MAX_TEXT_CHARS);
        assert!(Ballot::new(&"ស".repeat(MAX_ASK + 1), &answers, true).is_none());
    }

    #[test]
    fn a_close_from_a_device_that_was_removed_gives_way() {
        let a = "a".repeat(64);
        let early = BallotResult::new(5, vec![(a.clone(), vec![0])], 10);
        let late = BallotResult::new(5, vec![(a, vec![1])], 20);
        let b = poll(false);
        assert_eq!(b.best_close([(false, &early), (false, &late)], None), Some((false, &early)));
        assert_eq!(b.best_close([(true, &early), (false, &late)], None), Some((false, &late)));
        assert_eq!(b.best_close([(true, &early)], None), Some((true, &early)));
        // Of the same time: the smaller list, whichever comes first.
        let same = BallotResult { at_ms: 10, ..late };
        assert_eq!(b.best_close([(false, &same), (false, &early)], None), Some((false, &early)));
    }

    #[test]
    fn in_a_1_to_1_chat_only_the_two_people_are_named() {
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let two = [a.clone(), b];
        let good = BallotResult::new(5, vec![(a, vec![0])], 10);
        let bad = BallotResult::new(5, vec![(c, vec![0])], 5);
        assert_eq!(poll(false).best_close([(false, &bad), (false, &good)], Some(&two)), Some((false, &good)));
        assert_eq!(poll(false).best_close([(false, &bad)], None), Some((false, &bad)));
    }
}
