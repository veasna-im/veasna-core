//! Reading a long chat a part at a time. A part is asked for around one message, so an app keeps the
//! messages near what the person looks at and asks again when they come close to either end. Each part
//! is read anew and in one piece: nothing is there twice or missing, whatever came in between.

use crate::{Core, Message, Result, albums};
use rusqlite::{OptionalExtension, params};
use veasna_proto::identity::PublicKey;

/// Where a message stands in its chat: its time, then its local id for those with the same time.
type Place = (i64, i64);

/// After every message.
const END: Place = (i64::MAX, i64::MAX);

/// A part of a chat ([`Core::messages_at`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct MessagePage {
    /// Oldest first, without a gap. An album is always whole.
    pub messages: Vec<Message>,
    /// The messages these ones answer that aren't among them.
    pub quoted: Vec<Message>,
    /// There are older ones on this device.
    pub more_before: bool,
    /// There are newer ones on this device.
    pub more_after: bool,
}

/// Which way to read from a place.
#[derive(Clone, Copy)]
enum Way {
    /// The message there and older ones, newest first.
    Upto,
    /// Older ones, newest first.
    Before,
    /// Newer ones, oldest first.
    After,
}

impl Way {
    fn sql(self) -> (&'static str, &'static str) {
        match self {
            Way::Upto => ("<=", "DESC"),
            Way::Before => ("<", "DESC"),
            Way::After => (">", "ASC"),
        }
    }
}

fn place(m: &Message) -> Place {
    (m.hlc_ms, m.id)
}

impl Core {
    /// The messages of a chat around the one with the local id `at`: that one, up to `before` older ones
    /// and up to `after` newer ones; without `at` the newest `before`. A few more come when an album
    /// would be cut (PROTOCOL §5.2). None when `at` isn't a message of this chat on this device. Marks
    /// nothing as read.
    pub fn messages_at(
        &self,
        chat: &PublicKey,
        at: Option<i64>,
        before: usize,
        after: usize,
    ) -> Result<Option<MessagePage>> {
        let conv = self.conv_of(chat)?;
        let mut messages = match at {
            None => self.read_messages(&conv, Way::Before, END, before.max(1), |_| true)?,
            Some(id) => {
                let Some(from) = self.place_of(&conv, id)? else { return Ok(None) };
                self.read_messages(&conv, Way::Upto, from, before.saturating_add(1), |_| true)?
            }
        };
        messages.reverse();
        if let (Some(_), Some(last)) = (at, messages.last()) {
            let newer = self.read_messages(&conv, Way::After, place(last), after, |_| true)?;
            messages.extend(newer);
        }
        self.whole_albums(&conv, &mut messages)?;
        let more_before = messages.first().map_or(Ok(false), |m| self.any(&conv, Way::Before, place(m)))?;
        let more_after = messages.last().map_or(Ok(false), |m| self.any(&conv, Way::After, place(m)))?;
        let messages =
            messages.into_iter().map(|m| self.with_reactions(m)).collect::<Result<Vec<Message>>>()?;
        let quoted = self.quoted_by(&messages)?;
        Ok(Some(MessagePage { messages, quoted, more_before, more_after }))
    }

    fn place_of(&self, conv: &[u8; 32], id: i64) -> Result<Option<Place>> {
        let hlc_ms: Option<i64> = self
            .store
            .db
            .query_row(
                "SELECT hlc_ms FROM messages WHERE id = ?1 AND conv = ?2",
                params![id, &conv[..]],
                |r| r.get(0),
            )
            .optional()?;
        Ok(hlc_ms.map(|t| (t, id)))
    }

    /// Up to `limit` messages from a place on, for as long as `goes_on` says so. Without reactions.
    fn read_messages(
        &self,
        conv: &[u8; 32],
        way: Way,
        from: Place,
        limit: usize,
        mut goes_on: impl FnMut(&Message) -> bool,
    ) -> Result<Vec<Message>> {
        let (cmp, order) = way.sql();
        let mut st = self.store.db.prepare_cached(&format!(
            "SELECT {} FROM messages WHERE conv = ?1 AND (hlc_ms, id) {cmp} (?2, ?3)
             ORDER BY hlc_ms {order}, id {order} LIMIT ?4",
            Self::MSG_COLS
        ))?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut rows = st.query(params![&conv[..], from.0, from.1, limit])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let m = self.row_to_message(r)?;
            if !goes_on(&m) {
                break;
            }
            out.push(m);
        }
        Ok(out)
    }

    fn any(&self, conv: &[u8; 32], way: Way, from: Place) -> Result<bool> {
        let (cmp, _) = way.sql();
        let mut st = self.store.db.prepare_cached(&format!(
            "SELECT EXISTS (SELECT 1 FROM messages WHERE conv = ?1 AND (hlc_ms, id) {cmp} (?2, ?3))"
        ))?;
        Ok(st.query_row(params![&conv[..], from.0, from.1], |r| r.get(0))?)
    }

    /// Marks the albums as if the whole chat had been read (PROTOCOL §5.2), and adds what is missing of
    /// the first and the last one. Albums are counted from where a row of photos starts, so this looks
    /// back to there.
    fn whole_albums(&self, conv: &[u8; 32], messages: &mut Vec<Message>) -> Result<()> {
        let Some(first) = messages.first().cloned() else { return Ok(()) };
        let from = place(&first);
        let mut next = first;
        let mut row = self.read_messages(conv, Way::Before, from, usize::MAX, |m| {
            let joined = albums::joins(m, &next);
            if joined {
                next = m.clone();
            }
            joined
        })?;
        row.truncate(row.len() % albums::ALBUM_MAX);
        row.reverse();
        messages.splice(0..0, row);

        let shown = messages.len();
        let mut prev = messages[shown - 1].clone();
        let rest = self.read_messages(conv, Way::After, place(&prev), albums::ALBUM_MAX - 1, |m| {
            let joined = albums::joins(&prev, m);
            if joined {
                prev = m.clone();
            }
            joined
        })?;
        messages.extend(rest);
        albums::mark_albums(messages);
        let last_album = messages[shown - 1].album_id;
        let same =
            messages[shown..].iter().take_while(|m| last_album != 0 && m.album_id == last_album).count();
        messages.truncate(shown + same);
        Ok(())
    }

    fn quoted_by(&self, messages: &[Message]) -> Result<Vec<Message>> {
        let mut known: std::collections::HashSet<i64> = messages.iter().map(|m| m.id).collect();
        let mut out = Vec::new();
        for id in messages.iter().filter_map(|m| m.reply_to_id) {
            if known.insert(id) {
                out.extend(self.message(id)?);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use veasna_proto::body::{BlobRef, Body};

    const T0: i64 = 1_767_225_600_000;
    const CHAT: PublicKey = [9; 32];

    fn account() -> Core {
        Core::create(Store::open(":memory:", &[7; 32]).expect("store"), "Alice", T0).expect("account")
    }

    fn photo() -> Body {
        let mut b = Body::text("", None);
        b.text = None;
        b.blob =
            Some(BlobRef { mime_type: "image/jpeg".into(), file_name: "p.jpg".into(), ..Default::default() });
        b
    }

    /// Stores a message as if it had come in at some point. Returns its local id.
    fn put(c: &Core, at_ms: i64, body: &Body) -> i64 {
        let db = &c.store.db;
        let n: i64 = db.query_row("SELECT count(*) FROM messages", [], |r| r.get(0)).expect("count");
        db.execute(
            "INSERT INTO messages (conv, sender_root, random_id, env_id, outgoing, hlc_ms, text, body)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7)",
            params![
                &c.conv_of(&CHAT).expect("conv")[..],
                &CHAT[..],
                1000 + n,
                format!("env-{n}"),
                at_ms,
                body.text.clone().unwrap_or_default(),
                body.to_json()
            ],
        )
        .expect("put");
        db.last_insert_rowid()
    }

    fn text(c: &Core, at_ms: i64, t: &str) -> i64 {
        put(c, at_ms, &Body::text(t, None))
    }

    fn at(c: &Core, id: Option<i64>, before: usize, after: usize) -> MessagePage {
        c.messages_at(&CHAT, id, before, after).expect("page").expect("the message is here")
    }

    fn ids(messages: &[Message]) -> Vec<i64> {
        messages.iter().map(|m| m.id).collect()
    }

    /// Every part of the chat, around every message, is a piece of the whole chat as one read gives it.
    fn assert_parts(c: &Core, before: usize, after: usize) {
        let all = c.messages(&CHAT, 10_000).expect("all");
        for (i, m) in all.iter().enumerate() {
            let page = at(c, Some(m.id), before, after);
            let start = all.iter().position(|x| x.id == page.messages[0].id).expect("start");
            let end = start + page.messages.len();
            assert_eq!(page.messages, all[start..end], "around {i}");
            assert!(start <= i.saturating_sub(before) && end >= (i + after + 1).min(all.len()), "around {i}");
            let most = before + after + 1 + 2 * (albums::ALBUM_MAX - 1);
            assert!(page.messages.len() <= most, "around {i}");
            assert_eq!((page.more_before, page.more_after), (start > 0, end < all.len()), "around {i}");
            let whole = |a: &Message, b: &Message| a.album_id == 0 || a.album_id != b.album_id;
            assert!(start == 0 || whole(&all[start - 1], &all[start]), "an album cut before, around {i}");
            assert!(end == all.len() || whole(&all[end - 1], &all[end]), "an album cut after, around {i}");
        }
    }

    #[test]
    fn messages_with_the_same_time_keep_their_order_over_the_edge() {
        let c = account();
        for i in 0..40 {
            text(&c, T0 + i / 7, &format!("m{i}"));
        }
        for (before, after) in [(0, 0), (1, 0), (0, 1), (3, 5), (100, 100)] {
            assert_parts(&c, before, after);
        }
        // Up to the start, a part at a time.
        let mut seen: Vec<i64> = Vec::new();
        let mut page = at(&c, None, 6, 0);
        assert!(!page.more_after);
        loop {
            let older: Vec<i64> = ids(&page.messages).into_iter().filter(|id| !seen.contains(id)).collect();
            seen.splice(0..0, older);
            if !page.more_before {
                break;
            }
            page = at(&c, Some(page.messages[0].id), 6, 0);
        }
        assert_eq!(seen, (1..=40).collect::<Vec<_>>());
    }

    #[test]
    fn what_comes_in_between_is_neither_doubled_nor_missing() {
        let c = account();
        let first: Vec<i64> = (0..30).map(|i| text(&c, T0 + i * 1000, "old")).collect();
        let looks_at = first[15];
        assert_eq!(ids(&at(&c, Some(looks_at), 5, 5).messages), first[10..=20]);
        // Older history from another device, one with the same time, a new one, an edit and a delete.
        let older = text(&c, T0 + 12_500, "from the other device");
        let same = text(&c, T0 + 17_000, "same time");
        text(&c, T0 + 90_000, "new");
        let db = &c.store.db;
        db.execute("UPDATE messages SET text = 'edited', edited = 1 WHERE id = ?1", [first[14]])
            .expect("edit");
        db.execute("UPDATE messages SET text = '', deleted = 1 WHERE id = ?1", [looks_at]).expect("delete");
        let page = at(&c, Some(looks_at), 5, 5);
        let want = [
            first[11], first[12], older, first[13], first[14], first[15], first[16], first[17], same,
            first[18], first[19],
        ];
        assert_eq!(ids(&page.messages), want);
        assert_eq!(page.messages[4].text, "edited");
        assert!(page.messages[5].deleted && page.more_before && page.more_after);
        assert_parts(&c, 5, 5);
    }

    #[test]
    fn an_album_over_the_edge_is_the_same_as_in_the_whole_chat() {
        let c = account();
        text(&c, T0, "before");
        for i in 1..=37 {
            put(&c, T0 + i * 1000, &photo());
        }
        let deleted = put(&c, T0 + 38_000, &photo());
        c.store.db.execute("UPDATE messages SET deleted = 1 WHERE id = ?1", [deleted]).expect("delete");
        for i in 39..=52 {
            put(&c, T0 + i * 1000, &photo());
        }
        let mut caption = photo();
        caption.text = Some("Siem Reap".into());
        put(&c, T0 + 53_000, &caption);
        put(&c, T0 + 54_000, &photo());
        put(&c, T0 + 200_000, &photo());
        text(&c, T0 + 201_000, "after");
        for (before, after) in [(0, 0), (3, 2), (12, 12)] {
            assert_parts(&c, before, after);
        }
        // The newest part starts inside a row too.
        let all = c.messages(&CHAT, 1000).expect("all");
        let page = at(&c, None, 8, 0);
        assert_eq!(page.messages, all[all.len() - page.messages.len()..]);
    }

    #[test]
    fn the_part_around_a_message_brings_what_it_answers() {
        let c = account();
        let first = text(&c, T0, "the question");
        for i in 1..50 {
            text(&c, T0 + i * 1000, "talk");
        }
        let mut answer = Body::text("the answer", None);
        answer.reply_to_id = Some(1000);
        let last = put(&c, T0 + 60_000, &answer);
        let page = at(&c, None, 5, 0);
        assert_eq!(page.messages.last().map(|m| (m.id, m.reply_to_id)), Some((last, Some(first))));
        assert_eq!(page.quoted.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), ["the question"]);
        assert!(at(&c, None, 100, 0).quoted.is_empty(), "it is among them");
        // Going there.
        let there = at(&c, Some(first), 5, 5);
        assert_eq!((there.messages[0].id, there.messages.len()), (first, 6));
        assert!(!there.more_before && there.more_after);
        assert_eq!(c.messages_at(&CHAT, Some(9999), 5, 5).expect("read"), None, "not on this device");
        assert_eq!(c.messages_at(&[8; 32], Some(first), 5, 5).expect("read"), None, "in another chat");
        let empty = c.messages_at(&[8; 32], None, 5, 5).expect("read").expect("a chat without messages");
        assert!(empty.messages.is_empty() && !empty.more_before && !empty.more_after);
    }

    /// 100,000 messages, each an answer to an earlier one. Prints how long a part takes; the limit is
    /// wide, for a busy machine and a build without optimisation.
    #[test]
    fn a_part_of_a_very_long_chat_is_quick() {
        let c = account();
        let mut body = Body::text("a message of some length, as people write them", None);
        body.reply_to_id = Some(-77);
        c.store
            .db
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
                 INSERT INTO messages (conv, sender_root, random_id, env_id, outgoing, hlc_ms, text, body)
                 SELECT ?1, ?2, i, 'env-' || i, 0, ?3 + i / 3, 'text ' || i,
                        replace(?4, '-77', CAST(max(1, i - 1000) AS TEXT)) FROM n",
                params![&c.conv_of(&CHAT).expect("conv")[..], &CHAT[..], T0, body.to_json()],
            )
            .expect("fill");
        for id in [None, Some(50_000), Some(200)] {
            let start = std::time::Instant::now();
            let page = at(&c, id, 150, 150);
            let took = start.elapsed();
            println!("a part around {id:?}: {} messages in {took:?}", page.messages.len());
            assert!(!page.quoted.is_empty());
            assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        }
    }
}
