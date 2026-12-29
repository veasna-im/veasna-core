//! Finding messages by their words, in chats with contacts and in groups.

use crate::{Core, Message, Result, key32};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// A message found by [`Core::search`], with the chat it is in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// The contact, or the group's `uid`: what stands for this chat everywhere.
    pub root_hex: String,
    /// The contact's name or the group's title.
    pub name: String,
    /// The chat is a group.
    #[serde(default)]
    pub group: bool,
    /// In a group: the name of who wrote it, empty when it isn't known or when it is our own.
    #[serde(default)]
    pub sender: String,
    pub message: Message,
}

/// The newest messages that match. It reads every message, so it takes only what it compares, and
/// opens the body only when there is a file or a poll in it. A poll is found by its question and
/// answers, not by the other words that apps without polls show.
const FIND: &str = "
    SELECT m.id, coalesce(c.root, g.uid), coalesce(c.name, g.title), g.uid IS NOT NULL
    FROM messages m
    LEFT JOIN contacts c ON c.conv = m.conv
    LEFT JOIN groups g ON g.uid = m.conv AND c.root IS NULL AND g.hidden = 0
    WHERE m.deleted = 0 AND (c.root IS NOT NULL OR g.uid IS NOT NULL)
      AND (instr(lower(m.text), ?1) > 0
          AND (instr(m.body, '\"ballot\":') = 0
            OR instr(lower(coalesce(json_extract(m.body, '$.ballot.ask'), '')), ?1) > 0
            OR EXISTS (SELECT 1 FROM json_each(m.body, '$.ballot.answers') a
                WHERE instr(lower(a.value), ?1) > 0))
        OR (instr(m.body, '\"file_name\"') > 0
          AND instr(lower(coalesce(json_extract(m.body, '$.blob.file_name'), '')), ?1) > 0))
    ORDER BY m.hlc_ms DESC, m.id DESC LIMIT ?2";

impl Core {
    /// Messages whose text or file name contains `query` (letters a–z in any case), newest first,
    /// across every chat with a contact and every group in [`Core::groups`]. Deleted messages are left
    /// out.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let q = query.trim().to_lowercase();
        if q.chars().count() < 2 {
            return Ok(Vec::new());
        }
        let mut st = self.store.db.prepare_cached(FIND)?;
        let found: Vec<(i64, Vec<u8>, String, bool)> = st
            .query_map(params![q, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut hits = Vec::with_capacity(found.len());
        for (id, chat, name, group) in found {
            let Some(message) = self.message(id)? else { continue };
            let sender = if group && !message.outgoing { self.writer_of(&message)? } else { String::new() };
            hits.push(SearchHit { root_hex: hex::encode(key32(&chat)?), name, group, sender, message });
        }
        Ok(hits)
    }

    /// The name of who wrote a group message: as a contact, else as they last sent it in a group, else
    /// as it stands on the message. Also of someone who has left.
    fn writer_of(&self, m: &Message) -> Result<String> {
        let Ok(root) = hex::decode(&m.sender_hex) else { return Ok(m.sender_name.clone()) };
        for sql in
            ["SELECT name FROM contacts WHERE root = ?1", "SELECT name FROM group_names WHERE root = ?1"]
        {
            let name: Option<String> =
                self.store.db.query_row(sql, params![root], |r| r.get(0)).optional()?;
            if let Some(n) = name.filter(|n| !n.is_empty()) {
                return Ok(n);
            }
        }
        Ok(m.sender_name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use veasna_proto::body::{BlobRef, Body};
    use veasna_proto::identity::PublicKey;

    const T0: i64 = 1_767_225_600_000;
    const TRIP: PublicKey = [3; 32];
    const DARA: PublicKey = [4; 32];

    fn account() -> Core {
        let c =
            Core::create(Store::open(":memory:", &[7; 32]).expect("store"), "Alice", T0).expect("account");
        c.store
            .db
            .execute(
                "INSERT INTO groups (uid, title, epoch, members, created_ms, updated_ms)
                 VALUES (?1, 'Trip', 1, '[]', ?2, ?2)",
                params![&TRIP[..], T0],
            )
            .expect("group");
        c
    }

    fn put(c: &Core, conv: &[u8], n: i64, body: &Body) {
        c.store
            .db
            .execute(
                "INSERT INTO messages (conv, sender_root, random_id, env_id, outgoing, hlc_ms, text, body)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7)",
                params![
                    conv,
                    &DARA[..],
                    n,
                    format!("env-{n}"),
                    T0 + n,
                    body.text.clone().unwrap_or_default(),
                    body.to_json()
                ],
            )
            .expect("put");
    }

    fn file(name: &str) -> Body {
        let mut b = Body::text("", None);
        b.text = None;
        b.blob = Some(BlobRef {
            mime_type: "application/pdf".into(),
            file_name: name.into(),
            ..Default::default()
        });
        b
    }

    #[test]
    fn finds_group_messages_with_the_group_and_the_writer() {
        let c = account();
        put(&c, &TRIP, 1, &Body::text("Tickets for Battambang", Some("Dara")));
        put(&c, &TRIP, 2, &file("battambang-map.pdf"));
        // Neither a contact nor a group in the list: a group this device hasn't joined.
        put(&c, &[5; 32], 3, &Body::text("Battambang too", Some("Dara")));
        let hits = c.search("BATTAMBANG", 10).expect("search");
        let ids: Vec<i64> = hits.iter().map(|h| h.message.hlc_ms - T0).collect();
        assert_eq!(ids, [2, 1], "newest first, and only from chats in the list");
        for h in &hits {
            assert_eq!((h.root_hex.as_str(), h.name.as_str()), (hex::encode(TRIP).as_str(), "Trip"));
            assert!(h.group);
        }
        assert_eq!(hits[1].sender, "Dara");
        // The name they sent in the group last wins over the one on an old message.
        c.store
            .db
            .execute("INSERT INTO group_names (root, name) VALUES (?1, 'Dara K.')", params![&DARA[..]])
            .expect("name");
        assert_eq!(c.search("tickets", 10).expect("search")[0].sender, "Dara K.");
        assert_eq!(c.search("battambang", 1).expect("one").len(), 1);
        // The words of the body around the text aren't the message.
        assert!(c.search("sender_name", 10).expect("search").is_empty());
        assert!(c.search("file_name", 10).expect("search").is_empty());
    }

    #[test]
    fn a_poll_is_found_by_its_question_and_answers() {
        let c = account();
        let answers = ["Noodles", "Rice"].map(String::from);
        let ballot = veasna_proto::ballot::Ballot::new("Where do we eat?", &answers, false).expect("poll");
        put(&c, &TRIP, 1, &Body::poll(ballot, Some("Dara")));
        put(&c, &TRIP, 2, &Body::text("ballot", None));
        for words in ["we EAT", "noodles"] {
            let hits = c.search(words, 10).expect("search");
            assert_eq!(hits.len(), 1, "{words}");
            assert_eq!(hits[0].message.text, "Where do we eat?");
        }
        let answers = [r#"The "Golden" Bowl"#, r"Rice\Soup"].map(String::from);
        let ballot = veasna_proto::ballot::Ballot::new("And now?", &answers, false).expect("poll");
        put(&c, &TRIP, 3, &Body::poll(ballot, None));
        for words in [r#""golden""#, r#"the "gol"#, r"rice\s", "bowl"] {
            let hits = c.search(words, 10).expect("search");
            assert_eq!(hits.iter().map(|h| h.message.text.as_str()).collect::<Vec<_>>(), ["And now?"]);
        }
        assert!(c.search(r#"","#, 10).expect("search").is_empty(), "only what people wrote");
        assert!(c.search("newer version", 10).expect("search").is_empty());
        assert_eq!(c.search("ballot", 10).expect("search").len(), 1, "a message with that word");
    }

    #[test]
    fn a_hundred_thousand_messages_are_searched_quickly() {
        let c = account();
        c.store
            .db
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
                 INSERT INTO messages (conv, sender_root, random_id, env_id, outgoing, hlc_ms, text, body)
                 SELECT ?1, ?2, i, 'env-' || i, 0, ?3 + i, 'rice from the market tomorrow morning, number ' || i,
                        json_object('random_id', i, 'text', 'rice from the market tomorrow morning')
                 FROM n",
                params![&TRIP[..], &DARA[..], T0],
            )
            .expect("many");
        for (what, count) in [("market", 50), ("number 77777", 1), ("nowhere", 0)] {
            let start = std::time::Instant::now();
            assert_eq!(c.search(what, 50).expect("search").len(), count, "{what}");
            let took = start.elapsed();
            println!("searched 100,000 messages for {what:?} in {took:?}");
            assert!(took.as_secs() < 5, "{took:?}");
        }
    }
}
