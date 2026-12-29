//! Sends pins (PROTOCOL §7.4) and read marks of groups (§7.2.2) to the account's other devices:
//! marked rows leave within about 3 s, and a pins snapshot is asked for at most once a day. Also
//! tells the app when devices wait for groups (§7.2.3), and does the work on polls (§4.9).

use super::{Node, now_ms};
use std::sync::Arc;
use std::time::Duration;

/// How often marked pins are looked for in the foreground, and in the background.
const PINS_EVERY: Duration = Duration::from_secs(3);
const PINS_EVERY_BACKGROUND: Duration = Duration::from_secs(30);

impl Node {
    /// Sends marked pin rows every few seconds and asks for a snapshot when the last ask is a day
    /// old, and the read marks of groups that had to wait for their next note. Only a local pin,
    /// unpin or reading marks a row, so this loop sends nothing on its own.
    pub(super) async fn pins_loop(self: Arc<Self>) {
        loop {
            let sent = {
                let mut core = self.core();
                if let Err(e) = core.ask_own_pins(now_ms()) {
                    tracing::debug!("pins snapshot ask: {e}");
                }
                core.send_own_pins(now_ms())
            };
            match sent {
                Ok(0) => {}
                Ok(n) => {
                    tracing::debug!("sent {n} pin notes");
                    self.kick();
                }
                // The rows stay marked and go with the next try.
                Err(e) => tracing::debug!("pin notes: {e}"),
            }
            let reads = self.core().send_group_reads(now_ms());
            match reads {
                Ok(false) => {}
                Ok(true) => self.kick(),
                // The marks stay and go with the next try.
                Err(e) => tracing::debug!("read marks of groups: {e}"),
            }
            // Votes held back for a moment, closes to send again, and polls from before the update (§4.9).
            let polls = self.core().ballot_tasks(now_ms());
            match polls {
                Ok((events, sent)) => {
                    events.into_iter().for_each(|ev| {
                        let _ = self.events.send(ev);
                    });
                    if sent {
                        self.kick();
                    }
                }
                Err(e) => tracing::debug!("polls: {e}"),
            }
            let asks = self.core().check_group_devices(now_ms());
            match asks {
                Ok(events) => events.into_iter().for_each(|ev| {
                    let _ = self.events.send(ev);
                }),
                Err(e) => tracing::debug!("devices that wait for groups: {e}"),
            }
            let every = if self.in_background() { PINS_EVERY_BACKGROUND } else { PINS_EVERY };
            tokio::time::sleep(every).await;
        }
    }
}
