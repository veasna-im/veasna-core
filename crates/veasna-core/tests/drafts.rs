//! Typed text stays on its device: nothing about it is sent, and it can't loop.

mod common;

use common::*;

#[test]
fn typed_text_stays_on_its_device() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    let mut laptop = linked(&phone, T0 + 10);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + MINUTE);
    let b = bob.root();
    let queued = phone.waiting(T0 + HOUR).expect("waiting").len();

    phone.set_draft(&b, "not sent yet").expect("draft");
    assert!(!phone.sync_contacts(T0 + HOUR).expect("round"), "no snapshot because of it");
    assert_eq!(phone.waiting(T0 + HOUR).expect("waiting").len(), queued);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + HOUR + MINUTE);
    assert_eq!(phone.draft(&b).expect("draft"), "not sent yet");
    assert_eq!(laptop.draft(&b).expect("draft"), "");
    sync(&mut laptop, &mut phone, T0 + 2 * HOUR);
    assert_quiet(&mut laptop, &mut phone, T0 + 3 * HOUR);

    phone.set_draft(&b, "  ").expect("clear");
    assert_eq!(phone.draft(&b).expect("draft"), "");
}
