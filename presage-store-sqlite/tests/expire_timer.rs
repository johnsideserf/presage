use presage::{
    libsignal_service::{
        prelude::Uuid,
        proto::ContactRecord,
        protocol::{Aci, ServiceId},
    },
    model::contacts::Contact,
    store::{ContentsStore, Thread},
};
use presage_store_sqlite::{OnNewIdentity, SqliteStore};

const PEER: Uuid = Uuid::from_u128(0x2222_2222_2222_4222_8222_2222_2222_2222);

async fn timer_after(stored: Option<(u32, u32)>, received: (u32, u32)) -> (u32, u32) {
    let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust)
        .await
        .unwrap();
    let record = ContactRecord {
        aci_binary: PEER.as_bytes().to_vec(),
        ..Default::default()
    };
    let mut contact = Contact::from_contact_record(&record, None).unwrap();
    if let Some(stored) = stored {
        (contact.expire_timer, contact.expire_timer_version) = stored;
    }
    store.save_contact(&contact).await.unwrap();

    let thread = Thread::Contact(ServiceId::from(Aci::from(PEER)));
    let (timer, version) = received;
    store
        .update_expire_timer(&thread, timer, version)
        .await
        .unwrap();
    store.expire_timer(&thread).await.unwrap().unwrap()
}

#[tokio::test]
async fn the_first_timer_of_a_chat_is_taken() {
    // The version of a timer that was set once.
    assert_eq!(timer_after(None, (3600, 2)).await, (3600, 2));
}

#[tokio::test]
async fn a_contact_stored_with_version_2_takes_the_first_timer() {
    assert_eq!(timer_after(Some((0, 2)), (3600, 2)).await, (3600, 2));
}

#[tokio::test]
async fn a_newer_version_changes_the_timer() {
    assert_eq!(timer_after(Some((3600, 2)), (60, 3)).await, (60, 3));
    assert_eq!(timer_after(Some((3600, 2)), (0, 3)).await, (0, 3));
}

#[tokio::test]
async fn an_older_version_does_not_change_the_timer() {
    assert_eq!(timer_after(Some((3600, 3)), (60, 2)).await, (3600, 3));
}

#[tokio::test]
async fn the_same_version_does_not_turn_the_timer_off() {
    assert_eq!(timer_after(Some((3600, 2)), (0, 2)).await, (3600, 2));
}
