//! Our own profile key, which the primary device may change after this one was linked.

use presage::{
    libsignal_service::{
        prelude::{ProfileKey, Uuid, phonenumber},
        protocol::IdentityKeyPair,
    },
    manager::{Manager, Registered},
    store::StateStore,
};
use presage_store_sqlite::{OnNewIdentity, SqliteStore};
use serde_json::json;

const LINKED_WITH: [u8; 32] = [0; 32];
const NEW: [u8; 32] = [7; 32];

async fn linked_store(path: &str) -> SqliteStore {
    let mut store = SqliteStore::open(path, OnNewIdentity::Trust).await.unwrap();
    let number = phonenumber::parse(None, format!("+1555{:07}", 100_001)).unwrap();
    let registration = json!({
        "signal_servers": "Staging",
        "device_name": "desktop",
        "phone_number": number,
        "uuid": Uuid::from_u128(1),
        "pni": Uuid::from_u128(2),
        "password": "",
        "device_id": 2,
        "registration_id": 1,
        "profile_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    });
    let registration = serde_json::from_str(&registration.to_string()).unwrap();
    store.save_registration_data(&registration).await.unwrap();
    store
        .set_aci_identity_key_pair(IdentityKeyPair::generate(&mut rand::rng()))
        .await
        .unwrap();
    store
}

async fn load(path: &str) -> Manager<SqliteStore, Registered> {
    let store = SqliteStore::open(path, OnNewIdentity::Trust).await.unwrap();
    Manager::load_registered(store).await.unwrap()
}

fn key_of(manager: &Manager<SqliteStore, Registered>) -> [u8; 32] {
    manager.profile_key().get_bytes()
}

#[tokio::test]
async fn a_new_profile_key_is_used_at_once_and_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let path = path.to_str().unwrap();
    let mut manager = Manager::load_registered(linked_store(path).await)
        .await
        .unwrap();
    let clone = manager.clone();
    assert_eq!(key_of(&manager), LINKED_WITH);

    let new = ProfileKey::create(NEW);
    assert!(manager.set_profile_key(new).await.unwrap());
    assert_eq!(key_of(&manager), NEW);
    assert_eq!(key_of(&clone), NEW);
    assert!(!manager.set_profile_key(new).await.unwrap(), "known");

    let restarted = load(path).await;
    assert_eq!(key_of(&restarted), NEW);
    let (before, after) = (manager.registration_data(), restarted.registration_data());
    assert_eq!(after.device_id, before.device_id);
    assert_eq!(after.registration_id, before.registration_id);
    assert_eq!(after.device_name, before.device_name);
}

#[tokio::test]
async fn another_manager_on_the_same_store_can_follow() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let path = path.to_str().unwrap();
    let mut receiving = Manager::load_registered(linked_store(path).await)
        .await
        .unwrap();
    let sending = load(path).await;
    let clone = sending.clone();
    assert!(!sending.reload_profile_key().await.unwrap());

    receiving
        .set_profile_key(ProfileKey::create(NEW))
        .await
        .unwrap();
    assert!(sending.reload_profile_key().await.unwrap());
    assert_eq!(key_of(&sending), NEW);
    assert_eq!(key_of(&clone), NEW);
    assert!(!sending.reload_profile_key().await.unwrap(), "known");
}
