//! What every connect does with the pre-keys (`register_pre_keys` in presage), but for the server.

use presage::{
    libsignal_service::{
        pre_keys::{
            KyberPreKeyStoreExt, PRE_KEY_ROTATION_INTERVAL, PreKeysStore, SignedPreKeyStoreExt,
            generate_one_time_pre_keys, generate_signed_pre_keys,
        },
        protocol::{GenericSignedPreKey, IdentityKeyPair, KyberPreKeyStore, PreKeyStore},
    },
    store::Store,
};
use presage_store_sqlite::{OnNewIdentity, SqliteStore};

type Outcome = Result<(), Box<dyn std::error::Error>>;

async fn rotate(store: &mut impl PreKeysStore, ours: &IdentityKeyPair) -> Outcome {
    let (signed, last_resort) = generate_signed_pre_keys(store, &mut rand::rng(), ours).await?;
    store
        .store_signed_pre_key_bundle(&signed, &last_resort)
        .await?;
    store
        .mark_signed_pre_keys_active(&signed, &last_resort)
        .await?;
    Ok(())
}

#[tokio::test]
async fn a_restart_does_not_make_new_signed_pre_keys_due() -> Outcome {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store.sqlite");
    let path = path.to_str().unwrap();
    let ours = IdentityKeyPair::generate(&mut rand::rng());
    let store = SqliteStore::open(path, OnNewIdentity::Trust).await?;
    assert!(
        store
            .aci_protocol_store()
            .signed_pre_keys_due_for_rotation()
            .await?
    );
    rotate(&mut store.aci_protocol_store(), &ours).await?;

    let restarted = SqliteStore::open(path, OnNewIdentity::Trust).await?;
    let mut aci = restarted.aci_protocol_store();
    assert!(!aci.signed_pre_keys_due_for_rotation().await?);
    // Each identity has its own schedule.
    let pni = restarted.pni_protocol_store();
    assert!(pni.signed_pre_keys_due_for_rotation().await?);

    let long_ago = chrono::Utc::now() - PRE_KEY_ROTATION_INTERVAL * 2;
    aci.set_last_prekey_rotation(long_ago).await?;
    assert!(aci.signed_pre_keys_due_for_rotation().await?);
    Ok(())
}

/// Someone may still have them, in a message that is on its way.
#[tokio::test]
async fn replaced_pre_keys_still_decrypt() -> Outcome {
    let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
    let mut aci = store.aci_protocol_store();
    let ours = IdentityKeyPair::generate(&mut rand::rng());
    let (ec, kyber) = generate_one_time_pre_keys(&mut aci, &mut rand::rng(), &ours, 3, 3).await?;
    aci.store_one_time_pre_key_bundle(&ec, &kyber).await?;
    rotate(&mut aci, &ours).await?;

    for _ in 0..3 {
        let (ec, kyber) =
            generate_one_time_pre_keys(&mut aci, &mut rand::rng(), &ours, 3, 3).await?;
        aci.store_one_time_pre_key_bundle(&ec, &kyber).await?;
        rotate(&mut aci, &ours).await?;
        aci.clean_stale_pre_keys().await?;
    }
    for (ec, kyber) in ec.iter().zip(&kyber) {
        aci.get_pre_key(ec.id()?).await?;
        aci.get_kyber_pre_key(kyber.id()?).await?;
    }
    assert_eq!(aci.load_signed_pre_keys().await?.len(), 4);
    assert_eq!(aci.load_last_resort_kyber_pre_keys().await?.len(), 4);
    Ok(())
}
