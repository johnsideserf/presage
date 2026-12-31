//! Two stores on the same database, one that messages are sent with and one that receives them.

use std::time::{Duration, SystemTime};

use presage::{
    libsignal_service::{
        content::ContentBody,
        prelude::{ProtobufMessage, ServiceError, SessionStoreExt, Uuid, phonenumber},
        proto::{Content, DataMessage, Envelope, content, envelope},
        protocol::{
            Aci, CiphertextMessage, CiphertextMessageType, DeviceId, Direction,
            GenericSignedPreKey, IdentityKeyPair, IdentityKeyStore, InMemSignalProtocolStore,
            KeyPair, KyberPreKeyRecord, PreKeyBundle, PreKeyRecord, ProtocolAddress, ProtocolStore,
            ServiceId, SessionStore, SignalProtocolError, SignedPreKeyRecord, Timestamp, kem,
            message_decrypt, message_encrypt, process_prekey_bundle,
        },
    },
    manager::{Manager, Registered},
    store::{SendingSessions, StateStore, Store},
};
use presage_store_sqlite::{OnNewIdentity, SqliteStore};
use rand::Rng;
use serde_json::json;

type Result<T> = std::result::Result<T, SignalProtocolError>;
type Outcome = std::result::Result<(), Box<dyn std::error::Error>>;
type Sessions = SendingSessions<<SqliteStore as Store>::AciStore>;

const ROUNDS: u128 = 20;

fn address(id: u128) -> ProtocolAddress {
    let aci = Aci::from(Uuid::from_u128(id));
    ProtocolAddress::new(aci.service_id_string(), device())
}

fn device() -> DeviceId {
    DeviceId::try_from(1u32).unwrap()
}

/// Our side.
struct Alice {
    receiving: Manager<SqliteStore, Registered>,
    sending: SqliteStore,
    address: ProtocolAddress,
    _dir: tempfile::TempDir,
}

impl Alice {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.sqlite");
        let path = path.to_str().unwrap();
        let mut receiving = SqliteStore::open(path, OnNewIdentity::Trust).await.unwrap();
        let sending = SqliteStore::open(path, OnNewIdentity::Trust).await.unwrap();

        let id = 1;
        let number = phonenumber::parse(None, format!("+1555{:07}", 100_001)).unwrap();
        let registration = json!({
            "signal_servers": "Staging",
            "device_name": null,
            "phone_number": number,
            "uuid": Uuid::from_u128(id),
            "pni": Uuid::from_u128(2),
            "password": "",
            "device_id": 1,
            "registration_id": 1,
            "profile_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        });
        let registration = serde_json::from_str(&registration.to_string()).unwrap();
        receiving
            .save_registration_data(&registration)
            .await
            .unwrap();
        receiving
            .set_aci_identity_key_pair(IdentityKeyPair::generate(&mut rand::rng()))
            .await
            .unwrap();
        Self {
            receiving: Manager::load_registered(receiving).await.unwrap(),
            sending,
            address: address(id),
            _dir: dir,
        }
    }

    /// As the receive loop.
    async fn receive(
        &self,
        from: &ProtocolAddress,
        message: &CiphertextMessage,
    ) -> std::result::Result<(), ServiceError> {
        let r#type = match message.message_type() {
            CiphertextMessageType::PreKey => envelope::Type::PrekeyMessage,
            _ => envelope::Type::DoubleRatchet,
        };
        let envelope = Envelope {
            r#type: Some(r#type.into()),
            source_service_id: Some(from.name().into()),
            source_device_id: Some(from.device_id().into()),
            destination_service_id: Some(self.address.name().into()),
            client_timestamp: Some(1),
            server_timestamp: Some(1),
            content: Some(message.serialize().to_vec()),
            ..Default::default()
        };
        let content = self.receiving.open_envelope(envelope).await?;
        assert!(content.is_some());
        Ok(())
    }

    fn sessions(&self) -> Sessions {
        SendingSessions::new(
            self.sending.aci_protocol_store(),
            self.sending.session_lock(),
        )
    }

    /// As `create_encrypted_message` in libsignal-service. `bundle` is what the server has.
    async fn send(
        &self,
        to: &ProtocolAddress,
        bundle: Option<&PreKeyBundle>,
    ) -> Result<CiphertextMessage> {
        let mut store = self.sessions();
        if store.load_session(to).await?.is_none() {
            tokio::task::yield_now().await;
            process_prekey_bundle(
                to,
                &self.address,
                &mut store.clone(),
                &mut store,
                bundle.expect("a session"),
                SystemTime::now(),
                &mut rand::rng(),
            )
            .await?;
        }
        store.load_session(to).await?.expect("a session");
        encrypt(&mut store.clone(), &mut store, to, &self.address).await
    }

    /// Whether someone else could use the sessions now.
    async fn is_free(&self) -> bool {
        let lock = self.receiving.store().session_lock();
        tokio::time::timeout(Duration::from_millis(100), lock.acquire())
            .await
            .is_ok()
    }
}

/// The other side.
struct Bob {
    store: InMemSignalProtocolStore,
    address: ProtocolAddress,
}

impl Bob {
    /// Bob starts a session.
    async fn new(id: u128, alice: &Alice) -> Result<Self> {
        let identity = IdentityKeyPair::generate(&mut rand::rng());
        let mut store = InMemSignalProtocolStore::new(identity, 2)?;
        let address = address(id);
        let bundle = pre_key_bundle(&mut alice.receiving.store().aci_protocol_store()).await?;
        process_prekey_bundle(
            &alice.address,
            &address,
            &mut store.session_store,
            &mut store.identity_store,
            &bundle,
            SystemTime::now(),
            &mut rand::rng(),
        )
        .await?;
        Ok(Self { store, address })
    }

    async fn send(&mut self, alice: &Alice) -> Result<CiphertextMessage> {
        let InMemSignalProtocolStore {
            session_store,
            identity_store,
            ..
        } = &mut self.store;
        encrypt(session_store, identity_store, &alice.address, &self.address).await
    }

    async fn receive(&mut self, alice: &Alice, message: &CiphertextMessage) -> Result<()> {
        message_decrypt(
            message,
            &alice.address,
            &self.address,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &mut self.store.pre_key_store,
            &self.store.signed_pre_key_store,
            &mut self.store.kyber_pre_key_store,
            &mut rand::rng(),
        )
        .await?;
        Ok(())
    }
}

async fn encrypt(
    sessions: &mut dyn SessionStore,
    identities: &mut dyn IdentityKeyStore,
    to: &ProtocolAddress,
    from: &ProtocolAddress,
) -> Result<CiphertextMessage> {
    let now = SystemTime::now();
    let mut rng = rand::rng();
    let message = DataMessage {
        body: Some("text".into()),
        ..Default::default()
    };
    let content = Content {
        content: Some(content::Content::DataMessage(message)),
        ..Default::default()
    };
    let mut content = content.encode_to_vec();
    // The padding.
    content.push(0x80);
    message_encrypt(&content, to, from, sessions, identities, now, &mut rng).await
}

/// As `create_pre_key_bundle` in libsignal's tests.
async fn pre_key_bundle(store: &mut impl ProtocolStore) -> Result<PreKeyBundle> {
    let mut rng = rand::rng();
    let identity = store.get_identity_key_pair().await?;
    let pre_key = KeyPair::generate(&mut rng);
    let signed_pre_key = KeyPair::generate(&mut rng);
    let kyber_pre_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let signed_signature = identity
        .private_key()
        .calculate_signature(&signed_pre_key.public_key.serialize(), &mut rng)?;
    let kyber_signature = identity
        .private_key()
        .calculate_signature(&kyber_pre_key.public_key.serialize(), &mut rng)?;
    let id: u32 = rng.random_range(1..1 << 24);
    let timestamp = Timestamp::from_epoch_millis(1);

    store
        .save_pre_key(id.into(), &PreKeyRecord::new(id.into(), &pre_key))
        .await?;
    let record = SignedPreKeyRecord::new(id.into(), timestamp, &signed_pre_key, &signed_signature);
    store.save_signed_pre_key(id.into(), &record).await?;
    let record = KyberPreKeyRecord::new(id.into(), timestamp, &kyber_pre_key, &kyber_signature);
    store.save_kyber_pre_key(id.into(), &record).await?;
    PreKeyBundle::new(
        store.get_local_registration_id().await?,
        device(),
        Some((id.into(), pre_key.public_key)),
        id.into(),
        signed_pre_key.public_key,
        signed_signature.to_vec(),
        id.into(),
        kyber_pre_key.public_key,
        kyber_signature.to_vec(),
        *identity.identity_key(),
    )
}

/// <https://github.com/whisperfish/presage/issues/524>
#[tokio::test]
async fn a_message_that_arrives_during_a_send_leaves_the_session_intact() -> Outcome {
    let alice = Alice::new().await;
    let (mut lost, mut replayed) = (0, 0);
    for round in 0..ROUNDS {
        let mut bob = Bob::new(100 + round, &alice).await?;
        let hello = bob.send(&alice).await?;
        alice.receive(&bob.address, &hello).await?;
        let hi = alice.send(&bob.address, None).await?;
        bob.receive(&alice, &hi).await?;

        let message = bob.send(&alice).await?;
        let received = alice.receive(&bob.address, &message);
        let receipt = alice.send(&bob.address, None);
        let (received, receipt) = match round % 2 {
            0 => tokio::join!(received, receipt),
            _ => {
                let (receipt, received) = tokio::join!(receipt, received);
                (received, receipt)
            }
        };
        received?;

        for sent in [receipt?, alice.send(&bob.address, None).await?] {
            match bob.receive(&alice, &sent).await {
                Err(SignalProtocolError::DuplicatedMessage(..)) => lost += 1,
                received => received?,
            }
        }
        match alice.receive(&bob.address, &message).await {
            Err(ServiceError::SignalProtocolError(SignalProtocolError::DuplicatedMessage(..))) => {}
            again => {
                again?;
                replayed += 1;
            }
        }
    }
    assert_eq!((lost, replayed), (0, 0), "of {ROUNDS} rounds");
    Ok(())
}

#[tokio::test]
async fn a_session_that_arrives_while_one_is_started_is_kept() -> Outcome {
    let alice = Alice::new().await;
    let mut lost = 0;
    for round in 0..ROUNDS {
        let mut bob = Bob::new(100 + round, &alice).await?;
        let bundle = pre_key_bundle(&mut bob.store).await?;
        let (first, second) = (bob.send(&alice).await?, bob.send(&alice).await?);

        let (received, sent) = tokio::join!(
            alice.receive(&bob.address, &first),
            alice.send(&bob.address, Some(&bundle)),
        );
        received?;
        bob.receive(&alice, &sent?).await?;
        if alice.receive(&bob.address, &second).await.is_err() {
            lost += 1;
        }
    }
    assert_eq!(lost, 0, "of {ROUNDS} rounds");
    Ok(())
}

#[tokio::test]
async fn sessions_are_locked_from_loading_to_storing_only() -> Outcome {
    let alice = Alice::new().await;
    let mut bob = Bob::new(100, &alice).await?;
    let bundle = pre_key_bundle(&mut bob.store).await?;
    let store = alice.sessions();

    // Asking the server for pre-keys can take forever.
    assert!(store.load_session(&bob.address).await?.is_none());
    assert!(alice.is_free().await, "while pre-keys are fetched");

    // process_prekey_bundle
    let key = bundle.identity_key()?;
    assert!(
        store
            .is_trusted_identity(&bob.address, key, Direction::Sending)
            .await?
    );
    assert!(!alice.is_free().await, "before the session is loaded");
    assert!(store.load_session(&bob.address).await?.is_none());
    assert!(!alice.is_free().await, "before the new session is stored");
    drop(store);
    assert!(alice.is_free().await, "after a send that was given up");

    alice.send(&bob.address, Some(&bundle)).await?;
    assert!(alice.is_free().await, "after a send");

    let mut store = alice.sessions();
    let session = store.load_session(&bob.address).await?.unwrap();
    assert!(!alice.is_free().await, "while encrypting");
    store.store_session(&bob.address, &session).await?;
    assert!(alice.is_free().await, "while the server gets the message");

    // A recipient that failed, then the next one.
    store.load_session(&bob.address).await?.unwrap();
    let next = ServiceId::from(Aci::from(Uuid::from_u128(3)));
    store.get_sub_device_sessions(&next).await?;
    assert!(alice.is_free().await, "with the next recipient");

    // A session that can't be used.
    store.load_session(&bob.address).await?.unwrap();
    store.delete_session(&bob.address).await?;
    assert!(alice.is_free().await, "after deleting a session");
    Ok(())
}

#[tokio::test]
async fn deleting_sessions_waits_for_a_message_that_is_encrypted() -> Outcome {
    let alice = Alice::new().await;
    let peer = ServiceId::from(Aci::from(Uuid::from_u128(3)));
    let wait = Duration::from_millis(100);

    let guard = alice.sending.session_lock().acquire().await;
    let clearing = alice.receiving.clear_sessions(&peer);
    assert!(tokio::time::timeout(wait, clearing).await.is_err());
    drop(guard);
    alice.receiving.clear_sessions(&peer).await?;
    Ok(())
}

#[tokio::test]
async fn an_identity_that_is_not_trusted_ends_the_send() -> Outcome {
    let alice = Alice::new().await;
    let store = SqliteStore::open(":memory:", OnNewIdentity::Reject)
        .await
        .unwrap();
    let address = address(100);
    let mut rng = rand::rng();
    let [first, second] = [(); 2].map(|_| IdentityKeyPair::generate(&mut rng));
    let lock = alice.sending.session_lock();
    let mut sessions = SendingSessions::new(store.aci_protocol_store(), lock);
    sessions
        .save_identity(&address, first.identity_key())
        .await?;
    let second = second.identity_key();
    let sending = Direction::Sending;
    assert!(
        !sessions
            .is_trusted_identity(&address, second, sending)
            .await?
    );
    assert!(alice.is_free().await);
    Ok(())
}

#[tokio::test]
async fn each_database_has_a_lock_of_its_own() {
    let [first, second] = [Alice::new().await, Alice::new().await];
    let _guard = first.sending.session_lock().acquire().await;
    assert!(!first.is_free().await);
    assert!(second.is_free().await);

    let memory = async || {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await;
        store.unwrap().session_lock()
    };
    let [first, second] = [memory().await, memory().await];
    let _guard = first.acquire().await;
    let other = tokio::time::timeout(Duration::from_millis(100), second.acquire());
    assert!(other.await.is_ok());
}

/// It has no content, so there is nothing to decrypt.
#[tokio::test]
async fn the_servers_delivery_receipt_is_received() {
    let alice = Alice::new().await;
    let envelope = Envelope {
        r#type: Some(envelope::Type::ServerDeliveryReceipt.into()),
        source_service_id: Some(address(7).name().into()),
        source_device_id: Some(1),
        destination_service_id: Some(alice.address.name().into()),
        client_timestamp: Some(5),
        server_timestamp: Some(6),
        ..Default::default()
    };
    let received = alice.receiving.open_envelope(envelope).await.unwrap();
    let body = received.expect("a receipt").body;
    assert!(
        matches!(&body, ContentBody::ReceiptMessage(receipt) if receipt.timestamp == [5]),
        "{body:?}"
    );
}
