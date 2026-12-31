use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use libsignal_service::{
    prelude::{SessionStoreExt, Uuid},
    protocol::{
        DeviceId, Direction, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
        KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
        ProtocolAddress, ProtocolStore, PublicKey, SenderKeyRecord, SenderKeyStore, ServiceId,
        SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
        SignedPreKeyStore,
    },
};
use tokio::sync::OwnedMutexGuard;
use tracing::error;

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// Keeps encryption and decryption apart, like Signal-Android's `SignalSessionLock`.
///
/// Both load a session, advance it and store it. When they interleave, the one that stores last
/// undoes the other's step: the peer drops our next message, or a message decrypts twice.
#[derive(Clone, Debug, Default)]
pub struct SessionLock(Arc<tokio::sync::Mutex<()>>);

/// Holds the [`SessionLock`] until it is dropped.
#[derive(Debug)]
pub struct SessionGuard {
    _guard: Option<OwnedMutexGuard<()>>,
}

/// It is only held for work on the store, so waiting this long means that something is stuck.
/// Going on is then better than never receiving again.
const MAX_WAIT: Duration = Duration::from_secs(10);

impl SessionLock {
    /// Not reentrant: whoever holds it must drop it first.
    pub async fn acquire(&self) -> SessionGuard {
        let guard = tokio::time::timeout(MAX_WAIT, self.0.clone().lock_owned()).await;
        if guard.is_err() {
            error!("the lock on sessions wasn't released, going on without it");
        }
        SessionGuard { _guard: guard.ok() }
    }
}

/// The protocol store for one message that is sent.
///
/// `MessageSender` encrypts and talks to the server in one call. This store holds the
/// [`SessionLock`] from when a session is loaded until it is stored, and not while the server is
/// asked for pre-keys or gets the message. It relies on the order of calls of
/// `create_encrypted_message` in libsignal-service, and of `process_prekey_bundle` and
/// `message_encrypt` in libsignal.
///
/// Clones are part of the same message, and share the lock's guard.
#[derive(Clone)]
pub struct SendingSessions<S> {
    store: S,
    lock: SessionLock,
    lease: Arc<Mutex<Lease>>,
}

#[derive(Default)]
struct Lease {
    guard: Option<SessionGuard>,
    /// The identity was accepted, so a session is about to be stored.
    accepted: bool,
}

impl<S> SendingSessions<S> {
    pub fn new(store: S, lock: SessionLock) -> Self {
        Self {
            store,
            lock,
            lease: Default::default(),
        }
    }

    fn lease(&self) -> MutexGuard<'_, Lease> {
        self.lease.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn hold(&self) {
        if self.lease().guard.is_none() {
            let guard = self.lock.acquire().await;
            self.lease().guard = Some(guard);
        }
    }

    fn release(&self) {
        *self.lease() = Lease::default();
    }
}

#[async_trait(?Send)]
impl<S: SessionStore> SessionStore for SendingSessions<S> {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        self.hold().await;
        let session = self.store.load_session(address).await;
        // Without a session, pre-keys are fetched next, unless they are being processed already.
        if !matches!(session, Ok(Some(_))) && !self.lease().accepted {
            self.release();
        }
        session
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<()> {
        self.hold().await;
        let stored = self.store.store_session(address, record).await;
        self.release();
        stored
    }
}

#[async_trait(?Send)]
impl<S: SessionStoreExt> SessionStoreExt for SendingSessions<S> {
    async fn get_sub_device_sessions(&self, name: &ServiceId) -> Result<Vec<DeviceId>> {
        // The next recipient, maybe after an error with the one before.
        self.release();
        self.store.get_sub_device_sessions(name).await
    }

    async fn delete_session(&self, address: &ProtocolAddress) -> Result<()> {
        self.hold().await;
        let deleted = self.store.delete_session(address).await;
        self.release();
        deleted
    }

    async fn delete_all_sessions(&self, name: &ServiceId) -> Result<usize> {
        self.hold().await;
        let deleted = self.store.delete_all_sessions(name).await;
        self.release();
        deleted
    }
}

#[async_trait(?Send)]
impl<S: IdentityKeyStore> IdentityKeyStore for SendingSessions<S> {
    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool> {
        self.hold().await;
        let trusted = self
            .store
            .is_trusted_identity(address, identity, direction)
            .await;
        if matches!(trusted, Ok(true)) {
            self.lease().accepted = true;
        } else {
            self.release();
        }
        trusted
    }

    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        self.store.get_identity_key_pair().await
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        self.store.get_local_registration_id().await
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        self.store.save_identity(address, identity).await
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        self.store.get_identity(address).await
    }

    async fn record_received_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<()> {
        self.store.record_received_identity(address, identity).await
    }
}

#[async_trait(?Send)]
impl<S: PreKeyStore> PreKeyStore for SendingSessions<S> {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord> {
        self.store.get_pre_key(id).await
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> Result<()> {
        self.store.save_pre_key(id, record).await
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<()> {
        self.store.remove_pre_key(id).await
    }
}

#[async_trait(?Send)]
impl<S: SignedPreKeyStore> SignedPreKeyStore for SendingSessions<S> {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        self.store.get_signed_pre_key(id).await
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        self.store.save_signed_pre_key(id, record).await
    }
}

#[async_trait(?Send)]
impl<S: KyberPreKeyStore> KyberPreKeyStore for SendingSessions<S> {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        self.store.get_kyber_pre_key(id).await
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        self.store.save_kyber_pre_key(id, record).await
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        self.store
            .mark_kyber_pre_key_used(id, ec_prekey_id, base_key)
            .await
    }
}

#[async_trait(?Send)]
impl<S: SenderKeyStore> SenderKeyStore for SendingSessions<S> {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<()> {
        self.store
            .store_sender_key(sender, distribution_id, record)
            .await
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>> {
        self.store.load_sender_key(sender, distribution_id).await
    }
}

impl<S: ProtocolStore> ProtocolStore for SendingSessions<S> {}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_lock_that_is_never_released_does_not_stop_everything() {
        let lock = SessionLock::default();
        let _stuck = lock.acquire().await;

        let start = Instant::now();
        let _guard = lock.clone().acquire().await;
        assert!(start.elapsed() <= Duration::from_secs(30));
    }
}
