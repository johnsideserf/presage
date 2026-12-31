use libsignal_service::{
    cipher::ServiceCipher,
    content::ContentBody,
    prelude::{MessageSenderError, PushService, SessionStoreExt},
    proto::{AttachmentPointer, SyncMessage},
    protocol::{
        Aci, IdentityKeyPair, Pni, ProtocolAddress, ProtocolStore, PublicKey, SenderKeyStore,
        ServiceId,
    },
    sender::{AttachmentSpec, AttachmentUploadError, ContactDetails, SendMessageResult},
    unidentified_access::UnidentifiedAccess,
    websocket::{Identified, SignalWebSocket, Unidentified},
};
use rand::{CryptoRng, Rng};

use crate::store::{SendingSessions, SessionLock};

type Inner<S> = libsignal_service::prelude::MessageSender<SendingSessions<S>>;

/// libsignal-service's `MessageSender`, with [`SendingSessions`] of its own for each call.
#[derive(Clone)]
pub(super) struct MessageSender<S> {
    pub(super) identified_websocket: SignalWebSocket<Identified>,
    pub(super) unidentified_websocket: SignalWebSocket<Unidentified>,
    pub(super) push_service: PushService,
    pub(super) store: S,
    pub(super) session_lock: SessionLock,
    pub(super) trust_roots: Vec<PublicKey>,
    pub(super) local_address: ProtocolAddress,
    pub(super) local_aci: Aci,
    pub(super) local_pni: Pni,
    pub(super) aci_identity: IdentityKeyPair,
    pub(super) pni_identity: IdentityKeyPair,
}

#[allow(clippy::result_large_err)]
impl<S> MessageSender<S>
where
    S: ProtocolStore + SenderKeyStore + SessionStoreExt + Sync + Clone,
{
    fn inner(&self) -> Inner<S> {
        let store = SendingSessions::new(self.store.clone(), self.session_lock.clone());
        Inner::new(
            self.identified_websocket.clone(),
            self.unidentified_websocket.clone(),
            self.push_service.clone(),
            ServiceCipher::new(
                store.clone(),
                self.trust_roots.clone(),
                self.local_address.clone(),
            ),
            store,
            self.local_aci,
            self.local_pni,
            self.aci_identity,
            Some(self.pni_identity),
            self.local_address.device_id(),
        )
    }

    pub(super) async fn upload_attachment<R: Rng + CryptoRng>(
        &mut self,
        spec: AttachmentSpec,
        contents: Vec<u8>,
        csprng: &mut R,
    ) -> Result<AttachmentPointer, AttachmentUploadError> {
        self.inner().upload_attachment(spec, contents, csprng).await
    }

    pub(super) async fn send_message(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<&UnidentifiedAccess>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        include_pni_signature: bool,
        online: bool,
    ) -> SendMessageResult {
        self.inner()
            .send_message(
                recipient,
                unidentified_access,
                message,
                timestamp,
                include_pni_signature,
                online,
            )
            .await
    }

    pub(super) async fn send_message_to_group(
        &mut self,
        recipients: impl AsRef<[(ServiceId, Option<UnidentifiedAccess>, bool)]>,
        message: impl Into<ContentBody>,
        timestamp: u64,
        online: bool,
    ) -> Vec<SendMessageResult> {
        self.inner()
            .send_message_to_group(recipients, message, timestamp, online)
            .await
    }

    pub(super) async fn send_sync_message(
        &mut self,
        sync: impl Into<SyncMessage>,
    ) -> Result<(), MessageSenderError> {
        self.inner().send_sync_message(sync).await
    }

    pub(super) async fn send_contact_details(
        &mut self,
        recipient: &ServiceId,
        unidentified_access: Option<UnidentifiedAccess>,
        contacts: impl IntoIterator<Item = ContactDetails>,
        online: bool,
        complete: bool,
    ) -> Result<(), MessageSenderError> {
        self.inner()
            .send_contact_details(recipient, unidentified_access, contacts, online, complete)
            .await
    }
}
