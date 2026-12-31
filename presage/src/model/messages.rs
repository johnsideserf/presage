use libsignal_service::{prelude::Content, protocol::ServiceId};

#[derive(Debug)]
pub enum Received {
    /// when the receive loop is empty, happens when opening the websocket for the first time
    /// once you're done synchronizing all pending messages for this registered client.
    QueueEmpty,

    // The specified service ID failed to receive a message from us.
    // A session reset with the contact may fix this.
    DecryptionError(ServiceId),

    /// A message that we failed to decrypt, and its sender if known. It is acked, so the server
    /// won't deliver it again. ([`Self::DecryptionError`] is someone else saying that they failed
    /// to decrypt one of ours.)
    Undecryptable(Option<ServiceId>),

    /// Incoming decrypted message with metadata and content
    Content(Box<Content>),
}
