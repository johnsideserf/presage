//! Changing groups (v2).
//!
//! A change is planned on the group as the server has it right now, never on our stored copy: what
//! we may do and whether there is anything to do depend on it. The server takes a change only for
//! the revision it was made for, so a conflict means to fetch and plan again.
//!
//! Group names, member ids and the master key must not get into logs or errors.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use libsignal_service::{
    groups_v2::{
        self, AccessControl, AccessRequired, GroupDecodingError, GroupOperations, Role, Timer,
    },
    prelude::{ProtobufMessage, ServiceError},
    proto::{self, group_change::Actions, DataMessage, GroupContextV2},
    protocol::ServiceId,
    push_service::ServiceIds,
    zkgroup::{
        groups::{GroupMasterKey, GroupSecretParams},
        profiles::ExpiringProfileKeyCredential,
        GroupMasterKeyBytes, ServerPublicParams,
    },
};
use rand::rng;
use tracing::{debug, warn};

const ATTEMPTS: usize = 3;

/// For each request to the group server. The HTTP client itself waits for more than a minute.
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// See [`Manager::change_group`](crate::Manager::change_group).
#[derive(Clone, derive_more::Debug, PartialEq, Eq)]
pub enum GroupEdit {
    Title(#[debug(skip)] String),
    /// Of disappearing messages, in seconds. 0 turns them off.
    Timer(u32),
}

/// Why a group was not changed or created.
#[derive(Debug, thiserror::Error)]
pub enum GroupChangeError {
    #[error("you are not a member of this group")]
    NotMember,
    #[error("only administrators can change this in this group")]
    NotAllowed,
    #[error("an administrator has ended this group")]
    Terminated,
    #[error("the group kept changing meanwhile, try again")]
    Conflict,
    #[error("Signal refused it")]
    Refused,
    #[error("Signal rejected it as invalid")]
    Invalid,
    #[error("Signal did not confirm it, and it has not happened so far")]
    NotConfirmed,
    #[error("Signal did not answer, so it may have happened or not")]
    Unknown,
    #[error("the group could not be loaded: {0}")]
    NotLoaded(Box<ServiceError>),
    #[error("Signal did not take it: {0}")]
    NotTaken(Box<ServiceError>),
}

/// A change that the server has taken, and that the members don't know of yet. See
/// [`Manager::announce_group_update`](crate::Manager::announce_group_update).
#[must_use = "the members and our other devices have to be told"]
pub struct GroupUpdate {
    master_key: GroupMasterKeyBytes,
    revision: u32,
    /// As the server signed it. Without one, whoever is told asks the server.
    signed: Option<Vec<u8>>,
    expire_timer: Option<u32>,
    recipients: Vec<ServiceId>,
    is_stored: bool,
}

impl fmt::Debug for GroupUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupUpdate")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl GroupUpdate {
    pub fn master_key(&self) -> GroupMasterKeyBytes {
        self.master_key
    }

    /// Whether our store has the group as it is now.
    pub fn is_stored(&self) -> bool {
        self.is_stored
    }

    /// As Signal-Android (`PushGroupSendJob`) and signal-cli (`GroupHelper`) send it, which
    /// includes the timer that the group has after the change.
    fn message(&self) -> DataMessage {
        DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(self.master_key.to_vec()),
                revision: Some(self.revision),
                group_change: self.signed.clone(),
            }),
            expire_timer: self.expire_timer,
            ..Default::default()
        }
    }
}

/// Who did not get the message about a [`GroupUpdate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Untold {
    pub members: usize,
    /// Our own other devices.
    pub devices: bool,
}

/// The group server, for one group, and our store.
pub(super) trait GroupAccess {
    /// Fails if the server doesn't answer with the group.
    async fn fetch(&mut self) -> Result<groups_v2::Group, ServiceError>;
    async fn create(&mut self, group: proto::Group) -> Result<groups_v2::Group, ServiceError>;
    async fn change(&mut self, actions: Actions) -> Result<proto::GroupChange, ServiceError>;
    /// Whether it worked.
    async fn store(&mut self, group: groups_v2::Group) -> bool;
}

pub(super) trait Messenger {
    /// One message to each of `to`, and one transcript to our own devices.
    async fn tell(&mut self, to: Vec<ServiceId>, message: DataMessage) -> Untold;
}

pub(super) fn operations(master_key: GroupMasterKeyBytes) -> GroupOperations {
    GroupOperations::new(GroupSecretParams::derive_from_master_key(
        GroupMasterKey::new(master_key),
    ))
}

/// One change to the group at the revision before `version`.
#[derive(Debug, PartialEq, Eq)]
struct Change {
    version: u32,
    edit: GroupEdit,
}

/// What to ask of the server so that `edit` is in `group`. `None` if it is already.
fn plan(
    group: &groups_v2::Group,
    edit: &GroupEdit,
    own: &ServiceIds,
) -> Result<Option<Change>, GroupChangeError> {
    let Some(us) = group.members.iter().find(|m| m.aci == own.aci()) else {
        return Err(GroupChangeError::NotMember);
    };
    if group.terminated {
        return Err(GroupChangeError::Terminated);
    }
    if is_in(edit, group) {
        return Ok(None);
    }
    let needed = group.access_control.as_ref().map(|access| match edit {
        // The timer is an attribute too: storage-service, `isModifyAttributesAllowed`.
        GroupEdit::Title(_) | GroupEdit::Timer(_) => access.attributes,
    });
    let may = match needed {
        Some(AccessRequired::Any | AccessRequired::Member) => true,
        Some(AccessRequired::Administrator) => us.role == Role::Administrator,
        Some(AccessRequired::Unknown | AccessRequired::Unsatisfiable) | None => false,
    };
    if !may {
        return Err(GroupChangeError::NotAllowed);
    }
    Ok(Some(Change {
        version: group.version + 1,
        edit: edit.clone(),
    }))
}

fn seconds(group: &groups_v2::Group) -> u32 {
    let timer = group.disappearing_messages_timer.as_ref();
    timer.map_or(0, |timer| timer.duration)
}

fn is_in(edit: &GroupEdit, group: &groups_v2::Group) -> bool {
    match edit {
        GroupEdit::Title(title) => group.title == *title,
        GroupEdit::Timer(timer) => seconds(group) == *timer,
    }
}

/// The request for `change`, with that one action only. The group id stays empty, as the server
/// fills it in and rejects a request that has one.
fn actions(change: &Change, operations: &GroupOperations) -> Actions {
    let mut actions = Actions {
        version: change.version,
        ..Default::default()
    };
    match &change.edit {
        GroupEdit::Title(title) => {
            let action = operations.build_modify_title_action(title, &mut rng());
            actions.modify_title = Some(action);
        }
        GroupEdit::Timer(timer) => {
            let action =
                operations.build_modify_disappearing_messages_timer_action(*timer, &mut rng());
            actions.modify_disappearing_message_timer = Some(action);
        }
    }
    actions
}

/// `group` once the server has taken `change` for it.
fn apply(mut group: groups_v2::Group, change: Change) -> groups_v2::Group {
    group.version = change.version;
    match change.edit {
        GroupEdit::Title(title) => group.title = title,
        GroupEdit::Timer(duration) => group.disappearing_messages_timer = Some(Timer { duration }),
    }
    group
}

/// Members and invited people, before and after a change, but not us.
fn others(groups: [&groups_v2::Group; 2], own: &ServiceIds) -> Vec<ServiceId> {
    let mut others: Vec<ServiceId> = groups
        .into_iter()
        .flat_map(|group| {
            let members = group.members.iter().map(|m| m.aci.into());
            let invited = group.members_pending_profile_key.iter().map(|m| m.address);
            members.chain(invited)
        })
        .filter(|id| *id != own.aci() && *id != own.pni())
        .collect();
    others.sort();
    others.dedup();
    others
}

/// What an error says about a request that asked for a change.
enum Answer {
    Conflict,
    No(GroupChangeError),
    /// The server may have done it.
    Lost,
}

fn answer(error: ServiceError) -> Answer {
    use ServiceError::*;
    let status = match &error {
        UnhandledResponseCode { status, .. } => status.as_u16(),
        Locked(_) => 423,
        Unauthorized => 403,
        RateLimitExceeded { .. } | DeprecatedVersion | ServerRejected | NotFoundError => {
            return Answer::No(GroupChangeError::NotTaken(error.into()));
        }
        _ => return Answer::Lost,
    };
    match status {
        409 => Answer::Conflict,
        423 => Answer::No(GroupChangeError::Terminated),
        401 | 403 => Answer::No(GroupChangeError::Refused),
        400 => Answer::No(GroupChangeError::Invalid),
        408 => Answer::Lost,
        402..=499 => Answer::No(GroupChangeError::NotTaken(error.into())),
        _ => Answer::Lost,
    }
}

async fn in_time<T>(
    request: impl Future<Output = Result<T, ServiceError>>,
) -> Result<T, ServiceError> {
    let answer = tokio::time::timeout(REQUEST_TIMEOUT, request).await;
    answer.unwrap_or(Err(ServiceError::Timeout {
        reason: "the group server did not answer",
    }))
}

async fn fetch(access: &mut impl GroupAccess) -> Result<groups_v2::Group, GroupChangeError> {
    in_time(access.fetch()).await.map_err(|error| match error {
        ServiceError::Unauthorized => GroupChangeError::NotMember,
        error => GroupChangeError::NotLoaded(error.into()),
    })
}

/// `Ok(None)` if the group is that way already: then nothing was changed, and nobody has to be
/// told.
pub(super) async fn change(
    access: &mut impl GroupAccess,
    master_key: GroupMasterKeyBytes,
    edit: &GroupEdit,
    own: &ServiceIds,
) -> Result<Option<GroupUpdate>, GroupChangeError> {
    let operations = operations(master_key);
    for attempt in 1..=ATTEMPTS {
        let before = fetch(access).await?;
        let Some(change) = plan(&before, edit, own)? else {
            debug!("nothing to change in the group");
            access.store(before).await;
            return Ok(None);
        };
        let request = access.change(actions(&change, &operations));
        let (after, signed) = match in_time(request).await {
            Ok(signed) => (apply(before.clone(), change), Some(signed.encode_to_vec())),
            Err(error) => match answer(error) {
                Answer::Conflict => {
                    debug!(attempt, "the group has changed meanwhile");
                    continue;
                }
                Answer::No(why) => return Err(why),
                Answer::Lost => {
                    warn!("no answer to a group change, looking at the group");
                    let now = fetch(access).await.map_err(|_| GroupChangeError::Unknown)?;
                    if now.version < change.version {
                        return Err(GroupChangeError::NotConfirmed);
                    }
                    if !is_in(edit, &now) {
                        // Somebody else's, in place of ours or after it.
                        return Err(GroupChangeError::Unknown);
                    }
                    (now, None)
                }
            },
        };
        let recipients = others([&before, &after], own);
        let update = taken(access, master_key, after, signed, recipients).await;
        return Ok(Some(update));
    }
    Err(GroupChangeError::Conflict)
}

/// The group that `title` and our credential make, with only us in it. As Signal-Android creates
/// it (`GroupsV2Operations`), but the invite link is off and not just unset.
pub(super) fn new_group(
    master_key: GroupMasterKeyBytes,
    title: &str,
    credential: &ExpiringProfileKeyCredential,
    server_public_params: &ServerPublicParams,
) -> Result<proto::Group, GroupDecodingError> {
    let access = AccessControl {
        attributes: AccessRequired::Member,
        members: AccessRequired::Member,
        add_from_invite_link: AccessRequired::Unsatisfiable,
        member_label: AccessRequired::Unknown,
    };
    let group = operations(master_key).encrypt_group_with_credentials(
        title,
        None,
        None,
        Some(&access),
        credential,
        &[],
        server_public_params,
        String::new(),
        &mut rng(),
    )?;
    Ok(proto::Group {
        // No description, and not an empty one.
        description: Vec::new(),
        ..group
    })
}

/// `group` is from [`new_group`] for the same key.
pub(super) async fn create(
    access: &mut impl GroupAccess,
    master_key: GroupMasterKeyBytes,
    group: proto::Group,
    own: &ServiceIds,
) -> Result<GroupUpdate, GroupChangeError> {
    let created = match in_time(access.create(group)).await {
        Ok(created) => created,
        Err(error) => match answer(error) {
            Answer::No(why) => return Err(why),
            // Nobody else knows the key, so a group that is there already is this one.
            Answer::Conflict | Answer::Lost => {
                warn!("no answer to a new group, looking for it");
                in_time(access.fetch()).await.map_err(|error| match error {
                    ServiceError::NotFoundError | ServiceError::Unauthorized => {
                        GroupChangeError::NotConfirmed
                    }
                    _ => GroupChangeError::Unknown,
                })?
            }
        },
    };
    let recipients = others([&created, &created], own);
    Ok(taken(access, master_key, created, None, recipients).await)
}

/// The server has the change. Whatever fails from here on doesn't undo it.
async fn taken(
    access: &mut impl GroupAccess,
    master_key: GroupMasterKeyBytes,
    group: groups_v2::Group,
    signed: Option<Vec<u8>>,
    recipients: Vec<ServiceId>,
) -> GroupUpdate {
    GroupUpdate {
        master_key,
        revision: group.version,
        signed,
        expire_timer: Some(seconds(&group)).filter(|seconds| *seconds > 0),
        recipients,
        is_stored: access.store(group).await,
    }
}

/// Takes the update, so that nobody is told twice.
pub(super) async fn announce(messenger: &mut impl Messenger, update: GroupUpdate) -> Untold {
    let message = update.message();
    messenger.tell(update.recipients, message).await
}

#[cfg(test)]
mod tests;
