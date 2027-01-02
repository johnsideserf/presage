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
    /// Ends our own membership, and nobody else's.
    Leave,
}

/// Why a group was not changed or created.
#[derive(Debug, thiserror::Error)]
pub enum GroupChangeError {
    #[error("you are not a member of this group")]
    NotMember,
    #[error("you are only invited to this group, decline that on your phone")]
    OnlyInvited,
    #[error("only administrators can change this in this group")]
    NotAllowed,
    #[error("you are the only administrator, make somebody else one on your phone first")]
    LastAdministrator,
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

    /// Whether our store has the group as it is now, or knows that we left it.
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
    /// Whether it worked. This clears the mark that we left the group.
    async fn store(&mut self, group: groups_v2::Group) -> bool;
    /// Our copy stays. Whether it worked.
    async fn mark_left(&mut self) -> bool;
    async fn is_left(&mut self) -> bool;
    /// Of our copy.
    async fn revision(&mut self) -> Option<u32>;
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
        let mut invited = group.members_pending_profile_key.iter();
        return match edit {
            GroupEdit::Leave if invited.any(|m| is_us(m.address, own)) => {
                Err(GroupChangeError::OnlyInvited)
            }
            GroupEdit::Leave => Ok(None),
            GroupEdit::Title(_) | GroupEdit::Timer(_) => Err(GroupChangeError::NotMember),
        };
    };
    if group.terminated {
        return Err(GroupChangeError::Terminated);
    }
    if is_in(edit, group, own) {
        return Ok(None);
    }
    match edit {
        // The timer is an attribute too: storage-service, `isModifyAttributesAllowed`.
        GroupEdit::Title(_) | GroupEdit::Timer(_) => {
            let may = match group.access_control.as_ref().map(|a| a.attributes) {
                Some(AccessRequired::Any | AccessRequired::Member) => true,
                Some(AccessRequired::Administrator) => us.role == Role::Administrator,
                Some(AccessRequired::Unknown | AccessRequired::Unsatisfiable) | None => false,
            };
            if !may {
                return Err(GroupChangeError::NotAllowed);
            }
        }
        // Without an administrator among the members who stay, the server makes all of them one
        // (storage-service, `applyEnsureSomeAdminsExist`). Invited people don't count for that.
        GroupEdit::Leave => {
            let others = || group.members.iter().filter(|m| m.aci != own.aci());
            if others().count() > 0 && !others().any(|m| m.role == Role::Administrator) {
                return Err(GroupChangeError::LastAdministrator);
            }
        }
    }
    Ok(Some(Change {
        version: group.version + 1,
        edit: edit.clone(),
    }))
}

fn is_us(id: ServiceId, own: &ServiceIds) -> bool {
    id == own.aci() || id == own.pni()
}

fn is_member(group: &groups_v2::Group, own: &ServiceIds) -> bool {
    group.members.iter().any(|m| m.aci == own.aci())
}

fn seconds(group: &groups_v2::Group) -> u32 {
    let timer = group.disappearing_messages_timer.as_ref();
    timer.map_or(0, |timer| timer.duration)
}

fn is_in(edit: &GroupEdit, group: &groups_v2::Group, own: &ServiceIds) -> bool {
    match edit {
        GroupEdit::Title(title) => group.title == *title,
        GroupEdit::Timer(timer) => seconds(group) == *timer,
        GroupEdit::Leave => !is_member(group, own),
    }
}

/// The request for `change`, with that one action only. The group id stays empty, as the server
/// fills it in and rejects a request that has one.
fn actions(
    change: &Change,
    operations: &GroupOperations,
    own: &ServiceIds,
) -> Result<Actions, GroupDecodingError> {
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
        GroupEdit::Leave => {
            let action = operations.build_remove_member_action(own.aci())?;
            actions.delete_members = vec![action];
        }
    }
    Ok(actions)
}

/// `group` once the server has taken `change` for it.
fn apply(mut group: groups_v2::Group, change: Change, own: &ServiceIds) -> groups_v2::Group {
    group.version = change.version;
    match change.edit {
        GroupEdit::Title(title) => group.title = title,
        GroupEdit::Timer(duration) => group.disappearing_messages_timer = Some(Timer { duration }),
        GroupEdit::Leave => group.members.retain(|m| m.aci != own.aci()),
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
        .filter(|id| !is_us(*id, own))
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

/// Also marks the group as left if that is what the server says.
async fn fetch(access: &mut impl GroupAccess) -> Result<groups_v2::Group, GroupChangeError> {
    match in_time(access.fetch()).await {
        Ok(group) => Ok(group),
        Err(ServiceError::NotInGroup) => {
            access.mark_left().await;
            Err(GroupChangeError::NotMember)
        }
        Err(error) => Err(GroupChangeError::NotLoaded(error.into())),
    }
}

/// Fetches the group if our copy is older than `revision`.
///
/// A group marked as left is always fetched: only the server knows whether we are in it again.
/// In the same way only its clear answer makes a group a left one. After any other error,
/// everything stays as it is.
pub(super) async fn catch_up(
    access: &mut impl GroupAccess,
    revision: u32,
) -> Result<(), ServiceError> {
    let was_left = access.is_left().await;
    let ours = access.revision().await;
    if !was_left && ours.is_some_and(|ours| ours >= revision) {
        return Ok(());
    }
    match access.fetch().await {
        Ok(group) => {
            // We may have left while this answer was on its way.
            if was_left || !access.is_left().await {
                access.store(group).await;
            }
            Ok(())
        }
        Err(ServiceError::NotInGroup) => {
            debug!("we are not in this group");
            access.mark_left().await;
            Ok(())
        }
        Err(error) => Err(error),
    }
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
    let leaving = *edit == GroupEdit::Leave;
    for attempt in 1..=ATTEMPTS {
        let before = match fetch(access).await {
            // Another device has left, or somebody removed us.
            Err(GroupChangeError::NotMember) if leaving => return Ok(None),
            before => before?,
        };
        let change = match plan(&before, edit, own) {
            Ok(Some(change)) => change,
            Ok(None) => {
                debug!("nothing to change in the group");
                keep(access, before, own).await;
                return Ok(None);
            }
            Err(why) => {
                if !is_member(&before, own) {
                    access.mark_left().await;
                }
                return Err(why);
            }
        };
        let request = actions(&change, &operations, own)
            .map_err(|error| GroupChangeError::NotTaken(Box::new(error.into())))?;
        let (after, signed) = match in_time(access.change(request)).await {
            Ok(signed) => {
                let after = apply(before.clone(), change, own);
                (after, Some(signed.encode_to_vec()))
            }
            Err(error) => match answer(error) {
                Answer::Conflict => {
                    debug!(attempt, "the group has changed meanwhile");
                    continue;
                }
                Answer::No(why) => return Err(why),
                Answer::Lost => {
                    warn!("no answer to a group change, looking at the group");
                    let now = match fetch(access).await {
                        Ok(now) => now,
                        // We are out, by this request or by somebody else's.
                        Err(GroupChangeError::NotMember) if leaving => {
                            apply(before.clone(), change, own)
                        }
                        Err(_) => return Err(GroupChangeError::Unknown),
                    };
                    if !is_in(edit, &now, own) {
                        if leaving || now.version <= before.version {
                            return Err(GroupChangeError::NotConfirmed);
                        }
                        // Somebody else's, in place of ours or after it.
                        return Err(GroupChangeError::Unknown);
                    }
                    (now, None)
                }
            },
        };
        let recipients = others([&before, &after], own);
        let update = taken(access, master_key, after, own, signed, recipients).await;
        return Ok(Some(update));
    }
    Err(GroupChangeError::Conflict)
}

/// Puts the group into our store, or marks our copy as left if we are not in it. Whether it
/// worked.
async fn keep(access: &mut impl GroupAccess, group: groups_v2::Group, own: &ServiceIds) -> bool {
    match is_member(&group, own) {
        true => access.store(group).await,
        false => access.mark_left().await,
    }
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
                    ServiceError::NotFoundError | ServiceError::NotInGroup => {
                        GroupChangeError::NotConfirmed
                    }
                    _ => GroupChangeError::Unknown,
                })?
            }
        },
    };
    let recipients = others([&created, &created], own);
    Ok(taken(access, master_key, created, own, None, recipients).await)
}

/// The server has the change. Whatever fails from here on doesn't undo it.
async fn taken(
    access: &mut impl GroupAccess,
    master_key: GroupMasterKeyBytes,
    group: groups_v2::Group,
    own: &ServiceIds,
    signed: Option<Vec<u8>>,
    recipients: Vec<ServiceId>,
) -> GroupUpdate {
    GroupUpdate {
        master_key,
        revision: group.version,
        signed,
        expire_timer: Some(seconds(&group)).filter(|seconds| *seconds > 0),
        recipients,
        is_stored: keep(access, group, own).await,
    }
}

/// Takes the update, so that nobody is told twice.
pub(super) async fn announce(messenger: &mut impl Messenger, update: GroupUpdate) -> Untold {
    let message = update.message();
    messenger.tell(update.recipients, message).await
}

#[cfg(test)]
mod tests;
