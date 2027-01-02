//! Against a group server of our own, which checks the revision like Signal's.

use std::collections::VecDeque;

use libsignal_service::{
    groups_v2::{Member, PendingMember},
    prelude::Uuid,
    protocol::{Aci, Pni},
    zkgroup::{
        profiles::{AnyProfileKeyCredentialPresentation, ProfileKey},
        ServerSecretParams, Timestamp,
    },
};
use rand::Rng;
use AccessRequired::{Administrator, Any, Member as Members, Unknown, Unsatisfiable};

use super::*;

mod leaving;

const MASTER_KEY: GroupMasterKeyBytes = [7; 32];
const DAY: u64 = 24 * 60 * 60;

fn us() -> ServiceIds {
    ServiceIds {
        aci: Uuid::from_bytes([1; 16]),
        pni: Uuid::from_bytes([2; 16]),
    }
}

fn bob() -> Aci {
    Uuid::from_bytes([3; 16]).into()
}

fn invited() -> Pni {
    Uuid::from_bytes([4; 16]).into()
}

fn member(aci: Aci, role: Role) -> Member {
    Member {
        aci,
        role,
        profile_key: ProfileKey::create([5; 32]),
        joined_at_version: 0,
        label: None,
        label_emoji: None,
    }
}

/// "Crew", at revision 5, with Bob and somebody who was invited by phone number.
fn group(role: Role, attributes: AccessRequired) -> groups_v2::Group {
    groups_v2::Group {
        title: "Crew".into(),
        avatar: String::new(),
        disappearing_messages_timer: Some(Timer { duration: 60 }),
        access_control: Some(AccessControl {
            attributes,
            // What the other settings say must not count.
            members: Members,
            add_from_invite_link: Any,
            member_label: Members,
        }),
        version: 5,
        members: vec![member(us().aci(), role), member(bob(), Role::Administrator)],
        members_pending_profile_key: vec![PendingMember {
            address: invited().into(),
            role: Role::Default,
            added_by_aci: bob(),
            timestamp: 0,
        }],
        members_pending_admin_approval: vec![],
        invite_link_password: vec![],
        description_text: None,
        announcements_only: false,
        members_banned: vec![],
        terminated: false,
    }
}

/// `group` once somebody removed us.
fn without_us(mut group: groups_v2::Group) -> groups_v2::Group {
    group.members.retain(|m| m.aci != us().aci());
    group
}

fn title(title: &str) -> GroupEdit {
    GroupEdit::Title(title.into())
}

fn edits() -> [GroupEdit; 3] {
    [title("Team"), GroupEdit::Timer(3600), GroupEdit::Timer(0)]
}

/// What the server does with a request to change or create.
enum Reply {
    Take,
    /// Takes it, but the answer doesn't arrive.
    TakeSilently,
    /// The request doesn't arrive.
    Lose,
    Hang,
    /// Neither does this, and somebody else renames the group.
    LoseToOther,
    /// Somebody else is quicker.
    After(fn(&mut groups_v2::Group)),
    /// The same, and the request doesn't arrive.
    LoseAfter(fn(&mut groups_v2::Group)),
    Status(u16),
}

fn lost() -> ServiceError {
    ServiceError::Timeout { reason: "test" }
}

fn status(code: u16) -> ServiceError {
    match code {
        401 | 403 => ServiceError::Unauthorized,
        404 => ServiceError::NotFoundError,
        429 => ServiceError::RateLimitExceeded { retry_after: None },
        code => ServiceError::UnhandledResponseCode {
            status: reqwest::StatusCode::from_u16(code).unwrap(),
            body: String::new(),
        },
    }
}

#[derive(Default)]
struct Server {
    group: Option<groups_v2::Group>,
    /// `Take` once there are none left.
    replies: VecDeque<Reply>,
    /// Which fetches fail, and with which status.
    failed_fetches: Vec<(usize, u16)>,
    fetches: usize,
    changes: Vec<Actions>,
    created: Vec<proto::Group>,
    /// Our store: what was saved in it, and whether it has the mark now.
    stored: Vec<groups_v2::Group>,
    left: bool,
    /// We leave while the next fetch is on its way.
    leaves_meanwhile: bool,
    told: Vec<(Vec<ServiceId>, DataMessage)>,
    untold: Untold,
}

impl Server {
    fn with(group: groups_v2::Group) -> Self {
        Self {
            group: Some(group),
            ..Default::default()
        }
    }

    fn reply(mut self, replies: impl IntoIterator<Item = Reply>) -> Self {
        self.replies.extend(replies);
        self
    }

    async fn run(&mut self, edit: GroupEdit) -> Result<Option<Untold>, GroupChangeError> {
        match change(self, MASTER_KEY, &edit, &us()).await? {
            Some(update) => Ok(Some(announce(self, update).await)),
            None => Ok(None),
        }
    }

    fn assert_nothing_happened_here(&self) {
        assert!(self.stored.is_empty());
        assert!(self.told.is_empty());
    }

    fn now(&self) -> &groups_v2::Group {
        self.group.as_ref().unwrap()
    }
}

/// The values that `actions` has, read with the group's key.
fn read(actions: &Actions) -> (Option<String>, Option<u32>) {
    let title = actions.modify_title.as_ref().map(|a| a.title.clone());
    let timer = actions.modify_disappearing_message_timer.as_ref();
    let timer = timer.map(|a| a.timer.clone());
    let decrypted = operations(MASTER_KEY)
        .decrypt_group(proto::Group {
            title: title.clone().unwrap_or_default(),
            disappearing_messages_timer: timer.clone().unwrap_or_default(),
            ..Default::default()
        })
        .unwrap();
    let duration = decrypted.disappearing_messages_timer.map(|t| t.duration);
    (title.map(|_| decrypted.title), timer.and(duration))
}

/// Whom `actions` removes.
fn removed(actions: &Actions, group: &groups_v2::Group) -> Vec<Aci> {
    let ids = actions.delete_members.iter().map(|a| &a.deleted_user_id);
    let who = |id: &Vec<u8>| {
        let mut members = group.members.iter().map(|m| m.aci);
        let found = members.find(|aci| {
            let action = operations(MASTER_KEY).build_remove_member_action(*aci);
            action.unwrap().deleted_user_id == *id
        });
        found.expect("a member")
    };
    ids.map(who).collect()
}

/// storage-service, `applyEnsureSomeAdminsExist`
fn ensure_some_admins_exist(group: &mut groups_v2::Group) {
    let members = &mut group.members;
    if !members.iter().any(|m| m.role == Role::Administrator) {
        members
            .iter_mut()
            .for_each(|m| m.role = Role::Administrator);
    }
}

fn signed(actions: Actions) -> proto::GroupChange {
    proto::GroupChange {
        actions: actions.encode_to_vec(),
        server_signature: vec![1],
        ..Default::default()
    }
}

impl GroupAccess for Server {
    async fn fetch(&mut self) -> Result<groups_v2::Group, ServiceError> {
        self.fetches += 1;
        let mut failed = self.failed_fetches.iter();
        if let Some((_, code)) = failed.find(|(at, _)| *at == self.fetches) {
            return Err(status(*code));
        }
        let Some(group) = self.group.clone() else {
            return Err(status(404));
        };
        self.left |= std::mem::take(&mut self.leaves_meanwhile);
        let invited = &mut group.members_pending_profile_key.iter();
        if !is_member(&group, &us()) && !invited.any(|m| is_us(m.address, &us())) {
            return Err(ServiceError::NotInGroup);
        }
        Ok(group)
    }

    async fn create(&mut self, group: proto::Group) -> Result<groups_v2::Group, ServiceError> {
        self.created.push(group.clone());
        let reply = self.replies.pop_front().unwrap_or(Reply::Take);
        match reply {
            Reply::Lose => return Err(lost()),
            Reply::Status(code) => return Err(status(code)),
            _ => {}
        }
        self.group = Some(operations(MASTER_KEY).decrypt_group(group).unwrap());
        match reply {
            Reply::TakeSilently => Err(lost()),
            _ => Ok(self.now().clone()),
        }
    }

    async fn change(&mut self, actions: Actions) -> Result<proto::GroupChange, ServiceError> {
        self.changes.push(actions.clone());
        let group = self.group.as_mut().unwrap();
        let reply = self.replies.pop_front().unwrap_or(Reply::Take);
        match &reply {
            Reply::Lose => return Err(lost()),
            Reply::Hang => std::future::pending().await,
            Reply::LoseToOther => {
                group.version += 1;
                group.title = "Other".into();
                return Err(lost());
            }
            Reply::Status(code) => return Err(status(*code)),
            Reply::After(other) | Reply::LoseAfter(other) => {
                other(group);
                group.version += 1;
            }
            Reply::Take | Reply::TakeSilently => {}
        }
        if let Reply::LoseAfter(_) = reply {
            return Err(lost());
        }
        if actions.version != group.version + 1 {
            return Err(status(409));
        }
        if group.terminated {
            return Err(status(423));
        }
        let (title, timer) = read(&actions);
        group.version += 1;
        group.title = title.unwrap_or(group.title.clone());
        if let Some(duration) = timer {
            group.disappearing_messages_timer = Some(Timer { duration });
        }
        for aci in removed(&actions, group) {
            group.members.retain(|m| m.aci != aci);
        }
        ensure_some_admins_exist(group);
        match reply {
            Reply::TakeSilently => Err(lost()),
            _ => Ok(signed(actions)),
        }
    }

    async fn store(&mut self, group: groups_v2::Group) -> bool {
        self.stored.push(group);
        self.left = false;
        true
    }

    async fn mark_left(&mut self) -> bool {
        self.left = true;
        true
    }

    async fn is_left(&mut self) -> bool {
        self.left
    }

    async fn revision(&mut self) -> Option<u32> {
        self.stored.last().map(|group| group.version)
    }
}

impl Messenger for Server {
    async fn tell(&mut self, to: Vec<ServiceId>, message: DataMessage) -> Untold {
        self.told.push((to, message));
        self.untold
    }
}

#[test]
fn the_rights_are_those_the_group_asks_for() {
    use Role::{Administrator as Admin, Default as Plain};
    for (role, attributes, may) in [
        (Plain, Members, true),
        (Admin, Members, true),
        (Plain, Any, true),
        (Plain, Administrator, false),
        (Role::Unknown, Administrator, false),
        (Admin, Administrator, true),
        (Admin, Unsatisfiable, false),
        (Admin, Unknown, false),
    ] {
        for edit in edits() {
            let plan = plan(&group(role, attributes), &edit, &us());
            let case = format!("{role:?} {attributes:?} {edit:?}: {plan:?}");
            match plan {
                Ok(Some(change)) => {
                    assert!(may, "{case}");
                    assert_eq!((change.version, change.edit), (6, edit), "{case}");
                }
                Err(GroupChangeError::NotAllowed) => assert!(!may, "{case}"),
                _ => panic!("{case}"),
            }
        }
    }
}

#[test]
fn a_group_without_access_settings_is_left_alone() {
    let mut group = group(Role::Administrator, Members);
    group.access_control = None;
    for edit in edits() {
        let plan = plan(&group, &edit, &us());
        assert!(matches!(plan, Err(GroupChangeError::NotAllowed)));
    }
}

#[test]
fn only_members_of_a_group_that_goes_on_can_change_it() {
    let ours = || group(Role::Administrator, Members);
    let mut left = ours();
    left.members.remove(0);
    let mut only_invited = left.clone();
    only_invited
        .members_pending_profile_key
        .push(PendingMember {
            address: us().aci().into(),
            role: Role::Administrator,
            added_by_aci: bob(),
            timestamp: 0,
        });
    let mut ended = ours();
    ended.terminated = true;
    for edit in edits() {
        for group in [&left, &only_invited] {
            let plan = plan(group, &edit, &us());
            assert!(matches!(plan, Err(GroupChangeError::NotMember)));
        }
        let plan = plan(&ended, &edit, &us());
        assert!(matches!(plan, Err(GroupChangeError::Terminated)));
    }
}

#[tokio::test]
async fn what_is_so_already_is_not_sent() {
    let mut off = group(Role::Default, Members);
    off.disappearing_messages_timer = None;
    let mut zero = off.clone();
    zero.disappearing_messages_timer = Some(Timer { duration: 0 });
    let as_is = || group(Role::Default, Members);
    for (group, edit) in [
        (as_is(), title("Crew")),
        (as_is(), GroupEdit::Timer(60)),
        (off, GroupEdit::Timer(0)),
        (zero, GroupEdit::Timer(0)),
    ] {
        let mut server = Server::with(group);
        assert_eq!(server.run(edit).await.unwrap(), None);
        assert!(server.changes.is_empty());
        assert!(server.told.is_empty());
        // Our copy may have been old.
        assert_eq!(server.stored.len(), 1);
    }
}

#[test]
fn a_request_has_only_the_action_that_was_asked_for() {
    for (edit, values) in [
        (title("Team"), (Some("Team".into()), None)),
        (GroupEdit::Timer(3600), (None, Some(3600))),
        (GroupEdit::Timer(0), (None, Some(0))),
    ] {
        let change = Change { version: 6, edit };
        let mut actions = actions(&change, &operations(MASTER_KEY), &us()).unwrap();
        assert_eq!(read(&actions), values);
        assert!(actions.group_id.is_empty());
        match change.edit {
            GroupEdit::Title(_) => actions.modify_title = None,
            GroupEdit::Timer(_) => actions.modify_disappearing_message_timer = None,
            GroupEdit::Leave => unreachable!(),
        }
        // Also no access setting.
        let rest = Actions {
            version: 6,
            ..Default::default()
        };
        assert_eq!(actions, rest);
    }
}

#[tokio::test]
async fn a_change_is_stored_and_told_once() {
    for (edit, name, timer) in [
        (title("Team"), "Team", 60),
        (GroupEdit::Timer(3600), "Crew", 3600),
        (GroupEdit::Timer(0), "Crew", 0),
    ] {
        let mut server = Server::with(group(Role::Default, Members));
        assert_eq!(server.run(edit).await.unwrap(), Some(Untold::default()));

        assert_eq!((server.fetches, server.changes.len()), (1, 1));
        assert_eq!(server.stored.len(), 1);
        assert_eq!(server.stored[0], *server.now());
        assert_eq!(server.now().title, name);
        assert_eq!(seconds(server.now()), timer);

        let [(to, message)] = &server.told[..] else {
            panic!("told {} times", server.told.len());
        };
        assert_eq!(to[..], [ServiceId::from(bob()), invited().into()]);
        let signed = signed(server.changes[0].clone()).encode_to_vec();
        let expected = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(MASTER_KEY.to_vec()),
                revision: Some(6),
                group_change: Some(signed),
            }),
            // The group's new timer; none is left out, as Signal's apps do.
            expire_timer: (timer > 0).then_some(timer),
            ..Default::default()
        };
        assert_eq!(*message, expected);
    }
}

#[tokio::test]
async fn a_change_that_nobody_was_told_of_is_still_made() {
    let mut server = Server::with(group(Role::Default, Members));
    server.untold = Untold {
        members: 2,
        devices: true,
    };
    let untold = server.run(title("Team")).await.unwrap();
    assert_eq!(untold, Some(server.untold));
    assert_eq!(server.stored[0].title, "Team");
    assert_eq!(server.told.len(), 1);
}

#[tokio::test]
async fn a_conflict_is_planned_again_on_the_new_group() {
    let others_change = Reply::After(|group| group.disappearing_messages_timer = None);
    let mut server = Server::with(group(Role::Default, Members)).reply([others_change]);
    server.run(title("Team")).await.unwrap().unwrap();
    let versions: Vec<u32> = server.changes.iter().map(|a| a.version).collect();
    assert_eq!(versions, [6, 7]);
    assert_eq!(server.fetches, 2);
    // The other change stays.
    assert_eq!(server.stored.len(), 1);
    assert_eq!(server.stored[0], *server.now());
    assert_eq!(server.stored[0].disappearing_messages_timer, None);
    assert_eq!(server.told.len(), 1);
    assert_eq!(server.told[0].1.expire_timer, None);
}

#[tokio::test]
async fn a_conflict_can_end_what_was_planned() {
    let ours = || Server::with(group(Role::Default, Members));

    let same = Reply::After(|group| group.title = "Team".into());
    let mut server = ours().reply([same]);
    assert_eq!(server.run(title("Team")).await.unwrap(), None);
    assert_eq!(server.changes.len(), 1);
    assert!(server.told.is_empty());

    let locked = Reply::After(|group| {
        group.access_control.as_mut().unwrap().attributes = Administrator;
    });
    let mut server = ours().reply([locked]);
    let result = server.run(title("Team")).await;
    assert!(matches!(result, Err(GroupChangeError::NotAllowed)));
    assert_eq!(server.changes.len(), 1);
    server.assert_nothing_happened_here();

    let removed = Reply::After(|group| drop(group.members.remove(0)));
    let mut server = ours().reply([removed]);
    let result = server.run(title("Team")).await;
    assert!(matches!(result, Err(GroupChangeError::NotMember)));
    server.assert_nothing_happened_here();
}

#[tokio::test]
async fn it_gives_up_after_three_conflicts() {
    let conflict = || Reply::After(|_| {});
    let mut server = Server::with(group(Role::Default, Members));
    server = server.reply([conflict(), conflict(), conflict()]);
    let result = server.run(title("Team")).await;
    assert!(matches!(result, Err(GroupChangeError::Conflict)));
    assert_eq!((server.fetches, server.changes.len()), (3, 3));
    server.assert_nothing_happened_here();
}

#[tokio::test]
async fn a_lost_answer_is_looked_up() {
    let ours = || Server::with(group(Role::Default, Members));

    let mut server = ours().reply([Reply::TakeSilently]);
    server.run(title("Team")).await.unwrap().unwrap();
    assert_eq!((server.fetches, server.changes.len()), (2, 1));
    assert_eq!(server.stored[0], *server.now());
    assert_eq!(server.told.len(), 1);
    let context = server.told[0].1.group_v2.as_ref().unwrap();
    assert_eq!(context.revision, Some(6));
    assert_eq!(context.group_change, None);

    for reply in [Reply::Lose, Reply::Status(500), Reply::Status(502)] {
        let mut server = ours().reply([reply]);
        let result = server.run(title("Team")).await;
        assert!(matches!(result, Err(GroupChangeError::NotConfirmed)));
        assert_eq!((server.fetches, server.changes.len()), (2, 1));
        server.assert_nothing_happened_here();
    }

    let mut unreachable = ours().reply([Reply::TakeSilently]);
    unreachable.failed_fetches.push((2, 503));
    for mut server in [unreachable, ours().reply([Reply::LoseToOther])] {
        let result = server.run(title("Team")).await;
        assert!(matches!(result, Err(GroupChangeError::Unknown)));
        assert_eq!(server.changes.len(), 1);
        server.assert_nothing_happened_here();
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_does_not_answer_is_not_waited_for() {
    let mut server = Server::with(group(Role::Default, Members)).reply([Reply::Hang]);
    let asked = tokio::time::Instant::now();
    let result = server.run(title("Team")).await;
    assert!(asked.elapsed() < Duration::from_secs(30));
    assert!(matches!(result, Err(GroupChangeError::NotConfirmed)));
    assert_eq!((server.fetches, server.changes.len()), (2, 1));
}

#[tokio::test]
async fn a_refusal_is_final() {
    use GroupChangeError::*;
    type Is = fn(&GroupChangeError) -> bool;
    let refusals: [(u16, Is); 7] = [
        (400, |e| matches!(e, Invalid)),
        (401, |e| matches!(e, Refused)),
        (403, |e| matches!(e, Refused)),
        (404, |e| matches!(e, NotTaken(_))),
        (423, |e| matches!(e, Terminated)),
        (429, |e| matches!(e, NotTaken(_))),
        (422, |e| matches!(e, NotTaken(_))),
    ];
    for (code, is) in refusals {
        let mut server = Server::with(group(Role::Default, Members));
        server = server.reply([Reply::Status(code)]);
        let error = server.run(title("Team")).await.unwrap_err();
        assert!(is(&error), "{code}: {error:?}");
        assert_eq!((server.fetches, server.changes.len()), (1, 1), "{code}");
        server.assert_nothing_happened_here();
    }
}

#[tokio::test]
async fn nothing_is_sent_without_the_group_from_the_server() {
    for edit in [title("Team"), GroupEdit::Leave] {
        // 403: from what stands in front of the group server.
        for code in [401, 403, 404, 429, 500, 503] {
            let mut server = Server::with(group(Role::Default, Members));
            server.failed_fetches.push((1, code));
            let error = server.run(edit.clone()).await.unwrap_err();
            assert!(matches!(error, GroupChangeError::NotLoaded(_)), "{code}");
            assert!(server.changes.is_empty());
            assert!(!server.left, "{code}: we may be in it");
            server.assert_nothing_happened_here();
        }
    }

    let mut server = Server::with(without_us(group(Role::Default, Members)));
    let error = server.run(title("Team")).await.unwrap_err();
    assert!(matches!(error, GroupChangeError::NotMember));
    assert!(server.changes.is_empty() && server.left);
    server.assert_nothing_happened_here();
}

/// Our credential, and the server that gave it out.
fn credential() -> (ExpiringProfileKeyCredential, ServerSecretParams) {
    let secret = ServerSecretParams::generate(rng().random());
    let public = secret.get_public_params();
    let (aci, key) = (us().aci(), ProfileKey::create([5; 32]));
    let context = public.create_profile_key_credential_request_context(rng().random(), aci, key);
    let expiration = Timestamp::from_epoch_seconds(17 * DAY);
    let response = secret
        .issue_expiring_profile_key_credential(
            rng().random(),
            &context.get_request(),
            aci,
            key.get_commitment(aci),
            expiration,
        )
        .unwrap();
    let now = Timestamp::from_epoch_seconds(16 * DAY);
    let credential = public
        .receive_expiring_profile_key_credential(&context, &response, now)
        .unwrap();
    (credential, secret)
}

fn our_new_group() -> (proto::Group, ServerSecretParams) {
    let (credential, secret) = credential();
    let public = secret.get_public_params();
    let group = new_group(MASTER_KEY, "Crew", &credential, &public).unwrap();
    (group, secret)
}

#[test]
fn a_new_group_has_signals_defaults_and_only_us_as_administrator() {
    use proto::access_control::AccessRequired as Access;
    let (group, secret) = our_new_group();
    let access = proto::AccessControl {
        attributes: Access::Member.into(),
        members: Access::Member.into(),
        add_from_invite_link: Access::Unsatisfiable.into(),
        ..Default::default()
    };
    assert_eq!(group.access_control, Some(access));
    assert_eq!(group.version, 0);

    let [us_in_group] = &group.members[..] else {
        panic!("{} members", group.members.len());
    };
    assert_eq!(us_in_group.role, i32::from(Role::Administrator));
    let presentation = AnyProfileKeyCredentialPresentation::new(&us_in_group.presentation).unwrap();
    let params = operations(MASTER_KEY).group_secret_params;
    let now = Timestamp::from_epoch_seconds(16 * DAY);
    secret
        .verify_profile_key_credential_presentation(params.get_public_params(), &presentation, now)
        .expect("the server takes it");

    let read = operations(MASTER_KEY).decrypt_group(group.clone()).unwrap();
    assert_eq!(read.title, "Crew");
    assert_eq!(read.members[0].aci, us().aci());
    assert_eq!(seconds(&read), 0);

    // And nothing else.
    let rest = proto::Group {
        public_key: group.public_key.clone(),
        title: group.title.clone(),
        disappearing_messages_timer: group.disappearing_messages_timer.clone(),
        access_control: group.access_control,
        members: group.members.clone(),
        ..Default::default()
    };
    assert_eq!(group, rest);
}

async fn create_on(server: &mut Server) -> Result<Untold, GroupChangeError> {
    let update = create(server, MASTER_KEY, our_new_group().0, &us()).await?;
    assert_eq!(update.master_key(), MASTER_KEY);
    assert!(update.is_stored());
    Ok(announce(server, update).await)
}

#[tokio::test]
async fn our_other_devices_are_told_of_a_new_group() {
    for (reply, fetches) in [(Reply::Take, 0), (Reply::TakeSilently, 1)] {
        let mut server = Server::default().reply([reply]);
        create_on(&mut server).await.unwrap();
        assert_eq!((server.created.len(), server.fetches), (1, fetches));
        assert_eq!(server.stored.len(), 1);
        assert_eq!(server.stored[0].title, "Crew");
        let [(to, message)] = &server.told[..] else {
            panic!("told {} times", server.told.len());
        };
        assert!(to.is_empty());
        let context = message.group_v2.as_ref().unwrap();
        assert_eq!(context.master_key(), MASTER_KEY);
        assert_eq!(context.revision, Some(0));
        assert_eq!(context.group_change, None);
        assert_eq!(message.expire_timer, None);
    }
}

#[tokio::test]
async fn a_group_that_was_not_created_is_not_stored() {
    for (code, unknown) in [(None, false), (Some(503), true), (Some(403), true)] {
        let mut server = Server::default().reply([Reply::Lose]);
        server.failed_fetches.extend(code.map(|code| (1, code)));
        let error = create_on(&mut server).await.unwrap_err();
        match unknown {
            true => assert!(matches!(error, GroupChangeError::Unknown)),
            false => assert!(matches!(error, GroupChangeError::NotConfirmed)),
        }
        assert_eq!((server.created.len(), server.fetches), (1, 1));
        server.assert_nothing_happened_here();
    }
    for code in [400, 403, 429] {
        let mut server = Server::default().reply([Reply::Status(code)]);
        create_on(&mut server).await.unwrap_err();
        assert_eq!((server.created.len(), server.fetches), (1, 0));
        server.assert_nothing_happened_here();
    }
}

/// Only we have its key.
#[tokio::test]
async fn a_new_group_that_is_there_already_is_ours() {
    let mut server = Server::with(group(Role::Administrator, Members));
    server = server.reply([Reply::Status(409)]);
    create_on(&mut server).await.unwrap();
    assert_eq!((server.created.len(), server.fetches), (1, 1));
}

#[tokio::test]
async fn names_and_keys_do_not_show_in_debug_output() {
    let edit = format!("{:?}", title("Secret"));
    assert!(!edit.contains("Secret"), "{edit}");
    let mut server = Server::with(group(Role::Default, Members));
    let update = change(&mut server, MASTER_KEY, &title("Secret"), &us()).await;
    let update = format!("{:?}", update.unwrap().unwrap());
    assert_eq!(update, "GroupUpdate { revision: 6, .. }");
}
