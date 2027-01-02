//! Leaving, and finding out that we are not in a group any more.

use super::*;
use Role::{Administrator as Admin, Default as Plain};

fn carol() -> Aci {
    Uuid::from_bytes([6; 16]).into()
}

/// Us in `role` and others in theirs, with or without somebody invited.
fn crew(role: Role, others: &[Role], with_invited: bool) -> groups_v2::Group {
    let mut group = group(role, Administrator);
    group.members.truncate(1);
    let others = [bob(), carol()].into_iter().zip(others);
    group
        .members
        .extend(others.map(|(aci, role)| member(aci, *role)));
    if !with_invited {
        group.members_pending_profile_key.clear();
    }
    group
}

/// We are only invited, by either of our ids.
fn only_invited(us: ServiceId) -> groups_v2::Group {
    let mut group = without_us(crew(Plain, &[Admin], false));
    group.members_pending_profile_key.push(PendingMember {
        address: us,
        role: Plain,
        added_by_aci: bob(),
        timestamp: 0,
    });
    group
}

/// The last administrator.
fn bob_leaves() -> Reply {
    Reply::After(|group| group.members.retain(|m| m.aci != bob()))
}

#[test]
fn who_can_leave() {
    for (role, others, may) in [
        (Admin, &[][..], true),
        (Plain, &[], true),
        (Admin, &[Plain], false),
        (Admin, &[Plain, Plain], false),
        // A role that we don't know is none that helps.
        (Admin, &[Role::Unknown], false),
        (Admin, &[Admin], true),
        (Admin, &[Plain, Admin], true),
        (Plain, &[Admin], true),
        (Plain, &[Admin, Plain], true),
    ] {
        for with_invited in [false, true] {
            let group = crew(role, others, with_invited);
            let plan = plan(&group, &GroupEdit::Leave, &us());
            let case = format!("{role:?} with {others:?}, {with_invited}: {plan:?}");
            match plan {
                Ok(Some(Change {
                    version: 6,
                    edit: GroupEdit::Leave,
                })) => assert!(may, "{case}"),
                Err(GroupChangeError::LastAdministrator) => assert!(!may, "{case}"),
                _ => panic!("{case}"),
            }
        }
    }
}

#[test]
fn the_request_removes_us_and_does_nothing_else() {
    for group in [crew(Plain, &[Admin, Plain], true), crew(Admin, &[], false)] {
        let change = plan(&group, &GroupEdit::Leave, &us()).unwrap().unwrap();
        let actions = actions(&change, &operations(MASTER_KEY), &us()).unwrap();
        assert_eq!(removed(&actions, &group), [us().aci()]);
        let only = Actions {
            version: 6,
            delete_members: actions.delete_members.clone(),
            ..Default::default()
        };
        assert_eq!(actions, only);
    }
}

#[tokio::test]
async fn we_leave_and_everybody_is_told_once() {
    for role in [Plain, Admin] {
        let mut server = Server::with(crew(role, &[Admin, Plain], true));
        let untold = server.run(GroupEdit::Leave).await.unwrap();
        assert_eq!(untold, Some(Untold::default()));
        assert_eq!((server.fetches, server.changes.len()), (1, 1));
        let stayed: Vec<_> = server.now().members.iter().map(|m| m.role).collect();
        assert_eq!(stayed, [Admin, Plain], "nobody else has changed");

        assert!(server.left);
        assert!(server.stored.is_empty(), "that would clear the mark");

        let [(to, message)] = &server.told[..] else {
            panic!("told {} times", server.told.len());
        };
        let others = [
            ServiceId::from(bob()),
            ServiceId::from(carol()),
            invited().into(),
        ];
        assert_eq!(to.len(), 3);
        assert!(others.iter().all(|id| to.contains(id)));
        let context = message.group_v2.as_ref().unwrap();
        assert_eq!(context.revision, Some(6));
        let signed = signed(server.changes[0].clone()).encode_to_vec();
        assert_eq!(context.group_change, Some(signed));
        assert_eq!(message.expire_timer, Some(60));
    }
}

/// Our own devices still are.
#[tokio::test]
async fn nobody_else_is_told_if_we_were_alone() {
    let mut server = Server::with(crew(Admin, &[], false));
    server.run(GroupEdit::Leave).await.unwrap().unwrap();
    assert!(server.left);
    assert_eq!(server.told.len(), 1);
    assert!(server.told[0].0.is_empty());
}

#[tokio::test]
async fn the_last_administrator_stays() {
    let mut server = Server::with(crew(Admin, &[Plain, Plain], true));
    let error = server.run(GroupEdit::Leave).await.unwrap_err();
    assert!(matches!(error, GroupChangeError::LastAdministrator));
    assert!(server.changes.is_empty() && !server.left);
    server.assert_nothing_happened_here();
}

#[tokio::test]
async fn the_other_administrator_can_leave_first() {
    for conflicts in [1, 2] {
        let mut server = Server::with(crew(Admin, &[Admin, Plain], false));
        if conflicts == 2 {
            server = server.reply([Reply::After(|group| group.title = "Other".into())]);
        }
        server = server.reply([bob_leaves()]);
        let error = server.run(GroupEdit::Leave).await.unwrap_err();
        assert!(matches!(error, GroupChangeError::LastAdministrator));
        assert_eq!(server.changes.len(), conflicts);
        assert_eq!(server.now().members.len(), 2, "Carol and we");
        assert_eq!(server.now().members[1].role, Plain);
        assert!(!server.left);
        server.assert_nothing_happened_here();
    }
}

#[tokio::test]
async fn leaving_is_planned_again_after_a_conflict() {
    let renamed = || Reply::After(|group| group.title = "Other".into());
    let mut server = Server::with(crew(Plain, &[Admin], false)).reply([renamed()]);
    server.run(GroupEdit::Leave).await.unwrap().unwrap();
    let versions: Vec<u32> = server.changes.iter().map(|a| a.version).collect();
    assert_eq!(versions, [6, 7]);
    assert!(server.left);
    assert_eq!(server.told.len(), 1);

    let mut server = Server::with(crew(Plain, &[Admin], false));
    server = server.reply([renamed(), renamed(), renamed()]);
    let error = server.run(GroupEdit::Leave).await.unwrap_err();
    assert!(matches!(error, GroupChangeError::Conflict));
    assert_eq!(server.changes.len(), 3);
    assert!(!server.left);
    server.assert_nothing_happened_here();
}

/// Left on the phone, or removed: before we ask, or between two attempts.
#[tokio::test]
async fn we_are_out_if_that_happened_elsewhere() {
    let removed = Reply::After(|group| drop(group.members.remove(0)));
    for (mut server, asked) in [
        (Server::with(without_us(crew(Plain, &[Admin], true))), 0),
        (
            Server::with(crew(Plain, &[Admin], true)).reply([removed]),
            1,
        ),
    ] {
        assert_eq!(server.run(GroupEdit::Leave).await.unwrap(), None);
        assert_eq!(server.changes.len(), asked);
        assert!(server.left);
        server.assert_nothing_happened_here();
    }
}

#[tokio::test]
async fn an_invitation_is_not_declined() {
    for id in [us().aci().into(), us().pni().into()] {
        let mut server = Server::with(only_invited(id));
        let error = server.run(GroupEdit::Leave).await.unwrap_err();
        assert!(matches!(error, GroupChangeError::OnlyInvited));
        assert!(server.changes.is_empty());
        assert!(server.left, "we are no member");
        server.assert_nothing_happened_here();
    }
}

#[tokio::test]
async fn a_group_that_was_ended_cannot_be_left() {
    let mut ended = crew(Plain, &[Admin], false);
    ended.terminated = true;
    let mut server = Server::with(ended);
    let error = server.run(GroupEdit::Leave).await.unwrap_err();
    assert!(matches!(error, GroupChangeError::Terminated));
    assert!(server.changes.is_empty() && !server.left);

    // It ends after we looked.
    let mut server = Server::with(crew(Plain, &[Admin], false)).reply([Reply::Status(423)]);
    let error = server.run(GroupEdit::Leave).await.unwrap_err();
    assert!(matches!(error, GroupChangeError::Terminated));
    assert!(!server.left);
    server.assert_nothing_happened_here();
}

#[tokio::test]
async fn a_lost_answer_to_leaving_is_looked_up() {
    let ours = || Server::with(crew(Plain, &[Admin], false));

    // The group server doesn't say whose doing it was.
    let removed = Reply::LoseAfter(|group| drop(group.members.remove(0)));
    for reply in [Reply::TakeSilently, removed] {
        let mut server = ours().reply([reply]);
        server.run(GroupEdit::Leave).await.unwrap().unwrap();
        assert_eq!((server.fetches, server.changes.len()), (2, 1));
        assert!(server.left && server.stored.is_empty());
        let [(to, message)] = &server.told[..] else {
            panic!("told {} times", server.told.len());
        };
        assert_eq!(to[..], [ServiceId::from(bob())]);
        let context = message.group_v2.as_ref().unwrap();
        assert_eq!((context.revision, &context.group_change), (Some(6), &None));
    }

    // Removed and invited again.
    let invited_again = Reply::LoseAfter(|group| *group = only_invited(us().aci().into()));
    let mut server = ours().reply([invited_again]);
    server.run(GroupEdit::Leave).await.unwrap().unwrap();
    assert!(server.left && server.stored.is_empty());

    let renamed = Reply::LoseAfter(|group| group.title = "Other".into());
    for reply in [Reply::Lose, Reply::Status(500), renamed] {
        let mut server = ours().reply([reply]);
        let error = server.run(GroupEdit::Leave).await.unwrap_err();
        assert!(matches!(error, GroupChangeError::NotConfirmed));
        assert_eq!((server.fetches, server.changes.len()), (2, 1));
        assert!(!server.left);
        server.assert_nothing_happened_here();
    }

    for code in [401, 403, 404, 429, 500, 503] {
        let mut server = ours().reply([Reply::TakeSilently]);
        server.failed_fetches.push((2, code));
        let error = server.run(GroupEdit::Leave).await.unwrap_err();
        assert!(matches!(error, GroupChangeError::Unknown), "{code}");
        assert_eq!(server.changes.len(), 1);
        assert!(!server.left, "{code}");
        server.assert_nothing_happened_here();
    }
}

#[tokio::test]
async fn a_refusal_to_let_us_leave_changes_nothing() {
    for code in [400, 401, 403, 404, 422, 429] {
        let mut server = Server::with(crew(Plain, &[Admin], false)).reply([Reply::Status(code)]);
        server.run(GroupEdit::Leave).await.unwrap_err();
        assert_eq!((server.fetches, server.changes.len()), (1, 1), "{code}");
        assert!(!server.left, "{code}");
        server.assert_nothing_happened_here();
    }
}

/// Our store has the group at revision 5, and a message names `revision`.
async fn message(server: &mut Server, revision: u32) -> Result<(), ServiceError> {
    if server.stored.is_empty() {
        server.stored.push(crew(Plain, &[Admin], false));
    }
    catch_up(server, revision).await
}

#[tokio::test]
async fn a_removal_is_noticed_with_the_next_message() {
    let mut server = Server::with(without_us(crew(Plain, &[Admin], false)));
    message(&mut server, 5).await.unwrap();
    assert_eq!(server.fetches, 0, "nothing new");
    message(&mut server, 6).await.unwrap();
    assert_eq!(server.fetches, 1);
    assert!(server.left);
    assert_eq!(server.stored.len(), 1, "our copy stays");
}

#[tokio::test]
async fn an_error_is_no_removal() {
    for code in [401, 403, 404, 423, 429, 500, 503] {
        let mut server = Server::with(crew(Plain, &[Admin], false));
        server.failed_fetches.push((1, code));
        message(&mut server, 6).await.unwrap_err();
        assert!(!server.left, "{code}");
        assert_eq!(server.stored.len(), 1);
    }
}

#[tokio::test]
async fn a_late_message_does_not_bring_us_back() {
    let mut server = Server::with(crew(Plain, &[Admin], false));
    server.stored.push(server.now().clone());
    server.run(GroupEdit::Leave).await.unwrap();
    for revision in [4, 5, 6] {
        message(&mut server, revision).await.unwrap();
        assert!(server.left, "{revision}");
    }
    // Neither does it if we can't ask.
    server.failed_fetches.push((server.fetches + 1, 503));
    message(&mut server, 6).await.unwrap_err();
    assert!(server.left);
}

#[tokio::test]
async fn being_added_again_brings_us_back() {
    // Also with a message from before, as the server says what is so now.
    for revision in [5, 8] {
        let mut server = Server::with(crew(Plain, &[Admin], false));
        server.stored.push(server.now().clone());
        server.run(GroupEdit::Leave).await.unwrap();
        assert!(server.left);

        let mut again = crew(Plain, &[Admin], false);
        again.version = 8;
        server.group = Some(again);
        message(&mut server, revision).await.unwrap();
        assert!(!server.left);
        assert_eq!(server.stored.last().unwrap().version, 8);
    }
}

#[tokio::test]
async fn an_answer_from_before_we_left_does_not_count() {
    let mut server = Server::with(crew(Plain, &[Admin], false));
    server.leaves_meanwhile = true;
    message(&mut server, 6).await.unwrap();
    assert!(server.left);
    assert_eq!(server.stored.len(), 1);
}
