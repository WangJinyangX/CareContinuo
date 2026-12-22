package app.carecontinuo.notification;

import static app.carecontinuo.notification.WorkAccess.CAN_ACCESS_WORK;

import app.carecontinuo.common.Problems;
import app.carecontinuo.identity.Accounts.Actor;
import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** Read projections for patient messages and current staff work items. */
@Component
class NotificationQueries {
    private static final String INBOX_SQL = """
            select m.id, e.kind, e.object_id, e.title, m.created_at, m.read_at, m.corrected_at,
              case when e.episode_id is not null then (select max(new_m.id) from inbox_message new_m join outbox_event new_e on new_m.event_id = new_e.id
               where new_e.kind = 'FOLLOWUP_CORRECTION' and new_e.object_id = e.object_id
               and new_e.episode_id = e.episode_id and new_e.revision_id > e.revision_id
               and new_m.recipient_user_id = m.recipient_user_id and new_m.corrected_at is null) end as replacement_id,
              req.id as followup_request_id,
              case when e.kind = 'FOLLOWUP_REPLY' and req.category = 'REVISIT_ASSISTANCE' then req.id end as revisit_request_id,
              watch.appointment_id as revisit_appointment_id
            from inbox_message m join outbox_event e on e.id = m.event_id
            left join followup_request req on req.id = case when e.kind in ('FOLLOWUP_REPLY', 'FOLLOWUP_REQUEST_STARTED')
              then split_part(e.dedupe_key, ':', 2)::bigint end
              and req.task_id = e.object_id
            left join revisit_watch watch on watch.id = case when e.kind = 'FOLLOWUP_SLOT_AVAILABLE'
              then split_part(e.dedupe_key, ':', 2)::bigint end and watch.task_id = e.object_id
            where m.recipient_user_id = :actor
            """;

    private static final String WORK_VIEW = """
            select w.id, w.kind, w.object_id, w.status, w.due_at, w.resolution, owner.display_name as owner,
              case when w.kind in ('STOPPED_APPOINTMENT', 'STOP_CALLBACK') then 'appointment'
                   when w.kind = 'FOLLOWUP_HANDOFF' then 'handoff'
                   when ev.episode_id is not null or req.id is not null or w.kind in ('FOLLOWUP_OVERDUE',
                     'FOLLOWUP_REVIEW', 'PATIENT_FEEDBACK', 'FOLLOWUP_TRANSFER', 'SOURCE_CHANGED') then 'followup'
                   when ev.kind in ('APPOINTMENT_STOPPED', 'APPOINTMENT_CALLBACK_UPDATED') then 'appointment'
                   when j.id is not null then 'episode' end as target_type,
              case when w.kind in ('STOPPED_APPOINTMENT', 'STOP_CALLBACK', 'FOLLOWUP_OVERDUE', 'FOLLOWUP_REVIEW', 'PATIENT_FEEDBACK',
                'FOLLOWUP_TRANSFER', 'SOURCE_CHANGED', 'FOLLOWUP_HANDOFF') then w.object_id
                else coalesce(req.task_id, j.episode_id, case
                  when ev.episode_id is not null or ev.kind in ('APPOINTMENT_STOPPED', 'APPOINTMENT_CALLBACK_UPDATED')
                    then ev.object_id end) end as target_id,
              req.category as request_category,
              case when ev.state = 'FAILED' and ev.manual_retry_at is not null then 'RETRY_FAILED'
                   else ev.state end as delivery_status
            from work_item w left join app_user owner on owner.id = w.owner_id
            left join followup_request req on w.kind = 'FOLLOWUP_REQUEST' and req.id = w.object_id
            left join outbox_event ev on w.kind = 'NOTIFICATION_FAILED' and ev.id = w.object_id
            left join agent_job j on w.kind = 'AGENT_CONFLICT' and j.id = w.object_id
            """;

    private final JdbcClient jdbc;

    NotificationQueries(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    List<Message> inbox(Actor actor) {
        return jdbc.sql(INBOX_SQL + " order by m.created_at desc, m.id desc limit 100")
                .param("actor", actor.id()).query(Message.class).list();
    }

    MessagePage inboxPage(Actor actor, Boolean read, MessageGroup group, Long afterId) {
        if (!actor.has("PATIENT")) throw Problems.missing();
        var rows = jdbc.sql(INBOX_SQL + """
                and (cast(:read as boolean) is null or (m.read_at is not null) = :read)
                and (cast(:group as text) is null or split_part(e.kind, '_', 1) = :group)
                and (cast(:cursor as bigint) is null or m.id < :cursor)
                order by m.id desc limit 51
                """).param("actor", actor.id()).param("read", read).param("group", group == null ? null : group.name())
                .param("cursor", afterId).query(Message.class).list();
        return new MessagePage(rows.stream().limit(50).toList(), rows.size() > 50 ? rows.get(49).id() : null);
    }

    enum MessageGroup { APPOINTMENT, FOLLOWUP }
    record MessagePage(List<Message> messages, Long nextCursor) { }

    List<Message> unreadHighlights(Actor actor) {
        if (!actor.has("PATIENT")) throw Problems.missing();
        return jdbc.sql(INBOX_SQL + """
                 and m.read_at is null and m.id in (
                   select distinct on (split_part(event.kind, '_', 1), event.object_id) message.id
                   from inbox_message message join outbox_event event on event.id = message.event_id
                   where message.recipient_user_id = :actor and message.corrected_at is null
                     and event.kind in ('FOLLOWUP_REPLY', 'FOLLOWUP_REQUEST_STARTED', 'FOLLOWUP_RESULT_UPDATED',
                                        'FOLLOWUP_VERIFIED', 'APPOINTMENT_CALLBACK_UPDATED')
                   order by split_part(event.kind, '_', 1), event.object_id, event.id desc
                 )
                 order by m.created_at desc, m.id desc limit 20
                """).param("actor", actor.id()).query(Message.class).list();
    }

    List<Message> unreadRevisitReplies(Actor actor) {
        return jdbc.sql(INBOX_SQL + """
                 and m.read_at is null and m.corrected_at is null and e.kind = 'FOLLOWUP_REPLY' and req.category = 'REVISIT_ASSISTANCE'
                 order by m.created_at desc, m.id desc limit 20
                """).param("actor", actor.id()).query(Message.class).list();
    }

    List<Message> unreadFollowupProgress(Actor actor) {
        return jdbc.sql(INBOX_SQL + """
                 and m.read_at is null and m.corrected_at is null
                 and (e.kind in ('FOLLOWUP_REQUEST_STARTED', 'FOLLOWUP_RESULT_UPDATED', 'FOLLOWUP_VERIFIED')
                      or (e.kind = 'FOLLOWUP_REPLY' and req.category <> 'REVISIT_ASSISTANCE'))
                 order by m.created_at desc, m.id desc limit 20
                """).param("actor", actor.id()).query(Message.class).list();
    }

    Message message(Actor actor, long id) {
        return jdbc.sql(INBOX_SQL + " and m.id = :id").param("actor", actor.id()).param("id", id).query(Message.class)
                .optional().orElseThrow(Problems::missing);
    }

    List<Work> work(Actor actor) {
        return jdbc.sql(WORK_VIEW + " where " + CAN_ACCESS_WORK + " order by (w.status = 'OPEN') desc, w.due_at, w.id limit 100")
                .param("actor", actor.id()).param("demo", actor.demo()).query(Work.class).list();
    }

    WorkPage workPage(Actor actor, Long departmentId, String state, String kind, Long afterId) {
        if (state != null && !List.of("OPEN", "DONE").contains(state)) throw Problems.invalid("任务状态无效。");
        var due = afterId == null ? null : jdbc.sql("select w.due_at from work_item w where w.id = :id and "
                + CAN_ACCESS_WORK).param("id", afterId).param("actor", actor.id()).param("demo", actor.demo())
                .query(OffsetDateTime.class).optional().orElseThrow(Problems::missing);
        var rows = jdbc.sql(WORK_VIEW + " join work_item_department scope on scope.id = w.id where "
                + CAN_ACCESS_WORK + """
                and (cast(:department as bigint) is null or scope.department_id = :department)
                and (cast(:state as text) is null or w.status = :state)
                and (cast(:kind as text) is null or w.kind = :kind)
                and (cast(:due as timestamptz) is null or (w.due_at, w.id) > (:due, :cursor))
                order by w.due_at, w.id limit 51
                """).param("actor", actor.id()).param("demo", actor.demo()).param("kind", kind)
                .param("department", departmentId).param("state", state).param("cursor", afterId).param("due", due)
                .query(Work.class).list();
        return new WorkPage(rows.stream().limit(50).toList(), rows.size() > 50 ? rows.get(49).id() : null);
    }

    Work workItem(Actor actor, long id) {
        return jdbc.sql(WORK_VIEW + " where w.id = :id and " + CAN_ACCESS_WORK)
                .param("id", id).param("actor", actor.id()).param("demo", actor.demo())
                .query(Work.class).optional().orElseThrow(Problems::missing);
    }

    record WorkPage(List<Work> work, Long nextCursor) { }

    record Message(long id, String kind, long objectId, String title, OffsetDateTime createdAt, OffsetDateTime readAt,
                   OffsetDateTime correctedAt, Long replacementId, Long followupRequestId, Long revisitRequestId,
                   Long revisitAppointmentId) { }
    record Work(long id, String kind, long objectId, String status, OffsetDateTime dueAt, String resolution,
                String owner, String targetType, Long targetId, String requestCategory, String deliveryStatus) { }
}
