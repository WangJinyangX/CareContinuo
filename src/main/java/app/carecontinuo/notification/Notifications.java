package app.carecontinuo.notification;

import static app.carecontinuo.notification.WorkAccess.CAN_ACCESS_WORK;

import app.carecontinuo.common.Problems;
import app.carecontinuo.identity.Accounts.Actor;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Component
public class Notifications {
    private static final Logger LOG = LoggerFactory.getLogger(Notifications.class);
    private static final List<Integer> RETRY_MINUTES = List.of(1, 5, 15);
    static final String BLOCKED_BY_CONFLICT = """
            exists(select 1 from care_episode ep join agent_job j on j.episode_id = ep.id
              join followup_revision r on r.source_version = ep.source_version
              where ep.id = e.episode_id and r.id = e.revision_id
                and j.source_version = ep.source_version and j.status = 'CONFLICT')
            """;

    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final Clock clock;
    private final SlotWatchDelivery slotWatchDelivery;

    public interface SlotWatchDelivery {
        boolean eligibleForDelivery(long eventId);
        void cancel(long eventId);
    }

    Notifications(JdbcClient jdbc, TransactionTemplate transactions, Clock clock, SlotWatchDelivery slotWatchDelivery) {
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.clock = clock;
        this.slotWatchDelivery = slotWatchDelivery;
    }

    public void enqueue(String key, long patientId, String kind, long objectId, String title, OffsetDateTime at) {
        jdbc.sql("""
                insert into outbox_event(dedupe_key, recipient_user_id, kind, object_id, title, available_at)
                select ?, id, ?, ?, ?, ? from app_user where patient_id = ?
                on conflict(dedupe_key) do nothing
                """).params(key, kind, objectId, title, at, patientId).update();
    }

    public void enqueueFollowup(long patientId, long episodeId, long taskId, long revisionId, String kind,
                                String title, OffsetDateTime at) {
        enqueueFollowupEvent(kind + ":" + revisionId, patientId, episodeId, taskId, revisionId, kind, title, at);
    }

    public void enqueueFollowupReply(long patientId, long episodeId, long taskId, long revisionId,
                                     long requestId, long replyId, OffsetDateTime at) {
        enqueueFollowupEvent("reply:" + requestId + ":" + replyId, patientId, episodeId, taskId, revisionId,
                "FOLLOWUP_REPLY", "随访有新的医护回复", at);
    }

    public void enqueueFollowupStarted(long patientId, long episodeId, long taskId, long revisionId,
                                       long requestId, OffsetDateTime at) {
        enqueueFollowupEvent("request-started:" + requestId, patientId, episodeId, taskId, revisionId,
                "FOLLOWUP_REQUEST_STARTED", "医护已开始处理您的随访反馈", at);
    }

    public void enqueueResultUpdate(long patientId, long episodeId, long taskId, long revisionId,
                                    long updateId, OffsetDateTime at) {
        enqueueFollowupEvent("result-update:" + updateId, patientId, episodeId, taskId, revisionId,
                "FOLLOWUP_RESULT_UPDATED", "检查结果进度已更新", at);
    }

    public void enqueueSlotWatch(long patientId, long episodeId, long taskId, long revisionId,
                                 long watchId, OffsetDateTime at) {
        enqueueFollowupEvent("slot-watch:" + watchId, patientId, episodeId, taskId, revisionId,
                "FOLLOWUP_SLOT_AVAILABLE", "复诊有新的可预约号源", at);
    }

    private void enqueueFollowupEvent(String key, long patientId, long episodeId, long taskId, long revisionId,
                                      String kind, String title, OffsetDateTime at) {
        jdbc.sql("""
                insert into outbox_event(dedupe_key, recipient_user_id, kind, object_id, title, available_at,
                    episode_id, revision_id)
                select ?, id, ?, ?, ?, ?, ?, ? from app_user where patient_id = ?
                on conflict(dedupe_key) do nothing
                """).params(key, kind, taskId, title, at, episodeId, revisionId, patientId).update();
    }

    @Scheduled(fixedDelayString = "${care.notifications.poll-ms:2000}")
    void poll() {
        var ids = jdbc.sql("""
                select id from outbox_event e where state = 'PENDING' and available_at <= ? and not
                """ + BLOCKED_BY_CONFLICT + " order by available_at, id limit 100")
                .param(OffsetDateTime.now(clock)).query(Long.class).list();
        for (long id : ids) {
            try {
                transactions.executeWithoutResult(status -> deliver(id));
            } catch (DataAccessException failure) {
                LOG.warn("Station message delivery failed for event {} ({})", id, failure.getClass().getSimpleName());
                transactions.executeWithoutResult(status -> recordFailure(id));
            }
        }
    }

    public void invalidateFollowup(long episodeId, long taskId) {
        var reminders = jdbc.sql("""
                with invalidated as (
                    update outbox_event set state = 'STALE' where episode_id = ? and object_id = ?
                    and state in ('PENDING', 'FAILED') returning id, kind
                )
                select id from invalidated where kind = 'FOLLOWUP_SLOT_AVAILABLE'
                """).params(episodeId, taskId).query(Long.class).list();
        reminders.forEach(slotWatchDelivery::cancel);
    }

    private void deliver(long id) {
        if (!tryLockEpisode(id)) return;
        var event = pending(id);
        if (event == null || event.blockedByConflict()) return;
        if (event.episodeId() != null && !dispatchable(id, event)) {
            jdbc.sql("update outbox_event set state = 'STALE' where id = ?").param(id).update();
            if (event.kind().equals("FOLLOWUP_SLOT_AVAILABLE")) slotWatchDelivery.cancel(id);
            closeWork("NOTIFICATION_FAILED", id, null, "当前版本不再适用此提醒");
            return;
        }
        jdbc.sql("""
                insert into inbox_message(event_id, recipient_user_id) values (?, ?)
                on conflict (event_id, recipient_user_id) do nothing
                """).params(id, event.recipientUserId()).update();
        jdbc.sql("update outbox_event set state = 'SENT' where id = ?").param(id).update();
        closeWork("NOTIFICATION_FAILED", id, null, "站内消息已生成");
    }

    private void recordFailure(long id) {
        if (!tryLockEpisode(id)) return;
        var event = pending(id);
        if (event == null || event.blockedByConflict()) return;
        int attempts = event.attempts();
        var now = OffsetDateTime.now(clock);
        if (attempts < RETRY_MINUTES.size()) {
            jdbc.sql("update outbox_event set attempts = attempts + 1, available_at = ? where id = ?")
                    .params(now.plusMinutes(RETRY_MINUTES.get(attempts)), id).update();
            return;
        }
        jdbc.sql("update outbox_event set attempts = attempts + 1, state = 'FAILED' where id = ?").param(id).update();
        if (event.episodeId() == null) {
            openWork("NOTIFICATION_FAILED", id, "OPERATIONS", null, now);
        } else {
            Long owner = jdbc.sql("select owner_id from followup_task where id = ?")
                    .param(event.objectId()).query(Long.class).single();
            openWork("NOTIFICATION_FAILED", id, "FOLLOWUP", owner, now);
        }
    }

    private boolean tryLockEpisode(long eventId) {
        return jdbc.sql("""
                select o.episode_id is null or exists (
                    select 1 from care_episode e where e.id = o.episode_id for update of e skip locked)
                from outbox_event o where o.id = ?
                """).param(eventId).query(Boolean.class).optional().orElse(false);
    }

    // Document correction and message publication hold the same episode lock before touching events.
    private void lockEpisode(long eventId) {
        jdbc.sql("""
                select e.id from care_episode e join outbox_event o on o.episode_id = e.id where o.id = ? for update of e
                """).param(eventId).query(Long.class).optional();
    }

    private boolean dispatchable(long id, Pending event) {
        if (event.kind().equals("FOLLOWUP_SLOT_AVAILABLE") && !slotWatchDelivery.eligibleForDelivery(id)) return false;
        return jdbc.sql("""
                select exists(select 1 from followup_task t join care_episode e on e.id = t.episode_id
                  join followup_revision r on r.id = t.published_revision_id and r.source_version = e.source_version
                  where t.id = ? and r.id = ? and not t.needs_review
                    and (t.status in ('DISPATCHED', 'PATIENT_REPLIED')
                    or (? not in ('FOLLOWUP_DUE', 'FOLLOWUP_SLOT_AVAILABLE') and t.status = 'VERIFIED')))
                """).params(event.objectId(), event.revisionId(), event.kind()).query(Boolean.class).single();
    }

    private Pending pending(long id) {
        return jdbc.sql("""
                select recipient_user_id, attempts, episode_id, object_id, revision_id, kind,
                """ + BLOCKED_BY_CONFLICT + """
                  as blocked_by_conflict from outbox_event e
                where id = ? and state = 'PENDING' and available_at <= ? for update of e skip locked
                """).params(id, OffsetDateTime.now(clock)).query(Pending.class).optional().orElse(null);
    }

    public void openWork(String kind, long objectId, String role, Long ownerId, OffsetDateTime dueAt) {
        jdbc.sql("""
                insert into work_item(kind, object_id, role, owner_id, due_at) values (?, ?, ?, ?, ?)
                on conflict(kind, object_id) do update set status = 'OPEN', owner_id = excluded.owner_id,
                    due_at = excluded.due_at, resolution = null, resolved_at = null, resolved_by = null
                """).param(kind).param(objectId).param(role).param(ownerId).param(dueAt).update();
    }

    public boolean closeWork(String kind, long objectId, Long actorId, String resolution) {
        return jdbc.sql("""
                update work_item set status = 'DONE', resolution = ?, resolved_by = ?, resolved_at = now()
                where kind = ? and object_id = ? and status = 'OPEN'
                """).param(resolution).param(actorId).param(kind).param(objectId).update() > 0;
    }

    void read(Actor actor, long id) {
        if (jdbc.sql("""
                update inbox_message set read_at = coalesce(read_at, now()) where id = ? and recipient_user_id = ?
                """).params(id, actor.id()).update() == 0) throw Problems.missing();
    }

    @Transactional
    void retry(Actor actor, long id) {
        long eventId = jdbc.sql("""
                select w.object_id from work_item w where w.id = :id
                and w.kind = 'NOTIFICATION_FAILED' and w.status = 'OPEN' and
                """ + CAN_ACCESS_WORK).param("id", id).param("actor", actor.id()).param("demo", actor.demo()).query(Long.class)
                .optional().orElseThrow(Problems::missing);
        lockEpisode(eventId);
        int matched = jdbc.sql("""
                update outbox_event e set state = 'PENDING', attempts = 0, available_at = :now, manual_retry_at = :now
                from work_item w where w.id = :id and w.kind = 'NOTIFICATION_FAILED' and w.status = 'OPEN'
                and w.object_id = e.id and e.id = :event and e.state = 'FAILED' and
                """ + CAN_ACCESS_WORK).param("now", OffsetDateTime.now(clock)).param("id", id)
                .param("event", eventId).param("actor", actor.id()).param("demo", actor.demo()).update();
        if (matched == 0) throw Problems.missing();
    }

    private record Pending(long recipientUserId, int attempts, Long episodeId, long objectId, Long revisionId,
                           String kind, boolean blockedByConflict) { }
}
