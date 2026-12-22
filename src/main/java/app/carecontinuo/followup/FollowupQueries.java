package app.carecontinuo.followup;

import app.carecontinuo.agent.AgentCandidateFeedback;
import app.carecontinuo.audit.AuditLog;
import app.carecontinuo.care.Episodes;
import app.carecontinuo.common.Problems;
import app.carecontinuo.followup.Followups.Kind;
import app.carecontinuo.followup.Followups.ResultUpdate;
import app.carecontinuo.followup.Followups.Revision;
import app.carecontinuo.followup.Followups.Task;
import app.carecontinuo.identity.Accounts.Actor;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.SimplePropertyRowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

@Component
class FollowupQueries {
    // The patient sees the published version even while staff are editing a correction.
    private static final String LIST = """
            select t.id, t.episode_id, e.patient_id, t.owner_id, t.reviewer_id, t.status,
                   r.version_number, t.published_revision_id, t.needs_review, e.reference, p.display_name as patient,
                   e.department_id, t.owner_department_id, owner.display_name as owner_name,
                   r.id as revision_id, r.source_version, r.author_id, r.task_kind, r.title, r.instructions,
                   r.due_at, r.manual_reference, r.revisit_from, r.revisit_to, r.revisit_department_id,
                   d.name as revisit_department
            from followup_task t join care_episode e on e.id = t.episode_id join patient p on p.id = e.patient_id
            join app_user owner on owner.id = t.owner_id
            join followup_revision r on r.task_id = t.id
            left join department d on d.id = r.revisit_department_id
            """;
    private static final String PATIENT = LIST + """
            where r.id = t.published_revision_id and e.patient_id = :patient
            """;
    private static final RowMapper<Task> TASK = new SimplePropertyRowMapper<>(Task.class);
    private static final RowMapper<Revision> REVISION = new SimplePropertyRowMapper<>(Revision.class);

    private final JdbcClient jdbc;
    private final Followups followups;
    private final FollowupRequests requests;
    private final AuditLog audit;
    private final AgentCandidateFeedback agentFeedback;

    FollowupQueries(JdbcClient jdbc, Followups followups, FollowupRequests requests, AuditLog audit,
                    AgentCandidateFeedback agentFeedback) {
        this.jdbc = jdbc;
        this.followups = followups;
        this.requests = requests;
        this.audit = audit;
        this.agentFeedback = agentFeedback;
    }

    List<View> list(Actor actor, boolean actionable) {
        if (!actor.has("PATIENT")) return staff(actor, null, 100);
        var query = jdbc.sql(PATIENT + (actionable ? """
                and t.status <> 'CLOSED' and (t.needs_review or t.status in ('DISPATCHED', 'PATIENT_REPLIED'))
                order by t.needs_review desc, r.due_at, t.id limit 100
                """ : " order by t.id desc limit 100")).param("patient", actor.patientId());
        return summaries(actor, query);
    }

    History staffPage(Actor actor, Long afterId) {
        return page(staff(actor, afterId, 51));
    }

    private List<View> staff(Actor actor, Long afterId, int limit) {
        if (!actor.has("FOLLOWUP") && !actor.has("REVIEWER")) throw Problems.missing();
        var query = jdbc.sql(LIST + """
                where r.version_number = t.version_number and (cast(:cursor as bigint) is null or t.id < :cursor)
                and ((t.owner_id = :staff and :followup and (
                    (:demo and t.owner_department_id = e.department_id) or exists(select 1 from staff_department sd
                        where sd.user_id = :staff and sd.department_id = t.owner_department_id)))
                or (t.reviewer_id = :staff and :reviewer and (:demo or exists(select 1 from staff_department sd
                    where sd.user_id = :staff and sd.department_id = e.department_id))))
                order by t.id desc limit :limit
                """).param("staff", actor.id()).param("followup", actor.has("FOLLOWUP"))
                .param("reviewer", actor.has("REVIEWER")).param("demo", actor.demo())
                .param("cursor", afterId).param("limit", limit);
        return summaries(actor, query);
    }

    History history(Actor actor, Boolean closed, Kind kind, Long afterId) {
        if (!actor.has("PATIENT")) throw Problems.missing();
        var query = jdbc.sql(PATIENT + """
                  and (cast(:closed as boolean) is null or (t.status in ('CLOSED', 'VERIFIED')) = :closed)
                  and (cast(:kind as text) is null or r.task_kind = :kind)
                  and (cast(:cursor as bigint) is null or t.id < :cursor)
                order by t.id desc limit 51
                """).param("patient", actor.patientId()).param("closed", closed)
                .param("kind", kind == null ? null : kind.name()).param("cursor", afterId);
        return page(summaries(actor, query));
    }

    private List<View> summaries(Actor actor, JdbcClient.StatementSpec query) {
        return query.query((rs, i) -> view(actor, TASK.mapRow(rs, i), REVISION.mapRow(rs, i), false)).list();
    }

    private static History page(List<View> rows) {
        return new History(rows.stream().limit(50).toList(), rows.size() > 50 ? rows.get(49).id() : null);
    }

    record History(List<View> tasks, Long nextCursor) { }

    View get(Actor actor, long id) {
        var task = followups.load(id);
        FollowupPolicy.authorize(actor, task);
        audit.record(actor.id(), "FOLLOWUP", id, "READ");
        var revision = actor.has("PATIENT") ? followups.publishedRevision(task) : followups.revision(task);
        return view(actor, task, revision, true);
    }

    private View view(Actor actor, Task task, Revision revision, boolean expanded) {
        boolean patient = actor.has("PATIENT");
        // An assigned reviewer keeps access to original sources after a handoff. The new owner sees only cited segments.
        var origin = expanded && !patient && (!task.crossDepartment() || actor.id() == task.reviewerId())
                ? agentFeedback.forRevision(task.episodeId(), revision.sourceVersion(), revision.revisionId()) : null;
        List<Episodes.Segment> sources = patient || !expanded ? List.of() : revisionSources(revision.revisionId());
        Comparison previous = null;
        if (expanded && !patient && actor.has("REVIEWER") && actor.id() == task.reviewerId()
                && task.publishedRevisionId() != null && task.publishedRevisionId() != revision.revisionId()) {
            var published = followups.publishedRevision(task);
            previous = new Comparison(published.versionNumber(), published.title(), published.taskKind(),
                    published.revisitDepartment(), published.revisitFrom(), published.revisitTo(),
                    published.dueAt(), published.instructions(), published.manualReference(),
                    revisionSources(published.revisionId()));
        }
        String feedbackSql = """
                select f.id, f.kind, f.detail, f.created_at, u.display_name as actor, f.source_encounter_id
                from followup_feedback f join app_user u on u.id = f.actor_id where f.task_id = ?
                """ + (patient ? " and f.kind = 'PATIENT'" : "") + " order by f.id";
        List<Feedback> entries = expanded ? jdbc.sql(feedbackSql).param(task.id()).query(Feedback.class).list() : List.of();
        List<Review> reviews = patient || !expanded ? List.of() : jdbc.sql("""
                select id, decision, reason, created_at from followup_review where revision_id = ? order by id
                """).param(revision.revisionId()).query(Review.class).list();
        boolean closed = task.status().equals("CLOSED");
        boolean needsReview = !closed && task.needsReview();
        String instructions = patient && (needsReview || closed) ? null : revision.instructions();
        String state = patient && needsReview ? "UNDER_CORRECTION" : task.status();
        int version = patient ? revision.versionNumber() : task.versionNumber();
        List<ResultUpdate> results = !expanded || !revision.taskKind().equals("PENDING_RESULT") || patient && (needsReview || closed)
                ? List.of() : jdbc.sql("""
                select stage, case when :includeMessage then patient_message end as patient_message, created_at
                from followup_result_update where revision_id = :revision order by id desc
                """).param("includeMessage", !patient || actor.demo()).param("revision", revision.revisionId()).query(ResultUpdate.class).list();
        return new View(task.id(), task.episodeId(), task.reference(), task.patient(), task.ownerId(), task.ownerName(),
                task.reviewerId(), task.departmentId(), task.ownerDepartmentId(),
                state, version, needsReview, revision.taskKind(), revision.title(), instructions,
                revision.dueAt(), revision.revisitFrom(), revision.revisitTo(), revision.revisitDepartmentId(),
                revision.revisitDepartment(), patient ? null : revision.manualReference(), sources, entries, reviews,
                expanded ? requests.history(task.id()) : List.of(), expanded ? requests.replies(task.id()) : List.of(), previous, results, origin);
    }

    private List<Episodes.Segment> revisionSources(long revisionId) {
        return jdbc.sql("""
                select g.id, s.title, v.id as version_id, v.version_number, g.page_number, g.line_number, g.excerpt
                from followup_revision_source r join document_segment g on g.id = r.segment_id
                join document_version v on g.version_id = v.id join source_document s on v.document_id = s.id
                where r.revision_id = ? order by s.id, g.id
                """).param(revisionId).query(Episodes.Segment.class).list();
    }

    public record View(long id, long episodeId, String reference, String patient, long ownerId, String ownerName, long reviewerId, long departmentId,
                       long ownerDepartmentId, String status, int version, boolean needsReview, String kind, String title, String instructions,
                       OffsetDateTime dueAt, LocalDate revisitFrom, LocalDate revisitTo, Long revisitDepartmentId,
                       String revisitDepartment, String manualReference, List<Episodes.Segment> sources,
                       List<Feedback> feedback, List<Review> reviews, List<FollowupRequests.View> requests,
                       List<FollowupRequests.Reply> replies, Comparison previous, List<ResultUpdate> resultUpdates,
                       AgentCandidateFeedback.Adoption agentOrigin) { }
    public record Comparison(int version, String title, String kind, String revisitDepartment,
                             LocalDate revisitFrom, LocalDate revisitTo,
                             OffsetDateTime dueAt, String instructions, String manualReference,
                             List<Episodes.Segment> sources) { }
    public record Feedback(long id, String kind, String detail, OffsetDateTime createdAt, String actor,
                           Long sourceEncounterId) { }
    public record Review(long id, String decision, String reason, OffsetDateTime createdAt) { }
}
