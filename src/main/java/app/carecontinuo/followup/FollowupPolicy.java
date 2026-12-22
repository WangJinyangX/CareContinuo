package app.carecontinuo.followup;

import app.carecontinuo.common.Problems;
import app.carecontinuo.identity.Accounts.Actor;
import app.carecontinuo.followup.Followups.Task;
import app.carecontinuo.followup.Followups.Revision;
import java.util.List;

/** Shared follow-up lifecycle and actor rules; no persistence or side effects. */
final class FollowupPolicy {
    private FollowupPolicy() { }

    static void authorize(Actor actor, Task task) {
        if (actor.has("PATIENT") && Long.valueOf(task.patientId()).equals(actor.patientId())
                && task.publishedRevisionId() != null) return;
        if (actor.has("FOLLOWUP") && task.ownerId() == actor.id() && inOwnerDepartment(actor, task)
                || actor.has("REVIEWER") && task.reviewerId() == actor.id() && actor.inDepartment(task.departmentId())) return;
        throw Problems.missing();
    }

    static void requireOwner(Actor actor, Task task) {
        if (!actor.has("FOLLOWUP") || task.ownerId() != actor.id() || !inOwnerDepartment(actor, task)) throw Problems.missing();
    }

    static boolean inOwnerDepartment(Actor actor, Task task) {
        return task.crossDepartment() ? actor.departmentIds().contains(task.ownerDepartmentId())
                : actor.inDepartment(task.ownerDepartmentId());
    }

    static void requireIndependentReviewer(Actor actor, Task task, Revision revision) {
        if (!actor.has("REVIEWER") || task.reviewerId() != actor.id() || !actor.inDepartment(task.departmentId())) throw Problems.missing();
        if (actor.id() == revision.authorId()) throw Problems.conflict("随访版本作者不能审核或派发该版本。");
    }

    static void expectVersion(Task task, int expected) {
        if (task.versionNumber() != expected) throw Problems.conflict("随访草稿已更新，请刷新后重试。");
    }

    static void requireStatus(Task task, String expected) {
        if (!task.status().equals(expected)) throw Problems.conflict("当前随访状态不允许此操作。");
    }

    static void requirePublished(Task task) {
        if (task.needsReview() || !List.of("DISPATCHED", "PATIENT_REPLIED").contains(task.status())) {
            throw Problems.conflict("随访尚未派发，或当前版本正在复核。");
        }
    }

    static void ensureOpen(Task task) {
        if (List.of("VERIFIED", "CLOSED").contains(task.status())) throw Problems.conflict("该随访任务已结束。");
    }

}
