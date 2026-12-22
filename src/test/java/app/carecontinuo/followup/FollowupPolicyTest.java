package app.carecontinuo.followup;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import app.carecontinuo.identity.Accounts.Actor;
import app.carecontinuo.followup.Followups.Task;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class FollowupPolicyTest {
    private final Actor patient = new Actor(10, "patient", "Patient", 100L, List.of("PATIENT"), List.of(), false);
    private final Actor owner = new Actor(20, "owner", "Owner", null, List.of("FOLLOWUP"), List.of(2L), false);
    private final Actor reviewer = new Actor(30, "reviewer", "Reviewer", null, List.of("REVIEWER"), List.of(1L), false);

    private Task task(String status, Long revision, boolean needsReview) {
        return new Task(1, 2, 100, 20, 30, status, 3, revision, needsReview, "SYNTHETIC", "Patient", 1, 2, "Owner");
    }

    @Test
    void publishedTaskRemainsVisibleToPatientAndResponsibleClinicalStaff() {
        var task = task("DISPATCHED", 4L, false);
        assertDoesNotThrow(() -> FollowupPolicy.authorize(patient, task));
        assertDoesNotThrow(() -> FollowupPolicy.authorize(owner, task));
        assertDoesNotThrow(() -> FollowupPolicy.authorize(reviewer, task));
        assertDoesNotThrow(() -> FollowupPolicy.requirePublished(task));
    }

    @Test
    void currentRevisionReReviewBlocksFollowupExecutionWithoutChangingExistingReadAccess() {
        var task = task("DISPATCHED", 4L, true);
        assertDoesNotThrow(() -> FollowupPolicy.authorize(patient, task));
        var failure = assertThrows(ResponseStatusException.class, () -> FollowupPolicy.requirePublished(task));
        assertEquals(409, failure.getStatusCode().value());
    }

    @Test
    void draftRemainsAccessibleForResponsibleStaffBeforePublication() {
        var task = task("DRAFT", null, false);
        assertDoesNotThrow(() -> FollowupPolicy.requireOwner(owner, task));
        assertDoesNotThrow(() -> FollowupPolicy.authorize(reviewer, task));
    }
}
