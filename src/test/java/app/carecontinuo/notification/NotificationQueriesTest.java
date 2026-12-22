package app.carecontinuo.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import app.carecontinuo.identity.Accounts.Actor;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.server.ResponseStatusException;

class NotificationQueriesTest {
    private final JdbcClient jdbc = mock(JdbcClient.class);
    private final NotificationQueries queries = new NotificationQueries(jdbc);
    private final Actor worker = new Actor(30, "worker", "Worker", null, List.of("FOLLOWUP"), List.of(1L), false);

    @Test
    void patientViewsRequirePatientActorBeforeReadingInbox() {
        var page = assertThrows(ResponseStatusException.class, () -> queries.inboxPage(worker, null, null, null));
        var highlights = assertThrows(ResponseStatusException.class, () -> queries.unreadHighlights(worker));
        assertEquals(404, page.getStatusCode().value());
        assertEquals(404, highlights.getStatusCode().value());
        verifyNoInteractions(jdbc);
    }

    @Test
    void rejectsUnknownWorkStateBeforeResolvingPaginationCursor() {
        var failure = assertThrows(ResponseStatusException.class, () -> queries.workPage(worker, 1L, "UNKNOWN", null, 1L));
        assertEquals(400, failure.getStatusCode().value());
        verifyNoInteractions(jdbc);
    }
}
