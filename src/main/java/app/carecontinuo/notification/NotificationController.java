package app.carecontinuo.notification;

import app.carecontinuo.identity.Accounts;
import java.security.Principal;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
class NotificationController {
    private final Accounts accounts;
    private final Notifications notifications;
    private final NotificationQueries queries;

    NotificationController(Accounts accounts, Notifications notifications, NotificationQueries queries) {
        this.accounts = accounts;
        this.notifications = notifications;
        this.queries = queries;
    }

    @GetMapping("/inbox")
    List<NotificationQueries.Message> inbox(Principal principal) {
        return queries.inbox(accounts.actor(principal));
    }

    @GetMapping("/inbox/page")
    NotificationQueries.MessagePage inboxPage(Principal principal, @RequestParam(required = false) Boolean read,
                                        @RequestParam(required = false) NotificationQueries.MessageGroup group,
                                        @RequestParam(required = false) Long afterId) {
        return queries.inboxPage(accounts.actor(principal), read, group, afterId);
    }

    @GetMapping("/inbox/highlights")
    List<NotificationQueries.Message> unreadHighlights(Principal principal) {
        return queries.unreadHighlights(accounts.actor(principal));
    }

    @GetMapping("/inbox/revisit-replies")
    List<NotificationQueries.Message> unreadRevisitReplies(Principal principal) {
        return queries.unreadRevisitReplies(accounts.actor(principal));
    }

    @GetMapping("/inbox/followup-progress")
    List<NotificationQueries.Message> unreadFollowupProgress(Principal principal) {
        return queries.unreadFollowupProgress(accounts.actor(principal));
    }

    @GetMapping("/inbox/{id}")
    NotificationQueries.Message message(Principal principal, @PathVariable long id) {
        return queries.message(accounts.actor(principal), id);
    }

    @PostMapping("/inbox/{id}/read")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void read(Principal principal, @PathVariable long id) {
        notifications.read(accounts.actor(principal), id);
    }

    @GetMapping("/work-items")
    List<NotificationQueries.Work> work(Principal principal) {
        return queries.work(accounts.actor(principal));
    }

    @GetMapping("/work-items/page")
    NotificationQueries.WorkPage workPage(Principal principal, @RequestParam(required = false) Long departmentId,
                                     @RequestParam(required = false) String state,
                                     @RequestParam(required = false) String kind,
                                     @RequestParam(required = false) Long afterId) {
        return queries.workPage(accounts.actor(principal), departmentId, state, kind, afterId);
    }

    @GetMapping("/work-items/{id}")
    NotificationQueries.Work workItem(Principal principal, @PathVariable long id) {
        return queries.workItem(accounts.actor(principal), id);
    }

    @PostMapping("/work-items/{id}/retry")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void retry(Principal principal, @PathVariable long id) {
        notifications.retry(accounts.actor(principal), id);
    }
}
