package app.carecontinuo.notification;

/** Shared SQL predicate for reading work and authorizing manual retry. */
final class WorkAccess {
    private WorkAccess() { }

    static final String CAN_ACCESS_WORK = """
            (w.owner_id = :actor or (w.owner_id is null and w.role = 'OPERATIONS'))
            and exists(select 1 from work_item_department scope where scope.id = w.id and
                ((:demo and not scope.strict_department) or exists(select 1 from staff_department sd
                    where sd.department_id = scope.department_id and sd.user_id = :actor)))
            and exists(select 1 from app_user u join user_role r on r.user_id = u.id
              where u.id = :actor and u.enabled and r.role = w.role)
            """;
}
