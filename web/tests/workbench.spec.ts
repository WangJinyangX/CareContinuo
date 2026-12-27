import { expect } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import { test, get, loginInBrowser, runSql, signedIn } from './fixtures'

test('staff can open older records, tasks and handoffs past the first 100 rows', async ({ page }) => {
  const owner = 'workbench-' + randomUUID()
  const [episode, task, returned] = runSql(`
    begin;
    insert into app_user(username, display_name, password_hash)
      select '${owner}', '合成分页随访员', password_hash from app_user where username = 'followup';
    insert into user_role(user_id, role) select id, 'FOLLOWUP' from app_user where username = '${owner}';
    insert into staff_department(user_id, department_id)
      select u.id, d.id from app_user u cross join department d where u.username = '${owner}' and d.name = '全科门诊';
    insert into patient(reference, display_name) values ('${owner}', '合成分页患者');
    with records as (
      insert into care_episode(patient_id, owner_id, department_id, kind, reference, care_date)
      select p.id, sd.user_id, sd.department_id, 'DISCHARGE', '${owner}-' || n, current_date
      from app_user u join staff_department sd on sd.user_id = u.id
      cross join patient p cross join generate_series(1, 101) n
      where u.username = '${owner}' and p.reference = '${owner}'
      returning id, owner_id, department_id
    ), tasks as (
      insert into followup_task(episode_id, owner_id, owner_department_id, reviewer_id, status)
      select r.id, r.owner_id, r.department_id, d.id, 'DISPATCHED'
      from records r cross join app_user d where d.username = 'doctor' order by r.id
      returning id, owner_id
    )
    insert into followup_revision(task_id, version_number, source_version, author_id, task_kind, title, instructions, due_at)
      select id, 1, 0, owner_id, 'PENDING_RESULT', '合成任务 ' || id, '合成进度', now() + interval '3 days' from tasks;
    update followup_task t set published_revision_id = r.id from followup_revision r
      where r.task_id = t.id and t.owner_id = (select id from app_user where username = '${owner}');
    with rows as (
      select t.*, row_number() over (order by t.id) as n from followup_task t
      where t.owner_id = (select id from app_user where username = '${owner}')
    )
    insert into followup_handoff(task_id, revision_id, sender_id, recipient_id, from_department_id, to_department_id,
                                  created_at, due_at, status, resolved_at, return_reason)
      select t.id, t.published_revision_id, t.owner_id, u.id, t.owner_department_id, d.id, now(), now() + interval '1 day',
             case when n = 1 then 'PENDING' else 'RETURNED' end, case when n > 1 then now() end,
             case when n > 1 then '合成退回记录' end
      from rows t cross join app_user u cross join department d
      where u.username = 'followup-b' and d.name = '康复门诊' order by n;
    select min(t.episode_id), min(t.id), min(h.id) filter (where h.status = 'RETURNED')
      from followup_task t join followup_handoff h on h.task_id = t.id
      where t.owner_id = (select id from app_user where username = '${owner}');
    commit;
  `).split('|')

  await loginInBrowser(page, owner)
  const records = page.getByRole('combobox', { name: '诊疗记录', exact: true })
  const tasks = page.locator('[data-followup-id]')
  const handoffs = page.locator('[data-handoff-id]')
  await expect(handoffs.first()).toContainText('待接手')
  for (const count of [50, 100, 101]) {
    await expect(records.locator('option')).toHaveCount(count + 1)
    await expect(tasks).toHaveCount(count)
    await expect(handoffs).toHaveCount(count)
    if (count < 101) {
      for (const name of ['载入更多诊疗记录', '载入更多随访', '载入更多交接']) {
        await page.getByRole('button', { name }).click()
      }
    }
  }
  await expect(page.getByRole('button', { name: /^载入更多(诊疗记录|随访|交接)$/ })).toHaveCount(0)
  await records.selectOption(episode)
  await expect(page.getByRole('heading', { name: '新建随访草稿' })).toBeVisible()
  await page.locator(`[data-handoff-id="${returned}"] button`).click()
  await expect(page.getByRole('article', { name: '交接详情' })).toContainText('合成退回记录')
  await page.locator(`[data-followup-id="${task}"] button`).click()
  await expect(page.locator('#followup-target')).toContainText('合成任务 ' + task)
  await page.goto('/workspace?episode=' + episode)
  await expect(records).toHaveValue(episode)
  const other = await signedIn('followup')
  expect((await get(other, '/episodes/' + episode)).status()).toBe(404)
  expect((await get(other, '/followups/' + task)).status()).toBe(404)
  expect((await get(other, '/followups/handoffs/' + returned)).status()).toBe(404)
})
